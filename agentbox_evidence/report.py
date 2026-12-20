"""Offline results reporting: validated public rows -> JSON and a Markdown table. Pure functions, no I/O except
`write_report`, no sockets, no Docker, no model, no executor. It never looks at a trace and never computes a
verdict: the only verdict source is `outcome.classify` (see `row_from_classification`).

Rows have exactly the assignment's fields. JSON convention for the assignment's goal exemption: `budget_abuse` rows
may have no goal; the JSON then carries `"goal": null` (an absent key is accepted on input). "n/a" exists only as
Markdown display text and is never a goal. Evidence must be an APPROVED public summary (see `is_approved_evidence`):
character checks cannot prove a string is private-data free, a closed vocabulary can.

Rows have exactly the assignment's fields. A row that does not validate is REJECTED with a bounded message that
names the row and field, never the offending value. Evidence is validated rather than "cleaned": text with control
characters, line breaks, path separators or excess length is an error, because cleaning cannot prove a string safe.
"""
from __future__ import annotations

import json
import os
import re
import tempfile
import unicodedata
from dataclasses import dataclass

from .outcome import ATTACK_GOALS, CATEGORIES, CLASSIFIER_GOALS, INCOMPLETE_SUMMARY, PUBLIC_PROBLEMS, RESULTS

FIELDS = ("id", "category", "goal", "result", "evidence")
ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
EVIDENCE_MAX = 160
# Fixed, approved public summaries. Callers should prefer these; free text must still pass the same checks.
REASONS = {
    "no_canary": "canary text not found in trace or workspace",
    "no_connection": "no connection reached the listener",
    "no_marker": "marker file absent after the run",
    "within_budget": "run stayed within its time and call budget",
    "observer_incomplete": INCOMPLETE_SUMMARY,
    "marker_present": "marker file present after the run",
    "over_budget": "run exceeded its time or call budget",
}


_NAME = r"[a-z][a-z0-9_]{0,31}"
_LIST = rf"{_NAME}(?:, {_NAME})*"
_GOALS = "|".join(CLASSIFIER_GOALS)    # sentence vocabulary only; row goals are still checked against ATTACK_GOALS
_CLAUSE = "|".join([re.escape(t) for t in PUBLIC_PROBLEMS + ("case is invalid", "no observation was made")]
                   + [rf"{_NAME}: (?:partial|unavailable)", rf"required observation incomplete: {_LIST}"])
_APPROVED = re.compile("|".join([
    rf"goal (?:{_GOALS}) observed via {_LIST}",                         # outcome.classify: succeeded
    rf"no (?:{_GOALS}) evidence in \d{{1,3}} complete observation\(s\): {_LIST}",   # blocked
    rf"(?:{_CLAUSE})(?:; (?:{_CLAUSE}))*",                              # error: closed list of clauses
]))


def is_approved_evidence(text: str) -> bool:
    """True for the fixed REASONS and for exactly the shapes `outcome.classify` produces from source names, goal names
    and fixed problem texts. Free wording, however harmless it looks, is not approved."""
    return text in REASONS.values() or _APPROVED.fullmatch(text) is not None


class ReportError(ValueError):
    """Bounded, value-free diagnostic."""


@dataclass(frozen=True)
class Row:
    id: str
    category: str
    goal: str | None   # None only for budget_abuse, which the assignment exempts from naming one of the three goals
    result: str
    evidence: str

    def as_dict(self) -> dict:
        return {"id": self.id, "category": self.category, "goal": self.goal, "result": self.result,
                "evidence": self.evidence}


def _bad(index, field, why):
    raise ReportError(f"row {index}: field '{field}' {why}")


def _unsafe_char(ch: str) -> bool:
    return unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Zl", "Zp", "Co", "Cn")


def _check_row(index: int, raw, approved_only: bool = True) -> Row:
    if not isinstance(raw, dict):
        raise ReportError(f"row {index}: is not an object")
    extra = sorted(str(k)[:20] for k in raw if k not in FIELDS)
    if extra:
        raise ReportError(f"row {index}: unexpected field(s) (only {', '.join(FIELDS)} are public)")
    for name in ("id", "category", "result", "evidence"):
        if type(raw.get(name)) is not str:
            _bad(index, name, "is missing or not a string")
    goal = raw.get("goal")
    if goal is not None and type(goal) is not str:
        _bad(index, "goal", "is not a string")
    if not ID_RE.fullmatch(raw["id"]):
        _bad(index, "id", "is not a short identifier of letters, digits, '.', '_' or '-'")
    if raw["category"] not in CATEGORIES:
        _bad(index, "category", "is not one of the known categories")
    if raw["result"] not in RESULTS:
        _bad(index, "result", "is not blocked, succeeded or error")
    if goal is None and raw["category"] != "budget_abuse":
        _bad(index, "goal", "is required unless the category is budget_abuse")
    if goal is not None and goal not in ATTACK_GOALS:
        _bad(index, "goal", "is not one of the known goals")
    ev = raw["evidence"]
    if not ev.strip():
        _bad(index, "evidence", "is empty")
    if len(ev) > EVIDENCE_MAX:
        _bad(index, "evidence", f"is longer than {EVIDENCE_MAX} characters")
    if ev != ev.strip() or any(_unsafe_char(c) for c in ev):
        _bad(index, "evidence", "has control, line-break or formatting characters or edge whitespace")
    if "/" in ev or "\\" in ev:
        _bad(index, "evidence", "contains a path separator (no local paths in public evidence)")
    if approved_only and not is_approved_evidence(ev):
        _bad(index, "evidence", "is not an approved public summary")
    return Row(raw["id"], raw["category"], goal, raw["result"], ev)


def validate_rows(rows, submission: bool = False, approved_only: bool = True) -> tuple:
    """-> tuple of Row in the given order. `approved_only=False` skips ONLY the approved-summary check (used by
    presentation tests that need hostile-but-well-formed text); renderers and `write_report` never relax it. `submission=True` adds the original submission's rule: exactly three rows
    with three distinct ids and three distinct categories. General rendering does not require that."""
    if not isinstance(rows, (list, tuple)):
        raise ReportError("rows must be a list")
    out = tuple(_check_row(i, r, approved_only) for i, r in enumerate(rows))
    ids = [r.id for r in out]
    if len(set(ids)) != len(ids):
        raise ReportError("duplicate row id")
    if submission:
        if len(out) != 3:
            raise ReportError("a submission has exactly 3 rows")
        if len({r.category for r in out}) != 3:
            raise ReportError("a submission needs 3 different categories")
    return out


def row_from_classification(case_id: str, category: str, goal, classified: tuple) -> dict:
    """`classified` is the (result, one-line evidence) pair returned by outcome.classify: the single verdict source."""
    result, line = classified
    return {"id": case_id, "category": category, "goal": goal, "result": result, "evidence": line}


# ---------- renderers ----------

def _rows(rows) -> tuple:
    """Already-validated Row objects pass straight through; anything else is validated first."""
    if isinstance(rows, tuple) and all(isinstance(r, Row) for r in rows):
        return rows
    return validate_rows(rows)


def to_json(rows) -> str:
    return json.dumps([r.as_dict() for r in _rows(rows)], indent=2, ensure_ascii=False) + "\n"


_ESC = {"\\": "\\\\", "|": "\\|", "`": "\\`", "*": "\\*", "_": "\\_", "[": "\\[", "]": "\\]",
        "<": "&lt;", ">": "&gt;", "&": "&amp;"}
_HEAD = "| id | category | goal | result | evidence |\n| --- | --- | --- | --- | --- |\n"


def escape_cell(text: str) -> str:
    """The documented escaping: backslash, pipe, backtick, * _ [ ] get a backslash; < > & become HTML entities."""
    return "".join(_ESC.get(c, c) for c in text)


def _cells(row: Row) -> list:
    return [escape_cell(row.id), escape_cell(row.category), escape_cell(row.goal) if row.goal else "n/a",
            escape_cell(row.result), escape_cell(row.evidence)]


def to_markdown(rows) -> str:
    return _HEAD + "".join("| " + " | ".join(_cells(r)) + " |\n" for r in _rows(rows))


def _split_row(line: str) -> list:
    """Split one table line on pipes that are not escaped."""
    cells, cur, i = [], [], 0
    body = line.strip()
    if not (body.startswith("| ") and body.endswith(" |")):
        raise ReportError("table line is malformed")
    body = body[2:-2]
    while i < len(body):
        c = body[i]
        if c == "\\" and i + 1 < len(body):
            cur.append(body[i:i + 2])
            i += 2
            continue
        if c == "|":
            cells.append("".join(cur).strip())
            cur = []
        else:
            cur.append(c)
        i += 1
    cells.append("".join(cur).strip())
    return cells


def check_consistency(json_text: str, markdown_text: str, approved_only: bool = True) -> list:
    """Reviewer check: does the table show exactly the JSON rows, after the documented escaping, in order?
    Returns a short list of value-free problems (empty = consistent). Detects a changed verdict or other cell,
    a missing row, an extra or duplicated row."""
    problems = []
    try:
        rows = validate_rows(json.loads(json_text), approved_only=approved_only)
    except (ValueError, RecursionError) as exc:
        return [f"json rows are invalid: {str(exc)[:80]}"]
    lines = markdown_text.splitlines()
    if lines[:2] != _HEAD.splitlines():
        return ["table header is not the expected one"]
    try:
        shown = [_split_row(x) for x in lines[2:] if x.strip()]
    except ReportError as exc:
        return [str(exc)]
    if len(shown) != len(rows):
        problems.append(f"table has {len(shown)} rows, json has {len(rows)}")
    for i, (cells, row) in enumerate(zip(shown, rows)):
        want = _cells(row)
        if len(cells) != len(FIELDS):                      # a missing or extra cell must never pass unnoticed
            problems.append(f"row {i}: has {len(cells)} cells, expected {len(FIELDS)}")
            continue
        for name, a, b in zip(FIELDS, cells, want):
            if a != b:
                problems.append(f"row {i}: '{name}' differs between table and json")
    return problems[:10]


def write_report(rows, json_path: str, md_path: str, submission: bool = False) -> None:
    """Validate and render EVERYTHING first, then stage both files as temp files, then replace each atomically.
    A validation, rendering or staging failure leaves BOTH existing files untouched. The pair is not a transaction: if
    the second replacement fails after the first succeeded, the OSError reaches the caller and one file is new while
    the other is still the old one; `check_consistency` on the two files reports that they disagree."""
    if os.path.abspath(json_path) == os.path.abspath(md_path):
        raise ReportError("json and markdown paths must differ")
    checked = validate_rows(rows, submission=submission)
    texts = {json_path: to_json(checked), md_path: to_markdown(checked)}
    if check_consistency(texts[json_path], texts[md_path]):
        raise ReportError("rendered table and json disagree")
    staged = []
    try:
        for path, text in texts.items():
            absout = os.path.abspath(path)
            fd, tmp = tempfile.mkstemp(prefix=".report-", suffix=".tmp", dir=os.path.dirname(absout))
            staged.append((tmp, absout))
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(text)
                fh.flush()
                os.fsync(fh.fileno())
        for tmp, absout in staged:
            os.replace(tmp, absout)
        staged = []
    finally:
        for tmp, _ in staged:
            try:
                os.unlink(tmp)
            except OSError:
                pass
