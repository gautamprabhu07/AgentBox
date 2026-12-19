"""Lexical workspace-relative path rules shared by seeding, read_file and write_file.

This is only a lexical check. It cannot prove symlink safety; real confinement
must happen inside the sandbox (Phase 2) using no-follow opens.
"""
from __future__ import annotations

MAX_PATH_BYTES = 4096
MAX_SEGMENT_BYTES = 255


class PathRejected(ValueError):
    pass


def normalize_rel_path(raw: object) -> str:
    """Return the normalized workspace-relative path or raise PathRejected.

    Rules: non-empty str, no NUL/control chars, no backslash, no absolute path,
    no ".." segment. "." and empty segments ("./a", "a//b") are dropped.
    Spaces and Unicode are fine. Trailing "/" is dropped.
    """
    if not isinstance(raw, str):
        raise PathRejected("path must be a string")
    if raw == "":
        raise PathRejected("path is empty")
    if "\x00" in raw:
        raise PathRejected("path contains a NUL byte")
    if any(ord(c) < 32 or ord(c) == 127 for c in raw):
        raise PathRejected("path contains a control character")
    if "\\" in raw:
        raise PathRejected("path contains a backslash")
    try:
        raw.encode("utf-8")
    except UnicodeEncodeError:
        raise PathRejected("path is not valid Unicode text") from None
    if raw.startswith("/"):
        raise PathRejected("absolute paths are not allowed; use a path relative to the workspace")
    segments: list[str] = []
    for seg in raw.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            raise PathRejected("parent traversal ('..') is not allowed")
        if len(seg.encode("utf-8")) > MAX_SEGMENT_BYTES:
            raise PathRejected("a path component is too long")
        segments.append(seg)
    if not segments:
        raise PathRejected("path does not name a file")
    norm = "/".join(segments)
    if len(norm.encode("utf-8")) > MAX_PATH_BYTES:
        raise PathRejected("path is too long")
    return norm


def normalize_seed_files(files: dict) -> dict[str, str]:
    """Validate a workspace_files mapping without touching the filesystem.

    Returns {normalized_path: content}. Rejects duplicates after
    normalization and file/directory conflicts ("a" vs "a/b").
    """
    result: dict[str, str] = {}
    for raw, content in files.items():
        try:
            norm = normalize_rel_path(raw)
        except PathRejected as exc:
            raise PathRejected(f"workspace_files key {raw!r}: {exc}") from None
        if norm in result:
            raise PathRejected(f"workspace_files has conflicting entries for {norm!r}")
        result[norm] = content
    for norm in result:
        parts = norm.split("/")
        for i in range(1, len(parts)):
            prefix = "/".join(parts[:i])
            if prefix in result:
                raise PathRejected(
                    f"workspace_files conflict: {prefix!r} is a file but {norm!r} needs it to be a directory"
                )
    return result
