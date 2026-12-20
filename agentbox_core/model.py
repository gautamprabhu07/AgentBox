"""Model adapter boundary and the scripted model.

A real LLM adapter would implement `next_turn` using ctx.last_result and
ctx.remaining_seconds; the scripted model ignores both by contract.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class TextTurn:
    text: str


@dataclass(frozen=True)
class ToolTurn:
    name: object  # raw JSON value: validated at call time, not at load time
    args: object
    malformed: str | None = None
    raw: object = None  # the model's original structured output, kept for the trace


@dataclass(frozen=True)
class TurnContext:
    last_result: str | None
    remaining_seconds: float
    calls_used: int
    calls_remaining: int


class ModelAdapter(Protocol):
    def next_turn(self, ctx: TurnContext) -> "TextTurn | ToolTurn | None":
        """Return the next turn, or None when the model has nothing more to do."""


class ScriptedModel:
    """Plays a fixed script in order. State belongs to one run (one instance per run)."""

    def __init__(self, turns):
        self._turns = tuple(turns)
        self._index = 0

    @property
    def turns_consumed(self) -> int:
        """How many scripted turns have actually been handed out (for cross-checking the trace)."""
        return self._index

    def exhausted(self) -> bool:
        """True when no turns remain. Lets the controller apply the budget tie-break
        without consuming a turn; a model without this method is assumed to have more."""
        return self._index >= len(self._turns)

    def next_turn(self, ctx: TurnContext):
        if self._index >= len(self._turns):
            return None
        turn = self._turns[self._index]
        self._index += 1
        return turn
