"""Approval boundary. Only an explicit 'approved' authorizes a call, once."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from .policy import Invocation

APPROVED = "approved"
DECLINED = "declined"
UNAVAILABLE = "unavailable"
EOF_ = "eof"
CANCELLED = "cancelled"
EXPIRED = "expired"
UNREVIEWABLE = "unreviewable"  # too large to show a human safely: never approved
OUTCOMES = {APPROVED, DECLINED, UNAVAILABLE, EOF_, CANCELLED, EXPIRED, UNREVIEWABLE}


@dataclass(frozen=True)
class ApprovalRequest:
    call_id: int
    invocation: Invocation
    fingerprint: str
    remaining_seconds: float


class Approver(Protocol):
    def request(self, req: ApprovalRequest) -> str:
        """Return one of OUTCOMES. Anything other than 'approved' means not authorized."""


class NoInteractiveApprover:
    """Production approver for non-interactive runs: nobody is there, so never approve."""

    def request(self, req: ApprovalRequest) -> str:
        return UNAVAILABLE
