"""Drop-in LangGraph Continuity Gate Node & Conditional Edge Router (MIT License).

Inserts a deterministic <1 ms offline Ed25519 Standing Mark checkpoint right before
any high-consequence LangGraph execution node (payment, contract, clinical, admin).
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Callable, Iterable

# Reuses the canonical 5-step verifier from adapters/fastmcp
_FASTMCP_DIR = Path(__file__).resolve().parent.parent / "fastmcp"
if str(_FASTMCP_DIR) not in sys.path:
    sys.path.insert(0, str(_FASTMCP_DIR))

from whp_fastmcp import (  # noqa: E402
    DEFAULT_GATEWAY_URL,
    decode_standing_mark,
    verify_standing_mark_offline,
)


def standing_mark_gate_node(
    *,
    scope: str,
    plane: str,
    issuer_public_key_hex: str,
    revoked_mark_ids: Callable[[], Iterable[str]] | Iterable[str] = (),
    gateway_url: str = DEFAULT_GATEWAY_URL,
) -> Callable[[dict[str, Any]], dict[str, Any]]:
    """Returns a LangGraph-compatible node function: state -> updated state patch."""

    def _node(state: dict[str, Any]) -> dict[str, Any]:
        raw = state.get("standing_mark")
        try:
            mark = decode_standing_mark(raw)
        except Exception as exc:
            return {
                "standing_verdict": "REJECT",
                "standing_code": "INVALID_MARK_ENCODING",
                "standing_reason": str(exc),
                "standing_audit_receipt": None,
            }

        if mark is None:
            return {
                "standing_verdict": "MINT_REQUIRED",
                "standing_code": "STANDING_MARK_REQUIRED",
                "standing_reason": f"Missing Standing Mark for ({scope}, {plane}).",
                "mint_via_x402": {
                    "discovery": f"{gateway_url}/.well-known/x402.json",
                    "issue_endpoint": f"{gateway_url}/v1/marks/issue",
                    "network": "eip155:8453",
                },
                "standing_audit_receipt": None,
            }

        revoked = revoked_mark_ids() if callable(revoked_mark_ids) else revoked_mark_ids
        res = verify_standing_mark_offline(
            mark,
            expected_scope=scope,
            expected_plane=plane,
            issuer_public_key_hex=issuer_public_key_hex,
            revoked_mark_ids=revoked,
        )

        if not res.valid:
            return {
                "standing_verdict": "REJECT",
                "standing_code": res.code,
                "standing_reason": res.reason,
                "standing_audit_receipt": None,
            }

        return {
            "standing_verdict": "PERMIT",
            "standing_code": res.code,
            "standing_reason": res.reason,
            "standing_audit_receipt": {
                "mark_id": res.mark_id,
                "scope": scope,
                "plane": plane,
                "verification_code": res.code,
            },
        }

    return _node


def route_on_standing(state: dict[str, Any]) -> str:
    """Conditional edge router for LangGraph StateGraph.add_conditional_edges()."""
    verdict = state.get("standing_verdict")
    if verdict == "PERMIT":
        return "execute"
    if verdict == "MINT_REQUIRED":
        return "mint_via_x402"
    return "reject"
