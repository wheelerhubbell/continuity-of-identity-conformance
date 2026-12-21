"""Drop-in FastMCP / Python MCP decorator enforcing Continuity of Identity v4.6 Standing Marks.

License: MIT
Offline verification (<1 ms) using Ed25519 (RFC 8032) in the canonical 5-step order:
  1. Ed25519 signature validity (INVALID_SIGNATURE)
  2. Append-only revocation / supersession check (REVOKED_OR_SUPERSEDED)
  3. Hold status & T_SLA expiry if BOUNDED_HOLD_PENDING
  4. Temporal validity within [issued_at, expires_at] (T_win)
  5. Exact match on authorized_scope and authorized_plane

Missing or invalid marks fail closed with JSON-RPC error code -32043
(STANDING_MARK_REQUIRED) and a machine-readable mint_via_x402 pointer.
"""

from __future__ import annotations

import base64
import functools
import inspect
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Iterable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

DEFAULT_GATEWAY_URL = "https://standing.wheelerhubbellpublishing.com"
MCP_STANDING_MARK_ERROR_CODE = -32043


class StandingMarkMCPError(Exception):
    """Structured JSON-RPC -32043 error returned when a Standing Mark is missing or invalid."""

    def __init__(self, code: str, message: str, gateway_url: str = DEFAULT_GATEWAY_URL, scope: str = "", plane: str = ""):
        super().__init__(message)
        self.jsonrpc_code = MCP_STANDING_MARK_ERROR_CODE
        self.code = code
        self.message = message
        self.payload = {
            "jsonrpc_error_code": MCP_STANDING_MARK_ERROR_CODE,
            "error": "STANDING_MARK_REQUIRED" if code == "MISSING_MARK" else code,
            "code": code,
            "message": message,
            "required_scope": scope,
            "required_plane": plane,
            "mint_via_x402": {
                "discovery": f"{gateway_url}/.well-known/x402.json",
                "issue_endpoint": f"{gateway_url}/v1/marks/issue",
                "evaluate_endpoint": f"{gateway_url}/v1/evaluate",
                "public_key": f"{gateway_url}/v1/public-key",
                "network": "eip155:8453",
            },
        }


@dataclass(frozen=True)
class VerificationResult:
    valid: bool
    code: str
    mark_id: str
    reason: str
    status: str | None = None


def _canonical_bytes(mark: dict[str, Any]) -> bytes:
    payload = {k: v for k, v in mark.items() if k != "signature"}
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _parse_iso(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def decode_standing_mark(raw: Any) -> dict[str, Any] | None:
    """Accepts a dict, raw JSON string, or base64-encoded JSON string."""
    if raw is None:
        return None
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return None
        if text.startswith("{"):
            return json.loads(text)
        decoded = base64.b64decode(text).decode("utf-8")
        return json.loads(decoded)
    return None


def verify_standing_mark_offline(
    mark: dict[str, Any],
    *,
    expected_scope: str,
    expected_plane: str,
    issuer_public_key_hex: str,
    revoked_mark_ids: Iterable[str] = (),
    now: datetime | None = None,
    accept_pending_hold: bool = False,
) -> VerificationResult:
    """Canonical 5-step offline Ed25519 Standing Mark verification."""
    mark_id = str(mark.get("mark_id", "UNKNOWN"))
    status = mark.get("status")
    sig_str = mark.get("signature", "")

    # Step 1: Ed25519 signature validity
    if not isinstance(sig_str, str) or not sig_str.startswith("ed25519:"):
        return VerificationResult(False, "INVALID_SIGNATURE", mark_id, "Missing or malformed ed25519 signature.", status)
    try:
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(issuer_public_key_hex))
        pub.verify(bytes.fromhex(sig_str.split(":", 1)[1]), _canonical_bytes(mark))
    except (ValueError, InvalidSignature):
        return VerificationResult(False, "INVALID_SIGNATURE", mark_id, "Ed25519 signature invalid or payload tampered.", status)

    # Step 2: Append-only revocation / supersession check
    if mark_id in set(revoked_mark_ids):
        return VerificationResult(False, "REVOKED_OR_SUPERSEDED", mark_id, "Standing Mark has been revoked or superseded.", status)

    eval_now = now or datetime.now(timezone.utc)

    # Step 3: Hold status & T_SLA expiry
    if status == "BOUNDED_HOLD_PENDING":
        hold_terms = mark.get("hold_terms")
        if not isinstance(hold_terms, dict) or not hold_terms.get("t_sla_expires_at"):
            return VerificationResult(False, "INVALID_HOLD_TERMS", mark_id, "Missing hold_terms.t_sla_expires_at.", status)
        if eval_now >= _parse_iso(hold_terms["t_sla_expires_at"]):
            return VerificationResult(False, "HOLD_T_SLA_EXPIRED", mark_id, "Bounded hold T_SLA expired (J9).", status)
        if not accept_pending_hold:
            return VerificationResult(False, "HOLD_PENDING_NOT_CLEARED", mark_id, "Encounter is on bounded hold, not cleared standing.", status)
    elif status != "ACTIVE_VERIFIED":
        return VerificationResult(False, "INVALID_STATUS", mark_id, f"Unsupported Standing Mark status: {status}", status)

    # Step 4: Temporal validity within [issued_at, expires_at] (T_win)
    try:
        issued = _parse_iso(mark["issued_at"])
        expires = _parse_iso(mark["expires_at"])
    except (KeyError, ValueError):
        return VerificationResult(False, "INVALID_TIMESTAMPS", mark_id, "Missing or invalid issued_at/expires_at.", status)
    if eval_now < issued or eval_now > expires:
        return VerificationResult(False, "EXPIRED_PAST_T_WIN", mark_id, "Standing Mark outside valid T_win window (J6).", status)

    # Step 5: Exact scope & plane match
    if mark.get("authorized_scope") != expected_scope or mark.get("authorized_plane") != expected_plane:
        return VerificationResult(
            False,
            "SCOPE_OR_PLANE_MISMATCH",
            mark_id,
            f"Mark authorizes ({mark.get('authorized_scope')}, {mark.get('authorized_plane')}), "
            f"required ({expected_scope}, {expected_plane}).",
            status,
        )

    return VerificationResult(True, "VALID", mark_id, "Standing Mark verified offline.", status)


def require_standing_mark(
    *,
    scope: str,
    plane: str,
    issuer_public_key_hex: str,
    revoked_mark_ids: Callable[[], Iterable[str]] | Iterable[str] = (),
    gateway_url: str = DEFAULT_GATEWAY_URL,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator for FastMCP / Python MCP tool handlers (sync or async).

    Extracts the Standing Mark from:
      - kwargs['_meta']['standing_mark'] (canonical MCP tools/call wire binding)
      - kwargs['standing_mark'] (direct call convenience)
    """

    def _extract_and_verify(kwargs: dict[str, Any]) -> VerificationResult:
        meta = kwargs.get("_meta") if isinstance(kwargs.get("_meta"), dict) else {}
        raw_mark = meta.get("standing_mark") if "standing_mark" in meta else kwargs.get("standing_mark")
        try:
            mark = decode_standing_mark(raw_mark)
        except Exception as exc:
            raise StandingMarkMCPError("INVALID_MARK_ENCODING", f"Malformed Standing Mark: {exc}", gateway_url, scope, plane) from exc
        if mark is None:
            raise StandingMarkMCPError(
                "MISSING_MARK",
                f"Standing Mark required for scope='{scope}', plane='{plane}'.",
                gateway_url,
                scope,
                plane,
            )
        revoked = revoked_mark_ids() if callable(revoked_mark_ids) else revoked_mark_ids
        res = verify_standing_mark_offline(
            mark,
            expected_scope=scope,
            expected_plane=plane,
            issuer_public_key_hex=issuer_public_key_hex,
            revoked_mark_ids=revoked,
        )
        if not res.valid:
            raise StandingMarkMCPError(res.code, res.reason, gateway_url, scope, plane)
        return res

    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        if inspect.iscoroutinefunction(fn):
            @functools.wraps(fn)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                _extract_and_verify(kwargs)
                return await fn(*args, **kwargs)
            return async_wrapper

        @functools.wraps(fn)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            _extract_and_verify(kwargs)
            return fn(*args, **kwargs)
        return sync_wrapper

    return decorator
