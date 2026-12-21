"""Zero-latency offline Ed25519 Standing Mark verifier & 1-line HTTP guard.

When a receiving API or agent wallet drops this guard in front of a protected
route, any incoming agent without a valid Standing Mark receives a structured
HTTP 403 STANDING_MARK_REQUIRED response pointing directly to WHP's live Base
Mainnet x402 issuer (/.well-known/x402.json -> POST /v1/marks/issue).
"""

from __future__ import annotations

import base64
import json
import time
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import wraps
from typing import Any, Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

DEFAULT_GATEWAY_URL = "https://standing.wheelerhubbellpublishing.com"
STANDING_MARK_HEADER = "X-Standing-Mark"


@dataclass(frozen=True)
class GuardResult:
    valid: bool
    code: str
    mark_id: str | None
    status: str | None
    reason: str


def _parse_iso(ts: str) -> datetime:
    dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _canonical_mark_bytes(mark: dict[str, Any]) -> bytes:
    payload = {k: v for k, v in mark.items() if k != "signature"}
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _verify_ed25519(message: bytes, signature: Any, public_key_hex: str) -> bool:
    if not isinstance(signature, str) or not signature.startswith("ed25519:"):
        return False
    try:
        sig_bytes = bytes.fromhex(signature.split(":", 1)[1])
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
        pub.verify(sig_bytes, message)
        return True
    except (ValueError, InvalidSignature):
        return False


def verify_standing_mark(
    mark: dict[str, Any],
    *,
    expected_scope: str,
    expected_plane: str,
    issuer_public_key_hex: str,
    evaluated_at: str | None = None,
    accept_pending_hold: bool = False,
) -> GuardResult:
    """100% offline Ed25519 Standing Mark verification (< 1ms, zero network calls)."""
    mark_id = str(mark.get("mark_id", "UNKNOWN"))
    status = mark.get("status")

    if not _verify_ed25519(_canonical_mark_bytes(mark), mark.get("signature"), issuer_public_key_hex):
        return GuardResult(False, "INVALID_SIGNATURE", mark_id, status, "Ed25519 signature invalid or tampered.")

    now = _parse_iso(evaluated_at) if evaluated_at else datetime.now(timezone.utc)

    if status == "BOUNDED_HOLD_PENDING":
        ht = mark.get("hold_terms")
        if not isinstance(ht, dict) or not ht.get("t_sla_expires_at"):
            return GuardResult(False, "INVALID_HOLD_TERMS", mark_id, status, "Missing hold_terms.t_sla_expires_at.")
        if now >= _parse_iso(ht["t_sla_expires_at"]):
            return GuardResult(False, "HOLD_T_SLA_EXPIRED", mark_id, status, "Bounded hold T_SLA has expired.")
        if not accept_pending_hold:
            return GuardResult(False, "HOLD_PENDING_NOT_CLEARED", mark_id, status, "Pending hold is not cleared standing.")

    try:
        issued = _parse_iso(mark["issued_at"])
        expires = _parse_iso(mark["expires_at"])
    except (KeyError, ValueError):
        return GuardResult(False, "INVALID_TIMESTAMPS", mark_id, status, "Missing or malformed issued_at / expires_at.")

    if now < issued or now > expires:
        return GuardResult(False, "EXPIRED_PAST_T_WIN", mark_id, status, "Standing Mark outside valid T_win window.")

    if mark.get("authorized_scope") != expected_scope or mark.get("authorized_plane") != expected_plane:
        return GuardResult(False, "SCOPE_OR_PLANE_MISMATCH", mark_id, status, "Scope or execution plane mismatch.")

    code = "VALID_PENDING_HOLD" if status == "BOUNDED_HOLD_PENDING" else "VALID"
    return GuardResult(True, code, mark_id, status, "Standing Mark verified offline via Ed25519.")


def decode_mark_header(header_value: str) -> dict[str, Any]:
    """Accepts either raw JSON or base64-encoded JSON in X-Standing-Mark."""
    raw = header_value.strip()
    if raw.startswith("{"):
        return json.loads(raw)
    return json.loads(base64.b64decode(raw).decode("utf-8"))


class StandingMarkGuard:
    """Drop-in guard for receiving APIs, agent wallets, FastAPI, and Flask."""

    def __init__(
        self,
        *,
        gateway_url: str = DEFAULT_GATEWAY_URL,
        issuer_public_key_hex: str | None = None,
        key_cache_ttl_sec: int = 3600,
    ) -> None:
        self.gateway_url = gateway_url.rstrip("/")
        self._pinned_key = issuer_public_key_hex
        self._cached_key: str | None = issuer_public_key_hex
        self._cached_at: float = 0.0
        self._key_cache_ttl = key_cache_ttl_sec

    def get_issuer_public_key_hex(self) -> str:
        if self._pinned_key:
            return self._pinned_key
        if self._cached_key and (time.time() - self._cached_at) < self._key_cache_ttl:
            return self._cached_key
        req = urllib.request.Request(
            f"{self.gateway_url}/v1/public-key",
            headers={"Accept": "application/json", "User-Agent": "whp-standing-mark-guard/1.0"},
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        self._cached_key = str(data["issuer_public_key_hex"])
        self._cached_at = time.time()
        return self._cached_key

    def build_rejection_payload(
        self,
        *,
        expected_scope: str,
        expected_plane: str,
        code: str,
        reason: str,
    ) -> dict[str, Any]:
        """Machine-readable 403 payload directing autonomous agents straight to WHP's live x402 issuer."""
        return {
            "error": "STANDING_MARK_REQUIRED",
            "code": code,
            "reason": reason,
            "required_header": STANDING_MARK_HEADER,
            "required_scope": expected_scope,
            "required_plane": expected_plane,
            "mint_via_x402": {
                "protocol": "x402",
                "x402Version": 2,
                "network": "eip155:8453",
                "discovery_url": f"{self.gateway_url}/.well-known/x402.json",
                "issue_endpoint": f"{self.gateway_url}/v1/marks/issue",
                "public_key_url": f"{self.gateway_url}/v1/public-key",
            },
        }

    def check_header(
        self,
        header_value: str | None,
        *,
        expected_scope: str,
        expected_plane: str,
        evaluated_at: str | None = None,
        accept_pending_hold: bool = False,
    ) -> tuple[bool, GuardResult | dict[str, Any]]:
        if not header_value:
            return False, self.build_rejection_payload(
                expected_scope=expected_scope,
                expected_plane=expected_plane,
                code="MISSING_STANDING_MARK",
                reason=f"Missing {STANDING_MARK_HEADER} header.",
            )
        try:
            mark = decode_mark_header(header_value)
        except Exception as exc:
            return False, self.build_rejection_payload(
                expected_scope=expected_scope,
                expected_plane=expected_plane,
                code="MALFORMED_STANDING_MARK",
                reason=f"Could not decode {STANDING_MARK_HEADER}: {exc}",
            )

        res = verify_standing_mark(
            mark,
            expected_scope=expected_scope,
            expected_plane=expected_plane,
            issuer_public_key_hex=self.get_issuer_public_key_hex(),
            evaluated_at=evaluated_at,
            accept_pending_hold=accept_pending_hold,
        )
        if not res.valid:
            return False, self.build_rejection_payload(
                expected_scope=expected_scope,
                expected_plane=expected_plane,
                code=res.code,
                reason=res.reason,
            )
        return True, res

    def require(self, *, scope: str, plane: str, accept_pending_hold: bool = False) -> Callable[..., Any]:
        """1-line FastAPI dependency: `Depends(guard.require(scope='...', plane='payment_instruction'))`."""

        def _dependency(request: Any) -> GuardResult:
            header_val = request.headers.get(STANDING_MARK_HEADER)
            ok, result = self.check_header(
                header_val,
                expected_scope=scope,
                expected_plane=plane,
                accept_pending_hold=accept_pending_hold,
            )
            if not ok:
                from fastapi import HTTPException  # type: ignore
                raise HTTPException(status_code=403, detail=result)
            return result  # type: ignore[return-value]

        return _dependency

    def protect(self, *, scope: str, plane: str, accept_pending_hold: bool = False) -> Callable[..., Any]:
        """1-line Flask route decorator: `@guard.protect(scope='...', plane='payment_instruction')`."""

        def _decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
            @wraps(fn)
            def _wrapped(*args: Any, **kwargs: Any) -> Any:
                from flask import jsonify, request  # type: ignore

                ok, result = self.check_header(
                    request.headers.get(STANDING_MARK_HEADER),
                    expected_scope=scope,
                    expected_plane=plane,
                    accept_pending_hold=accept_pending_hold,
                )
                if not ok:
                    return jsonify(result), 403
                return fn(*args, **kwargs)

            return _wrapped

        return _decorator
