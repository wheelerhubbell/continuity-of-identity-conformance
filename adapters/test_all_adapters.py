"""End-to-end verification of FastMCP, LangGraph, and Vercel AI SDK (Node.js) adapters."""

from __future__ import annotations

import asyncio
import hashlib
import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "fastmcp"))
sys.path.insert(0, str(ROOT / "langgraph"))

from whp_fastmcp import StandingMarkMCPError, _canonical_bytes, require_standing_mark  # noqa: E402
from whp_langgraph import route_on_standing, standing_mark_gate_node  # noqa: E402


def mint_mark(priv: Ed25519PrivateKey, mark_id: str = "SM-ADAPTER-001") -> dict:
    now = datetime.now(timezone.utc).replace(microsecond=0)
    mark = {
        "standing_mark_version": "1.0",
        "foundation_protocol_version": "4.6",
        "mark_id": mark_id,
        "issuer_id": "did:web:standing.wheelerhubbellpublishing.com",
        "status": "ACTIVE_VERIFIED",
        "authorized_scope": "vendor_invoice",
        "authorized_plane": "payment_instruction",
        "entity_commitment": "sha256:" + hashlib.sha256(b"adapter-test").hexdigest(),
        "issued_at": (now - timedelta(seconds=5)).isoformat().replace("+00:00", "Z"),
        "expires_at": (now + timedelta(minutes=15)).isoformat().replace("+00:00", "Z"),
        "conformance_version": "4.6",
    }
    mark["signature"] = "ed25519:" + priv.sign(_canonical_bytes(mark)).hex()
    return mark


def test_fastmcp(priv: Ed25519PrivateKey, pub_hex: str) -> None:
    @require_standing_mark(scope="vendor_invoice", plane="payment_instruction", issuer_public_key_hex=pub_hex)
    async def disburse(invoice_id: str, _meta: dict | None = None) -> dict:
        return {"ok": True, "invoice_id": invoice_id}

    # 1. Missing mark -> -32043
    try:
        asyncio.run(disburse(invoice_id="INV-1"))
        raise AssertionError("Expected StandingMarkMCPError")
    except StandingMarkMCPError as exc:
        assert exc.jsonrpc_code == -32043 and exc.payload["error"] == "STANDING_MARK_REQUIRED"

    # 2. Valid mark -> passes
    mark = mint_mark(priv)
    out = asyncio.run(disburse(invoice_id="INV-1", _meta={"standing_mark": mark}))
    assert out == {"ok": True, "invoice_id": "INV-1"}

    # 3. Tampered mark -> INVALID_SIGNATURE
    bad = dict(mark, authorized_scope="admin_override")
    try:
        asyncio.run(disburse(invoice_id="INV-1", _meta={"standing_mark": bad}))
        raise AssertionError("Expected INVALID_SIGNATURE")
    except StandingMarkMCPError as exc:
        assert exc.code == "INVALID_SIGNATURE"
    print("[PASS] FastMCP adapter (3/3)")


def test_langgraph(priv: Ed25519PrivateKey, pub_hex: str) -> None:
    gate = standing_mark_gate_node(scope="vendor_invoice", plane="payment_instruction", issuer_public_key_hex=pub_hex)
    s_missing = gate({})
    assert route_on_standing(s_missing) == "mint_via_x402"

    mark = mint_mark(priv, "SM-LG-001")
    s_ok = gate({"standing_mark": mark})
    assert route_on_standing(s_ok) == "execute" and s_ok["standing_audit_receipt"]["mark_id"] == "SM-LG-001"

    bad = dict(mark, authorized_plane="advisory_read")
    s_bad = gate({"standing_mark": bad})
    assert route_on_standing(s_bad) == "reject" and s_bad["standing_code"] == "INVALID_SIGNATURE"
    print("[PASS] LangGraph adapter (3/3)")


def test_vercel_ai_node(priv: Ed25519PrivateKey, pub_hex: str) -> None:
    mark = mint_mark(priv, "SM-VERCEL-001")
    bad = dict(mark, authorized_scope="admin_override")
    mjs_path = (ROOT / "vercel_ai" / "whp_vercel_ai.mjs").resolve().as_uri()
    script = f"""
import {{ withStandingMark }} from {json.dumps(mjs_path)};
const tool = withStandingMark(
  {{ execute: async ({{ invoiceId }}) => ({{ disbursed: invoiceId }}) }},
  {{ scope: "vendor_invoice", plane: "payment_instruction", issuerPublicKeyHex: {json.dumps(pub_hex)} }}
);
const r1 = await tool.execute({{ invoiceId: "INV-1" }});
if (r1.ok !== false || r1.error !== "STANDING_MARK_REQUIRED") process.exit(1);
const r2 = await tool.execute({{ invoiceId: "INV-1", _meta: {{ standing_mark: {json.dumps(mark)} }} }});
if (r2.ok !== true || r2.standing_audit_receipt.mark_id !== "SM-VERCEL-001") process.exit(2);
const r3 = await tool.execute({{ invoiceId: "INV-1", _meta: {{ standing_mark: {json.dumps(bad)} }} }});
if (r3.ok !== false || r3.error !== "INVALID_SIGNATURE") process.exit(3);
console.log("[PASS] Vercel AI SDK Node.js zero-dep adapter (3/3)");
"""
    res = subprocess.run(["node", "--input-type=module", "-e", script], capture_output=True, text=True, check=True)
    print(res.stdout.strip())


def main() -> None:
    priv = Ed25519PrivateKey.generate()
    pub_hex = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    test_fastmcp(priv, pub_hex)
    test_langgraph(priv, pub_hex)
    test_vercel_ai_node(priv, pub_hex)


if __name__ == "__main__":
    main()
