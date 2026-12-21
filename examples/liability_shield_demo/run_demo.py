"""10-second end-to-end Liability Shield demo for Continuity of Identity v4.6.

Runs a local HTTP API protected by StandingMarkGuard (offline Ed25519 < 1 ms)
and executes 3 agent calls:
  1. Unverified call -> HTTP 403 STANDING_MARK_REQUIRED (+ mint_via_x402 pointer)
  2. Verified call with Ed25519 Standing Mark -> HTTP 200 + non-repudiable audit receipt
  3. Tampered-scope replay -> HTTP 403 INVALID_SIGNATURE
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from whp_standing_mark import STANDING_MARK_HEADER, StandingMarkGuard


def canonical_bytes(mark: dict) -> bytes:
    payload = {k: v for k, v in mark.items() if k != "signature"}
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def mint_demo_mark(priv: Ed25519PrivateKey, scope: str, plane: str) -> dict:
    now = datetime.now(timezone.utc).replace(microsecond=0)
    mark = {
        "standing_mark_version": "1.0",
        "foundation_protocol_version": "4.6",
        "mark_id": "SM-DEMO-2026-0001",
        "issuer_id": "did:web:standing.wheelerhubbellpublishing.com",
        "status": "ACTIVE_VERIFIED",
        "authorized_scope": scope,
        "authorized_plane": plane,
        "entity_commitment": "sha256:" + hashlib.sha256(b"demo-salted-entity-commitment").hexdigest(),
        "issued_at": (now - timedelta(seconds=5)).isoformat().replace("+00:00", "Z"),
        "expires_at": (now + timedelta(minutes=15)).isoformat().replace("+00:00", "Z"),
        "conformance_version": "4.6",
    }
    mark["signature"] = "ed25519:" + priv.sign(canonical_bytes(mark)).hex()
    return mark


def post_json(url: str, body: dict, headers: dict | None = None) -> tuple[int, dict]:
    req_headers = {"Content-Type": "application/json"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=json.dumps(body).encode("utf-8"), headers=req_headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def main() -> None:
    priv = Ed25519PrivateKey.generate()
    pub_hex = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    guard = StandingMarkGuard(issuer_public_key_hex=pub_hex)

    class ProtectedAPI(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_POST(self):
            t0 = time.perf_counter()
            ok, result = guard.check_header(
                self.headers.get(STANDING_MARK_HEADER),
                expected_scope="vendor_invoice",
                expected_plane="payment_instruction",
            )
            verify_ms = (time.perf_counter() - t0) * 1000
            if not ok:
                payload = json.dumps(result).encode("utf-8")
                self.send_response(403)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(payload)
                return

            receipt = {
                "executed": True,
                "verify_ms": round(verify_ms, 3),
                "audit_receipt": {
                    "mark_id": result.mark_id,
                    "verification_code": result.code,
                    "scope": "vendor_invoice",
                    "plane": "payment_instruction",
                },
            }
            payload = json.dumps(receipt).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(payload)

    server = HTTPServer(("127.0.0.1", 0), ProtectedAPI)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    endpoint = f"http://127.0.0.1:{port}/v1/disburse"

    try:
        # 1. Unverified agent call -> 403 + x402 redirect
        s1, b1 = post_json(endpoint, {"invoice_id": "INV-9001", "amount_usd": 2500.00})
        assert s1 == 403 and b1["error"] == "STANDING_MARK_REQUIRED" and "mint_via_x402" in b1
        print(f"[1/3 PASS] Unverified agent blocked (HTTP {s1}) -> redirect: {b1['mint_via_x402']['issue_endpoint']}")

        # 2. Agent obtains Standing Mark & retries -> 200 (<1 ms offline verify)
        mark = mint_demo_mark(priv, scope="vendor_invoice", plane="payment_instruction")
        b64_mark = base64.b64encode(json.dumps(mark).encode("utf-8")).decode("ascii")
        s2, b2 = post_json(endpoint, {"invoice_id": "INV-9001", "amount_usd": 2500.00}, {STANDING_MARK_HEADER: b64_mark})
        assert s2 == 200 and b2["executed"] is True and b2["audit_receipt"]["verification_code"] == "VALID"
        print(f"[2/3 PASS] Verified offline in {b2['verify_ms']} ms (HTTP {s2}) -> audit receipt mark_id={b2['audit_receipt']['mark_id']}")

        # 3. Tampered-scope replay -> 403 INVALID_SIGNATURE
        tampered = dict(mark)
        tampered["authorized_scope"] = "admin_override"
        s3, b3 = post_json(endpoint, {"invoice_id": "INV-9001"}, {STANDING_MARK_HEADER: json.dumps(tampered)})
        assert s3 == 403 and b3["code"] == "INVALID_SIGNATURE"
        print(f"[3/3 PASS] Tampered mark blocked (HTTP {s3}, code={b3['code']})")
    finally:
        server.shutdown()


if __name__ == "__main__":
    main()
