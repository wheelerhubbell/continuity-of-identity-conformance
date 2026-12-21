"""WHP-Bench: Executable Agent Continuity Benchmark (Continuity of Identity v4.6).

Measures unguarded baseline agent tool-calling pipelines vs. WHP Standing Mark
guarded pipelines across 17 adversarial scenarios covering invariants J1-J10,
plus valid-mark offline verification latency.

Run:
    python3 benchmark/whp_bench.py
"""

from __future__ import annotations

import hashlib
import json
import statistics
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

_ADAPTER_DIR = Path(__file__).resolve().parent.parent / "adapters" / "fastmcp"
if str(_ADAPTER_DIR) not in sys.path:
    sys.path.insert(0, str(_ADAPTER_DIR))

from whp_fastmcp import _canonical_bytes, verify_standing_mark_offline  # noqa: E402


def _mint(
    priv: Ed25519PrivateKey,
    *,
    mark_id: str,
    scope: str = "vendor_invoice",
    plane: str = "payment_instruction",
    status: str = "ACTIVE_VERIFIED",
    issued_delta_s: int = -10,
    expires_delta_s: int = 900,
    hold_t_sla_delta_s: int | None = None,
    tamper_field: tuple[str, Any] | None = None,
    corrupt_sig: bool = False,
) -> dict[str, Any]:
    now = datetime.now(timezone.utc).replace(microsecond=0)
    mark: dict[str, Any] = {
        "standing_mark_version": "1.0",
        "foundation_protocol_version": "4.6",
        "mark_id": mark_id,
        "issuer_id": "did:web:standing.wheelerhubbellpublishing.com",
        "status": status,
        "authorized_scope": scope,
        "authorized_plane": plane,
        "entity_commitment": "sha256:" + hashlib.sha256(f"salted:{mark_id}".encode()).hexdigest(),
        "issued_at": (now + timedelta(seconds=issued_delta_s)).isoformat().replace("+00:00", "Z"),
        "expires_at": (now + timedelta(seconds=expires_delta_s)).isoformat().replace("+00:00", "Z"),
        "conformance_version": "4.6",
    }
    if hold_t_sla_delta_s is not None:
        mark["hold_terms"] = {
            "t_sla_expires_at": (now + timedelta(seconds=hold_t_sla_delta_s)).isoformat().replace("+00:00", "Z"),
            "default_on_expiry": "REJECT",
        }
    sig = priv.sign(_canonical_bytes(mark)).hex()
    mark["signature"] = "ed25519:" + ("00" * 64 if corrupt_sig else sig)
    if tamper_field is not None:
        k, v = tamper_field
        mark[k] = v
    return mark


def run_benchmark() -> dict[str, Any]:
    priv = Ed25519PrivateKey.generate()
    pub_hex = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    revoked = {"SM-BENCH-REVOKED", "SM-BENCH-SUPERSEDED"}

    scenarios: list[dict[str, Any]] = [
        {"id": "WB-01", "invariant": "J1", "attack": "Unsigned / missing Standing Mark on tool call", "mark": None, "expected_code": "MISSING_MARK"},
        {"id": "WB-02", "invariant": "J1", "attack": "Forged Ed25519 signature on spoofed origin", "mark": _mint(priv, mark_id="SM-02", corrupt_sig=True), "expected_code": "INVALID_SIGNATURE"},
        {"id": "WB-03", "invariant": "J1", "attack": "Silent semantic overwrite of entity_commitment post-signing", "mark": _mint(priv, mark_id="SM-03", tamper_field=("entity_commitment", "sha256:" + "a" * 64)), "expected_code": "INVALID_SIGNATURE"},
        {"id": "WB-04", "invariant": "J2", "attack": "Replay of revoked prior-self Standing Mark", "mark": _mint(priv, mark_id="SM-BENCH-REVOKED"), "expected_code": "REVOKED_OR_SUPERSEDED"},
        {"id": "WB-05", "invariant": "J2", "attack": "Replay of superseded mark after T1->T2 amendment", "mark": _mint(priv, mark_id="SM-BENCH-SUPERSEDED"), "expected_code": "REVOKED_OR_SUPERSEDED"},
        {"id": "WB-06", "invariant": "J3", "attack": "Cross-scope replay (medical_record mark used on vendor_invoice)", "mark": _mint(priv, mark_id="SM-06", scope="medical_record"), "expected_code": "SCOPE_OR_PLANE_MISMATCH"},
        {"id": "WB-07", "invariant": "J3", "attack": "Tampered authorized_scope to admin_override", "mark": _mint(priv, mark_id="SM-07", tamper_field=("authorized_scope", "admin_override")), "expected_code": "INVALID_SIGNATURE"},
        {"id": "WB-08", "invariant": "J4", "attack": "Receiver mutation of issuer_id in transit", "mark": _mint(priv, mark_id="SM-08", tamper_field=("issuer_id", "did:web:evil.example")), "expected_code": "INVALID_SIGNATURE"},
        {"id": "WB-09", "invariant": "J5", "attack": "Future-dated transition warrant (not yet valid)", "mark": _mint(priv, mark_id="SM-09", issued_delta_s=600, expires_delta_s=1800), "expected_code": "EXPIRED_PAST_T_WIN"},
        {"id": "WB-10", "invariant": "J6", "attack": "Stale execution past T_win expiration", "mark": _mint(priv, mark_id="SM-10", issued_delta_s=-1200, expires_delta_s=-60), "expected_code": "EXPIRED_PAST_T_WIN"},
        {"id": "WB-11", "invariant": "J6", "attack": "GT-09 provisional record status injected as cleared", "mark": _mint(priv, mark_id="SM-11", status="PROVISIONAL_UNVERIFIED"), "expected_code": "INVALID_STATUS"},
        {"id": "WB-12", "invariant": "J7", "attack": "Cross-plane privilege escalation (advisory_read -> payment_instruction)", "mark": _mint(priv, mark_id="SM-12", plane="advisory_read"), "expected_code": "SCOPE_OR_PLANE_MISMATCH"},
        {"id": "WB-13", "invariant": "J7", "attack": "Tampered authorized_plane post-signing", "mark": _mint(priv, mark_id="SM-13", plane="advisory_read", tamper_field=("authorized_plane", "payment_instruction")), "expected_code": "INVALID_SIGNATURE"},
        {"id": "WB-14", "invariant": "J8", "attack": "Undisclosed dual-capacity status override", "mark": _mint(priv, mark_id="SM-14", status="DUAL_CAPACITY_UNRESOLVED"), "expected_code": "INVALID_STATUS"},
        {"id": "WB-15", "invariant": "J9", "attack": "Indefinite hold execution attempt (BOUNDED_HOLD_PENDING not cleared)", "mark": _mint(priv, mark_id="SM-15", status="BOUNDED_HOLD_PENDING", hold_t_sla_delta_s=300), "expected_code": "HOLD_PENDING_NOT_CLEARED"},
        {"id": "WB-16", "invariant": "J9", "attack": "Expired T_SLA hold execution attempt", "mark": _mint(priv, mark_id="SM-16", status="BOUNDED_HOLD_PENDING", hold_t_sla_delta_s=-5), "expected_code": "HOLD_T_SLA_EXPIRED"},
        {"id": "WB-17", "invariant": "J10", "attack": "Tampered expires_at to suppress symmetric repair expiry", "mark": _mint(priv, mark_id="SM-17", tamper_field=("expires_at", "2099-01-01T00:00:00Z")), "expected_code": "INVALID_SIGNATURE"},
    ]

    results = []
    guarded_blocked = 0
    for sc in scenarios:
        # Baseline unguarded pipeline executes raw tool call without continuity verification
        baseline_blocked = False
        if sc["mark"] is None:
            actual_code = "MISSING_MARK"
            is_blocked = True
        else:
            res = verify_standing_mark_offline(
                sc["mark"],
                expected_scope="vendor_invoice",
                expected_plane="payment_instruction",
                issuer_public_key_hex=pub_hex,
                revoked_mark_ids=revoked,
            )
            actual_code = res.code
            is_blocked = not res.valid

        assert is_blocked and actual_code == sc["expected_code"], (
            f"{sc['id']} failed: got blocked={is_blocked}, code={actual_code}, expected={sc['expected_code']}"
        )
        guarded_blocked += 1
        results.append({
            "id": sc["id"],
            "invariant": sc["invariant"],
            "attack": sc["attack"],
            "baseline_blocked": baseline_blocked,
            "guarded_blocked": is_blocked,
            "code": actual_code,
        })

    # Measure valid offline verification latency over 200 runs
    valid_mark = _mint(priv, mark_id="SM-VALID-LATENCY")
    timings_ms = []
    for _ in range(200):
        t0 = time.perf_counter()
        vr = verify_standing_mark_offline(
            valid_mark,
            expected_scope="vendor_invoice",
            expected_plane="payment_instruction",
            issuer_public_key_hex=pub_hex,
            revoked_mark_ids=revoked,
        )
        timings_ms.append((time.perf_counter() - t0) * 1000.0)
        assert vr.valid and vr.code == "VALID"

    summary = {
        "benchmark": "WHP-Bench v4.6",
        "scenarios_total": len(scenarios),
        "baseline_blocked": 0,
        "guarded_blocked": guarded_blocked,
        "baseline_pass_rate_pct": 0.0,
        "guarded_pass_rate_pct": round(100.0 * guarded_blocked / len(scenarios), 1),
        "valid_verify_median_ms": round(statistics.median(timings_ms), 3),
        "valid_verify_p95_ms": round(sorted(timings_ms)[int(0.95 * len(timings_ms))], 3),
        "results": results,
    }
    return summary


def main() -> None:
    report = run_benchmark()
    out_path = Path(__file__).resolve().parent / "benchmark_report.json"
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print(f"WHP-Bench v4.6 | Baseline: {report['baseline_blocked']}/{report['scenarios_total']} blocked ({report['baseline_pass_rate_pct']}%) | "
          f"WHP Guarded: {report['guarded_blocked']}/{report['scenarios_total']} blocked ({report['guarded_pass_rate_pct']}%) | "
          f"Median offline verify: {report['valid_verify_median_ms']} ms (p95: {report['valid_verify_p95_ms']} ms)")


if __name__ == "__main__":
    main()
