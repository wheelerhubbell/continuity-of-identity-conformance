# Continuity of Identity v4.6 — Language-Agnostic Conformance Vectors

`standing_mark_vectors_v4_6.json` provides 7 deterministic Ed25519 test vectors so any implementation (Swift, Go, Rust, Java, Python, TypeScript) can verify exact v4.6 Standing Mark examination parity offline.

Every conformant verifier MUST pass all 7 vectors (`VEC-01` through `VEC-07`) with exact `expected_valid` and `expected_code` matches against `test_issuer_public_key_hex`.
