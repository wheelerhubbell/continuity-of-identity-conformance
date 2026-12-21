# Production-Key Conformance Vectors — Assessment (2026-12-21)

Current state: 8 current-format vectors (`standing_mark_vectors_v4_6_current.json`, commit
e7a5942) signed with a test-only keypair; public key + test notice in file header; private
key local secrets dir mode 600, not committed. Live issuer key (`key_whp_corp`) exists only
as Fly secret `WHP_ISSUER_PRIVATE_KEY_HEX`; it cannot and must not be extracted. No signing
with production key was done in this assessment; no secrets accessed.

## Alternatives
**(i) Authenticated admin signing route on gateway — does not exist today; buildable.**
Gateway routes checked in `gateway/server.py`: only admin route is `POST /v1/holds/tick`
(`WHP_ADMIN_TOKEN`, hmac compare). No vector/mark signing admin route. Build needed:
`POST /v1/admin/vectors/sign` behind same admin token, accepting canonical vector payloads,
signing server-side with corp key, returning signatures only (key never leaves Fly).
Risks to design against: arbitrary-payload signing oracle — restrict to schema-valid
Standing Mark payloads with test-vector marking (e.g. scope `conformance_vector`), rate-limit,
audit-log to unified ledger. Requires gateway code change + deploy + admin token use by Muse
(token is a Fly secret; Muse would need it provided via approved credential flow, not chat).

**(ii) Issue marks through live POST /v1/marks/issue as production vectors — implementable now, paid.**
Each issue costs $1.00 USDC via x402 (Justin-funded smoke money; his clear word required for
live spend). Marks returned are production-signed and verify against `/v1/public-key`.
Limits: gateway controls fields (server issued_at, real expiry windows, real revocation
registry) — negative vectors (tampered, expired, revoked, hold-expired) cannot all be
produced through the live route without waiting/manipulation; resulting set is a production
*sample*, not the full 8-case vector suite. Marks issued are real marks in production ledger.

**(iii) Keep test-key vectors labeled — current state, zero risk.**
External verifiers validate format/signatures against the published test public key, not
`/v1/public-key`. Honest labeling already in file. Production custody end-to-end check is
instead demonstrated by any live-issued mark (option ii sample) or gateway smoke settles.

## Recommendation (for Justin/main agent decision, not executed)
(iii) now + (ii) one $1.00 production sample mark published alongside vectors when Justin
gives the word; (i) only if a full production-signed suite is required, with oracle
restrictions above. Never extract the Fly secret to sign offline.
