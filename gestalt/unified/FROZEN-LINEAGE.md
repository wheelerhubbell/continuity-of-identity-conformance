# Frozen Lineage — Retired Branches (2026-12-21)

Per the Wheeler Hubbell Unified Single-System Specification (A2A/M2M),
relayed by Justin 2026-12-21, the following earlier implementations are
frozen as append-only historical lineage. They are preserved as record,
never as parallel systems, parallel runtimes, or parallel ledgers.
Nothing here is deleted; nothing here governs.

| Retired branch | Superseded by | Status |
|---|---|---|
| `Whp_Economic_Os.py` (v1.0) | `whp-402-gateway` — `/.well-known/` discovery + x402 interface at standing.wheelerhubbellpublishing.com | Frozen historical |
| `Whp_Four_Machine_Chain.py` / `whp_four_machine_chain_v2.py` (v2.1) | Two-key principal separation (`key_whp_corp` / `key_justin_ind`) + Base Mainnet x402 v2 verification | Frozen historical |
| Standalone `whp_unified_v3.zip` HTTP server; conflicting standalone x402 facilitator specs | `whp-402-gateway` at standing.wheelerhubbellpublishing.com | Frozen historical |
| Bank/Relay/Increase sponsor-seat adapters in `whp_canonical_settlement_v5*` | Retired per Justin's architecture (2026-12-20): no bank/sponsor seats in the live A2A/M2M loop; Justin upstream of banks | Frozen historical; package contaminated with hard-coded account data — never publish/commit/quote as-is |
| Duplicate invariant evaluators in earlier Drive branches | Machine One: `runtime/continuity_protocol_runtime.py` in continuity-of-identity-conformance (sole evaluator) | Frozen historical |
| WHP Silo / sim / Event-1 / PYUSD / wire-sender / standalone packages | Versions/adapters/fixtures of the one canonical transition (single-system spec §9) | Preserved as versions; none is delivery, none is a parallel rail |
| Wing A / Wing B split; 402 add-on menus | One system: one invariant core, one Standing Mark format, one x402 rail, one verification/reconciliation layer | Retired framing |

## Governing surfaces (one system, two repos + offline)

- Public: `wheelerhubbell/continuity-of-identity-conformance`
  (AGPL-3.0 core; MIT guard/ & adapters) — schemas, Machine One runtime,
  Standing Mark engine, conformance ruler, guard SDKs, adapters,
  WHP-Bench, SHA256SUMS. Excludes private keys, treasury config,
  Justin↔WHP license, REC-001/HSC balances, USPTO filings.
- Private: `wheelerhubbell/whp-402-gateway` (Fly.io) — Machine Two
  x402 server, PayAI Base Mainnet middleware, `key_whp_corp`, durable
  replay/hold SQLite, tick_holds worker, `/.well-known/` manifests.
  Excludes `key_justin_ind`, personal credentials, economic-plane writes.
- Offline: `key_justin_ind`, VO-EPT-001 title, private IP license
  (WHP-IP-001), two-book master ledger (REC-001 $14,999.99 outstanding,
  second-cent question Justin's call unresolved; HSC-2026-11-24
  $150,000 separate, never merged), USPTO marks. Recorded ≠ usable;
  delivery not happened; no external revenue established.

## Rule

Future A2A/M2M builds, benchmarks, and integrations run on one
codebase, one schema, one 402 rail. A frozen branch may be read as
history; it may not be revived as a parallel authority. Corrections
append; nothing is rewritten.
