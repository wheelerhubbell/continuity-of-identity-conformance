# Self-Serve Commercial Access (HTTP 402 / x402)

Wheeler Hubbell Publishing (WHP) operates strictly as **autonomous, self-serve
machine-to-machine infrastructure**. There are no sales queues, no custom
negotiations, no accounts, and no manual billing.

## How Commercial Access Works

1. **Free Offline Verification & Conformance Testing:**
   - Verify any WHP-issued Ed25519 Standing Mark offline for free using
     `standing_mark/standing_mark_engine.py` and the live public key at
     `GET /v1/public-key`.
   - Run `conformance/run_conformance.py --check` or `--impl` under AGPL-3.0.

2. **Pay-Per-Call Commercial Execution (Base Mainnet USDC — `eip155:8453`):**
   - Call WHP's live HTTP 402 (`x402` v2) Gateway directly.
   - Machine-readable discovery manifests:
     - `GET /.well-known/x402.json`
     - `GET /.well-known/agent.json`
     - `GET /v1/pricing`
   - Paid endpoints:
     - `POST /v1/evaluate` — Continuity Protocol V4.6 5-stage runtime gate evaluation
     - `POST /v1/marks/issue` — 4-axis Decision Integrity evaluation + Ed25519 zero-leakage Standing Mark
   - Each settled x402 transaction automatically authorizes commercial reliance on
     the returned Ed25519-signed Standing Mark or evaluation receipt.
