# Standing Mark Guard (`whp-standing-mark` / `@whp/standing-mark`)

A **1-line, free, offline Ed25519 guard** for receiving APIs, x402 sellers, and AI agent wallets.

- **Verifies offline in < 1ms** against WHP's Ed25519 public key (zero raw source leakage, zero per-verification fees).
- **Auto-redirects unverified agents** with `HTTP 403 STANDING_MARK_REQUIRED` + a machine-readable `mint_via_x402` pointer directly to WHP's live Base Mainnet x402 issuer (`/.well-known/x402.json` → `POST /v1/marks/issue`).

## Python (FastAPI / Flask)

```python
from fastapi import Depends, FastAPI
from whp_standing_mark import StandingMarkGuard

app = FastAPI()
guard = StandingMarkGuard()

@app.post("/pay", dependencies=[Depends(guard.require(scope="vendor_invoice", plane="payment_instruction"))])
def execute_payment():
    return {"ok": True}
```

## TypeScript / Node.js (Zero Dependencies)

```ts
import express from "express";
import { createStandingMarkGuard } from "@whp/standing-mark";

const app = express();
const guard = createStandingMarkGuard();

app.post("/pay", guard.expressMiddleware({ scope: "vendor_invoice", plane: "payment_instruction" }), (req, res) => {
  res.json({ ok: true, mark: req.standingMark });
});
```

## Publish Commands

- **PyPI (`python/`):** `python3 -m build && twine upload dist/*`
- **npm (`typescript/`):** `npm publish --access public`
