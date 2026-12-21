# Vercel AI SDK Standing Mark Middleware (MIT, Zero Dependencies)

Drop-in ESM/TypeScript wrapper using Node.js built-in `node:crypto` Ed25519 (`<1 ms` offline, zero external packages).

```js
import { withStandingMark } from "./whp_vercel_ai.mjs";

export const disburseInvoiceTool = withStandingMark(
  {
    description: "Disburse an approved vendor invoice",
    execute: async ({ invoiceId, amountUsd }) => ({ disbursed: invoiceId, amountUsd }),
  },
  {
    scope: "vendor_invoice",
    plane: "payment_instruction",
    issuerPublicKeyHex: process.env.WHP_ISSUER_PUBKEY_HEX,
  }
);
```
