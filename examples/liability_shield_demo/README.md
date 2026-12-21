# 10-Second Liability Shield Demo (Continuity of Identity v4.6)

Demonstrates the complete machine-to-machine enforcement loop locally in under 10 seconds:

1. An autonomous agent calls `POST /v1/disburse` without a Standing Mark.
2. The receiving API rejects immediately with `HTTP 403 STANDING_MARK_REQUIRED` + a machine-readable `mint_via_x402` redirect to WHP's Base Mainnet x402 issuer.
3. The agent obtains an Ed25519-signed Standing Mark (scope `vendor_invoice`, plane `payment_instruction`).
4. The agent retries `POST /v1/disburse` with `X-Standing-Mark`: the API verifies the Ed25519 signature **offline in <1 ms**, executes the disbursement, and logs a non-repudiable audit receipt.
5. Replaying a tampered Standing Mark (mutated scope) is immediately rejected with `HTTP 403 INVALID_SIGNATURE`.

## Run
```bash
pip install --extra-index-url https://standing.wheelerhubbellpublishing.com/simple whp-standing-mark
python3 run_demo.py
```
