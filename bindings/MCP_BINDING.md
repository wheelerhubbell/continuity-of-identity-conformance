# MCP Standing Mark Binding (v1)

Neutral wire binding for verifying **Continuity of Identity v4.6 Standing Marks** inside Model Context Protocol (MCP) tool calls with zero vendor lock-in and <1 ms offline Ed25519 examination.

## Request (`tools/call`)
Attach the signed Standing Mark object under `params._meta.standing_mark`:

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "tools/call",
  "params": {
    "name": "execute_settlement",
    "arguments": { "invoice_id": "INV-2026-0042" },
    "_meta": {
      "standing_mark": {
        "schema_version": "1.0.0",
        "mark_id": "SM-...",
        "authorized_scope": "vendor_invoice",
        "authorized_plane": "payment_instruction",
        "signature": "ed25519:..."
      }
    }
  }
}
```

## Rejection (`-32043 STANDING_MARK_REQUIRED`)
When `standing_mark` is missing, tampered, expired, or mismatched on scope/plane, the MCP server rejects before executing the tool and returns a machine-readable x402 issuance pointer:

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "error": {
    "code": -32043,
    "message": "STANDING_MARK_REQUIRED",
    "data": {
      "error": "STANDING_MARK_REQUIRED",
      "code": "MISSING_STANDING_MARK",
      "required_scope": "vendor_invoice",
      "required_plane": "payment_instruction",
      "mint_via_x402": {
        "protocol": "x402",
        "x402Version": 2,
        "network": "eip155:8453",
        "discovery_url": "https://whp-402-standing-mark-gateway.fly.dev/.well-known/x402.json",
        "issue_endpoint": "https://whp-402-standing-mark-gateway.fly.dev/v1/marks/issue",
        "public_key_url": "https://whp-402-standing-mark-gateway.fly.dev/v1/public-key"
      }
    }
  }
}
```
