# FastMCP Standing Mark Adapter (MIT)

Protect any Python FastMCP or MCP tool handler with `<1 ms` offline Ed25519 Standing Mark verification in 3 lines.

## Usage
```python
from whp_fastmcp import require_standing_mark

@mcp.tool()
@require_standing_mark(
    scope="vendor_invoice",
    plane="payment_instruction",
    issuer_public_key_hex="<hex from https://standing.wheelerhubbellpublishing.com/v1/public-key>",
)
async def disburse_invoice(invoice_id: str, amount_usd: float, _meta: dict | None = None):
    return {"disbursed": invoice_id, "amount_usd": amount_usd}
```

## Session-Amortized Economics
A single `$1.00` USDC Standing Mark covers a bounded $T_{	ext{win}}$ window and verifies locally in `<1 ms` with zero network calls—averaging `$0.0002/call` across 5,000 tool invocations within the authorized scope and plane.
