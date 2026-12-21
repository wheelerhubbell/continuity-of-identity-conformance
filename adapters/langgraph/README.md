# LangGraph Standing Mark Gate Node (MIT)

Drop a deterministic `<1 ms` Ed25519 continuity checkpoint directly into any LangGraph `StateGraph`:

```python
from whp_langgraph import standing_mark_gate_node, route_on_standing

graph.add_node(
    "standing_gate",
    standing_mark_gate_node(
        scope="vendor_invoice",
        plane="payment_instruction",
        issuer_public_key_hex=WHP_PUBKEY_HEX,
    ),
)
graph.add_conditional_edges(
    "standing_gate",
    route_on_standing,
    {"execute": "disburse_node", "mint_via_x402": "x402_mint_node", "reject": "halt_node"},
)
```
