# Agent2Agent (A2A) Standing Mark Extension (v1)

Add the extension block from `a2a_agent_card_extension_v1.json` into `capabilities.extensions` inside any A2A Agent Card (`/.well-known/agent.json`).

1. **Discovery:** Calling agents inspect `capabilities.extensions` and detect the Standing Mark requirement before sending `tasks/send`.
2. **Transport:** Pass the Ed25519-signed Standing Mark in the `X-Standing-Mark` HTTP header (raw JSON or base64 JSON).
3. **Offline Verification:** The receiving agent verifies the Ed25519 signature locally against `/v1/public-key` in <1 ms—zero raw source records cross the boundary.
4. **Autonomous Fallback:** If absent or invalid, the receiving agent responds with `HTTP 403 STANDING_MARK_REQUIRED` pointing directly to `https://whp-402-standing-mark-gateway.fly.dev/.well-known/x402.json`.
