/**
 * Zero-dependency Vercel AI SDK Standing Mark middleware (MIT License).
 * Uses Node.js built-in node:crypto Ed25519 verification (<1 ms offline).
 *
 * Canonical 5-step verification order (Continuity of Identity v4.6):
 *   1. Ed25519 signature validity (INVALID_SIGNATURE)
 *   2. Revocation / supersession registry check (REVOKED_OR_SUPERSEDED)
 *   3. Hold status & T_SLA expiry if BOUNDED_HOLD_PENDING
 *   4. Temporal validity within [issued_at, expires_at] (T_win)
 *   5. Exact match on authorized_scope and authorized_plane
 */

import crypto from "node:crypto";

export const DEFAULT_GATEWAY_URL = "https://standing.wheelerhubbellpublishing.com";

// RFC 8410 DER SubjectPublicKeyInfo prefix for raw 32-byte Ed25519 public keys
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

function sortKeysDeep(value) {
  if (Array.isArray(value)) return value.map(sortKeysDeep);
  if (value !== null && typeof value === "object") {
    const out = {};
    for (const key of Object.keys(value).sort()) {
      out[key] = sortKeysDeep(value[key]);
    }
    return out;
  }
  return value;
}

export function canonicalMarkBytes(mark) {
  const copy = { ...mark };
  delete copy.signature;
  return Buffer.from(JSON.stringify(sortKeysDeep(copy)), "utf8");
}

export function decodeStandingMark(raw) {
  if (raw == null) return null;
  if (typeof raw === "object") return raw;
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (!trimmed) return null;
    if (trimmed.startsWith("{")) return JSON.parse(trimmed);
    return JSON.parse(Buffer.from(trimmed, "base64").toString("utf8"));
  }
  return null;
}

export function verifyStandingMarkOffline(mark, options) {
  const {
    expectedScope,
    expectedPlane,
    issuerPublicKeyHex,
    revokedMarkIds = [],
    now = new Date(),
    acceptPendingHold = false,
  } = options;

  const markId = String(mark?.mark_id ?? "UNKNOWN");
  const status = mark?.status ?? null;
  const sigStr = mark?.signature;

  // Step 1: Ed25519 signature validity
  if (typeof sigStr !== "string" || !sigStr.startsWith("ed25519:")) {
    return { valid: false, code: "INVALID_SIGNATURE", mark_id: markId, status, reason: "Missing or malformed ed25519 signature." };
  }
  try {
    const rawPub = Buffer.from(issuerPublicKeyHex, "hex");
    if (rawPub.length !== 32) throw new Error("Invalid Ed25519 public key length");
    const pubKey = crypto.createPublicKey({
      key: Buffer.concat([ED25519_SPKI_PREFIX, rawPub]),
      format: "der",
      type: "spki",
    });
    const sigBytes = Buffer.from(sigStr.slice("ed25519:".length), "hex");
    const ok = crypto.verify(null, canonicalMarkBytes(mark), pubKey, sigBytes);
    if (!ok) {
      return { valid: false, code: "INVALID_SIGNATURE", mark_id: markId, status, reason: "Ed25519 signature invalid or payload tampered." };
    }
  } catch {
    return { valid: false, code: "INVALID_SIGNATURE", mark_id: markId, status, reason: "Ed25519 signature verification error." };
  }

  // Step 2: Revocation / supersession check
  const revSet = revokedMarkIds instanceof Set ? revokedMarkIds : new Set(revokedMarkIds);
  if (revSet.has(markId)) {
    return { valid: false, code: "REVOKED_OR_SUPERSEDED", mark_id: markId, status, reason: "Standing Mark revoked or superseded." };
  }

  const nowMs = now instanceof Date ? now.getTime() : Date.parse(now);

  // Step 3: Hold status & T_SLA expiry
  if (status === "BOUNDED_HOLD_PENDING") {
    const tSla = mark?.hold_terms?.t_sla_expires_at;
    if (!tSla || Number.isNaN(Date.parse(tSla))) {
      return { valid: false, code: "INVALID_HOLD_TERMS", mark_id: markId, status, reason: "Missing hold_terms.t_sla_expires_at." };
    }
    if (nowMs >= Date.parse(tSla)) {
      return { valid: false, code: "HOLD_T_SLA_EXPIRED", mark_id: markId, status, reason: "Bounded hold T_SLA expired (J9)." };
    }
    if (!acceptPendingHold) {
      return { valid: false, code: "HOLD_PENDING_NOT_CLEARED", mark_id: markId, status, reason: "Encounter is on bounded hold, not cleared standing." };
    }
  } else if (status !== "ACTIVE_VERIFIED") {
    return { valid: false, code: "INVALID_STATUS", mark_id: markId, status, reason: `Unsupported status: ${status}` };
  }

  // Step 4: Temporal validity within [issued_at, expires_at] (T_win)
  const issuedMs = Date.parse(mark?.issued_at);
  const expiresMs = Date.parse(mark?.expires_at);
  if (Number.isNaN(issuedMs) || Number.isNaN(expiresMs)) {
    return { valid: false, code: "INVALID_TIMESTAMPS", mark_id: markId, status, reason: "Missing or invalid issued_at/expires_at." };
  }
  if (nowMs < issuedMs || nowMs > expiresMs) {
    return { valid: false, code: "EXPIRED_PAST_T_WIN", mark_id: markId, status, reason: "Standing Mark outside valid T_win window (J6)." };
  }

  // Step 5: Exact scope & plane match
  if (mark?.authorized_scope !== expectedScope || mark?.authorized_plane !== expectedPlane) {
    return {
      valid: false,
      code: "SCOPE_OR_PLANE_MISMATCH",
      mark_id: markId,
      status,
      reason: `Authorized (${mark?.authorized_scope}, ${mark?.authorized_plane}) != required (${expectedScope}, ${expectedPlane}).`,
    };
  }

  return { valid: true, code: "VALID", mark_id: markId, status, reason: "Standing Mark verified offline." };
}

/**
 * Wraps any Vercel AI SDK tool definition ({ description, parameters, execute })
 * so calls without a valid Standing Mark fail closed with an x402 mint pointer.
 */
export function withStandingMark(toolDef, config) {
  const {
    scope,
    plane,
    issuerPublicKeyHex,
    revokedMarkIds = [],
    gatewayUrl = DEFAULT_GATEWAY_URL,
  } = config;

  return {
    ...toolDef,
    async execute(args, context) {
      const raw = args?._meta?.standing_mark ?? args?.standing_mark ?? context?.experimental_context?.standing_mark;
      let mark;
      try {
        mark = decodeStandingMark(raw);
      } catch (err) {
        return {
          ok: false,
          http_status: 403,
          error: "INVALID_MARK_ENCODING",
          message: String(err),
        };
      }
      if (!mark) {
        return {
          ok: false,
          http_status: 403,
          error: "STANDING_MARK_REQUIRED",
          required_scope: scope,
          required_plane: plane,
          mint_via_x402: {
            discovery: `${gatewayUrl}/.well-known/x402.json`,
            issue_endpoint: `${gatewayUrl}/v1/marks/issue`,
            evaluate_endpoint: `${gatewayUrl}/v1/evaluate`,
            public_key: `${gatewayUrl}/v1/public-key`,
            network: "eip155:8453",
          },
        };
      }

      const rev = typeof revokedMarkIds === "function" ? revokedMarkIds() : revokedMarkIds;
      const result = verifyStandingMarkOffline(mark, {
        expectedScope: scope,
        expectedPlane: plane,
        issuerPublicKeyHex,
        revokedMarkIds: rev,
      });

      if (!result.valid) {
        return {
          ok: false,
          http_status: 403,
          error: result.code,
          mark_id: result.mark_id,
          reason: result.reason,
          mint_via_x402: {
            discovery: `${gatewayUrl}/.well-known/x402.json`,
            issue_endpoint: `${gatewayUrl}/v1/marks/issue`,
            network: "eip155:8453",
          },
        };
      }

      const output = await toolDef.execute(args, context);
      return {
        ok: true,
        standing_audit_receipt: {
          mark_id: result.mark_id,
          code: result.code,
          scope,
          plane,
        },
        result: output,
      };
    },
  };
}
