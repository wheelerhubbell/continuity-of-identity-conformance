import { createPublicKey, verify as cryptoVerify } from "node:crypto";

export const DEFAULT_GATEWAY_URL = "https://whp-402-standing-mark-gateway.fly.dev";
export const STANDING_MARK_HEADER = "x-standing-mark";

const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map(canonicalJson).join(",") + "]";
  }
  const keys = Object.keys(value).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalJson(value[k])).join(",") + "}";
}

function canonicalMarkBytes(mark) {
  const payload = {};
  for (const [k, v] of Object.entries(mark)) {
    if (k !== "signature") payload[k] = v;
  }
  return Buffer.from(canonicalJson(payload), "utf8");
}

function verifyEd25519(message, signature, publicKeyHex) {
  if (typeof signature !== "string" || !signature.startsWith("ed25519:")) return false;
  try {
    const sigBytes = Buffer.from(signature.slice("ed25519:".length), "hex");
    const rawPub = Buffer.from(publicKeyHex, "hex");
    if (rawPub.length !== 32) return false;
    const keyObj = createPublicKey({
      key: Buffer.concat([ED25519_SPKI_PREFIX, rawPub]),
      format: "der",
      type: "spki",
    });
    return cryptoVerify(null, message, keyObj, sigBytes);
  } catch {
    return false;
  }
}

export function verifyStandingMark(mark, opts) {
  const markId = typeof mark.mark_id === "string" ? mark.mark_id : "UNKNOWN";
  const status = typeof mark.status === "string" ? mark.status : null;

  if (!verifyEd25519(canonicalMarkBytes(mark), mark.signature, opts.issuerPublicKeyHex)) {
    return { valid: false, code: "INVALID_SIGNATURE", markId, status, reason: "Ed25519 signature invalid or tampered." };
  }

  const nowMs = opts.evaluatedAt ? Date.parse(opts.evaluatedAt) : Date.now();

  if (status === "BOUNDED_HOLD_PENDING") {
    const ht = mark.hold_terms;
    if (!ht || typeof ht.t_sla_expires_at !== "string") {
      return { valid: false, code: "INVALID_HOLD_TERMS", markId, status, reason: "Missing hold_terms.t_sla_expires_at." };
    }
    if (nowMs >= Date.parse(ht.t_sla_expires_at)) {
      return { valid: false, code: "HOLD_T_SLA_EXPIRED", markId, status, reason: "Bounded hold T_SLA has expired." };
    }
    if (!opts.acceptPendingHold) {
      return { valid: false, code: "HOLD_PENDING_NOT_CLEARED", markId, status, reason: "Pending hold is not cleared standing." };
    }
  }

  const issuedMs = Date.parse(String(mark.issued_at ?? ""));
  const expiresMs = Date.parse(String(mark.expires_at ?? ""));
  if (Number.isNaN(issuedMs) || Number.isNaN(expiresMs)) {
    return { valid: false, code: "INVALID_TIMESTAMPS", markId, status, reason: "Missing or malformed issued_at / expires_at." };
  }
  if (nowMs < issuedMs || nowMs > expiresMs) {
    return { valid: false, code: "EXPIRED_PAST_T_WIN", markId, status, reason: "Standing Mark outside valid T_win window." };
  }

  if (mark.authorized_scope !== opts.expectedScope || mark.authorized_plane !== opts.expectedPlane) {
    return { valid: false, code: "SCOPE_OR_PLANE_MISMATCH", markId, status, reason: "Scope or execution plane mismatch." };
  }

  return {
    valid: true,
    code: status === "BOUNDED_HOLD_PENDING" ? "VALID_PENDING_HOLD" : "VALID",
    markId,
    status,
    reason: "Standing Mark verified offline via Ed25519.",
  };
}

export function decodeMarkHeader(headerValue) {
  const trimmed = headerValue.trim();
  if (trimmed.startsWith("{")) return JSON.parse(trimmed);
  return JSON.parse(Buffer.from(trimmed, "base64").toString("utf8"));
}

export function createStandingMarkGuard(config = {}) {
  const gatewayUrl = (config.gatewayUrl ?? DEFAULT_GATEWAY_URL).replace(/\/+$/, "");
  const keyCacheTtlMs = config.keyCacheTtlMs ?? 3600_000;
  let cachedKey = config.issuerPublicKeyHex ?? null;
  let cachedAt = 0;

  async function getIssuerPublicKeyHex() {
    if (config.issuerPublicKeyHex) return config.issuerPublicKeyHex;
    if (cachedKey && Date.now() - cachedAt < keyCacheTtlMs) return cachedKey;
    const resp = await fetch(`${gatewayUrl}/v1/public-key`, { headers: { Accept: "application/json" } });
    if (!resp.ok) throw new Error(`Failed to fetch WHP public key: HTTP ${resp.status}`);
    const data = await resp.json();
    cachedKey = data.issuer_public_key_hex;
    cachedAt = Date.now();
    return cachedKey;
  }

  function buildRejectionPayload(expectedScope, expectedPlane, code, reason) {
    return {
      error: "STANDING_MARK_REQUIRED",
      code,
      reason,
      required_header: "X-Standing-Mark",
      required_scope: expectedScope,
      required_plane: expectedPlane,
      mint_via_x402: {
        protocol: "x402",
        x402Version: 2,
        network: "eip155:8453",
        discovery_url: `${gatewayUrl}/.well-known/x402.json`,
        issue_endpoint: `${gatewayUrl}/v1/marks/issue`,
        public_key_url: `${gatewayUrl}/v1/public-key`,
      },
    };
  }

  async function checkHeader(headerValue, opts) {
    if (!headerValue) {
      return {
        ok: false,
        rejection: buildRejectionPayload(opts.expectedScope, opts.expectedPlane, "MISSING_STANDING_MARK", "Missing X-Standing-Mark header."),
      };
    }
    let mark;
    try {
      mark = decodeMarkHeader(headerValue);
    } catch (err) {
      return {
        ok: false,
        rejection: buildRejectionPayload(opts.expectedScope, opts.expectedPlane, "MALFORMED_STANDING_MARK", `Malformed header: ${String(err)}`),
      };
    }
    const pubHex = await getIssuerPublicKeyHex();
    const result = verifyStandingMark(mark, { ...opts, issuerPublicKeyHex: pubHex });
    if (!result.valid) {
      return {
        ok: false,
        rejection: buildRejectionPayload(opts.expectedScope, opts.expectedPlane, result.code, result.reason),
      };
    }
    return { ok: true, result };
  }

  function expressMiddleware(opts) {
    return async (req, res, next) => {
      const headerVal = req.headers?.[STANDING_MARK_HEADER];
      const checked = await checkHeader(headerVal, {
        expectedScope: opts.scope,
        expectedPlane: opts.plane,
        acceptPendingHold: opts.acceptPendingHold,
      });
      if (!checked.ok) return res.status(403).json(checked.rejection);
      req.standingMark = checked.result;
      return next();
    };
  }

  return { getIssuerPublicKeyHex, checkHeader, expressMiddleware };
}
