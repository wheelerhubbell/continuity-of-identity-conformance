/**
 * Zero-dependency 1-line offline Ed25519 Standing Mark guard for Node.js / TypeScript.
 * Uses built-in `node:crypto` Ed25519 verification (< 1ms, zero network calls).
 */

import { createPublicKey, verify as cryptoVerify } from "node:crypto";

export const DEFAULT_GATEWAY_URL = "https://whp-402-standing-mark-gateway.fly.dev";
export const STANDING_MARK_HEADER = "x-standing-mark";

// ASN.1 SPKI DER prefix for raw 32-byte Ed25519 public keys (RFC 8410)
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

export interface GuardResult {
  valid: boolean;
  code: string;
  markId: string | null;
  status: string | null;
  reason: string;
}

export interface VerifyOptions {
  expectedScope: string;
  expectedPlane: string;
  issuerPublicKeyHex: string;
  evaluatedAt?: string;
  acceptPendingHold?: boolean;
}

export interface GuardConfig {
  gatewayUrl?: string;
  issuerPublicKeyHex?: string;
  keyCacheTtlMs?: number;
}

function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map(canonicalJson).join(",") + "]";
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalJson(obj[k])).join(",") + "}";
}

function canonicalMarkBytes(mark: Record<string, unknown>): Buffer {
  const payload: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(mark)) {
    if (k !== "signature") payload[k] = v;
  }
  return Buffer.from(canonicalJson(payload), "utf8");
}

function verifyEd25519(message: Buffer, signature: unknown, publicKeyHex: string): boolean {
  if (typeof signature !== "string" || !signature.startsWith("ed25519:")) {
    return false;
  }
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

export function verifyStandingMark(mark: Record<string, unknown>, opts: VerifyOptions): GuardResult {
  const markId = typeof mark.mark_id === "string" ? mark.mark_id : "UNKNOWN";
  const status = typeof mark.status === "string" ? mark.status : null;

  if (!verifyEd25519(canonicalMarkBytes(mark), mark.signature, opts.issuerPublicKeyHex)) {
    return { valid: false, code: "INVALID_SIGNATURE", markId, status, reason: "Ed25519 signature invalid or tampered." };
  }

  const nowMs = opts.evaluatedAt ? Date.parse(opts.evaluatedAt) : Date.now();

  if (status === "BOUNDED_HOLD_PENDING") {
    const ht = mark.hold_terms as Record<string, unknown> | undefined;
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

export function decodeMarkHeader(headerValue: string): Record<string, unknown> {
  const trimmed = headerValue.trim();
  if (trimmed.startsWith("{")) {
    return JSON.parse(trimmed);
  }
  return JSON.parse(Buffer.from(trimmed, "base64").toString("utf8"));
}

export function createStandingMarkGuard(config: GuardConfig = {}) {
  const gatewayUrl = (config.gatewayUrl ?? DEFAULT_GATEWAY_URL).replace(/\/+$/, "");
  const keyCacheTtlMs = config.keyCacheTtlMs ?? 3600_000;
  let cachedKey: string | null = config.issuerPublicKeyHex ?? null;
  let cachedAt = 0;

  async function getIssuerPublicKeyHex(): Promise<string> {
    if (config.issuerPublicKeyHex) return config.issuerPublicKeyHex;
    if (cachedKey && Date.now() - cachedAt < keyCacheTtlMs) return cachedKey;
    const resp = await fetch(`${gatewayUrl}/v1/public-key`, { headers: { Accept: "application/json" } });
    if (!resp.ok) throw new Error(`Failed to fetch WHP public key: HTTP ${resp.status}`);
    const data = (await resp.json()) as { issuer_public_key_hex: string };
    cachedKey = data.issuer_public_key_hex;
    cachedAt = Date.now();
    return cachedKey;
  }

  function buildRejectionPayload(expectedScope: string, expectedPlane: string, code: string, reason: string) {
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

  async function checkHeader(
    headerValue: string | undefined,
    opts: { expectedScope: string; expectedPlane: string; evaluatedAt?: string; acceptPendingHold?: boolean }
  ): Promise<{ ok: true; result: GuardResult } | { ok: false; rejection: ReturnType<typeof buildRejectionPayload> }> {
    if (!headerValue) {
      return {
        ok: false,
        rejection: buildRejectionPayload(opts.expectedScope, opts.expectedPlane, "MISSING_STANDING_MARK", "Missing X-Standing-Mark header."),
      };
    }
    let mark: Record<string, unknown>;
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

  /** 1-line Express / Connect middleware */
  function expressMiddleware(opts: { scope: string; plane: string; acceptPendingHold?: boolean }) {
    return async (req: any, res: any, next: any) => {
      const headerVal = req.headers?.[STANDING_MARK_HEADER] as string | undefined;
      const checked = await checkHeader(headerVal, {
        expectedScope: opts.scope,
        expectedPlane: opts.plane,
        acceptPendingHold: opts.acceptPendingHold,
      });
      if (!checked.ok) {
        return res.status(403).json(checked.rejection);
      }
      req.standingMark = checked.result;
      return next();
    };
  }

  return { getIssuerPublicKeyHex, checkHeader, expressMiddleware };
}
