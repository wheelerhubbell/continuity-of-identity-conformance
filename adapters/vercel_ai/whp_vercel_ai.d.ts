export interface StandingMarkConfig {
  scope: string;
  plane: string;
  issuerPublicKeyHex: string;
  revokedMarkIds?: Iterable<string> | (() => Iterable<string>);
  gatewayUrl?: string;
}

export interface VerificationResult {
  valid: boolean;
  code: string;
  mark_id: string;
  status: string | null;
  reason: string;
}

export function verifyStandingMarkOffline(
  mark: Record<string, unknown>,
  options: {
    expectedScope: string;
    expectedPlane: string;
    issuerPublicKeyHex: string;
    revokedMarkIds?: Iterable<string>;
    now?: Date | string;
    acceptPendingHold?: boolean;
  }
): VerificationResult;

export function withStandingMark<T extends { execute: (args: any, context?: any) => Promise<any> }>(
  toolDef: T,
  config: StandingMarkConfig
): T;
