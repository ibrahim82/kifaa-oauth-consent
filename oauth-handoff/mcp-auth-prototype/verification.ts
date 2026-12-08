import { validateOAuthClaims, type OAuthExpected, type VerifiedOAuthIdentity } from "./auth.ts";

export type SignatureVerifier = (
  token: string,
) => Promise<Record<string, unknown> | null>;

/**
 * Applies KIFAA's claim policy only after the supplied verifier has
 * cryptographically verified the token. Any verifier error fails closed.
 */
export async function verifyAccessTokenClaims(
  token: string,
  verifySignature: SignatureVerifier,
  expected: OAuthExpected,
  nowSeconds: number,
): Promise<VerifiedOAuthIdentity | null> {
  try {
    const claims = await verifySignature(token);
    if (!claims) return null;
    return validateOAuthClaims(claims, expected, nowSeconds);
  } catch {
    return null;
  }
}
