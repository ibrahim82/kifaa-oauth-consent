export type OAuthExpected = {
  issuer: string;
  ownerUserId: string;
  clientId: string;
  resourceAudience: string;
};

export type VerifiedOAuthIdentity = {
  sub: string;
  client_id: string;
  aal: "aal1" | "aal2";
  auth_session_id: string;
  exp: number;
};

export function validateOAuthClaims(
  claims: Record<string, unknown>,
  expected: OAuthExpected,
  nowSeconds: number,
): VerifiedOAuthIdentity | null {
  if (!Number.isFinite(nowSeconds)) return null;
  if (claims.iss !== expected.issuer) return null;
  // Require one exact resource audience. Do not accept Supabase's generic
  // "authenticated" audience or a multi-audience token for this MCP server.
  if (claims.aud !== expected.resourceAudience) return null;
  if (claims.role !== "authenticated") return null;
  if (claims.sub !== expected.ownerUserId) return null;
  if (claims.client_id !== expected.clientId) return null;
  if (typeof claims.exp !== "number" || !Number.isFinite(claims.exp) || claims.exp <= nowSeconds) return null;
  if (typeof claims.iat !== "number" || !Number.isFinite(claims.iat) || claims.iat > nowSeconds + 60) return null;
  if ("nbf" in claims) {
    if (typeof claims.nbf !== "number" || !Number.isFinite(claims.nbf)) return null;
    if (claims.nbf > nowSeconds + 60) return null;
  }
  if (claims.aal !== "aal1" && claims.aal !== "aal2") return null;
  // Supabase session_id ties refreshed access tokens to the same Auth session.
  if (typeof claims.session_id !== "string" || !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(claims.session_id)) return null;

  return {
    sub: claims.sub,
    client_id: claims.client_id,
    aal: claims.aal,
    auth_session_id: claims.session_id,
    exp: claims.exp,
  };
}

export function extractBearerToken(authorization: string | null): string | null {
  if (!authorization) return null;
  const match = authorization.match(/^Bearer\s+([^\s]+)$/i);
  return match?.[1] ?? null;
}
