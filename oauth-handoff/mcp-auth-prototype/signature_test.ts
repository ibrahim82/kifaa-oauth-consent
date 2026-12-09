import { assertEquals } from "jsr:@std/assert@1";
import { exportJWK, SignJWT, jwtVerify } from "npm:jose@^6.1.0";
import { verifyAccessTokenClaims } from "./verification.ts";

const now = 1_800_000_000;
const expected = {
  issuer: "https://irndyfldacwobzfkmxss.supabase.co/auth/v1",
  ownerUserId: "f54b7902-ed45-4d94-bf3b-edf99cb7ea3e",
  clientId: "test-public-client-id",
  resourceAudience: "https://irndyfldacwobzfkmxss.supabase.co/functions/v1/kifaa-mcp",
};

const { privateKey, publicKey } = await crypto.subtle.generateKey(
  { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
  true,
  ["sign", "verify"],
);
const publicJwk = await exportJWK(publicKey);
publicJwk.kid = "kifaa-test-key";
publicJwk.alg = "RS256";
publicJwk.use = "sig";

async function signedToken() {
  return await new SignJWT({
    role: "authenticated",
    client_id: expected.clientId,
    aal: "aal1",
    session_id: "9bdb7e1b-2d85-4f89-a3b5-4cbb37a21c44",
  })
    .setProtectedHeader({ alg: "RS256", kid: "kifaa-test-key" })
    .setIssuer(expected.issuer)
    .setAudience(expected.resourceAudience)
    .setSubject(expected.ownerUserId)
    .setIssuedAt(now - 10)
    .setExpirationTime(now + 300)
    .sign(privateKey);
}

function localSignatureVerifier(token: string) {
  return jwtVerify(token, publicKey, {
    algorithms: ["RS256"],
    issuer: expected.issuer,
    audience: expected.resourceAudience,
    currentDate: new Date(now * 1000),
  }).then(({ payload }) => payload as Record<string, unknown>);
}

Deno.test("accepts a correctly signed Supabase-shaped test JWT", async () => {
  const token = await signedToken();
  const identity = await verifyAccessTokenClaims(token, localSignatureVerifier, expected, now);
  assertEquals(identity, {
    sub: expected.ownerUserId,
    client_id: expected.clientId,
    aal: "aal1",
    auth_session_id: "9bdb7e1b-2d85-4f89-a3b5-4cbb37a21c44",
    exp: now + 300,
  });
});

Deno.test("rejects a JWT with a tampered signature", async () => {
  const token = await signedToken();
  const [header, payload] = token.split(".");
  const tampered = `${header}.${payload}.AAAA`;
  assertEquals(await verifyAccessTokenClaims(tampered, localSignatureVerifier, expected, now), null);
});

Deno.test("rejects a JWT with a tampered payload", async () => {
  const token = await signedToken();
  const [header, payload, signature] = token.split(".");
  const alteredPayload = btoa(JSON.stringify({
    iss: expected.issuer,
    aud: expected.resourceAudience,
    sub: "00000000-0000-0000-0000-000000000000",
    role: "authenticated",
    client_id: expected.clientId,
    aal: "aal1",
    session_id: "9bdb7e1b-2d85-4f89-a3b5-4cbb37a21c44",
    iat: now - 10,
    exp: now + 300,
  })).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
  const tampered = `${header}.${alteredPayload}.${signature}`;
  assertEquals(await verifyAccessTokenClaims(tampered, localSignatureVerifier, expected, now), null);
});

Deno.test("fails closed when the signature verifier throws", async () => {
  assertEquals(
    await verifyAccessTokenClaims("not-a-jwt", async () => { throw new Error("signature invalid"); }, expected, now),
    null,
  );
});

Deno.test("fails closed when the signature verifier returns no claims", async () => {
  assertEquals(await verifyAccessTokenClaims("not-a-jwt", async () => null, expected, now), null);
});
