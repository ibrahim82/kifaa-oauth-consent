import { assertEquals } from "jsr:@std/assert@1";
import { extractBearerToken, validateOAuthClaims } from "./auth.ts";

const expected = {
  issuer: "https://irndyfldacwobzfkmxss.supabase.co/auth/v1",
  ownerUserId: "f54b7902-ed45-4d94-bf3b-edf99cb7ea3e",
  clientId: "test-public-client-id",
  resourceAudience: "https://irndyfldacwobzfkmxss.supabase.co/functions/v1/kifaa-mcp",
};
const now = 1_800_000_000;

function validClaims(aal: "aal1" | "aal2" = "aal1") {
  return {
    iss: expected.issuer,
    aud: expected.resourceAudience,
    role: "authenticated",
    sub: expected.ownerUserId,
    client_id: expected.clientId,
    exp: now + 300,
    iat: now - 30,
    aal,
    session_id: "9bdb7e1b-2d85-4f89-a3b5-4cbb37a21c44",
  };
}

Deno.test("accepts exact KIFAA resource audience at AAL1 for non-sensitive-only tier", () => {
  assertEquals(validateOAuthClaims(validClaims("aal1"), expected, now), {
    sub: expected.ownerUserId,
    client_id: expected.clientId,
    aal: "aal1",
    auth_session_id: "9bdb7e1b-2d85-4f89-a3b5-4cbb37a21c44",
    exp: now + 300,
  });
});

Deno.test("accepts AAL2 identity without elevating AAL1", () => {
  assertEquals(validateOAuthClaims(validClaims("aal2"), expected, now)?.aal, "aal2");
});

for (const [name, mutate] of [
  ["wrong issuer", (c: Record<string, unknown>) => c.iss = "https://attacker.invalid/auth/v1"],
  ["generic Supabase authenticated audience", (c: Record<string, unknown>) => c.aud = "authenticated"],
  ["wrong resource audience", (c: Record<string, unknown>) => c.aud = "https://other.example/mcp"],
  ["audience array containing KIFAA and another resource", (c: Record<string, unknown>) => c.aud = [expected.resourceAudience, "https://other.example/mcp"]],
  ["wrong role", (c: Record<string, unknown>) => c.role = "service_role"],
  ["wrong owner", (c: Record<string, unknown>) => c.sub = "00000000-0000-0000-0000-000000000000"],
  ["wrong OAuth client", (c: Record<string, unknown>) => c.client_id = "another-client"],
  ["expired token", (c: Record<string, unknown>) => c.exp = now],
  ["string expiry", (c: Record<string, unknown>) => c.exp = String(now + 300)],
  ["non-finite expiry", (c: Record<string, unknown>) => c.exp = Number.POSITIVE_INFINITY],
  ["future issued-at", (c: Record<string, unknown>) => c.iat = now + 61],
  ["string issued-at", (c: Record<string, unknown>) => c.iat = String(now - 30)],
  ["non-finite issued-at", (c: Record<string, unknown>) => c.iat = Number.NaN],
  ["future not-before", (c: Record<string, unknown>) => c.nbf = now + 61],
  ["string not-before", (c: Record<string, unknown>) => c.nbf = String(now - 1)],
  ["non-finite not-before", (c: Record<string, unknown>) => c.nbf = Number.POSITIVE_INFINITY],
  ["unsupported assurance", (c: Record<string, unknown>) => c.aal = "aal3"],
  ["missing assurance", (c: Record<string, unknown>) => delete c.aal],
  ["missing expiry", (c: Record<string, unknown>) => delete c.exp],
] as const) {
  Deno.test(`rejects ${name}`, () => {
    const claims = validClaims() as Record<string, unknown>;
    mutate(claims);
    assertEquals(validateOAuthClaims(claims, expected, now), null);
  });
}

Deno.test("rejects missing Supabase Auth session ID", () => {\n  const claims = validClaims() as Record<string, unknown>;\n  delete claims.session_id;\n  assertEquals(validateOAuthClaims(claims, expected, now), null);\n});\n\nDeno.test("rejects malformed Supabase Auth session ID", () => {\n  const claims = validClaims() as Record<string, unknown>;\n  claims.session_id = "not-a-uuid";\n  assertEquals(validateOAuthClaims(claims, expected, now), null);\n});\n\nDeno.test("rejects invalid current-time input", () => {
  assertEquals(validateOAuthClaims(validClaims(), expected, Number.NaN), null);
});

Deno.test("rejects missing bearer header", () => {
  assertEquals(extractBearerToken(null), null);
});

Deno.test("rejects Basic authorization", () => {
  assertEquals(extractBearerToken("Basic abc"), null);
});

Deno.test("rejects bearer with extra fields", () => {
  assertEquals(extractBearerToken("Bearer abc extra"), null);
});

Deno.test("extracts one bearer token", () => {
  assertEquals(extractBearerToken("Bearer abc.def.ghi"), "abc.def.ghi");
});
