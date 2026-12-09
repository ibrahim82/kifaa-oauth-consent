import { assert, assertEquals } from "jsr:@std/assert@1";
import { SignJWT, jwtVerify } from "npm:jose@^6.1.0";
import { createKifaaMcpHandler } from "./handler.ts";

const now = 1_800_000_000;
const expected = {
  issuer: "https://irndyfldacwobzfkmxss.supabase.co/auth/v1",
  ownerUserId: "f54b7902-ed45-4d94-bf3b-edf99cb7ea3e",
  clientId: "test-public-client-id",
  resourceAudience: "https://irndyfldacwobzfkmxss.supabase.co/functions/v1/kifaa-mcp",
  authorizationServer: "https://irndyfldacwobzfkmxss.supabase.co/auth/v1",
};

const { privateKey, publicKey } = await crypto.subtle.generateKey(
  { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
  true,
  ["sign", "verify"],
);
mport { assert, assertEquals } from "jsr:@std/assert@1";
import { SignJWT, jwtVerify } from "npm:jose@^6.1.0";
import { createKifaaMcpHandler } from "./handler.ts";

const now = 1_800_000_000;
const expected = {
  issuer: "https://irndyfldacwobzfkmxss.supabase.co/auth/v1",
  ownerUserId: "f54b7902-ed45-4d94-bf3b-edf99cb7ea3e",
  clientId: "test-public-client-id",
  resourceAudience: "https://irndyfldacwobzfkmxss.supabase.co/functions/v1/kifaa-mcp",
  authorizationServer: "https://irndyfldacwobzfkmxss.supabase.co/auth/v1",
};

const { privateKey, publicKey } = await crypto.subtle.generateKey(
  { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
  true,
  ["sign", "verify"],
);
const publicJwk = await exportJWK(publicKey);
publicJwk.kid = "kifaa-e2e-test";
publicJwk.alg = "RS256";
publicJwk.use = "sig";

type Overrides = Record<string, unknown>;
async function token(overrides: Overrides = {}) {
  const claims: Record<string, unknown> = {
    role: "authenticated",
    client_id: expected.clientId,
    aal: "aal1",
    session_id: "9bdb7e1b-2d85-4f89-a3b5-4cbb37a21c44",
    ...overrides,
  };
  return await new SignJWT(claims)
    .setProtectedHeader({ alg: "RS256", kid: "kifaa-e2e-test" })
    .setIssuer(typeof claims.iss === "string" ? claims.iss : expected.issuer)
    .setAudience(typeof claims.aud === "string" ? claims.aud : expected.resourceAudience)
    .setSubject(typeof claims.sub === "string" ? claims.sub : expected.ownerUserId)
    .setIssuedAt(typeof claims.iat === "number" ? claims.iat : now - 10)
    .setExpirationTime(typeof claims.exp === "number" ? claims.exp : now + 300)
    .sign(privateKey);
}

function verifier(jwt: string) {
  return jwtVerify(jwt, publicKey, {
    algorithms: ["RS256"],
    currentDate: new Date(now * 1000),
  }).then(({ payload }) => payload as Record<string, unknown>);
}

function mcpPost(body: unknown, bearer?: string, protocolVersion?: string) {
  const headers = new Headers({
    "content-type": "application/json",
    accept: "application/json, text/event-stream",
  });
  if (bearer) headers.set("authorization", `Bearer ${bearer}`);
  if (protocolVersion) headers.set("mcp-protocol-version", protocolVersion);
  return new Request(expected.resourceAudience, {
    method: "POST",
    headers,
    body: JSON.stringify(body),
  });
}

async function readSsePayload(response: Response) {
  const body = await response.text();
  const dataLine = body.replaceAll("\\r", "").split("\\n").find((line) => line.startsWith("data: "));
  if (!dataLine) throw new Error("Expected an MCP SSE data frame.");
  return JSON.parse(dataLine.slice("data: ".length));
}

Deno.test("actual HTTP wrapper authenticates initialize and each subsequent MCP request independently", async () => {
  let verificationCalls = 0;
  const verify = async (jwt: string) => {
    verificationCalls++;
    return await verifier(jwt);
  };
  const app = createKifaaMcpHandler(expected, verify, () => now);
  try {
    const jwt = await token();
    const initialize = await app.fetch(mcpPost({
      jsonrpc: "2.0", id: 1, method: "initialize",
      params: {
        protocolVersion: "2025-11-25",
        capabilities: {},
        clientInfo: { name: "kifaa-e2e", version: "0.1.0" },
      },
    }, jwt));
    assertEquals(initialize.status, 200);
    assertEquals(initialize.headers.get("mcp-session-id"), null);
    assert((await readSsePayload(initialize)).result?.protocolVersion);

    const notification = await app.fetch(mcpPost({
      jsonrpc: "2.0", method: "notifications/initialized",
    }, jwt, "2025-11-25"));
    assertEquals(notification.status, 202);
    assertEquals(notification.headers.get("mcp-session-id"), null);

    const toolCall = await app.fetch(mcpPost({
      jsonrpc: "2.0", id: 2, method: "tools/call",
      params: { name: "get_kifaa_public_status", arguments: {} },
    }, jwt, "2025-11-25"));
    assertEquals(toolCall.status, 200);
    assertEquals(toolCall.headers.get("mcp-session-id"), null);
    const payload = await readSsePayload(toolCall);
    const status = JSON.parse(payload.result.content[0].text);
    assertEquals(status.access_tier, "non_sensitive_only");
    assertEquals(status.personal_data_access, false);
    assertEquals(verificationCalls, 3);
  } finally {
    await app.close();
  }
});

Deno.test("missing bearer receives 401 and exact protected-resource discovery challenge", async () => {
  const app = createKifaaMcpHandler(expected, verifier, () => now);
  try {
    const response = await app.fetch(mcpPost({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }));
    assertEquals(response.status, 401);
    assertEquals(
      response.headers.get("www-authenticate"),
      `Bearer resource_metadata="${expected.resourceAudience}/.well-known/oauth-protected-resource"`,
    );
    assertEquals(response.headers.get("cache-control"), "no-store");
  } finally {
    await app.close();
  }
});

Deno.test("invalid signature receives 401", async () => {
  const app = createKifaaMcpHandler(expected, verifier, () => now);
  try {
    const response = await app.fetch(mcpPost({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }, "not.a.valid.jwt"));
    assertEquals(response.status, 401);
  } finally {
    await app.close();
  }
});

for (const [name, changes] of [
  ["wrong issuer", { iss: "https://attacker.invalid/auth/v1" }],
  ["wrong audience", { aud: "https://other.invalid/mcp" }],
  ["wrong owner", { sub: "00000000-0000-0000-0000-000000000000" }],
  ["wrong OAuth client", { client_id: "other-client" }],
  ["wrong role", { role: "service_role" }],
  ["expired token", { exp: now }],
  ["future issued-at", { iat: now + 61 }],
  ["future not-before", { nbf: now + 61 }],
  ["malformed Auth session ID", { session_id: "not-a-uuid" }],
  ["unsupported AAL", { aal: "aal3" }],
] as const) {
  Deno.test(`actual HTTP wrapper rejects ${name}`, async () => {
    const jwt = await token(changes);
    const app = createKifaaMcpHandler(expected, verifier, () => now);
    try {
      const response = await app.fetch(mcpPost({
        jsonrpc: "2.0", id: 1, method: "initialize", params: {},
      }, jwt));
      assertEquals(response.status, 401);
    } finally {
      await app.close();
    }
  });
}

Deno.test("AAL1 remains accepted only for the registered non-sensitive status tool", async () => {
  const jwt = await token({ aal: "aal1" });
  const app = createKifaaMcpHandler(expected, verifier, () => now);
  try {
    const response = await app.fetch(mcpPost({
      jsonrpc: "2.0", id: 1, method: "tools/call",
      params: { name: "get_kifaa_public_status", arguments: {} },
    }, jwt));
    assertEquals(response.status, 200);
    assertEquals(response.headers.get("mcp-session-id"), null);
  } finally {
    await app.close();
  }
});
