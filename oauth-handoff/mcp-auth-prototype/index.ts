import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createMcpHandler, McpServer } from "npm:@modelcontextprotocol/server@^2.0.0";
import { z } from "npm:zod@^4.3.6";
import { createClient } from "npm:@supabase/supabase-js@2";

// Isolated prototype only. Do not deploy or attach until separately reviewed.
// Deliberately no service-role key, database client, personal-data tools, or action RPCs.

const SUPABASE_URL = Deno.env.get("SUPABASE_URL")!;
const SUPABASE_ANON_KEY = Deno.env.get("SUPABASE_ANON_KEY")!;
const OWNER_USER_ID = Deno.env.get("KIFAA_OWNER_USER_ID")!;
const OAUTH_CLIENT_ID = Deno.env.get("SUPABASE_OAUTH_CLIENT_ID")!;

if (!SUPABASE_URL || !SUPABASE_ANON_KEY || !OWNER_USER_ID || !OAUTH_CLIENT_ID) {
  throw new Error("OAuth MCP prototype configuration is incomplete.");
}

const EXPECTED_ISSUER = new URL("/auth/v1", SUPABASE_URL).toString().replace(/\/$/, "");
const authVerifier = createClient(SUPABASE_URL, SUPABASE_ANON_KEY, {
  auth: { autoRefreshToken: false, persistSession: false, detectSessionInUrl: false },
});

type VerifiedIdentity = {
  sub: string;
  client_id: string;
  aal: string;
};

async function verifyOAuthAccessToken(request: Request): Promise<VerifiedIdentity | null> {
  const authorization = request.headers.get("authorization") ?? "";
  const match = authorization.match(/^Bearer\s+([^\s]+)$/i);
  if (!match) return null;

  const token = match[1];
  try {
    // getClaims verifies the JWT signature using Supabase's configured signing keys.
    const { data, error } = await authVerifier.auth.getClaims(token);
    if (error || !data?.claims) return null;

    const claims = data.claims as Record<string, unknown>;
    const now = Math.floor(Date.now() / 1000);

    if (claims.iss !== EXPECTED_ISSUER) return null;
    if (claims.aud !== "authenticated") return null;
    if (claims.role !== "authenticated") return null;
    if (claims.sub !== OWNER_USER_ID) return null;
    if (claims.client_id !== OAUTH_CLIENT_ID) return null;
    if (typeof claims.exp !== "number" || claims.exp <= now) return null;
    if (typeof claims.iat !== "number" || claims.iat > now + 60) return null;
    if (claims.aal !== "aal1" && claims.aal !== "aal2") return null;

    return {
      sub: claims.sub as string,
      client_id: claims.client_id as string,
      aal: claims.aal as string,
    };
  } catch {
    return null;
  }
}

const handler = createMcpHandler(() => {
  const server = new McpServer({
    name: "kifaa-oauth-public-status",
    version: "0.1.0",
  });

  // The only tool is static and non-personal. It reads no database or user data.
  server.registerTool(
    "get_kifaa_public_status",
    {
      title: "Get KIFAA Public Status",
      description: "Return static, non-personal information about the limited OAuth prototype. Does not read personal data or perform actions.",
      inputSchema: {},
    },
    async (_input: z.infer<z.ZodObject<{}>>) => ({
      content: [{
        type: "text" as const,
        text: JSON.stringify({
          ok: true,
          service: "KIFAA Trust Gateway",
          access_tier: "non_sensitive_only",
          environment: "simulation",
          personal_data_access: false,
          memory_access: false,
          external_actions_enabled: false,
          production_cutover_enabled: false,
        }, null, 2),
      }],
    }),
  );

  return server;
});

Deno.serve(async (request) => {
  if (request.method === "OPTIONS") {
    return new Response("ok", {
      headers: {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Headers": "authorization, content-type, mcp-session-id, mcp-protocol-version",
        "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
      },
    });
  }

  const identity = await verifyOAuthAccessToken(request);
  if (!identity) {
    return Response.json(
      { error: "Unauthorized", message: "A valid KIFAA owner Supabase OAuth access token is required." },
      { status: 401, headers: { "WWW-Authenticate": "Bearer" } },
    );
  }

  // The verified identity is intentionally not used to grant personal-data access.
  // This prototype exposes only the static non-sensitive status tool above.
  return handler.fetch(request);
});
