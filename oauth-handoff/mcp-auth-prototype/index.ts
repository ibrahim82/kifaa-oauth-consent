import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createMcpHandler, McpServer } from "npm:@modelcontextprotocol/server@2.4.0";
import { z } from "npm:zod@^4.3.6";
import { createClient } from "npm:@supabase/supabase-js@2";
import { extractBearerToken } from "./auth.ts";
import { verifyAccessTokenClaims } from "./verification.ts";
import {
  bearerChallenge,
  metadataPathMatches,
  metadataUrlForResource,
  protectedResourceMetadata,
} from "./discovery.ts";

// Isolated prototype only. Do not deploy or attach until separately reviewed.
// HTTP serving is stateless; every inbound MCP request passes JWT verification below.
// Deliberately no service-role key, database client, personal-data tools, or action RPCs.

const SUPABASE_URL = Deno.env.get("SUPABASE_URL")!;
const SUPABASE_ANON_KEY = Deno.env.get("SUPABASE_ANON_KEY")!;
const OWNER_USER_ID = Deno.env.get("KIFAA_OWNER_USER_ID")!;
const OAUTH_CLIENT_ID = Deno.env.get("SUPABASE_OAUTH_CLIENT_ID")!;
const MCP_RESOURCE_AUDIENCE = Deno.env.get("KIFAA_MCP_RESOURCE_URI")!;

if (!SUPABASE_URL || !SUPABASE_ANON_KEY || !OWNER_USER_ID || !OAUTH_CLIENT_ID || !MCP_RESOURCE_AUDIENCE) {
  throw new Error("OAuth MCP prototype configuration is incomplete.");
}

const EXPECTED_ISSUER = new URL("/auth/v1", SUPABASE_URL).toString().replace(/\/$/, "");
const METADATA_URL = metadataUrlForResource(MCP_RESOURCE_AUDIENCE);
const RESOURCE_METADATA = protectedResourceMetadata(MCP_RESOURCE_AUDIENCE, EXPECTED_ISSUER);
const authVerifier = createClient(SUPABASE_URL, SUPABASE_ANON_KEY, {
  auth: { autoRefreshToken: false, persistSession: false, detectSessionInUrl: false },
});

async function verifyOAuthAccessToken(request: Request) {
  const token = extractBearerToken(request.headers.get("authorization"));
  if (!token) return null;

  return await verifyAccessTokenClaims(
    token,
    async (jwt) => {
      // Supabase getClaims verifies the JWT signature using the project's
      // JWKS for asymmetric keys, or the Auth server for symmetric keys.
      const { data, error } = await authVerifier.auth.getClaims(jwt);
      if (error || !data?.claims) return null;
      return data.claims as Record<string, unknown>;
    },
    {
      issuer: EXPECTED_ISSUER,
      ownerUserId: OWNER_USER_ID,
      clientId: OAUTH_CLIENT_ID,
      resourceAudience: MCP_RESOURCE_AUDIENCE,
    },
    Math.floor(Date.now() / 1000),
  );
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
      inputSchema: z.object({}),
    },
    async () => ({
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
}, { legacy: "stateless", responseMode: "json" });

Deno.serve(async (request) => {
  // This explicit function subroute is served by the same Edge Function.
  // It is advertised in WWW-Authenticate, so clients need not guess a
  // host-root well-known route on Supabase's shared project domain.
  if (metadataPathMatches(request.url, MCP_RESOURCE_AUDIENCE)) {
    if (request.method !== "GET") {
      return new Response("Method Not Allowed", {
        status: 405,
        headers: { "Allow": "GET", "Cache-Control": "public, max-age=300" },
      });
    }
    return Response.json(RESOURCE_METADATA, {
      status: 200,
      headers: {
        "Cache-Control": "public, max-age=300",
        "X-Content-Type-Options": "nosniff",
      },
    });
  }

  const identity = await verifyOAuthAccessToken(request);
  if (!identity) {
    return Response.json(
      { error: "Unauthorized", message: "A valid KIFAA owner Supabase OAuth access token for this resource is required." },
      {
        status: 401,
        headers: {
          "WWW-Authenticate": bearerChallenge(METADATA_URL),
          "Cache-Control": "no-store",
          "Vary": "Authorization",
        },
      },
    );
  }

  // The verified identity is intentionally not used to grant personal-data access.
  // This prototype exposes only the static non-sensitive status tool above.
  return handler.fetch(request);
});
