import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "npm:@supabase/supabase-js@2";
import { createKifaaMcpHandler } from "./handler.ts";

const SUPABASE_URL = Deno.env.get("SUPABASE_URL")!;
const SUPABASE_ANON_KEY = Deno.env.get("SUPABASE_ANON_KEY")!;
const OWNER_USER_ID = Deno.env.get("KIFAA_OWNER_USER_ID")!;
const OAUTH_CLIENT_ID = Deno.env.get("SUPABASE_OAUTH_CLIENT_ID")!;
const MCP_RESOURCE_AUDIENCE = Deno.env.get("KIFAA_MCP_RESOURCE_URI")!;

if (!SUPABASE_URL || !SUPABASE_ANON_KEY || !OWNER_USER_ID || !OAUTH_CLIENT_ID || !MCP_RESOURCE_AUDIENCE) {
  throw new Error("OAuth MCP prototype configuration is incomplete.");
}

const EXPECTED_ISSUER = new URL("/auth/v1", SUPABASE_URL).toString().replace(/\/$/, "");
const authVerifier = createClient(SUPABASE_URL, SUPABASE_ANON_KEY, {
  auth: { autoRefreshToken: false, persistSession: false, detectSessionInUrl: false },
});

const app = createKifaaMcpHandler({
  issuer: EXPECTED_ISSUER,
  ownerUserId: OWNER_USER_ID,
  clientId: OAUTH_CLIENT_ID,
  resourceAudience: MCP_RESOURCE_AUDIENCE,
  authorizationServer: EXPECTED_ISSUER,
}, async (jwt) => {
  // Supabase Auth verifies the JWT signature using the project's JWKS
  // for asymmetric keys, or the Auth server for symmetric keys.
  const { data, error } = await authVerifier.auth.getClaims(jwt);
  if (error || !data?.claims) return null;
  return data.claims as Record<string, unknown>;
});

Deno.serve((request) => app.fetch(request));
