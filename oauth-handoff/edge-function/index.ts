// KIFAA OAuth handoff — isolated Supabase Edge Function.
// Deploy with --no-verify-jwt only because the OAuth callback is unauthenticated;
// POST /start performs its own Supabase JWT + owner + AAL2 verification.
// Never log authorization codes, PKCE verifiers, access tokens, refresh tokens, or API keys.

import { createClient } from "https://esm.sh/@supabase/supabase-js@2.120.0";

const SUPABASE_URL = Deno.env.get("SUPABASE_URL")!;
const SUPABASE_ANON_KEY = Deno.env.get("SUPABASE_ANON_KEY")!;
const SUPABASE_SERVICE_ROLE_KEY = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
const OWNER_USER_ID = Deno.env.get("KIFAA_OWNER_USER_ID")!;
const OAUTH_CLIENT_ID = Deno.env.get("SUPABASE_OAUTH_CLIENT_ID")!;
const OAUTH_REDIRECT_URI = Deno.env.get("OAUTH_REDIRECT_URI")!;
const ANTHROPIC_API_KEY = Deno.env.get("ANTHROPIC_API_KEY")!;
const ANTHROPIC_VAULT_ID = Deno.env.get("ANTHROPIC_VAULT_ID")!;
const MCP_SERVER_URL = Deno.env.get("KIFAA_MCP_SERVER_URL")!;
const OAUTH_SCOPE = Deno.env.get("SUPABASE_OAUTH_SCOPE") ?? "";
const ALLOWED_ORIGIN = Deno.env.get("HANDOFF_ALLOWED_ORIGIN") ?? "https://ibrahim82.github.io";

const AUTHORIZE_URL = `${SUPABASE_URL}/auth/v1/oauth/authorize`;
const TOKEN_URL = `${SUPABASE_URL}/auth/v1/oauth/token`;
const CREDENTIALS_URL = `https://api.anthropic.com/v1/vaults/${encodeURIComponent(ANTHROPIC_VAULT_ID)}/credentials`;
const BETA = "managed-agents-2026-04-01";
const ANTHROPIC_VERSION = "2026-10-21";
const TRANSACTION_TTL_SECONDS = 300;

const admin = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, {
  auth: { persistSession: false, autoRefreshToken: false },
});

const corsHeaders = {
  "Access-Control-Allow-Origin": ALLOWED_ORIGIN,
  "Access-Control-Allow-Headers": "authorization, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Vary": "Origin",
};

function json(body: unknown, status = 200, extra: HeadersInit = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", ...extra },
  });
}

function html(message: string, status = 200) {
  const safe = message.replace(/[&<>"]/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;",
  })[c]!);
  return new Response(
    `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>KIFAA OAuth</title><body style="font:16px system-ui;max-width:38rem;margin:4rem auto;padding:1rem"><h1>KIFAA OAuth handoff</h1><p>${safe}</p></body></html>`,
    { status, headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "referrer-policy": "no-referrer" } },
  );
}

function requiredEnv() {
  const values = [
    SUPABASE_URL, SUPABASE_ANON_KEY, SUPABASE_SERVICE_ROLE_KEY, OWNER_USER_ID,
    OAUTH_CLIENT_ID, OAUTH_REDIRECT_URI, ANTHROPIC_API_KEY, ANTHROPIC_VAULT_ID,
    MCP_SERVER_URL,
  ];
  if (values.some((value) => !value)) throw new Error("Server configuration incomplete.");
  const callback = new URL(OAUTH_REDIRECT_URI);
  if (callback.protocol !== "https:" || callback.origin !== new URL(SUPABASE_URL).origin) {
    throw new Error("OAuth callback must be an exact HTTPS URL on the configured Supabase project.");
  }
  if (new URL(MCP_SERVER_URL).protocol !== "https:") {
    throw new Error("MCP server URL must use HTTPS.");
  }
}

function randomBase64Url(bytes = 32) {
  const data = crypto.getRandomValues(new Uint8Array(bytes));
  let binary = "";
  for (const byte of data) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

async function sha256Hex(value: string) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function pkceChallenge(verifier: string) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  let binary = "";
  for (const byte of new Uint8Array(digest)) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

async function start(request: Request) {
  const origin = request.headers.get("origin");
  if (origin && origin !== ALLOWED_ORIGIN) return json({ error: "Origin not allowed." }, 403, corsHeaders);

  const bearer = request.headers.get("authorization")?.match(/^Bearer\s+(.+)$/i)?.[1];
  if (!bearer) return json({ error: "Owner sign-in required." }, 401, corsHeaders);

  const userClient = createClient(SUPABASE_URL, SUPABASE_ANON_KEY, {
    auth: { persistSession: false, autoRefreshToken: false },
    global: { headers: { Authorization: `Bearer ${bearer}` } },
  });

  const [{ data: userData, error: userError }, { data: claimsData, error: claimsError }] =
    await Promise.all([
      userClient.auth.getUser(bearer),
      userClient.auth.getClaims(bearer),
    ]);

  if (userError || claimsError || userData.user?.id !== OWNER_USER_ID ||
      claimsData?.claims?.sub !== OWNER_USER_ID || claimsData?.claims?.aal !== "aal2") {
    return json({ error: "Owner authentication and AAL2 are required." }, 403, corsHeaders);
  }

  const state = randomBase64Url(32);
  const verifier = randomBase64Url(48);
  const challenge = await pkceChallenge(verifier);
  const expiresAt = new Date(Date.now() + TRANSACTION_TTL_SECONDS * 1000).toISOString();
  const stateHash = await sha256Hex(state);

  const { error: insertError } = await admin
    .from("kifaa_oauth_handoff_transactions")
    .insert({
      state_hash: stateHash,
      code_verifier: verifier,
      owner_user_id: OWNER_USER_ID,
      redirect_uri: OAUTH_REDIRECT_URI,
      scope: OAUTH_SCOPE,
      expires_at: expiresAt,
    });

  if (insertError) return json({ error: "Could not create a secure OAuth transaction." }, 500, corsHeaders);

  const authorize = new URL(AUTHORIZE_URL);
  authorize.searchParams.set("response_type", "code");
  authorize.searchParams.set("client_id", OAUTH_CLIENT_ID);
  authorize.searchParams.set("redirect_uri", OAUTH_REDIRECT_URI);
  authorize.searchParams.set("state", state);
  authorize.searchParams.set("code_challenge", challenge);
  authorize.searchParams.set("code_challenge_method", "S256");
  if (OAUTH_SCOPE) authorize.searchParams.set("scope", OAUTH_SCOPE);
  // RFC 8707 resource indicator: bind the authorization grant to this MCP server.
  authorize.searchParams.set("resource", MCP_SERVER_URL);

  return json({ authorize_url: authorize.toString(), expires_in: TRANSACTION_TTL_SECONDS }, 200, corsHeaders);
}

async function callback(request: Request) {
  const url = new URL(request.url);
  const code = url.searchParams.get("code");
  const state = url.searchParams.get("state");
  if (url.searchParams.has("error") || !code || !state) {
    return html("Authorization was cancelled or the callback was incomplete.", 400);
  }

  const stateHash = await sha256Hex(state);
  // Atomic single-use consume. A second callback, expired state, or unknown state returns no row.
  const { data: transaction, error: consumeError } = await admin
    .from("kifaa_oauth_handoff_transactions")
    .update({ consumed_at: new Date().toISOString() })
    .eq("state_hash", stateHash)
    .eq("owner_user_id", OWNER_USER_ID)
    .is("consumed_at", null)
    .gt("expires_at", new Date().toISOString())
    .select("code_verifier, redirect_uri, scope")
    .maybeSingle();

  if (consumeError || !transaction || transaction.redirect_uri !== OAUTH_REDIRECT_URI) {
    return html("This authorization attempt is invalid, expired, or already used. Start again.", 400);
  }

  const tokenResponse = await fetch(TOKEN_URL, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      client_id: OAUTH_CLIENT_ID,
      redirect_uri: OAUTH_REDIRECT_URI,
      code_verifier: transaction.code_verifier,
      // RFC 8707 requires the same resource indicator at the token endpoint.
      resource: MCP_SERVER_URL,
    }),
  });

  if (!tokenResponse.ok) return html("Supabase rejected the authorization-code exchange. Start again.", 502);

  const tokenSet = await tokenResponse.json();
  if (typeof tokenSet.access_token !== "string" ||
      typeof tokenSet.refresh_token !== "string" ||
      typeof tokenSet.expires_in !== "number" ||
      tokenSet.expires_in <= 0) {
    return html("Supabase did not return the required access and refresh tokens. No Vault credential was created.", 502);
  }

  // Verify the provider-issued token cryptographically and enforce the exact
  // KIFAA resource/owner/client binding before any Vault operation.
  const tokenVerifier = createClient(SUPABASE_URL, SUPABASE_ANON_KEY, {
    auth: { persistSession: false, autoRefreshToken: false },
  });
  const { data: verified, error: verifyError } = await tokenVerifier.auth.getClaims(tokenSet.access_token);
  const claims = verified?.claims as Record<string, unknown> | undefined;
  const nowSeconds = Math.floor(Date.now() / 1000);
  const expectedIssuer = new URL("/auth/v1", SUPABASE_URL).toString().replace(/\\/$/, "");
  if (verifyError || !claims ||
      claims.iss !== expectedIssuer ||
      claims.aud !== MCP_SERVER_URL ||
      claims.sub !== OWNER_USER_ID ||
      claims.client_id !== OAUTH_CLIENT_ID ||
      claims.role !== "authenticated" ||
      typeof claims.exp !== "number" || !Number.isFinite(claims.exp) || claims.exp <= nowSeconds ||
      (claims.aal !== "aal1" && claims.aal !== "aal2")) {
    return html("Supabase issued a token that does not meet KIFAA's verified identity and resource policy. No Vault credential was created.", 403);
  }

  // Option B: AAL1 may only reach the isolated non-sensitive prototype.
  // This callback never grants or upgrades AAL; sensitive tools remain denied.
  const expiresAt = new Date(Date.now() + tokenSet.expires_in * 1000).toISOString();
  const vaultResponse = await fetch(CREDENTIALS_URL, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "x-api-key": ANTHROPIC_API_KEY,
      "anthropic-version": ANTHROPIC_VERSION,
      "anthropic-beta": BETA,
    },
    body: JSON.stringify({
      display_name: "KIFAA Trust Gateway",
      auth: {
        type: "mcp_oauth",
        mcp_server_url: MCP_SERVER_URL,
        access_token: tokenSet.access_token,
        expires_at: expiresAt,
        refresh: {
          token_endpoint: TOKEN_URL,
          client_id: OAUTH_CLIENT_ID,
          refresh_token: tokenSet.refresh_token,
          scope: transaction.scope,
          token_endpoint_auth: { type: "none" },
        },
      },
    }),
  });

  if (!vaultResponse.ok) return html("Claude Vault credential creation failed. No token values were displayed.", 502);
  const credential = await vaultResponse.json();

  const validateResponse = await fetch(
    `https://api.anthropic.com/v1/vaults/${encodeURIComponent(ANTHROPIC_VAULT_ID)}/credentials/${encodeURIComponent(credential.id)}/mcp_oauth_validate`,
    {
      method: "POST",
      headers: {
        "x-api-key": ANTHROPIC_API_KEY,
        "anthropic-version": "2023-06-01",
        "anthropic-beta": BETA,
      },
    },
  );

  if (!validateResponse.ok) {
    return html("Vault credential was created, but live validation did not complete. Keep it unattached and investigate.", 502);
  }

  const validation = await validateResponse.json();
  if (validation.status !== "valid") {
    return html("Vault validation did not return valid. Keep this credential unattached and investigate.", 502);
  }

  return html("OAuth credential created and validated. Do not enable personal-data tools or change the live gateway until the separate MCP JWT authorization review is complete.");
}

Deno.serve(async (request) => {
  try {
    requiredEnv();
    if (request.method === "OPTIONS") {
      return new Response("ok", { headers: corsHeaders });
    }
    const path = new URL(request.url).pathname;
    if (request.method === "POST" && path.endsWith("/kifaa-oauth-handoff")) {
      return await start(request);
    }
    if (request.method === "GET" && path.endsWith("/kifaa-oauth-handoff")) {
      return await callback(request);
    }
    return json({ error: "Method not allowed." }, 405);
  } catch (_error) {
    // Deliberately avoid returning or logging potentially sensitive provider errors.
    return json({ error: "OAuth handoff failed closed. Check server-side diagnostics." }, 500);
  }
});
