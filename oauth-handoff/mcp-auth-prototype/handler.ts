import { createMcpHandler, McpServer } from "npm:@modelcontextprotocol/server@2.4.0";
import { z } from "npm:zod@4.3.6";
import type { OAuthExpected, VerifiedOAuthIdentity } from "./auth.ts";
import { extractBearerToken } from "./auth.ts";
import { verifyAccessTokenClaims, type SignatureVerifier } from "./verification.ts";
import {
  bearerChallenge,
  metadataPathMatches,
  metadataUrlForResource,
  protectedResourceMetadata,
} from "./discovery.ts";

export type KifaaMcpHandlerConfig = OAuthExpected & {
  authorizationServer: string;
};

export type TokenClaimsVerifier = (
  token: string,
) => Promise<Record<string, unknown> | null>;

/**
 * Creates the actual authenticated HTTP handler used by the Edge Function.
 * Each non-metadata HTTP request independently extracts and verifies its
 * bearer token before it is passed to the MCP SDK handler.
 */
export function createKifaaMcpHandler(
  config: KifaaMcpHandlerConfig,
  verifySignature: SignatureVerifier,
  now: () => number = () => Math.floor(Date.now() / 1000),
) {
  const metadataUrl = metadataUrlForResource(config.resourceAudience);
  const resourceMetadata = protectedResourceMetadata(
    config.resourceAudience,
    config.authorizationServer,
  );
  const sdkHandler = createMcpHandler(() => {
    const server = new McpServer({
      name: "kifaa-oauth-public-status",
      version: "0.1.0",
    });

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

  async function authenticate(request: Request): Promise<VerifiedOAuthIdentity | null> {
    const token = extractBearerToken(request.headers.get("authorization"));
    if (!token) return null;
    return await verifyAccessTokenClaims(
      token,
      verifySignature,
      config,
      now(),
    );
  }

  return {
    async fetch(request: Request): Promise<Response> {
      if (metadataPathMatches(request.url, config.resourceAudience)) {
        if (request.method !== "GET") {
          return new Response("Method Not Allowed", {
            status: 405,
            headers: { "Allow": "GET", "Cache-Control": "public, max-age=300" },
          });
        }
        return Response.json(resourceMetadata, {
          status: 200,
          headers: {
            "Cache-Control": "public, max-age=300",
            "X-Content-Type-Options": "nosniff",
          },
        });
      }

      const identity = await authenticate(request);
      if (!identity) {
        return Response.json(
          { error: "Unauthorized", message: "A valid KIFAA owner Supabase OAuth access token for this resource is required." },
          {
            status: 401,
            headers: {
              "WWW-Authenticate": bearerChallenge(metadataUrl),
              "Cache-Control": "no-store",
              "Vary": "Authorization",
            },
          },
        );
      }

      // Authentication is not an authorization grant for personal data.
      // Only the static non-sensitive status tool is registered above.
      return sdkHandler.fetch(request);
    },
    close: () => sdkHandler.close(),
  };
}
