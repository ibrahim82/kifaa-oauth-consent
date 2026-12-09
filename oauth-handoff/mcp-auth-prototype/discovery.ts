export type ProtectedResourceMetadata = {
  resource: string;
  authorization_servers: string[];
  bearer_methods_supported: ["header"];
};

/**
 * Build the explicit metadata URL served beneath the Supabase Edge Function.
 * The URL is advertised in WWW-Authenticate, so MCP clients do not need to
 * guess a host-root route that Supabase Edge Functions cannot own.
 */
export function metadataUrlForResource(resource: string): string {
  const url = new URL(resource);
  if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash) {
    throw new Error("MCP resource must be a canonical HTTPS URL without credentials, query, or fragment.");
  }
  const basePath = url.pathname.replace(/\/$/, "");
  url.pathname = `${basePath}/.well-known/oauth-protected-resource`;
  return url.toString();
}

export function metadataPathMatches(requestUrl: string, resource: string): boolean {
  try {
    const request = new URL(requestUrl);
    const metadata = new URL(metadataUrlForResource(resource));
    return request.origin === metadata.origin &&
      request.pathname === metadata.pathname &&
      request.search === "" &&
      request.hash === "";
  } catch {
    return false;
  }
}

export function protectedResourceMetadata(
  resource: string,
  authorizationServer: string,
): ProtectedResourceMetadata {
  const issuer = new URL(authorizationServer);
  if (issuer.protocol !== "https:" || issuer.username || issuer.password || issuer.hash) {
    throw new Error("Authorization server issuer must be an HTTPS URL.");
  }
  return {
    resource,
    authorization_servers: [issuer.toString().replace(/\/$/, "")],
    bearer_methods_supported: ["header"],
  };
}

export function bearerChallenge(metadataUrl: string): string {
  const url = new URL(metadataUrl);
  if (url.protocol !== "https:" || url.username || url.password || url.hash) {
    throw new Error("Protected-resource metadata URL must be HTTPS.");
  }
  return `Bearer resource_metadata="${url.toString()}"`;
}
