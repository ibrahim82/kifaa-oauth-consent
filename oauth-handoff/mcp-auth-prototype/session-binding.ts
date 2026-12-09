export const MCP_SESSION_MAX_AGE_SECONDS = 8 * 60 * 60;

export type SessionIdentity = {
  sub: string;
  client_id: string;
  auth_session_id: string;
  exp: number;
};

export type SessionBinding = {
  session_hash: string;
  owner_user_id: string;
  oauth_client_id: string;
  auth_session_id: string;
  resource_uri: string;
  expires_at: string;
};

export interface SessionBindingStore {
  /**
   * Must be implemented as one atomic database operation backed by a UNIQUE
   * constraint on session_hash. It may return true only for a new binding or
   * an existing, unexpired, non-revoked binding with identical identity.
   */
  bindIfAbsentOrSame(binding: SessionBinding): Promise<boolean>;
  getByHash(sessionHash: string): Promise<
    (SessionBinding & { revoked_at: string | null }) | null
  >;
}

function validOpaqueSessionId(value: string): boolean {
  return value.length >= 16 &&
    value.length <= 512 &&
    !/[\u0000-\u001f\u007f]/.test(value);
}

export async function hashMcpSessionId(sessionId: string): Promise<string> {
  if (!validOpaqueSessionId(sessionId)) {
    throw new Error("Invalid MCP session identifier.");
  }
  const bytes = new TextEncoder().encode(sessionId);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (byte) =>
    byte.toString(16).padStart(2, "0")
  ).join("");
}

function identityMatches(
  row: SessionBinding,
  identity: SessionIdentity,
  resourceUri: string,
): boolean {
  return row.owner_user_id === identity.sub &&
    row.oauth_client_id === identity.client_id &&
    row.auth_session_id === identity.auth_session_id &&
    row.resource_uri === resourceUri;
}

/**
 * Bind only after the MCP transport has issued its session ID in a successful
 * initialize response. The raw session ID is never stored in the database.
 */
export async function bindMcpSession(
  sessionId: string,
  identity: SessionIdentity,
  resourceUri: string,
  store: SessionBindingStore,
  nowSeconds: number,
): Promise<boolean> {
  if (!Number.isFinite(nowSeconds) || !Number.isFinite(identity.exp)) return false;
  if (identity.exp <= nowSeconds) return false;
  if (!identity.sub || !identity.client_id || !identity.auth_session_id) return false;

  let resource: URL;
  try {
    resource = new URL(resourceUri);
  } catch {
    return false;
  }
  if (resource.protocol !== "https:" || resource.username || resource.password || resource.hash) {
    return false;
  }

  let sessionHash: string;
  try {
    sessionHash = await hashMcpSessionId(sessionId);
  } catch {
    return false;
  }

  const expiresAtSeconds = Math.min(
    identity.exp,
    nowSeconds + MCP_SESSION_MAX_AGE_SECONDS,
  );
  if (expiresAtSeconds <= nowSeconds) return false;

  const binding: SessionBinding = {
    session_hash: sessionHash,
    owner_user_id: identity.sub,
    oauth_client_id: identity.client_id,
    auth_session_id: identity.auth_session_id,
    resource_uri: resource.toString(),
    expires_at: new Date(expiresAtSeconds * 1000).toISOString(),
  };

  try {
    return await store.bindIfAbsentOrSame(binding);
  } catch {
    return false;
  }
}

/** Every request in a stateful MCP session must present a valid bearer token
 * and the exact session ID originally bound to that same Auth identity.
 */
export async function verifyMcpSessionBinding(
  sessionId: string,
  identity: SessionIdentity,
  resourceUri: string,
  store: SessionBindingStore,
  nowSeconds: number,
): Promise<boolean> {
  if (!Number.isFinite(nowSeconds) || !Number.isFinite(identity.exp) || identity.exp <= nowSeconds) return false;

  let sessionHash: string;
  try {
    sessionHash = await hashMcpSessionId(sessionId);
  } catch {
    return false;
  }

  try {
    const row = await store.getByHash(sessionHash);
    if (!row || row.revoked_at !== null) return false;
    const expiresAt = Date.parse(row.expires_at);
    if (!Number.isFinite(expiresAt) || expiresAt <= nowSeconds * 1000) return false;
    return identityMatches(row, identity, resourceUri);
  } catch {
    return false;
  }
}
