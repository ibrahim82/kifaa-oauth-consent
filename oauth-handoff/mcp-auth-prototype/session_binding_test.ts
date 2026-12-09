import { assertEquals } from "jsr:@std/assert@1";
import {
  bindMcpSession,
  hashMcpSessionId,
  verifyMcpSessionBinding,
  type SessionBinding,
  type SessionBindingStore,
  type SessionIdentity,
} from "./session-binding.ts";

const now = 1_800_000_000;
const resource = "https://irndyfldacwobzfkmxss.supabase.co/functions/v1/kifaa-mcp";
const identity: SessionIdentity = {
  sub: "f54b7902-ed45-4d94-bf3b-edf99cb7ea3e",
  client_id: "kifaa-public-client",
  auth_session_id: "9bdb7e1b-2d85-4f89-a3b5-4cbb37a21c44",
  exp: now + 600,
};

class MemoryStore implements SessionBindingStore {
  rows = new Map<string, SessionBinding & { revoked_at: string | null }>();

  async bindIfAbsentOrSame(binding: SessionBinding): Promise<boolean> {
    const existing = this.rows.get(binding.session_hash);
    if (!existing) {
      this.rows.set(binding.session_hash, { ...binding, revoked_at: null });
      return true;
    }
    const same = existing.owner_user_id === binding.owner_user_id &&
      existing.oauth_client_id === binding.oauth_client_id &&
      existing.auth_session_id === binding.auth_session_id &&
      existing.resource_uri === binding.resource_uri &&
      existing.revoked_at === null &&
      Date.parse(existing.expires_at) > now * 1000;
    if (!same) return false;
    existing.expires_at = new Date(Math.max(
      Date.parse(existing.expires_at),
      Date.parse(binding.expires_at),
    )).toISOString();
    return true;
  }

  async getByHash(hash: string) {
    return this.rows.get(hash) ?? null;
  }
}

Deno.test("hashes MCP session IDs without storing their raw value", async () => {
  const hash = await hashMcpSessionId("session-id-that-is-long-enough");
  assertEquals(hash.length, 64);
  assertEquals(hash.includes("session-id"), false);
});

Deno.test("binds a new session to owner, OAuth client, Auth session, and resource", async () => {
  const store = new MemoryStore();
  assertEquals(
    await bindMcpSession("mcp-session-id-0001", identity, resource, store, now),
    true,
  );
  assertEquals(
    await verifyMcpSessionBinding("mcp-session-id-0001", identity, resource, store, now),
    true,
  );
});

Deno.test("allows idempotent rebind only for the exact same identity", async () => {
  const store = new MemoryStore();
  await bindMcpSession("mcp-session-id-0002", identity, resource, store, now);
  assertEquals(
    await bindMcpSession("mcp-session-id-0002", identity, resource, store, now),
    true,
  );
});

Deno.test("rejects session ID reuse by a different owner", async () => {
  const store = new MemoryStore();
  await bindMcpSession("mcp-session-id-0003", identity, resource, store, now);
  assertEquals(
    await bindMcpSession(
      "mcp-session-id-0003",
      { ...identity, sub: "00000000-0000-0000-0000-000000000000" },
      resource,
      store,
      now,
    ),
    false,
  );
});

Deno.test("rejects changed OAuth client, Auth session, or resource", async () => {
  const store = new MemoryStore();
  await bindMcpSession("mcp-session-id-0004", identity, resource, store, now);
  assertEquals(
    await verifyMcpSessionBinding("mcp-session-id-0004", { ...identity, client_id: "other" }, resource, store, now),
    false,
  );
  assertEquals(
    await verifyMcpSessionBinding("mcp-session-id-0004", { ...identity, auth_session_id: "11111111-1111-4111-8111-111111111111" }, resource, store, now),
    false,
  );
  assertEquals(
    await verifyMcpSessionBinding("mcp-session-id-0004", identity, "https://other.example/mcp", store, now),
    false,
  );
});

Deno.test("rejects expired, revoked, and missing sessions", async () => {
  const store = new MemoryStore();
  await bindMcpSession("mcp-session-id-0005", identity, resource, store, now);
  const hash = await hashMcpSessionId("mcp-session-id-0005");
  const row = store.rows.get(hash)!;
  row.revoked_at = new Date((now + 1) * 1000).toISOString();
  assertEquals(
    await verifyMcpSessionBinding("mcp-session-id-0005", identity, resource, store, now),
    false,
  );
  assertEquals(
    await verifyMcpSessionBinding("mcp-session-id-missing", identity, resource, store, now),
    false,
  );
  assertEquals(
    await bindMcpSession("mcp-session-expired", { ...identity, exp: now }, resource, store, now),
    false,
  );
});

Deno.test("rejects a stored binding after its database expiry", async () => {
  const store = new MemoryStore();
  await bindMcpSession("mcp-session-id-expired-row", identity, resource, store, now);
  const hash = await hashMcpSessionId("mcp-session-id-expired-row");
  store.rows.get(hash)!.expires_at = new Date((now - 1) * 1000).toISOString();
  assertEquals(
    await verifyMcpSessionBinding("mcp-session-id-expired-row", identity, resource, store, now),
    false,
  );
});

Deno.test("rejects malformed session IDs and non-HTTPS resource URIs", async () => {
  const store = new MemoryStore();
  assertEquals(await bindMcpSession("short", identity, resource, store, now), false);
  assertEquals(await bindMcpSession("mcp-session-id-0006", identity, "http://example.com/mcp", store, now), false);
});
