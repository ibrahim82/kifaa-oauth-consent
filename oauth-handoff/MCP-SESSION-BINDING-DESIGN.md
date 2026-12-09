# KIFAA MCP session-to-identity binding design

Status: branch-only design and test scaffolding. Nothing in this document is deployed or applied to Supabase.

## 1. Identity tuple

A stateful MCP session is bound to the complete tuple:

- Supabase JWT `sub` (the configured KIFAA owner)
- OAuth `client_id` (the registered KIFAA public client)
- Supabase JWT `session_id` (the Auth session; distinct from the MCP session ID)
- Exact MCP resource URI / audience

Every HTTP request must independently pass signature verification and claim validation before this tuple is compared with the stored binding. A stored binding is not a substitute for a valid current bearer token.

The MCP session ID is opaque and treated as untrusted input. Store only its SHA-256 hash; never log or persist the raw value.

## 2. Bind and verify protocol

1. An unauthenticated request receives the existing 401 protected-resource challenge.
2. A new `initialize` request has no `MCP-Session-Id` request header.
3. Verify the bearer token cryptographically and validate issuer, exact audience, owner, OAuth client, role, exp/iat/nbf, AAL, and UUID-shaped Supabase `session_id`.
4. Let the MCP transport create its session ID and return it in the successful initialize response.
5. Before forwarding that response to the client, hash the issued MCP session ID and call the atomic database bind operation.
6. If binding fails, do not return the session ID to the client; fail closed.
7. For every subsequent POST, GET, or DELETE request, require a valid bearer token and `MCP-Session-Id`; hash it and compare the stored owner, client, Auth session, and resource exactly. Reject missing, unknown, expired, revoked, or mismatched bindings.
8. A refreshed access token may continue the same binding only if its verified Supabase `session_id` remains the same. A different Auth session must initialize a new MCP session.
9. Revocation marks the binding revoked. Expired/revoked records are retained for 24 hours, then removed by the server-only cleanup function.

## 3. Database controls in `mcp-session-bindings.sql`

- Table is in `public` for the server-side Supabase Data API client only; explicit grants revoke all access from `PUBLIC`, `anon`, and `authenticated`, and grant the minimum required operations to `service_role`.
- RLS is enabled and forced. There are no client policies; the server uses the service role from trusted server-side code only.
- A unique primary key on the 64-character SHA-256 hash prevents concurrent first-bind races.
- `kifaa_bind_mcp_session` is `SECURITY INVOKER`, uses an empty search path and fully qualified object names, and is executable only by `service_role`.
- The atomic upsert returns true for a new binding or the exact same live identity tuple; it returns false for conflicting, revoked, or expired records. It never reassigns a hash to a different identity.
- Maximum lifetime is eight hours from first bind. Refreshes can extend only up to that original cap.
- `kifaa_cleanup_mcp_session_bindings` is service-role-only and removes only expired/revoked records older than 24 hours.
- No bearer tokens, refresh tokens, PKCE verifiers, or raw MCP session IDs are stored.

## 4. Critical transport limitation — no production wiring yet

A persistent identity row does not restore the MCP SDK's stateful Streamable HTTP transport. The SDK's session/transport object retains protocol state in the process. A different Edge Function isolate cannot safely resume that transport merely by loading the identity row. A process-local map is not durable and is not an acceptable workaround.

Therefore choose one of these runtime models before wiring the database adapter:

### Preferred for the current KIFAA status-only prototype: stateless MCP

- Use an SDK-supported stateless Streamable HTTP mode, if confirmed for the exact pinned SDK version.
- Do not issue an MCP session ID; each request is independently authenticated and authorized.
- Supabase Edge Functions can then handle each request without requiring transport affinity.
- In this mode, there is no stateful MCP session to bind; the verified JWT identity tuple is checked per request. Keep the session-binding SQL dormant.

### If KIFAA later needs stateful MCP sessions

- Move the stateful MCP transport to a runtime designed to retain/restore transport state, or use an SDK-supported external transport/session store.
- A durable identity table is necessary but not sufficient. The runtime must also prove transport continuity across requests, concurrent requests, process restarts, and instance changes.
- Do not mutate private SDK fields or pretend an in-memory transport map is durable.
- Only then wire `session-binding.ts` to the atomic SQL operation and add real protocol integration tests.

## 5. Required verification before deployment

- Apply the SQL only in an isolated Supabase branch/local test database after review; never directly to production as a first test.
- Test two concurrent first-bind attempts with the same hash and same identity (one insert, one idempotent same-binding success).
- Test same hash with a different owner, OAuth client, Auth session, or resource (must fail).
- Test revoked/expired bindings cannot be revived.
- Test table and RPC access as `anon`, `authenticated`, and `service_role`.
- Test cleanup retention and maximum eight-hour expiry.
- Test actual Supabase-issued OAuth JWTs and session refresh/revocation behavior.
- Test MCP initialize, follow-up requests, GET, DELETE, 401/404 behavior, and transport continuity on the chosen runtime.
- Independent security review before any live rollout.

## 6. Current implementation status

- The pure TypeScript binding helper and fake-store unit tests exercise hash-only storage, exact identity matching, idempotent binding, conflict rejection, revocation, expiry, and malformed input.
- The SQL is a template only. Fake-store tests do not prove Postgres atomicity, grants, RLS, or SQL function behavior.
- The helper is not wired into `index.ts`; no production runtime/session architecture has been selected.
- No Supabase schema, function, secret, OAuth client, deployed Edge Function, Vault credential, or live setting has been changed.
