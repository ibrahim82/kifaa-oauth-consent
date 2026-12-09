# KIFAA OAuth Handoff — staged implementation

## Stage H1 — Isolated branch and design
- [x] Create `feature/kifaa-oauth-handoff`.
- [x] Add security architecture and confirmed integration contract.
- [x] Preserve the existing consent page and live gateway.

## Stage H2 — Supabase public OAuth client
- [x] Add isolated PKCE start/callback scaffold and private transaction-table template.
- [ ] Confirm exact callback endpoint deployment URL.
- [ ] Register a manual public OAuth client with authorization-code + PKCE only after the AAL-claim blocker below is resolved.
- [ ] Record the client ID only in server configuration; it is not a secret for a public client.
- [ ] Do not enable dynamic client registration.

## Stage H3 — Secure transaction and callback
- [x] Scaffold short-lived server-side state + PKCE verifier storage.
- [x] Scaffold callback state validation and single-use redemption.
- [x] Scaffold authorization-code exchange using public-client PKCE parameters.
- [ ] Review and test concurrency/atomic one-time redemption, expiry, wrong-state, wrong-owner, and wrong-redirect cases.
- [x] Supabase documentation confirms authorization-code exchange returns access + refresh tokens; refresh grant is supported for public clients using `client_id` and no secret.\n- [ ] Confirm actual token response and refresh-token rotation in a controlled test.
- [ ] Add deployment configuration and a browser start button only after the callback URL is confirmed.

## Stage H4 — Claude Vault registration
- [x] Document Claude Vault `mcp_oauth` credential and refresh configuration.
- [x] Scaffold server-side credential creation and validation calls.
- [ ] Confirm Vault ID and server-side Anthropic API key availability.
- [ ] Confirm credential creation and refresh configuration against the live Vault API.
- [ ] **BLOCKED — MCP auth:** the current `kifaa-mcp` function still uses shared-bearer authentication and does not validate Supabase OAuth access tokens.\n- [x] **AAL interim policy selected: Option B.** OAuth access is restricted to non-sensitive gateway functions only. Sensitive/personal-data functions remain denied unless a separately verified owner MFA/AAL2 authorization context is present and checked server-side.\n- [ ] **BLOCKED — AAL verification:** Supabase's JWT documentation defines `aal1` as single-factor and `aal2` as MFA. Its OAuth flow example shows an OAuth-issued token with `aal: aal1`. Verify the actual OAuth token claim and implement an explicit server-side deny for sensitive operations when AAL2 is absent. Never fabricate or elevate the AAL claim.\n- [ ] Do not create/attach/validate a production credential until both blockers are resolved.
- [ ] Run Claude Vault `mcp_oauth_validate` after the MCP JWT-auth work is complete.

## Stage H5 — Controlled cutover (separate authorization required)
- [ ] Confirm the validated Vault credential is attached to the intended Claude session.
- [ ] Keep live gateway and personal-data access blocked until owner JWT validation is implemented and verified.
- [ ] No production cutover or gateway changes are included in this branch without explicit approval.

## Stage H2.1 — Documentation and read-only project inspection\n- [x] Supabase docs confirm public-client authorization-code + PKCE token exchange.\n- [x] Supabase docs confirm public-client refresh grant uses `grant_type=refresh_token` and `client_id` without a client secret; refresh tokens may rotate.\n- [x] Read-only query confirms there are currently no active OAuth client registrations.\n- [x] Identified possible AAL1 vs AAL2 incompatibility requiring controlled verification before registration.\n- [x] User selected Option B: permit OAuth access only to non-sensitive functions; deny sensitive/personal-data access without separately verified AAL2.\n\n## Deployment status
Nothing in this branch has been deployed. No Supabase OAuth client, database migration, Edge Function, Vault credential, or live gateway setting has been changed. The SQL file is a review template, not an applied migration.


## Stage H2.2 — Existing MCP tool exposure review (read-only)

Inspected deployed `kifaa-mcp` Edge Function version 12. The handler currently accepts one shared bearer token, constructs a service-role Supabase client, and binds operations to a configured owner UUID. It does not validate a caller's Supabase OAuth JWT or derive the caller identity from `auth.uid()`.

| Existing MCP tool | Current behavior | Option B assessment |
|---|---|---|
| `create_consent_request` | Creates simulation-only consent requests with caller-supplied action type, target summary, and arbitrary parameters; writes through a service-role RPC for the configured owner. | **Do not expose yet.** Simulation-only does not make arbitrary user-supplied action context non-sensitive. Needs caller JWT validation, owner binding, strict schema/field allowlisting, and consent controls. |
| `get_consent_status` | Reads owner-bound request status and returns action type, target summary, status, and timestamps. | **Do not expose yet.** Target summaries can reveal personal plans or intentions. Needs caller JWT validation, owner binding, and a minimized response that omits sensitive summaries. |
| `propose_memory` | Creates a personal memory candidate for the configured owner. | **Sensitive — deny for OAuth AAL1.** It writes personal context, even though candidates await review. Keep behind separate AAL2 and memory-consent checks. |

**Result: zero existing tools are approved for OAuth AAL1 exposure as currently implemented.** This is not a permanent ban on non-sensitive functionality. After the MCP server authenticates each caller's Supabase JWT and derives the owner from verified claims, a narrowly scoped, read-free, non-personal health/status tool may be considered. None exists in the current tool list.

No Edge Function was modified or deployed during this inspection.


## Stage H2.3 — Isolated MCP authentication prototype

- [x] Add `mcp-auth-prototype/index.ts` in the feature branch only.
- [x] Validate Supabase JWT signature using Supabase Auth `getClaims(token)`.
- [x] Enforce exact issuer, authenticated audience/role, configured owner subject, registered OAuth client ID, token expiry/issued-at bounds, and supported AAL claim.
- [x] Expose only a static non-personal status tool; no database client, service-role key, personal-data tool, memory RPC, or action execution.
- [x] Deny missing/invalid/mismatched tokens with HTTP 401.
- [ ] Review exact JWT claims from a real registered Supabase OAuth public client before enabling this prototype.
- [ ] Type-check and run adversarial tests (bad signature, wrong issuer/audience/subject/client, expired token, AAL1, AAL2, missing token, malformed token, replayed MCP session).
- [ ] Add OAuth protected-resource metadata and WWW-Authenticate discovery challenge only after validating the required MCP client discovery contract.
- [ ] Independent security review before deployment.

**Status:** code scaffold only. No deployment, no function changes, no OAuth client registration. This source is not yet type-checked or runtime-tested. It is not approved for production use.


## Stage H2.4 — Authentication security test suite and CI

- [x] Extract pure claim and bearer-header validation into `auth.ts`.
- [x] Add deterministic tests for accepted AAL1/AAL2 owner claims.
- [x] Add rejection tests for wrong issuer, audience, role, owner, OAuth client, expired token, future iat/nbf, unsupported/missing AAL, missing expiry, and non-numeric expiry.
- [x] Add bearer parsing tests for missing header, Basic auth, extra fields, and valid single token.
- [x] Add GitHub Actions workflow to run Deno tests and type-check the prototype.
- [x] GitHub Actions run #1 completed successfully (run ID 48146506634).
- [x] No compiler/test failures reported by CI; claim tests, prototype type-check, and test module type-check all passed.
- [ ] Add explicit invalid-signature/tampered-JWT tests and a controlled Supabase-issued token test after client registration; current CI tests validate claims after signature verification but do not independently exercise Supabase getClaims signature verification.
- [ ] Add MCP protocol integration tests for invalid-token 401, valid-token status tool, and session binding.
- [ ] Independent security review before deployment.

**Status:** tests and CI workflow committed, but not yet executed/verified. Do not call the prototype tested or deploy it yet.


## Stage H2.5 — Signature verification and adversarial JWT tests

- [x] Add a fail-closed wrapper that accepts claims only from a supplied cryptographic verifier.
- [x] Keep production-path verification delegated to Supabase Auth `getClaims(token)`; do not decode JWT payloads as proof of authenticity.
- [x] Add local RS256 test-key tests for valid signatures, tampered signatures, tampered payloads, verifier exceptions, and missing verified claims.
- [x] Update CI to execute all Deno tests and type-check prototype and test modules.
- [ ] Confirm GitHub Actions run succeeds for the H2.5 commit.
- [ ] Run controlled integration test with an actual Supabase-issued OAuth token after public client registration.
- [ ] Verify the real token's issuer, audience, subject, client_id, expiry, and AAL claims; do not assume local test fixtures prove provider behavior.
- [ ] Add MCP protocol integration tests for invalid-token 401, valid-token static status tool, and session binding.
- [ ] Independent security review before deployment.

**Security boundary:** the RS256 tests use a generated local test key and demonstrate signature tampering rejection in the isolated verifier wrapper. They do not prove Supabase's live JWKS, actual OAuth token claims, or the deployed MCP protocol. The Edge Function remains an undeployed prototype.

## Stage H2.6 — Harden JWT time-claim validation

- [x] Reject an invalid/non-finite clock input.
- [x] Require `exp` and `iat` to be finite numeric values; retain expiry and future-issued-at checks.
- [x] If `nbf` is present, require a finite numeric value and reject values beyond the configured 60-second clock-skew allowance.
- [x] Add adversarial tests for string and non-finite `exp`, `iat`, and `nbf` values, plus invalid clock input.
- [x] Confirm GitHub Actions run #9 (ID 48233402423) passed all authentication/signature tests and both type-check steps for the H2.6 code commit.
- [ ] Do not add an arbitrary maximum token age/lifetime without confirming the provider contract and an explicit policy.
- [ ] Continue to treat resource-specific audience binding, live Supabase token claims, and MCP session binding as separate unresolved security gates.

**Status:** implementation and tests committed and verified by GitHub Actions run #9. The preceding test commit's run #8 failed at the test step; after correcting the Bearer-regex escaping, run #9 passed all steps. A later documentation-only commit did not trigger CI because the workflow path filter excludes documentation files. No deployment, Supabase change, Vault change, OAuth client registration, or consent-page change. No deployment, Supabase change, Vault change, OAuth client registration, or consent-page change.


## Stage H2.7 — Resource-specific audience binding

- [x] Confirm MCP authorization requirements: access tokens must be intended for the MCP resource; generic authenticated-user tokens are insufficient.
- [x] Confirm Supabase Custom Access Token Hooks run for OAuth token issuance and can customize `aud` based on the OAuth `client_id`.
- [x] Add an explicit `resourceAudience` requirement to the isolated claim validator.
- [x] Reject the generic `authenticated` audience, a different resource URI, and multi-audience values; require one exact resource audience.
- [x] Configure the prototype to require `KIFAA_MCP_RESOURCE_URI` at runtime rather than silently hard-coding or inferring an audience.
- [x] Add adversarial tests for generic, wrong, and multi-audience claims.
- [ ] Confirm the canonical resource URI and exact audience claim using a real token issued by the registered KIFAA OAuth client.
- [ ] Configure and test a Supabase Custom Access Token Hook for that client only; preserve default claims for all other clients and authentication methods.
- [ ] Verify authorization-code and refresh-token issuance both preserve the exact KIFAA audience.
- [ ] Confirm MCP client sends the resource indicator and validate the protected-resource discovery contract.
- [ ] Add MCP protocol tests and session-to-identity binding.
- [ ] Independent security review before deployment.

**Implementation boundary:** the prototype expects the canonical MCP URL currently documented for KIFAA (`https://irndyfldacwobzfkmxss.supabase.co/functions/v1/kifaa-mcp`) to be supplied as `KIFAA_MCP_RESOURCE_URI`. This is a configuration expectation, not evidence that Supabase has issued such a token. Supabase's documented Custom Access Token Hook provides a potential way to set the audience for a specific OAuth client. No hook, database function, OAuth client, Edge Function, Vault credential, or production setting has been changed. A live token must prove the claim before this gate can be marked complete.


## Stage H2.8 — Controlled handoff hardening (branch-only)

- [x] Send the canonical MCP resource URI as the RFC 8707 `resource` parameter in both the authorization request and authorization-code token exchange.
- [x] Verify the returned access token cryptographically through Supabase Auth `getClaims` before any downstream credential operation.
- [x] Require exact issuer, resource audience, owner subject, OAuth client ID, authenticated role, valid expiry, valid issued-at/not-before bounds, and an explicitly supported AAL value.
- [x] Preserve Option B: accept only the provider-issued AAL value; never elevate AAL1 or grant sensitive/personal-data access.
- [x] Disable Vault credential creation in this scaffold until MCP protected-resource discovery and session binding are independently complete. Remove Anthropic Vault secrets from the handoff function's required environment.
- [x] Add `Referrer-Policy: no-referrer` to callback HTML responses; retain `Cache-Control: no-store`.
- [x] Extend CI path filters and type-checking to include the OAuth handoff Edge Function.
- [x] Confirm GitHub Actions run #16 (ID 48240413309) passed: authentication/signature tests, MCP prototype type-check, OAuth handoff Edge Function type-check, and test-module type-check.
- [ ] Add/verify MCP Protected Resource Metadata and the `WWW-Authenticate` discovery challenge using a deployment-compatible well-known URL route. The current Supabase Edge Function route does not, by itself, establish that host-root well-known path.
- [ ] Add MCP HTTP protocol and session-to-identity binding tests.
- [ ] Register no OAuth client and apply no hook/migration until branch review and a separately approved live test.

**Boundary:** all changes in this stage are source-only on `feature/kifaa-oauth-handoff`. The live Supabase project, deployed functions, existing consent page, OAuth client registrations, Custom Access Token Hook, and Anthropic Vault remain unchanged. The handoff callback now validates the token and stops; it intentionally does not create a Vault credential.


## Stage H2.9 — Protected Resource Metadata discovery (branch-only)

- [x] Add a function-scoped Protected Resource Metadata endpoint at `<MCP resource URL>/.well-known/oauth-protected-resource`.
- [x] Return the exact MCP resource identifier, the Supabase Auth issuer, and Bearer-header support.
- [x] Advertise the metadata endpoint through `WWW-Authenticate: Bearer resource_metadata="..."` on 401 responses.
- [x] Serve metadata without requiring an access token; reject non-GET methods on the metadata route.
- [x] Add unit tests for metadata URL construction, exact route matching, metadata contents, challenge formatting, and HTTPS-only validation.
- [x] Extend CI to type-check the discovery test module.
- [ ] Verify the Supabase Edge Function gateway preserves and routes the nested metadata path in a deployed test. This remains unverified because no deployment is authorized.
- [ ] Implement durable MCP session-to-identity binding. Do not use an in-memory map: Edge Function instances can be replaced or requests can reach different instances. The next design must specify a private, service-only persistence mechanism, atomic first-bind semantics, expiry/cleanup, and behavior for missing or changed session IDs.
- [ ] Add protocol-level tests for metadata discovery, invalid-token 401 challenge, successful static tool call, and session binding.
- [x] Confirm GitHub Actions run #21 (ID 48243160545) passed: authentication/signature tests, MCP prototype type-check, handoff Edge Function type-check, and all test-module type-checks.
- [ ] Independent security review before deployment.

**Boundary:** source-only changes on `feature/kifaa-oauth-handoff`. No Supabase database table, function, secret, OAuth client, deployed Edge Function, Vault credential, or live setting was changed. CI validates source and unit tests only; it does not verify deployed nested-path routing or durable session binding. The endpoint is not production-ready until those gates are completed.


## Stage H2.10 — Durable MCP identity binding design (branch-only)

- [x] Require a UUID-shaped Supabase `session_id` claim after cryptographic JWT verification; expose it in the verified identity together with token expiry.
- [x] Add pure TypeScript helpers to hash opaque MCP session IDs and bind/verify owner, OAuth client, Supabase Auth session, and exact resource identity.
- [x] Add fake-store tests for exact binding, idempotent same-identity bind, owner/client/Auth-session/resource mismatch, revocation, expiry, and malformed inputs.
- [x] Add a SQL template for a service-role-only session binding table with RLS enabled/forced, unique hashed session IDs, atomic first-bind/upsert, bounded eight-hour lifetime, and delayed cleanup.
- [x] Restrict table and RPC privileges to `service_role`; use SECURITY INVOKER and an empty search path for database functions.
- [x] Extend CI to run and type-check session-binding tests and trigger on the SQL template.
- [x] Confirm GitHub Actions run #32 (ID 48244050012) passed: all Deno tests, MCP prototype type-check, OAuth handoff Edge Function type-check, all test-module type-checks, and the standalone session-binding helper type-check.
- [ ] Test SQL behavior, privileges, RLS, and concurrent atomic binds in an isolated Supabase branch/local database. The SQL template has not been applied.
- [ ] Select and verify the MCP transport runtime before wiring the adapter. A durable identity table does not restore the SDK's in-memory stateful transport across Edge Function isolates.
- [ ] Prefer stateless MCP on Supabase Edge Functions for the current status-only prototype if the exact SDK version supports it; otherwise move stateful transport to a runtime with supported transport-state continuity.
- [ ] Add protocol-level integration tests on the selected runtime.
- [x] Confirm GitHub Actions run #30 (ID 48243920782) passed all Deno tests and type-check steps, including the new Supabase Auth session claim and session-binding test modules.
- [ ] Independent security review before deployment.

**Boundary:** source-only changes on `feature/kifaa-oauth-handoff`. No live Supabase schema, RPC, secret, OAuth client, deployed Edge Function, Vault credential, or project setting was changed. The binding helper is not wired into the request handler; no production session binding is claimed. SQL semantics, grants, RLS, and concurrency are not verified by this CI run.


## Stage H2.11 — Stateless MCP transport (branch-only)

- [x] Verify the MCP TypeScript SDK v2 `createMcpHandler` contract: fresh per-request server instances and stateless Streamable HTTP compatibility for 2025-era clients.
- [x] Pin the prototype's MCP server SDK import to exact version `2.4.0`; no floating `^2.0.0` resolution for this handler.
- [x] Set `legacy: "stateless"` explicitly rather than relying on the SDK default.
- [x] Add protocol tests that initialize without receiving `MCP-Session-Id`, then call a tool without sending any session header.
- [x] Confirm GitHub Actions run #47 (ID 48245209241) passed all 47 tests and all type-check steps, including the stateless Streamable HTTP protocol test.
- [x] Add an authenticated end-to-end request test proving that every MCP HTTP request independently revalidates the Supabase JWT and that missing/invalid tokens receive the protected-resource 401 challenge.
- [ ] Verify the pinned SDK and Edge Function runtime compatibility in an isolated deployment before any live cutover.
- [ ] Independent security review before deployment.

**Boundary:** branch-only. The session-binding TypeScript helper and SQL template remain dormant and are not imported, applied, or required for stateless transport. The protocol test verifies the 2025-era initialize, initialized notification, and tool call with no MCP session ID; it does not prove live Supabase OAuth issuance or deployed Edge Function routing. No live Supabase database, Edge Function, OAuth client, Vault credential, or gateway setting has been changed. Stateless transport tests do not prove real Supabase OAuth token claims, deployed Edge Function routing, or production readiness.


## Stage H2.12 — Authenticated end-to-end MCP HTTP requests (branch-only)

- [x] Extract the actual MCP HTTP wrapper into `mcp-auth-prototype/handler.ts`; production Edge Function and tests use the same handler factory.
- [x] Keep Supabase Auth `getClaims(token)` as the production cryptographic verification source; inject only the signature-verification function for deterministic tests.
- [x] Add signed-JWT end-to-end tests through the actual HTTP wrapper for initialize, initialized notification, and the static status tool.
- [x] Verify every MCP HTTP request independently revalidates its bearer token, including requests after initialization; no `MCP-Session-Id` is issued.
- [x] Verify missing bearer, invalid signature, wrong issuer/audience/owner/client/role, expiry, future iat/nbf, malformed Auth session ID, and unsupported AAL fail closed with HTTP 401.
- [x] Verify the 401 response carries the exact `WWW-Authenticate` protected-resource metadata challenge and `Cache-Control: no-store`.
- [x] Verify AAL1 remains limited to the static non-sensitive status tool; no personal-data or action tools are registered.
- [x] Confirm GitHub Actions run #57 (ID 48247006004) passed all 62 tests and all type-check steps, including the authenticated HTTP handler, OAuth handoff Edge Function, and dormant session-binding helper.
- [ ] Verify actual Supabase OAuth-issued JWT claims and deployed Edge Function nested-path routing in an isolated deployment before any live cutover.
- [ ] Independent security review before deployment.

**Boundary:** branch-only. The production entrypoint now delegates to the shared handler, but nothing has been deployed. JWT end-to-end tests use a locally generated RS256 key and Supabase-shaped claims; they prove wrapper integration and fail-closed behavior, not Supabase's live OAuth issuance, its deployed Edge Function routing, or production readiness. No Supabase migration, OAuth client registration, hook activation, Vault credential, live gateway change, or deployment was performed. The session-binding helper and SQL template remain dormant.


**H2.12 verification note (2026-12-09):** The first CI attempt, run #51 (ID 48246680109), stopped during test-module type-checking because the new JWT fixture accessed optional claims without a declared JWT payload type. The fixture and SSE parsing were corrected. GitHub Actions run #57 (ID 48247006004), on source commit `5adf95339f2ef7db1056cb6fd403619f74e1dbff`, then passed: **62 tests passed, 0 failed**, and all five workflow steps succeeded, including test execution and all type-check steps. This verifies the branch implementation and deterministic local-RS256 test fixture only; it does not prove actual Supabase-issued OAuth claims, deployed Edge Function routing, SQL binding behavior, or production readiness.
