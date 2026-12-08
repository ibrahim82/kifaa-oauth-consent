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
