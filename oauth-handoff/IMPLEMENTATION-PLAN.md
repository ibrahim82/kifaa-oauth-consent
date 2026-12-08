# KIFAA OAuth Handoff — staged implementation

## Stage H1 — Isolated branch and design
- [x] Create `feature/kifaa-oauth-handoff`.
- [x] Add security architecture and confirmed integration contract.
- [x] Preserve the existing consent page and live gateway.

## Stage H2 — Supabase public OAuth client
- [x] Add isolated PKCE start/callback scaffold and private transaction-table template.
- [ ] Confirm exact callback endpoint deployment URL.
- [ ] Register a manual public OAuth client with authorization-code + PKCE.
- [ ] Record the client ID only in server configuration; it is not a secret for a public client.
- [ ] Do not enable dynamic client registration.

## Stage H3 — Secure transaction and callback
- [x] Scaffold short-lived server-side state + PKCE verifier storage.
- [x] Scaffold callback state validation and single-use redemption.
- [x] Scaffold authorization-code exchange using public-client PKCE parameters.
- [ ] Review and test concurrency/atomic one-time redemption, expiry, wrong-state, wrong-owner, and wrong-redirect cases.
- [ ] Confirm actual token response includes a refresh token in a controlled test.
- [ ] Add deployment configuration and a browser start button only after the callback URL is confirmed.

## Stage H4 — Claude Vault registration
- [x] Document Claude Vault `mcp_oauth` credential and refresh configuration.
- [x] Scaffold server-side credential creation and validation calls.
- [ ] Confirm Vault ID and server-side Anthropic API key availability.
- [ ] Confirm credential creation and refresh configuration against the live Vault API.
- [ ] **BLOCKED:** the current `kifaa-mcp` function still uses shared-bearer authentication and does not validate Supabase OAuth access tokens. Do not create/attach/validate a production credential until the MCP endpoint is separately updated and reviewed to validate the JWT, enforce owner identity, and preserve consent/RLS controls.
- [ ] Run Claude Vault `mcp_oauth_validate` after the MCP JWT-auth work is complete.

## Stage H5 — Controlled cutover (separate authorization required)
- [ ] Confirm the validated Vault credential is attached to the intended Claude session.
- [ ] Keep live gateway and personal-data access blocked until owner JWT validation is implemented and verified.
- [ ] No production cutover or gateway changes are included in this branch without explicit approval.

## Deployment status
Nothing in this branch has been deployed. No Supabase OAuth client, database migration, Edge Function, Vault credential, or live gateway setting has been changed. The SQL file is a review template, not an applied migration.
