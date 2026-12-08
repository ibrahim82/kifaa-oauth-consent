# KIFAA OAuth Handoff — staged implementation

## Stage H1 — Isolated branch and design
- [x] Create `feature/kifaa-oauth-handoff`.
- [x] Add security architecture and confirmed integration contract.
- [x] Preserve the existing consent page and live gateway.

## Stage H2 — Supabase public OAuth client
- [ ] Confirm exact callback endpoint deployment URL.
- [ ] Register a manual public OAuth client with authorization-code + PKCE.
- [ ] Record the client ID only in server configuration; it is not a secret for a public client.
- [ ] Do not enable dynamic client registration.

## Stage H3 — Secure transaction and callback
- [ ] Implement short-lived server-side state + PKCE verifier storage.
- [ ] Implement callback state validation and single-use redemption.
- [ ] Exchange authorization code server-side.
- [ ] Verify access-token expiry and refresh-token issuance.
- [ ] Add replay, expiry, wrong-state, wrong-owner, and wrong-redirect tests.

## Stage H4 — Claude Vault registration
- [ ] Store Anthropic API key and Vault ID only as server-side secrets.
- [ ] Create `mcp_oauth` credential for the exact KIFAA MCP URL.
- [ ] Supply refresh configuration only after the Supabase refresh grant passes a controlled test.
- [ ] Call Claude Vault `mcp_oauth_validate`.
- [ ] Confirm credential refresh and MCP authentication.

## Stage H5 — Controlled cutover (separate authorization required)
- [ ] Confirm the validated Vault credential is attached to the intended Claude session.
- [ ] Keep live gateway and personal-data access blocked until owner JWT validation is implemented and verified.
- [ ] No production cutover or gateway changes are included in this branch without explicit approval.
