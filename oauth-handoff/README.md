# KIFAA OAuth Handoff (isolated component)

This directory is a separate implementation area. It does not modify the existing owner consent page at `/oauth/consent` or the live KIFAA gateway.

## Goal

Connect the manually registered Supabase OAuth client to Claude Managed Agents Vault as an `mcp_oauth` credential for the existing KIFAA MCP endpoint.

## Confirmed integration contract

- Supabase OAuth authorization-code flow uses PKCE.
- The Supabase OAuth authorization endpoint is:
  `https://irndyfldacwobzfkmxss.supabase.co/auth/v1/oauth/authorize`
- The Supabase token endpoint is:
  `https://irndyfldacwobzfkmxss.supabase.co/auth/v1/oauth/token`
- The Supabase OAuth consent/authorization path remains `/oauth/consent`.
- The Claude MCP server URL is:
  `https://irndyfldacwobzfkmxss.supabase.co/functions/v1/kifaa-mcp`
- Claude Vault accepts an `mcp_oauth` credential containing `access_token`, `mcp_server_url`, optional `expires_at`, and an optional refresh block.
- Claude Vault refresh configuration includes `token_endpoint`, `client_id`, `refresh_token`, `scope`, and `token_endpoint_auth`. For a public client, the auth type is `none`; confidential-client secret material must never be placed in browser code.
- Claude Vault provides an OAuth credential validation endpoint.

## Security architecture

1. Register a **manual public OAuth client** in Supabase, with an exact HTTPS callback URI and authorization-code grant. Keep dynamic registration disabled.
2. Use authorization code + PKCE (S256). Generate a cryptographically random state and PKCE verifier for each attempt.
3. Keep the state/verifier transaction server-side, short-lived, single-use, and bound to the authenticated KIFAA owner. Do not put tokens or verifiers in URLs, browser storage, logs, or Git.
4. The callback must validate state, transaction expiry, owner binding, and the exact redirect/callback context before exchanging the code.
5. Exchange the authorization code at the Supabase token endpoint using the registered public-client/PKCE flow.
6. Validate the returned token response and expiry. Do not assume refresh-token issuance or lifetime; confirm it in a controlled test.
7. Create the Claude Vault credential server-side only, using server-held Anthropic API key and vault ID. Never expose these values to the browser.
8. Configure Vault refresh using the exact Supabase token endpoint and the public-client `none` token-endpoint authentication mode only if the controlled refresh test confirms Supabase accepts it.
9. Run Claude's `mcp_oauth_validate` before attaching the credential to a production session.
10. Fail closed on any mismatch, missing refresh token, failed AAL2/consent, expired transaction, or validation error.

## Explicit non-goals

- No changes to `oauth/consent/index.html`.
- No changes to the live `kifaa-mcp`, `kifaa-gateway`, worker, or database schema in this phase.
- No static bearer fallback.
- No service-role token exposed to Claude or browser.
- No personal-data tools enabled until MCP requests are authenticated as the actual owner and existing consent checks are enforced.

## Blocking checks before implementation

- Confirm Supabase issues a refresh token for this OAuth client and the refresh grant works with `token_endpoint_auth.type = none`.
- Confirm the exact Supabase OAuth client settings and callback URI.
- Confirm the Claude Vault ID and that the server-side deployment can hold the Anthropic API key securely.
- Confirm Claude Vault validation succeeds against the KIFAA MCP endpoint.

## References

- Supabase OAuth server guide: https://supabase.com/docs/guides/auth/oauth-server/getting-started
- Supabase OAuth flows: https://supabase.com/docs/guides/auth/oauth-server/oauth-flows
- Claude Vault guide: https://platform.claude.com/docs/en/managed-agents/vaults
- Claude Vault credential create API: https://platform.claude.com/docs/en/api/http/beta/vaults/credentials/create
- Claude Vault credential validation API: https://platform.claude.com/docs/en/api/beta/vaults/credentials


## Current implementation status

The branch contains a non-deployed Supabase Edge Function scaffold at `edge-function/index.ts` and a review-only SQL template at `schema-template.sql`. Neither has been deployed or applied.

**Production blocker:** the existing `kifaa-mcp` Edge Function currently expects a shared bearer credential and does not validate Supabase OAuth JWTs. A Vault credential carrying a Supabase JWT would therefore not authenticate safely against the current MCP endpoint. The MCP server's authentication and owner-scoping must be implemented and tested as a separate controlled change before Vault credential creation/validation or attachment.

The scaffold assumes a manually registered Supabase public client (`token_endpoint_auth_method=none`) and the Vault refresh block shape documented by Anthropic. Supabase documentation confirms public clients send `client_id` without a secret for both authorization-code exchange and refresh. Confirm the deployed client configuration and actual refresh-token response before any live use.

- Supabase public-client exchange and refresh: https://supabase.com/docs/guides/auth/oauth-server/oauth-flows
- Claude Vault MCP OAuth and refresh: https://platform.claude.com/docs/en/managed-agents/vaults
- Claude credential creation schema: https://platform.claude.com/docs/en/api/http/beta/vaults/credentials/create
- Claude credential validation: https://platform.claude.com/docs/en/api/http/beta/vaults/credentials/mcp_oauth_validate


## Owner decision: interim OAuth access policy

The owner selected **Option B**: OAuth access is limited to non-sensitive KIFAA gateway functions. Sensitive and personal-data operations remain denied unless a separately verified owner MFA/AAL2 context is checked server-side for that operation. An OAuth access token's AAL claim must never be upgraded, inferred, or fabricated. If the OAuth token is AAL1, it cannot by itself authorize sensitive/personal-data access.


## Existing MCP tool review (read-only, Edge Function v12)

No current tool is approved for OAuth AAL1 exposure in its present implementation:

- `create_consent_request`: simulation-only but accepts arbitrary action parameters and writes owner-bound personal intent through a service-role RPC. Block pending verified caller identity, owner binding, strict input allowlisting, and consent checks.
- `get_consent_status`: returns target summaries that may disclose personal plans or intentions. Block pending JWT/owner validation and response minimization.
- `propose_memory`: writes personal memory candidates. Keep denied for OAuth AAL1; require the separate AAL2 and memory-consent controls.

The existing endpoint uses a shared bearer token and a service-role client with a configured owner UUID; it does not authenticate the OAuth caller. Consequently, **zero existing tools are safe to expose to OAuth AAL1 as-is**. This review did not change or deploy the Edge Function.


## Staging consent UI (branch-only)

A separate static page has been added at `/oauth/staging-consent/index.html`.

- It is hard-wired to the isolated Supabase staging project `obpvkqhlhtaahrvncmkw`; it does not point to the production Trust Gateway project.
- It requires an authenticated Supabase session and checks for AAL2 before displaying authorization details or submitting Approve/Deny.
- It displays the OAuth client name, redirect URI, and requested scopes returned by Supabase Auth.
- It does not store the publishable key in localStorage, and it contains no service-role key, client secret, bearer token, or refresh token.
- It does not deploy itself, enable OAuth Server, register a client, or alter any live configuration.

**Before use:** publish the branch page to an isolated staging URL (or deploy it through a separately approved hosting step), configure the staging Supabase Site URL and redirect allowlist to that exact URL, create the staging owner Auth account, and enroll/verify TOTP. The current GitHub Pages URL in the page is a proposed path, not confirmation that this branch has been published or that GitHub Pages serves feature branches.

The page is a static UI scaffold and still requires a browser test against a registered staging OAuth client. Do not register the client or change Supabase Auth settings until the hosting URL and OAuth callback contract have been confirmed.


## Staging TOTP enrollment UI (PR: staging-only)

The staging consent page now provides an owner-operated TOTP enrollment flow when the signed-in staging account has no verified TOTP factor.

- Calls the Supabase JS MFA enrollment API to create a TOTP factor.
- Displays the returned QR code in the browser only; the QR code is not written to storage, logs, or the repository.
- The owner scans it with their authenticator app and enters the six-digit code.
- Calls the Supabase challenge and verify APIs; successful verification upgrades the current session to AAL2.
- The existing AAL2 check remains in place before authorization details are loaded and before Approve/Deny.
- If a verified factor already exists, the page uses the existing challenge/verification path rather than enrolling another factor.
- This is project-level user enrollment, not organization-wide MFA enforcement. It requires no Supabase Pro upgrade.

This PR changes only the static staging consent page and this documentation. It does not change Supabase project settings, deploy an Edge Function, register an OAuth client, modify the live KIFAA gateway, or create a Vault credential.

Manual staging validation is still required: sign in to the staging account, enrol TOTP, verify the code, confirm the session reports AAL2, then test the consent flow with a registered staging OAuth client. Do not approve an unknown client.
