-- KIFAA OAuth handoff transaction storage.
-- Review and apply only after creating a Supabase CLI migration from this template.
-- This table is not an application data store. Only the service_role backend may access it.

create table if not exists public.kifaa_oauth_handoff_transactions (
  id uuid primary key default gen_random_uuid(),
  state_hash text not null unique,
  code_verifier text not null,
  owner_user_id uuid not null,
  redirect_uri text not null,
  scope text not null default '',
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  consumed_at timestamptz,
  constraint kifaa_oauth_handoff_state_hash_length
    check (length(state_hash) = 64),
  constraint kifaa_oauth_handoff_expiry
    check (expires_at > created_at)
);

alter table public.kifaa_oauth_handoff_transactions enable row level security;
alter table public.kifaa_oauth_handoff_transactions force row level security;

revoke all on table public.kifaa_oauth_handoff_transactions from public, anon, authenticated;
grant all on table public.kifaa_oauth_handoff_transactions to service_role;

create index if not exists kifaa_oauth_handoff_expiry_idx
  on public.kifaa_oauth_handoff_transactions (expires_at);

comment on table public.kifaa_oauth_handoff_transactions is
  'Short-lived PKCE transactions for KIFAA OAuth handoff. Service-role backend only; no client access.';
