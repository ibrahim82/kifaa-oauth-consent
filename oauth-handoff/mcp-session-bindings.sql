-- KIFAA durable MCP session-to-identity binding (TEMPLATE ONLY).
-- Not applied to Supabase. Requires a stateful MCP runtime that can restore
-- or route transport state; this table alone does NOT make Edge Function
-- transports portable between isolates.
--
-- Security model:
-- * Raw MCP session IDs are never stored; only SHA-256 hex hashes are stored.
-- * Every request must independently pass JWT signature/claim validation.
-- * The binding is exact across owner, OAuth client, Supabase Auth session_id,
--   and resource URI.
-- * Unique session_hash plus one atomic upsert prevents session-ID takeover.
-- * service_role only; no anon/authenticated client access.
-- * Fixed maximum session lifetime: 8 hours from first bind. Refreshes may
--   extend expiry only up to that original maximum; revoked/expired rows cannot
--   be revived by reusing a session ID.

create table if not exists public.kifaa_mcp_session_bindings (
  session_hash text primary key,
  owner_user_id uuid not null,
  oauth_client_id text not null,
  auth_session_id uuid not null,
  resource_uri text not null,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  revoked_at timestamptz,
  constraint kifaa_mcp_session_hash_format
    check (session_hash ~ '^[0-9a-f]{64}$'),
  constraint kifaa_mcp_session_client_nonempty
    check (length(oauth_client_id) between 1 and 256),
  constraint kifaa_mcp_session_resource_https
    check (resource_uri like 'https://%'),
  constraint kifaa_mcp_session_expiry
    check (expires_at > created_at),
  constraint kifaa_mcp_session_revocation
    check (revoked_at is null or revoked_at >= created_at)
);

alter table public.kifaa_mcp_session_bindings enable row level security;
alter table public.kifaa_mcp_session_bindings force row level security;

revoke all on table public.kifaa_mcp_session_bindings
  from public, anon, authenticated;
grant select, insert, update, delete
  on table public.kifaa_mcp_session_bindings to service_role;

create index if not exists kifaa_mcp_session_expiry_idx
  on public.kifaa_mcp_session_bindings (expires_at)
  where revoked_at is null;

-- Atomic bind operation. Returns true only for a new binding or a still-live,
-- non-revoked binding with the exact same identity tuple. A conflicting or
-- expired session hash returns false; it is never reassigned to another user.
create or replace function public.kifaa_bind_mcp_session(
  p_session_hash text,
  p_owner_user_id uuid,
  p_oauth_client_id text,
  p_auth_session_id uuid,
  p_resource_uri text,
  p_expires_at timestamptz
)
returns boolean
language plpgsql
security invoker
set search_path = ''
as $$
declare
  did_bind boolean := false;
begin
  if p_session_hash is null or p_session_hash !~ '^[0-9a-f]{64}$'
     or p_owner_user_id is null
     or p_auth_session_id is null
     or p_oauth_client_id is null
     or length(p_oauth_client_id) not between 1 and 256
     or p_resource_uri is null
     or p_resource_uri not like 'https://%'
     or p_expires_at is null
     or p_expires_at <= now()
     or p_expires_at > now() + interval '8 hours' then
    return false;
  end if;

  insert into public.kifaa_mcp_session_bindings (
    session_hash,
    owner_user_id,
    oauth_client_id,
    auth_session_id,
    resource_uri,
    expires_at
  )
  values (
    p_session_hash,
    p_owner_user_id,
    p_oauth_client_id,
    p_auth_session_id,
    p_resource_uri,
    least(p_expires_at, now() + interval '8 hours')
  )
  on conflict (session_hash) do update
    set expires_at = least(
      public.kifaa_mcp_session_bindings.created_at + interval '8 hours',
      greatest(
        public.kifaa_mcp_session_bindings.expires_at,
        excluded.expires_at
      )
    )
    where public.kifaa_mcp_session_bindings.owner_user_id = excluded.owner_user_id
      and public.kifaa_mcp_session_bindings.oauth_client_id = excluded.oauth_client_id
      and public.kifaa_mcp_session_bindings.auth_session_id = excluded.auth_session_id
      and public.kifaa_mcp_session_bindings.resource_uri = excluded.resource_uri
      and public.kifaa_mcp_session_bindings.revoked_at is null
      and public.kifaa_mcp_session_bindings.expires_at > now()
  returning true into did_bind;

  return coalesce(did_bind, false);
end;
$$;

revoke execute on function public.kifaa_bind_mcp_session(
  text, uuid, text, uuid, text, timestamptz
) from public, anon, authenticated;
grant execute on function public.kifaa_bind_mcp_session(
  text, uuid, text, uuid, text, timestamptz
) to service_role;

comment on table public.kifaa_mcp_session_bindings is
  'Server-only mapping from hashed MCP session IDs to exact verified Supabase Auth identities. Template only; not applied.';


-- Cleanup helper. Run from a controlled server-side maintenance job.
-- Keep expired/revoked records for 24 hours for investigation and replay
-- resistance; this function never touches active, unexpired bindings.
create or replace function public.kifaa_cleanup_mcp_session_bindings()
returns integer
language plpgsql
security invoker
set search_path = ''
as $$
declare
  deleted_count integer := 0;
begin
  delete from public.kifaa_mcp_session_bindings
  where (expires_at < now() - interval '24 hours')
     or (revoked_at is not null and revoked_at < now() - interval '24 hours');

  get diagnostics deleted_count = row_count;
  return deleted_count;
end;
$$;

revoke execute on function public.kifaa_cleanup_mcp_session_bindings()
  from public, anon, authenticated;
grant execute on function public.kifaa_cleanup_mcp_session_bindings()
  to service_role;
