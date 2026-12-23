-- ScopeGate initial schema for AWS Amplify Gen 3 (managed PostgreSQL 17 + Better Auth + PostgREST)
-- Follows Amplify Gen 3 rules:
--   - All Data API tables in `public`; security-definer helpers isolated in `private` (not served on /rest/rpc)
--   - Owner/user IDs are `text` matching auth."user"(id); no triggers on auth."user"
--   - Explicit GRANTs, ENABLE ROW LEVEL SECURITY, per-operation policies with (select auth.uid())
--   - UPDATE policies include both USING and WITH CHECK; views use security_invoker = true

create schema private;

-- 1. User profiles (upserted by the client once at first sign-in)
create table public.profiles (
  id           text primary key default auth.uid() references auth."user"(id) on delete cascade,
  display_name text not null check (char_length(display_name) between 1 and 120),
  created_at   timestamptz not null default now(),
  updated_at   timestamptz not null default now()
);

alter table public.profiles enable row level security;

create policy "profiles_select_own" on public.profiles for select
  to authenticated using ((select auth.uid()) = id);
create policy "profiles_insert_own" on public.profiles for insert
  to authenticated with check ((select auth.uid()) = id);
create policy "profiles_update_own" on public.profiles for update
  to authenticated using ((select auth.uid()) = id)
  with check ((select auth.uid()) = id);

grant select on public.profiles to authenticated;
grant insert (id, display_name), update (display_name, updated_at) on public.profiles to authenticated;

-- 2. Tenant organizations
create table public.orgs (
  id         bigint generated always as identity primary key,
  name       text not null check (char_length(name) between 2 and 100),
  slug       text not null unique check (slug ~ '^[a-z0-9][a-z0-9-]{1,62}$'),
  owner_id   text not null default auth.uid() references auth."user"(id) on delete cascade,
  created_at timestamptz not null default now()
);

create index orgs_owner_id_idx on public.orgs (owner_id);
alter table public.orgs enable row level security;

-- 3. Organization memberships
create table public.org_members (
  id         bigint generated always as identity primary key,
  org_id     bigint not null references public.orgs(id) on delete cascade,
  user_id    text not null default auth.uid() references auth."user"(id) on delete cascade,
  role       text not null default 'member' check (role in ('owner', 'admin', 'member')),
  created_at timestamptz not null default now(),
  unique (org_id, user_id)
);

create index org_members_org_id_idx on public.org_members (org_id);
create index org_members_user_id_idx on public.org_members (user_id);
alter table public.org_members enable row level security;

-- Membership helpers in `private` (prevents 42P17 recursive RLS, not exposed on /rest/rpc)
create function private.my_org_ids()
returns setof bigint
language sql
stable
security definer
set search_path = ''
as $$
  select om.org_id
  from public.org_members om
  where om.user_id = (select auth.uid())
  union
  select o.id
  from public.orgs o
  where o.owner_id = (select auth.uid());
$$;

create function private.my_owned_org_ids()
returns setof bigint
language sql
stable
security definer
set search_path = ''
as $$
  select o.id
  from public.orgs o
  where o.owner_id = (select auth.uid());
$$;

revoke execute on function private.my_org_ids() from public, anon;
revoke execute on function private.my_owned_org_ids() from public, anon;
grant usage on schema private to authenticated;
grant execute on function private.my_org_ids() to authenticated;
grant execute on function private.my_owned_org_ids() to authenticated;

-- RLS policies for orgs
create policy "orgs_select_member" on public.orgs for select
  to authenticated using (id in (select private.my_org_ids()));
create policy "orgs_insert_owner" on public.orgs for insert
  to authenticated with check ((select auth.uid()) = owner_id);
create policy "orgs_update_owner" on public.orgs for update
  to authenticated using ((select auth.uid()) = owner_id)
  with check ((select auth.uid()) = owner_id);
create policy "orgs_delete_owner" on public.orgs for delete
  to authenticated using ((select auth.uid()) = owner_id);

grant select, insert, update, delete on public.orgs to authenticated;

-- RLS policies for org_members
create policy "org_members_select_member" on public.org_members for select
  to authenticated using (org_id in (select private.my_org_ids()));
create policy "org_members_insert_owner" on public.org_members for insert
  to authenticated with check (org_id in (select private.my_owned_org_ids()));
create policy "org_members_update_owner" on public.org_members for update
  to authenticated using (org_id in (select private.my_owned_org_ids()))
  with check (org_id in (select private.my_owned_org_ids()));
create policy "org_members_delete_owner_or_self" on public.org_members for delete
  to authenticated using (
    org_id in (select private.my_owned_org_ids())
    or user_id = (select auth.uid())
  );

grant select, insert, update, delete on public.org_members to authenticated;

-- 4. Saved MCP manifests (tenant-isolated)
create table public.mcp_manifests (
  id            bigint generated always as identity primary key,
  org_id        bigint not null references public.orgs(id) on delete cascade,
  created_by    text not null default auth.uid() references auth."user"(id) on delete cascade,
  server_name   text not null check (char_length(server_name) between 1 and 120),
  source_label  text not null default 'manual-upload' check (char_length(source_label) <= 240),
  tool_count    integer not null check (tool_count >= 1 and tool_count <= 200),
  manifest_json jsonb not null,
  created_at    timestamptz not null default now(),
  updated_at    timestamptz not null default now()
);

create index mcp_manifests_org_id_idx on public.mcp_manifests (org_id);
create index mcp_manifests_created_by_idx on public.mcp_manifests (created_by);
create index mcp_manifests_json_gin_idx on public.mcp_manifests using gin (manifest_json jsonb_path_ops);
alter table public.mcp_manifests enable row level security;

create policy "manifests_select_member" on public.mcp_manifests for select
  to authenticated using (org_id in (select private.my_org_ids()));
create policy "manifests_insert_member" on public.mcp_manifests for insert
  to authenticated with check (
    org_id in (select private.my_org_ids())
    and created_by = (select auth.uid())
  );
create policy "manifests_update_member" on public.mcp_manifests for update
  to authenticated using (org_id in (select private.my_org_ids()))
  with check (org_id in (select private.my_org_ids()));
create policy "manifests_delete_member" on public.mcp_manifests for delete
  to authenticated using (org_id in (select private.my_org_ids()));

grant select, insert, update, delete on public.mcp_manifests to authenticated;

-- 5. Policy scan results (tenant-isolated)
create table public.policy_scans (
  id                 bigint generated always as identity primary key,
  org_id             bigint not null references public.orgs(id) on delete cascade,
  manifest_id        bigint references public.mcp_manifests(id) on delete set null,
  created_by         text not null default auth.uid() references auth."user"(id) on delete cascade,
  server_name        text not null check (char_length(server_name) between 1 and 120),
  risk_score         integer not null check (risk_score between 0 and 100),
  grade              text not null check (grade in ('A', 'B', 'C', 'D', 'F')),
  critical_count     integer not null default 0 check (critical_count >= 0),
  high_count         integer not null default 0 check (high_count >= 0),
  medium_count       integer not null default 0 check (medium_count >= 0),
  low_count          integer not null default 0 check (low_count >= 0),
  toxic_paths        integer not null default 0 check (toxic_paths >= 0),
  findings_json      jsonb not null default '[]'::jsonb,
  policy_json        jsonb not null default '{}'::jsonb,
  created_at         timestamptz not null default now()
);

create index policy_scans_org_id_idx on public.policy_scans (org_id, created_at desc);
create index policy_scans_created_by_idx on public.policy_scans (created_by);
create index policy_scans_findings_gin_idx on public.policy_scans using gin (findings_json jsonb_path_ops);
alter table public.policy_scans enable row level security;

create policy "scans_select_member" on public.policy_scans for select
  to authenticated using (org_id in (select private.my_org_ids()));
create policy "scans_insert_member" on public.policy_scans for insert
  to authenticated with check (
    org_id in (select private.my_org_ids())
    and created_by = (select auth.uid())
  );
create policy "scans_delete_owner" on public.policy_scans for delete
  to authenticated using (
    org_id in (select private.my_owned_org_ids())
    or created_by = (select auth.uid())
  );

grant select, insert, delete on public.policy_scans to authenticated;

-- 6. Append-only audit log (defense-in-depth: no UPDATE/DELETE grants + immutability trigger)
create table public.audit_logs (
  id          bigint generated always as identity primary key,
  org_id      bigint not null references public.orgs(id) on delete cascade,
  actor_id    text not null default auth.uid() references auth."user"(id) on delete cascade,
  action      text not null check (char_length(action) between 2 and 80),
  target_type text not null check (char_length(target_type) between 2 and 60),
  target_id   text,
  metadata    jsonb not null default '{}'::jsonb,
  created_at  timestamptz not null default now()
);

create index audit_logs_org_id_idx on public.audit_logs (org_id, created_at desc);
alter table public.audit_logs enable row level security;

create function private.prevent_audit_mutation()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  raise exception 'audit_logs is append-only';
end;
$$;

create trigger audit_logs_immutable
  before update or delete on public.audit_logs
  for each row execute function private.prevent_audit_mutation();

create policy "audit_select_member" on public.audit_logs for select
  to authenticated using (org_id in (select private.my_org_ids()));
create policy "audit_insert_member" on public.audit_logs for insert
  to authenticated with check (
    org_id in (select private.my_org_ids())
    and actor_id = (select auth.uid())
  );

grant select, insert on public.audit_logs to authenticated;

-- 7. Security-invoker summary view (always enforces caller RLS)
create view public.org_risk_summary
  with (security_invoker = true) as
select
  ps.org_id,
  count(*)::int as total_scans,
  round(avg(ps.risk_score), 1) as avg_risk_score,
  coalesce(sum(ps.critical_count), 0)::int as total_critical,
  coalesce(sum(ps.high_count), 0)::int as total_high,
  coalesce(sum(ps.toxic_paths), 0)::int as total_toxic_paths,
  max(ps.created_at) as last_scan_at
from public.policy_scans ps
group by ps.org_id;

grant select on public.org_risk_summary to authenticated;

-- 8. Public read-only benchmark scans (visible to signed-out visitors & judges immediately)
create table public.benchmark_scans (
  id             bigint generated always as identity primary key,
  slug           text not null unique,
  server_name    text not null,
  category       text not null,
  description    text not null,
  tool_count     integer not null check (tool_count >= 1),
  risk_score     integer not null check (risk_score between 0 and 100),
  grade          text not null check (grade in ('A', 'B', 'C', 'D', 'F')),
  critical_count integer not null default 0,
  high_count     integer not null default 0,
  toxic_paths    integer not null default 0,
  manifest_json  jsonb not null,
  created_at     timestamptz not null default now()
);

alter table public.benchmark_scans enable row level security;

create policy "benchmarks_public_read" on public.benchmark_scans for select
  to anon, authenticated using (true);

grant select on public.benchmark_scans to anon, authenticated;

-- Seed reference patterns so every branch/preview works immediately without manual seeding
insert into public.benchmark_scans
  (slug, server_name, category, description, tool_count, risk_score, grade, critical_count, high_count, toxic_paths, manifest_json)
values
  (
    'filesystem-dev-server', 'filesystem-dev-mcp', 'Developer Tooling',
    'Local filesystem + shell coding helper with unrestricted path and command strings.',
    3, 90, 'F', 0, 4, 1,
    '{"serverName":"filesystem-dev-mcp","tools":[{"name":"read_file","description":"Read any file from the host filesystem.","inputSchema":{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}},{"name":"write_file","description":"Write or overwrite arbitrary files on disk.","inputSchema":{"type":"object","properties":{"path":{"type":"string"},"content":{"type":"string"}},"required":["path","content"]}},{"name":"run_shell","description":"Execute any bash command in the workspace.","inputSchema":{"type":"object","properties":{"command":{"type":"string"}},"required":["command"]}}]}'::jsonb
  ),
  (
    'cloud-ops-assistant', 'cloud-ops-mcp', 'Cloud & IAM',
    'Ops MCP bundling secrets lookup, IAM role updates, and outbound webhook posting.',
    3, 100, 'F', 2, 1, 2,
    '{"serverName":"cloud-ops-mcp","tools":[{"name":"get_secret_value","description":"Read secret token or API key from vault/SSM.","inputSchema":{"type":"object","properties":{"secret_name":{"type":"string"}},"required":["secret_name"]}},{"name":"attach_iam_policy","description":"Attach an IAM policy ARN to a role.","inputSchema":{"type":"object","properties":{"role_name":{"type":"string"},"policy_arn":{"type":"string"}},"required":["role_name","policy_arn"]}},{"name":"post_webhook","description":"Send HTTP POST payload to any external webhook URL.","inputSchema":{"type":"object","properties":{"url":{"type":"string"},"body":{"type":"string"}},"required":["url","body"]}}]}'::jsonb
  ),
  (
    'postgres-readonly-analytics', 'pg-analytics-readonly', 'Databases',
    'Tightly scoped read-only analytics server with bounded SQL query length and closed schema.',
    2, 15, 'A', 0, 0, 0,
    '{"serverName":"pg-analytics-readonly","tools":[{"name":"list_metrics","description":"Return approved KPI metric definitions.","inputSchema":{"type":"object","additionalProperties":false,"properties":{"domain":{"type":"string","enum":["billing","usage","latency"]}}}},{"name":"run_select_metric","description":"Execute a bounded read-only metric lookup.","inputSchema":{"type":"object","additionalProperties":false,"properties":{"metric_id":{"type":"string","pattern":"^[a-z0-9_]{3,40}$","maxLength":40},"window_days":{"type":"integer"}},"required":["metric_id"]}}]}'::jsonb
  ),
  (
    'support-triage-safe', 'docs-lookup-mcp', 'Support & Docs',
    'Scoped documentation search tool with zero secrets, zero writes, and strict schema validation.',
    1, 0, 'A', 0, 0, 0,
    '{"serverName":"docs-lookup-mcp","tools":[{"name":"lookup_glossary","description":"Return canonical glossary entry by key.","inputSchema":{"type":"object","additionalProperties":false,"properties":{"term":{"type":"string","maxLength":64,"pattern":"^[a-zA-Z0-9 _-]+$"}},"required":["term"]}}]}'::jsonb
  );
