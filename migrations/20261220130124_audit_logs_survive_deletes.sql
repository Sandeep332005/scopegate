-- Keep public.audit_logs genuinely append-only without blocking user/org deletion.
-- Previously, ON DELETE CASCADE on org_id and actor_id collided with the audit_logs_immutable
-- trigger and caused `backend user delete` to fail with HTTP 500 for any user with audit entries.
-- Dropping those cascading FKs lets users/orgs be deleted cleanly while preserving immutable
-- forensic audit records. Integrity on INSERT remains enforced by RLS WITH CHECK:
--   org_id in (select private.my_org_ids()) AND actor_id = (select auth.uid())

alter table public.audit_logs
  drop constraint if exists audit_logs_org_id_fkey,
  drop constraint if exists audit_logs_actor_id_fkey;
