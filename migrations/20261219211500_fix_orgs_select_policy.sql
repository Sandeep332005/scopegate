-- Fix INSERT ... RETURNING id snapshot visibility on public.orgs and public.org_members.
-- Why: PostgreSQL STABLE functions (private.my_org_ids) evaluate against the statement-start
-- snapshot, so a newly inserted org row is invisible to the SELECT policy during RETURNING
-- unless owner_id = (select auth.uid()) is checked directly on the row.

drop policy "orgs_select_member" on public.orgs;
create policy "orgs_select_member" on public.orgs for select
  to authenticated using (
    owner_id = (select auth.uid())
    or id in (select private.my_org_ids())
  );

drop policy "org_members_select_member" on public.org_members;
create policy "org_members_select_member" on public.org_members for select
  to authenticated using (
    user_id = (select auth.uid())
    or org_id in (select private.my_org_ids())
  );
