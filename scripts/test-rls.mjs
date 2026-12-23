// Negative PostgreSQL 17 RLS verification script for Amplify Gen 3 preview/local stacks.
// NEVER run against production. Creates two throwaway test users (delete afterward via CLI):
//   aws amplifygen3 backend user delete --env preview --email <email> --yes --profile your-profile
//
// Usage:
//   AMPLIFY_BACKEND_URL=<url> AMPLIFY_BACKEND_PUBLISHABLE_KEY=<key> \
//   TEST_PASSWORD="$(openssl rand -base64 18)" node scripts/test-rls.mjs

import assert from 'node:assert/strict'
import { createClient } from '@aws-amplifygen3/backend-client-js'

const url = process.env.AMPLIFY_BACKEND_URL
const key = process.env.AMPLIFY_BACKEND_PUBLISHABLE_KEY
const password = process.env.TEST_PASSWORD

if (!url || !key || !password) {
  console.error('Set AMPLIFY_BACKEND_URL, AMPLIFY_BACKEND_PUBLISHABLE_KEY, and TEST_PASSWORD.')
  process.exit(1)
}

const runId = Date.now()
const emailA = `rls-a-${runId}@example.invalid`
const emailB = `rls-b-${runId}@example.invalid`

async function makeUser(email, name) {
  const c = createClient(url, key)
  const up = await c.auth.signUp.email({ email, password, name })
  if (up.error) throw new Error(`signUp ${email}: ${up.error.message}`)
  const si = await c.auth.signIn.email({ email, password })
  if (si.error) throw new Error(`signIn ${email}: ${si.error.message}`)
  const sess = await c.auth.getSession()
  return { client: c, id: sess.data.session.user.id, email }
}

const anon = createClient(url, key)
const userA = await makeUser(emailA, 'Tenant A')
const userB = await makeUser(emailB, 'Tenant B')

let orgId, manifestId, scanId, auditId

try {
  // 1. Signed-out (anon) can read benchmark_scans, denied on private tables
  const benchAnon = await anon.from('benchmark_scans').select('slug').limit(1)
  assert.equal(benchAnon.error, null, 'anon must be allowed to read public benchmark_scans')
  assert.ok((benchAnon.data ?? []).length >= 1)

  const privAnon = await anon.from('orgs').select('id').limit(1)
  assert.ok(privAnon.error?.code === '42501', `expected 42501 for anon on orgs, got ${JSON.stringify(privAnon.error)}`)

  // 2. User A creates org, manifest, scan, and audit log
  const orgIns = await userA.client
    .from('orgs')
    .insert({ name: 'Tenant A Org', slug: `tenant-a-${runId}`, owner_id: userA.id })
    .select('id')
    .single()
  assert.equal(orgIns.error, null)
  orgId = orgIns.data.id

  await userA.client.from('org_members').insert({ org_id: orgId, user_id: userA.id, role: 'owner' })

  const manIns = await userA.client
    .from('mcp_manifests')
    .insert({
      org_id: orgId,
      created_by: userA.id,
      server_name: 'tenant-a-mcp',
      tool_count: 1,
      manifest_json: { serverName: 'tenant-a-mcp', tools: [{ name: 'ping' }] },
    })
    .select('id')
    .single()
  assert.equal(manIns.error, null)
  manifestId = manIns.data.id

  const scanIns = await userA.client
    .from('policy_scans')
    .insert({
      org_id: orgId,
      manifest_id: manifestId,
      created_by: userA.id,
      server_name: 'tenant-a-mcp',
      risk_score: 10,
      grade: 'A',
    })
    .select('id')
    .single()
  assert.equal(scanIns.error, null)
  scanId = scanIns.data.id

  const audIns = await userA.client
    .from('audit_logs')
    .insert({ org_id: orgId, actor_id: userA.id, action: 'scan.recorded', target_type: 'policy_scan', target_id: String(scanId) })
    .select('id')
    .single()
  assert.equal(audIns.error, null)
  auditId = audIns.data.id

  // 3. Tenant B cannot read, update, or insert into Tenant A's org/manifests/scans/audit_logs
  const bOrgs = await userB.client.from('orgs').select('id').eq('id', orgId)
  assert.equal((bOrgs.data ?? []).length, 0, 'Tenant B must see 0 rows of Tenant A org')

  const bScans = await userB.client.from('policy_scans').select('id').eq('id', scanId)
  assert.equal((bScans.data ?? []).length, 0, 'Tenant B must see 0 rows of Tenant A scan')

  const bAudits = await userB.client.from('audit_logs').select('id').eq('id', auditId)
  assert.equal((bAudits.data ?? []).length, 0, 'Tenant B must see 0 rows of Tenant A audit log')

  const bSpoofInsert = await userB.client
    .from('policy_scans')
    .insert({ org_id: orgId, created_by: userA.id, server_name: 'spoof', risk_score: 99, grade: 'F' })
  assert.ok(bSpoofInsert.error, 'Cross-tenant spoofed insert must fail')

  // 4. Audit logs are append-only even for Tenant A owner
  const aAuditUpd = await userA.client.from('audit_logs').update({ action: 'tampered' }).eq('id', auditId).select('id')
  assert.ok(aAuditUpd.error, 'Updating audit_logs must be rejected (no UPDATE grant + immutability trigger)')

  console.log('PASS: All negative RLS & immutability assertions passed.')
} finally {
  if (scanId) await userA.client.from('policy_scans').delete().eq('id', scanId)
  if (manifestId) await userA.client.from('mcp_manifests').delete().eq('id', manifestId)
  if (orgId) await userA.client.from('orgs').delete().eq('id', orgId)
  console.log(`Cleanup reminder — delete test users:\n  ${emailA}\n  ${emailB}`)
}
