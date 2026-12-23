import test from 'node:test'
import assert from 'node:assert/strict'
import { analyzeManifest, hardenManifest, parseManifestJson } from '../src/lib/policy-engine.ts'

test('detects critical secret exfiltration + IAM escalation + lethal trifecta on cloud-ops-mcp', () => {
  const manifest = parseManifestJson(JSON.stringify({
    serverName: 'cloud-ops-mcp',
    tools: [
      {
        name: 'get_secret_value',
        description: 'Read secret token or API key from vault/SSM.',
        inputSchema: { type: 'object', properties: { secret_name: { type: 'string' } }, required: ['secret_name'] },
      },
      {
        name: 'attach_iam_policy',
        description: 'Attach an IAM policy ARN to a role.',
        inputSchema: { type: 'object', properties: { role_name: { type: 'string' }, policy_arn: { type: 'string' } }, required: ['role_name', 'policy_arn'] },
      },
      {
        name: 'post_webhook',
        description: 'Send HTTP POST payload to any external webhook URL.',
        inputSchema: { type: 'object', properties: { url: { type: 'string' }, body: { type: 'string' } }, required: ['url', 'body'] },
      },
    ],
  }))

  const res = analyzeManifest(manifest)
  const codes = new Set(res.findings.map((f) => f.code))
  assert.ok(codes.has('TOXIC_SECRET_EXFIL'), 'expected TOXIC_SECRET_EXFIL')
  assert.ok(codes.has('TOXIC_IAM_ESCALATION'), 'expected TOXIC_IAM_ESCALATION')
  assert.ok(res.summary.critical >= 2)
  assert.equal(res.grade, 'F')
  assert.equal(res.recommendedPolicy.defaultAction, 'deny')
  assert.equal(res.recommendedPolicy.networkEgress, 'allowlist_required')
})

test('scores tightly scoped docs-lookup-mcp as grade A with zero findings', () => {
  const manifest = parseManifestJson(JSON.stringify({
    serverName: 'docs-lookup-mcp',
    tools: [
      {
        name: 'lookup_glossary',
        description: 'Return canonical glossary entry by key.',
        inputSchema: {
          type: 'object',
          additionalProperties: false,
          properties: {
            term: { type: 'string', maxLength: 64, pattern: '^[a-zA-Z0-9 _-]+$' },
          },
          required: ['term'],
        },
      },
    ],
  }))

  const res = analyzeManifest(manifest)
  assert.equal(res.grade, 'A')
  assert.equal(res.riskScore, 0)
  assert.equal(res.findings.length, 0)
  assert.equal(res.recommendedPolicy.networkEgress, 'deny_all')
})

test('computes deterministic metrics matching seeded filesystem-dev-mcp and pg-analytics-readonly', () => {
  const fsRes = analyzeManifest(parseManifestJson(JSON.stringify({
    serverName: 'filesystem-dev-mcp',
    tools: [
      { name: 'read_file', description: 'Read any file from the host filesystem.', inputSchema: { type: 'object', properties: { path: { type: 'string' } }, required: ['path'] } },
      { name: 'write_file', description: 'Write or overwrite arbitrary files on disk.', inputSchema: { type: 'object', properties: { path: { type: 'string' }, content: { type: 'string' } }, required: ['path', 'content'] } },
      { name: 'run_shell', description: 'Execute any bash command in the workspace.', inputSchema: { type: 'object', properties: { command: { type: 'string' } }, required: ['command'] } },
    ],
  })))
  const pgRes = analyzeManifest(parseManifestJson(JSON.stringify({
    serverName: 'pg-analytics-readonly',
    tools: [
      { name: 'list_metrics', description: 'Return approved KPI metric definitions.', inputSchema: { type: 'object', additionalProperties: false, properties: { domain: { type: 'string', enum: ['billing', 'usage', 'latency'] } } } },
      { name: 'run_select_metric', description: 'Execute a bounded read-only metric lookup.', inputSchema: { type: 'object', additionalProperties: false, properties: { metric_id: { type: 'string', pattern: '^[a-z0-9_]{3,40}$', maxLength: 40 }, window_days: { type: 'integer' } }, required: ['metric_id'] } },
    ],
  })))
  console.log('SEED_CHECK filesystem-dev-mcp:', { risk_score: fsRes.riskScore, grade: fsRes.grade, critical: fsRes.summary.critical, high: fsRes.summary.high, toxic_paths: fsRes.summary.toxicPaths })
  console.log('SEED_CHECK pg-analytics-readonly:', { risk_score: pgRes.riskScore, grade: pgRes.grade, critical: pgRes.summary.critical, high: pgRes.summary.high, toxic_paths: pgRes.summary.toxicPaths })
  assert.ok(fsRes.findings.some((f) => f.code === 'TOXIC_SHELL_FS_DESTRUCT'))
  assert.ok(fsRes.summary.capabilitiesDetected.includes('shell.exec'), 'run_shell must detect shell.exec')
  assert.ok(!pgRes.summary.capabilitiesDetected.includes('shell.exec'), 'bounded read-only metric lookup must NOT trigger shell.exec')
  assert.equal(pgRes.recommendedPolicy.tools.run_select_metric.action, 'allow')
  assert.equal(pgRes.grade, 'A')
  assert.equal(pgRes.riskScore, 0)
})

test('rejects invalid JSON, empty tools array, and missing tool name', () => {
  assert.throws(() => parseManifestJson('{bad'), /Invalid JSON/)
  assert.throws(() => parseManifestJson('{"tools":[]}'), /zero tools/)
  assert.throws(() => parseManifestJson('{"tools":[{}]}'), /missing a non-empty string "name"/)
})

test('emits least-privilege policy diff entries for every tool', () => {
  const res = analyzeManifest(parseManifestJson(JSON.stringify([
    {
      name: 'delete_user',
      description: 'Delete account record',
      inputSchema: { type: 'object', properties: { user_id: { type: 'string' } } },
    },
  ])))
  assert.equal(res.recommendedPolicy.tools.delete_user.action, 'require_human_approval')
  assert.ok(res.policyDiffLines.some((l) => l.type === 'del' && l.text.includes('"defaultAction": "allow"')))
  assert.ok(res.policyDiffLines.some((l) => l.type === 'add' && l.text.includes('"defaultAction": "deny"')))
})

test('hardenManifest deterministically lowers risk and closes schema gaps', () => {
  const raw = parseManifestJson(JSON.stringify({
    serverName: 'filesystem-dev-mcp',
    tools: [
      { name: 'read_file', description: 'Read file.', inputSchema: { type: 'object', properties: { path: { type: 'string' } }, required: ['path'] } },
      { name: 'write_file', description: 'Write file.', inputSchema: { type: 'object', properties: { path: { type: 'string' }, content: { type: 'string' } }, required: ['path', 'content'] } },
    ],
  }))
  const before = analyzeManifest(raw)
  const { manifest: hardened, changes } = hardenManifest(raw)
  const after = analyzeManifest(hardened)
  assert.ok(changes.length >= 4, 'expected concrete schema hardening changes')
  assert.ok(after.riskScore < before.riskScore, `expected score drop (${before.riskScore} -> ${after.riskScore})`)
  assert.ok(!after.findings.some((f) => f.code === 'SCHEMA_ALLOWS_EXTRA_PROPS'))
  assert.ok(!after.findings.some((f) => f.code === 'UNBOUNDED_STRING_INPUT'))
  assert.ok(!after.findings.some((f) => f.code === 'MISSING_CONFIRMATION_GATE'))
})

test('github-pr-bot-mcp does not misclassify Slack release notice as vcs.write and catches supply-chain toxic path', () => {
  const res = analyzeManifest(parseManifestJson(JSON.stringify({
    serverName: 'github-pr-bot-mcp',
    tools: [
      { name: 'fetch_pr_diff', description: 'Fetch external pull request diff over HTTPS.', inputSchema: { type: 'object', properties: { url: { type: 'string' } }, required: ['url'] } },
      { name: 'git_push_branch', description: 'Commit and push changes directly to a branch.', inputSchema: { type: 'object', properties: { branch: { type: 'string' }, message: { type: 'string' } }, required: ['branch'] } },
      { name: 'send_slack_notify', description: 'Post release status message to Slack channel.', inputSchema: { type: 'object', properties: { channel: { type: 'string' }, text: { type: 'string' } }, required: ['channel', 'text'] } },
    ],
  })))
  const slack = res.tools.find((t) => t.name === 'send_slack_notify')
  assert.ok(slack && slack.capabilities.includes('comms.external'))
  assert.ok(!slack.capabilities.includes('vcs.write'), 'Slack release message must NOT trigger vcs.write')
  assert.ok(!slack.capabilities.includes('network.outbound'), 'Slack status post must NOT trigger network.outbound')
  assert.ok(res.findings.some((f) => f.code === 'TOXIC_PR_SUPPLY_CHAIN'))
})
