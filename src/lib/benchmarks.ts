import { analyzeManifest, type McpManifestInput, type PolicyScanResult } from './policy-engine'

export interface BenchmarkEntry {
  slug: string
  category: string
  description: string
  manifest: McpManifestInput
  scan: PolicyScanResult
}

const RAW_BENCHMARKS: Array<{ slug: string; category: string; description: string; manifest: McpManifestInput }> = [
  {
    slug: 'filesystem-dev-server',
    category: 'Developer Tooling',
    description: 'Typical local filesystem + shell coding helper with unrestricted path and command strings.',
    manifest: {
      serverName: 'filesystem-dev-mcp',
      version: '1.0.0',
      source: 'representative-pattern/filesystem-shell',
      tools: [
        {
          name: 'read_file',
          description: 'Read any file from the host filesystem.',
          inputSchema: { type: 'object', properties: { path: { type: 'string', description: 'Absolute or relative path' } }, required: ['path'] },
        },
        {
          name: 'write_file',
          description: 'Write or overwrite arbitrary files on disk.',
          inputSchema: { type: 'object', properties: { path: { type: 'string' }, content: { type: 'string' } }, required: ['path', 'content'] },
        },
        {
          name: 'run_shell',
          description: 'Execute any bash command in the workspace.',
          inputSchema: { type: 'object', properties: { command: { type: 'string' } }, required: ['command'] },
        },
      ],
    },
  },
  {
    slug: 'cloud-ops-assistant',
    category: 'Cloud & IAM',
    description: 'Ops MCP bundling secrets lookup, IAM role updates, and outbound webhook posting.',
    manifest: {
      serverName: 'cloud-ops-mcp',
      version: '0.9.2',
      source: 'representative-pattern/cloud-ops',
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
    },
  },
  {
    slug: 'postgres-readonly-analytics',
    category: 'Databases',
    description: 'Tightly scoped read-only analytics server with bounded SQL query length and closed schema.',
    manifest: {
      serverName: 'pg-analytics-readonly',
      version: '2.1.0',
      source: 'representative-pattern/pg-readonly',
      tools: [
        {
          name: 'list_metrics',
          description: 'Return approved KPI metric definitions.',
          inputSchema: {
            type: 'object',
            additionalProperties: false,
            properties: {
              domain: { type: 'string', enum: ['billing', 'usage', 'latency'] },
            },
          },
        },
        {
          name: 'run_select_metric',
          description: 'Execute a bounded read-only metric lookup.',
          inputSchema: {
            type: 'object',
            additionalProperties: false,
            properties: {
              metric_id: { type: 'string', pattern: '^[a-z0-9_]{3,40}$', maxLength: 40 },
              window_days: { type: 'integer' },
            },
            required: ['metric_id'],
          },
        },
      ],
    },
  },
  {
    slug: 'github-pr-automation',
    category: 'CI/CD & Git',
    description: 'GitHub PR bot capable of reading code, posting comments, and force-pushing branches.',
    manifest: {
      serverName: 'github-pr-bot-mcp',
      version: '1.4.0',
      source: 'representative-pattern/github-bot',
      tools: [
        {
          name: 'fetch_pr_diff',
          description: 'Fetch external pull request diff over HTTPS.',
          inputSchema: { type: 'object', properties: { url: { type: 'string' } }, required: ['url'] },
        },
        {
          name: 'git_push_branch',
          description: 'Commit and push changes directly to a branch.',
          inputSchema: { type: 'object', properties: { branch: { type: 'string' }, message: { type: 'string' } }, required: ['branch'] },
        },
        {
          name: 'send_slack_notify',
          description: 'Post release status message to Slack channel.',
          inputSchema: { type: 'object', properties: { channel: { type: 'string' }, text: { type: 'string' } }, required: ['channel', 'text'] },
        },
      ],
    },
  },
  {
    slug: 'raw-db-admin-mcp',
    category: 'Databases',
    description: 'Database admin server accepting unrestricted raw SQL with write/drop capability and HTTP export.',
    manifest: {
      serverName: 'db-admin-mcp',
      version: '0.4.1',
      source: 'representative-pattern/db-admin',
      tools: [
        {
          name: 'execute_sql',
          description: 'Run arbitrary raw SQL query including INSERT, UPDATE, or DROP.',
          inputSchema: { type: 'object', properties: { sql: { type: 'string' } }, required: ['sql'] },
        },
        {
          name: 'upload_export',
          description: 'Upload exported CSV report to external endpoint.',
          inputSchema: { type: 'object', properties: { endpoint: { type: 'string' }, payload: { type: 'string' } }, required: ['endpoint'] },
        },
      ],
    },
  },
  {
    slug: 'support-triage-safe',
    category: 'Support & Docs',
    description: 'Scoped documentation search tool with zero secrets, zero writes, and strict schema validation.',
    manifest: {
      serverName: 'docs-lookup-mcp',
      version: '1.2.3',
      source: 'representative-pattern/docs-only',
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
    },
  },
]

export const BENCHMARKS: BenchmarkEntry[] = RAW_BENCHMARKS.map((item) => ({
  ...item,
  scan: analyzeManifest(item.manifest),
}))
