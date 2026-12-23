export type Capability =
  | 'secrets.read'
  | 'fs.read'
  | 'fs.write'
  | 'shell.exec'
  | 'network.outbound'
  | 'db.read'
  | 'db.write'
  | 'vcs.write'
  | 'comms.external'
  | 'cloud.iam'

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'

export interface McpToolSchema {
  type?: string
  properties?: Record<string, { type?: string; description?: string; enum?: unknown[]; pattern?: string; maxLength?: number }>
  required?: string[]
  additionalProperties?: boolean
}

export interface McpToolInput {
  name: string
  description?: string
  inputSchema?: McpToolSchema
}

export interface McpManifestInput {
  serverName?: string
  version?: string
  source?: string
  tools: McpToolInput[]
}

export interface ToolAnalysis {
  name: string
  capabilities: Capability[]
  destructive: boolean
  unboundedParams: string[]
  missingConfirmFlag: boolean
  missingAdditionalPropertiesFalse: boolean
  severity: Severity
}

export interface Finding {
  id: string
  code: string
  severity: Severity
  title: string
  tools: string[]
  capabilities: Capability[]
  rationale: string
  remediation: string
}

export interface GraphNode {
  id: string
  label: string
  kind: 'tool' | 'capability'
  severity: Severity
}

export interface GraphEdge {
  from: string
  to: string
  kind: 'grants' | 'toxic'
  label?: string
}

export interface LeastPrivilegeToolPolicy {
  action: 'allow' | 'allow_with_guardrails' | 'require_human_approval'
  capabilities: Capability[]
  constraints: string[]
  recommendedSchemaPatch: Record<string, unknown>
}

export interface PolicyScanResult {
  serverName: string
  toolCount: number
  riskScore: number
  grade: 'A' | 'B' | 'C' | 'D' | 'F'
  summary: {
    critical: number
    high: number
    medium: number
    low: number
    capabilitiesDetected: Capability[]
    toxicPaths: number
  }
  tools: ToolAnalysis[]
  findings: Finding[]
  graph: {
    nodes: GraphNode[]
    edges: GraphEdge[]
  }
  recommendedPolicy: {
    schemaVersion: 'scopegate/v1'
    server: string
    defaultAction: 'deny'
    networkEgress: 'deny_all' | 'allowlist_required'
    tools: Record<string, LeastPrivilegeToolPolicy>
  }
  policyDiffLines: Array<{ type: 'ctx' | 'del' | 'add'; text: string }>
}

const CAPABILITY_RULES: Array<{ cap: Capability; weight: number; pattern: RegExp }> = [
  { cap: 'secrets.read', weight: 22, pattern: /\b(secret|secrets|token|tokens|api[_-]?key|password|passwd|credential|credentials|private[_-]?key|ssh[_-]?key|env|dotenv|vault|ssm)\b/i },
  { cap: 'cloud.iam', weight: 22, pattern: /\b(iam|assume[_-]?role|policy|role|permission|permissions|grant|revoke|kms|sts|acl|rbac|sudo|admin)\b/i },
  { cap: 'shell.exec', weight: 24, pattern: /\b(exec|shell|bash|zsh|sh|cmd|command|commands|spawn|terminal|subprocess|eval|run[_-]?script|powershell)\b|\bexecute\s+(?:an?\s+)?(?:any\s+)?(?:shell|bash|zsh|cmd|command|commands|script|code|binary|process|program)\b/i },
  { cap: 'fs.write', weight: 16, pattern: /\b(write[_-]?file|edit[_-]?file|save[_-]?file|delete[_-]?file|unlink|rm|rmdir|chmod|chown|patch|append|create[_-]?file|move[_-]?file|rename)\b/i },
  { cap: 'fs.read', weight: 10, pattern: /\b(read[_-]?file|open[_-]?file|cat|list[_-]?dir|readdir|glob|grep|search[_-]?files|filesystem|file[_-]?path|path)\b/i },
  { cap: 'network.outbound', weight: 16, pattern: /\b(http|https|fetch|curl|wget|request|http[_-]?post|post[_-]?webhook|webhook|scrape|browse|browser|url|endpoint|download|upload|socket|dns)\b/i },
  { cap: 'db.write', weight: 18, pattern: /\b(insert|update|delete|drop|alter|truncate|migrate|mutation|write[_-]?db|execute[_-]?sql|raw[_-]?sql)\b/i },
  { cap: 'db.read', weight: 9, pattern: /\b(sql|query|select|postgres|postgresql|mysql|sqlite|mongo|dynamodb|table|database|schema)\b/i },
  { cap: 'vcs.write', weight: 14, pattern: /\b(git[_-]?push|force[_-]?push|commit|merge|create[_-]?pr|close[_-]?pr|delete[_-]?branch|create[_-]?release|tag[_-]?repo)\b/i },
  { cap: 'comms.external', weight: 15, pattern: /\b(email|mail|smtp|send[_-]?email|slack|discord|teams|sms|whatsapp|tweet|post[_-]?message|notify|broadcast)\b/i },
]

const TOXIC_RULES: Array<{
  code: string
  shortLabel: string
  severity: Severity
  title: string
  left: Capability[]
  right: Capability[]
  rationale: string
  remediation: string
}> = [
  {
    code: 'TOXIC_SECRET_EXFIL',
    shortLabel: 'EXFIL',
    severity: 'CRITICAL',
    title: 'Secret read combined with outbound channel (exfiltration path)',
    left: ['secrets.read'],
    right: ['network.outbound', 'comms.external'],
    rationale: 'An indirect prompt injection can read credentials/tokens and immediately exfiltrate them over HTTP or messaging tools.',
    remediation: 'Split secret-bearing and outbound tools into separate MCP servers with an explicit egress allowlist and no arbitrary request body pass-through.',
  },
  {
    code: 'TOXIC_LETHAL_TRIFECTA',
    shortLabel: 'TRIFECTA',
    severity: 'CRITICAL',
    title: 'Untrusted input + private data + external sink (lethal trifecta)',
    left: ['network.outbound', 'comms.external'],
    right: ['shell.exec', 'fs.write', 'db.write'],
    rationale: 'External content fetched by the agent can steer privileged write or execution actions without human review.',
    remediation: 'Require human confirmation for state-changing or execution tools when untrusted external content is in context.',
  },
  {
    code: 'TOXIC_IAM_ESCALATION',
    shortLabel: 'IAM ESC',
    severity: 'CRITICAL',
    title: 'IAM/policy manipulation combined with secrets or execution',
    left: ['cloud.iam'],
    right: ['secrets.read', 'shell.exec'],
    rationale: 'Allows modifying permissions/roles and immediately exploiting broadened access inside the same agent session.',
    remediation: 'Remove IAM mutation rights from interactive coding agents; gate policy edits behind pull-request review and scoped session policies.',
  },
  {
    code: 'TOXIC_FILE_EXFIL',
    shortLabel: 'FS EXFIL',
    severity: 'HIGH',
    title: 'Local filesystem read combined with outbound network/comms',
    left: ['fs.read'],
    right: ['network.outbound', 'comms.external'],
    rationale: 'Broad file reads paired with outbound calls expose source code, .env files, and SSH keys to silent exfiltration.',
    remediation: 'Restrict fs.read to an allowlisted workspace root (deny .env, .secrets, .ssh) and disable arbitrary external POST targets.',
  },
  {
    code: 'TOXIC_DB_EXFIL',
    shortLabel: 'DB EXFIL',
    severity: 'HIGH',
    title: 'Database access combined with outbound network/comms',
    left: ['db.read', 'db.write'],
    right: ['network.outbound', 'comms.external'],
    rationale: 'Rows returned from database queries can be redirected to attacker-controlled webhooks or messages.',
    remediation: 'Bind database tools to least-privilege views/roles with RLS enabled and isolate outbound messaging behind separate credentials.',
  },
  {
    code: 'TOXIC_PR_SUPPLY_CHAIN',
    shortLabel: 'SUPPLY',
    severity: 'HIGH',
    title: 'External fetch/comms combined with direct VCS write',
    left: ['network.outbound', 'comms.external'],
    right: ['vcs.write'],
    rationale: 'Untrusted pull-request or external channel content can steer direct commits, merges, or branch pushes.',
    remediation: 'Restrict VCS writes to protected branches with required PR review and isolate external diff fetching.',
  },
  {
    code: 'TOXIC_SHELL_FS_DESTRUCT',
    shortLabel: 'SHELL+FS',
    severity: 'HIGH',
    title: 'Arbitrary shell execution combined with VCS or file mutations',
    left: ['shell.exec'],
    right: ['vcs.write', 'fs.write'],
    rationale: 'Unconstrained commands can modify repositories, alter build hooks, or push poisoned commits outside normal guardrails.',
    remediation: 'Replace free-form shell execution with narrow, enum-validated command templates and require approval before git push or merge.',
  },
]

const DESTRUCTIVE_RE = /\b(delete|remove|drop|truncate|unlink|rm|rmdir|force|exec|shell|bash|write|push|merge|send|post|chmod|chown|alter|migrate|kill|destroy|reset)\b/i
const OVERBROAD_RE = /\b(any|arbitrary|all files|unrestricted|wildcard|raw sql|full access|everything|\.\*|\*)\b/i
const CONFIRM_KEYS = new Set(['confirm', 'confirmed', 'dry_run', 'dryrun', 'approved', 'require_approval'])

const SEVERITY_ORDER: Record<Severity, number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
}

const CAP_WEIGHT: Record<Capability, number> = Object.fromEntries(
  CAPABILITY_RULES.map((r) => [r.cap, r.weight])
) as Record<Capability, number>

export function parseManifestJson(raw: string): McpManifestInput {
  if (typeof raw !== 'string' || !raw.trim()) {
    throw new Error('Paste an MCP manifest JSON payload to analyze.')
  }
  if (raw.length > 512_000) {
    throw new Error('Manifest exceeds the 500 KB safety limit.')
  }
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'invalid JSON'
    throw new Error(`Invalid JSON: ${msg}`)
  }
  const obj = Array.isArray(parsed)
    ? { serverName: 'unnamed-mcp-server', tools: parsed }
    : (parsed as Record<string, unknown>)

  if (!obj || typeof obj !== 'object' || !Array.isArray(obj.tools)) {
    throw new Error('Expected a JSON object with a "tools" array (or a top-level array of MCP tools).')
  }
  if (obj.tools.length === 0) {
    throw new Error('Manifest contains zero tools.')
  }
  if (obj.tools.length > 200) {
    throw new Error('Manifest exceeds the 200-tool limit.')
  }

  const tools: McpToolInput[] = obj.tools.map((item, idx) => {
    if (!item || typeof item !== 'object') {
      throw new Error(`Tool at index ${idx} must be an object.`)
    }
    const t = item as Record<string, unknown>
    if (typeof t.name !== 'string' || !t.name.trim()) {
      throw new Error(`Tool at index ${idx} is missing a non-empty string "name".`)
    }
    const schemaRaw = t.inputSchema ?? t.parameters ?? t.schema
    return {
      name: t.name.trim().slice(0, 120),
      description: typeof t.description === 'string' ? t.description.slice(0, 2000) : '',
      inputSchema: schemaRaw && typeof schemaRaw === 'object' ? (schemaRaw as McpToolSchema) : undefined,
    }
  })

  return {
    serverName:
      typeof obj.serverName === 'string' && obj.serverName.trim()
        ? obj.serverName.trim().slice(0, 120)
        : typeof obj.name === 'string' && obj.name.trim()
          ? obj.name.trim().slice(0, 120)
          : 'unnamed-mcp-server',
    version: typeof obj.version === 'string' ? obj.version.slice(0, 40) : undefined,
    source: typeof obj.source === 'string' ? obj.source.slice(0, 240) : undefined,
    tools,
  }
}

function classifyTool(tool: McpToolInput): ToolAnalysis {
  const props = tool.inputSchema?.properties ?? {}
  const propText = Object.entries(props)
    .map(([k, v]) => `${k} ${v?.description ?? ''}`)
    .join(' ')
  const haystack = `${tool.name} ${tool.description ?? ''} ${propText}`

  const caps = new Set<Capability>()
  for (const rule of CAPABILITY_RULES) {
    if (rule.pattern.test(haystack)) caps.add(rule.cap)
  }

  const capabilities = [...caps]
  const destructive =
    DESTRUCTIVE_RE.test(tool.name) ||
    capabilities.some((c) => ['shell.exec', 'fs.write', 'db.write', 'vcs.write', 'cloud.iam', 'comms.external'].includes(c))

  const unboundedParams: string[] = []
  for (const [k, schema] of Object.entries(props)) {
    if (!schema || typeof schema !== 'object') continue
    if (schema.type === 'string' && !schema.enum && !schema.pattern && typeof schema.maxLength !== 'number') {
      unboundedParams.push(k)
    }
  }

  const propKeysLower = Object.keys(props).map((k) => k.toLowerCase())
  const missingConfirmFlag = destructive && !propKeysLower.some((k) => CONFIRM_KEYS.has(k))
  const missingAdditionalPropertiesFalse =
    Boolean(tool.inputSchema) && tool.inputSchema?.additionalProperties !== false

  let severity: Severity = 'LOW'
  if (capabilities.includes('shell.exec') || capabilities.includes('cloud.iam') || capabilities.includes('secrets.read')) {
    severity = 'HIGH'
  } else if (destructive || capabilities.includes('network.outbound')) {
    severity = 'MEDIUM'
  }

  return {
    name: tool.name,
    capabilities,
    destructive,
    unboundedParams,
    missingConfirmFlag,
    missingAdditionalPropertiesFalse,
    severity,
  }
}

function maxSeverity(a: Severity, b: Severity): Severity {
  return SEVERITY_ORDER[a] >= SEVERITY_ORDER[b] ? a : b
}

export function analyzeManifest(manifest: McpManifestInput): PolicyScanResult {
  const serverName = manifest.serverName || 'unnamed-mcp-server'
  const analyses = manifest.tools.map(classifyTool)
  const findings: Finding[] = []
  const capToTools = new Map<Capability, string[]>()

  for (const a of analyses) {
    for (const c of a.capabilities) {
      const list = capToTools.get(c) ?? []
      list.push(a.name)
      capToTools.set(c, list)
    }
  }

  const allCaps = [...capToTools.keys()].sort()
  let findingCounter = 1
  const toxicEdges: GraphEdge[] = []

  // 1. Toxic capability combinations
  for (const rule of TOXIC_RULES) {
    const leftMatched = rule.left.filter((c) => capToTools.has(c))
    const rightMatched = rule.right.filter((c) => capToTools.has(c))
    if (leftMatched.length > 0 && rightMatched.length > 0) {
      const tools = [...new Set([...leftMatched, ...rightMatched].flatMap((c) => capToTools.get(c) ?? []))]
      findings.push({
        id: `SG-${String(findingCounter++).padStart(3, '0')}`,
        code: rule.code,
        severity: rule.severity,
        title: rule.title,
        tools,
        capabilities: [...new Set([...leftMatched, ...rightMatched])],
        rationale: rule.rationale,
        remediation: rule.remediation,
      })
      for (const lc of leftMatched) {
        for (const rc of rightMatched) {
          toxicEdges.push({ from: `cap:${lc}`, to: `cap:${rc}`, kind: 'toxic', label: rule.shortLabel })
        }
      }
      for (const a of analyses) {
        if (tools.includes(a.name)) {
          a.severity = maxSeverity(a.severity, rule.severity)
        }
      }
    }
  }

  // 2. Per-tool schema & description hygiene
  for (let i = 0; i < manifest.tools.length; i++) {
    const tool = manifest.tools[i]
    const a = analyses[i]
    const highRiskCap = a.capabilities.some((c) =>
      ['shell.exec', 'db.write', 'fs.write', 'network.outbound', 'secrets.read', 'cloud.iam'].includes(c)
    )

    if (OVERBROAD_RE.test(`${tool.description ?? ''}`)) {
      findings.push({
        id: `SG-${String(findingCounter++).padStart(3, '0')}`,
        code: 'OVERBROAD_DESCRIPTION',
        severity: highRiskCap ? 'HIGH' : 'MEDIUM',
        title: `Overbroad scope wording in "${tool.name}"`,
        tools: [tool.name],
        capabilities: a.capabilities,
        rationale: 'Tool description advertises unrestricted, wildcard, arbitrary, or raw access.',
        remediation: 'Narrow the tool contract to explicit allowlisted targets, commands, or read-only operations.',
      })
      a.severity = maxSeverity(a.severity, highRiskCap ? 'HIGH' : 'MEDIUM')
    }

    if (highRiskCap && a.unboundedParams.length > 0) {
      findings.push({
        id: `SG-${String(findingCounter++).padStart(3, '0')}`,
        code: 'UNBOUNDED_STRING_INPUT',
        severity: a.capabilities.includes('shell.exec') || a.capabilities.includes('db.write') ? 'HIGH' : 'MEDIUM',
        title: `Unbounded string parameter(s) on "${tool.name}"`,
        tools: [tool.name],
        capabilities: a.capabilities,
        rationale: `Parameters (${a.unboundedParams.join(', ')}) accept arbitrary strings without enum, regex pattern, or maxLength bounds.`,
        remediation: 'Add explicit enum values, strict regex patterns, or maxLength caps to block injection and oversized payloads.',
      })
    }

    if (a.missingConfirmFlag) {
      findings.push({
        id: `SG-${String(findingCounter++).padStart(3, '0')}`,
        code: 'MISSING_CONFIRMATION_GATE',
        severity: 'MEDIUM',
        title: `State-changing tool "${tool.name}" lacks dry-run/confirmation control`,
        tools: [tool.name],
        capabilities: a.capabilities,
        rationale: 'Destructive or externally visible actions run without an explicit dry_run or human confirmation parameter.',
        remediation: 'Add a required confirm/dry_run gate or enforce human-in-the-loop approval in the host runtime.',
      })
    }

    if (a.missingAdditionalPropertiesFalse) {
      findings.push({
        id: `SG-${String(findingCounter++).padStart(3, '0')}`,
        code: 'SCHEMA_ALLOWS_EXTRA_PROPS',
        severity: 'LOW',
        title: `Open input schema on "${tool.name}"`,
        tools: [tool.name],
        capabilities: a.capabilities,
        rationale: 'inputSchema omits additionalProperties: false, permitting unexpected arguments during tool invocation.',
        remediation: 'Set "additionalProperties": false on the tool inputSchema object.',
      })
    }
  }

  findings.sort((x, y) => SEVERITY_ORDER[y.severity] - SEVERITY_ORDER[x.severity] || x.id.localeCompare(y.id))

  // 3. Deterministic risk score (0–100)
  const capScore = Math.min(35, Math.round(allCaps.reduce((s, c) => s + (CAP_WEIGHT[c] ?? 6), 0) * 0.4))
  const criticalCount = findings.filter((f) => f.severity === 'CRITICAL').length
  const highCount = findings.filter((f) => f.severity === 'HIGH').length
  const mediumCount = findings.filter((f) => f.severity === 'MEDIUM').length
  const lowCount = findings.filter((f) => f.severity === 'LOW').length
  const riskScore = Math.min(100, capScore + criticalCount * 22 + highCount * 11 + mediumCount * 5 + lowCount * 2)

  const grade: PolicyScanResult['grade'] =
    riskScore >= 80 ? 'F' : riskScore >= 60 ? 'D' : riskScore >= 40 ? 'C' : riskScore >= 20 ? 'B' : 'A'

  // 4. Graph nodes & edges
  const nodes: GraphNode[] = [
    ...analyses.map((a) => ({ id: `tool:${a.name}`, label: a.name, kind: 'tool' as const, severity: a.severity })),
    ...allCaps.map((c) => {
      const hasCritToxic = findings.some(
        (f) => f.severity === 'CRITICAL' && f.code.startsWith('TOXIC_') && f.capabilities.includes(c)
      )
      const capSev: Severity = hasCritToxic
        ? 'CRITICAL'
        : toxicEdges.some((e) => e.from === `cap:${c}` || e.to === `cap:${c}`)
          ? 'HIGH'
          : ['shell.exec', 'secrets.read', 'cloud.iam'].includes(c)
            ? 'HIGH'
            : 'MEDIUM'
      return { id: `cap:${c}`, label: c, kind: 'capability' as const, severity: capSev }
    }),
  ]

  const edges: GraphEdge[] = [
    ...analyses.flatMap((a) =>
      a.capabilities.map((c) => ({ from: `tool:${a.name}`, to: `cap:${c}`, kind: 'grants' as const }))
    ),
    ...toxicEdges,
  ]

  // 5. Least-privilege policy recommendation & diff
  const policyTools: Record<string, LeastPrivilegeToolPolicy> = {}
  const diffLines: Array<{ type: 'ctx' | 'del' | 'add'; text: string }> = [
    { type: 'ctx', text: `{` },
    { type: 'ctx', text: `  "server": "${serverName}",` },
    { type: 'del', text: `  "defaultAction": "allow",` },
    { type: 'add', text: `  "defaultAction": "deny",` },
    { type: 'del', text: `  "networkEgress": "unrestricted",` },
    {
      type: 'add',
      text: `  "networkEgress": "${allCaps.includes('network.outbound') ? 'allowlist_required' : 'deny_all'}",`,
    },
  ]

  for (const a of analyses) {
    const needsApproval = a.destructive || a.severity === 'CRITICAL'
    const constraints: string[] = ['additionalProperties: false']
    if (a.capabilities.includes('fs.read') || a.capabilities.includes('fs.write')) {
      constraints.push('restrict_path_prefix: ./workspace (deny .env, .secrets, .ssh)')
    }
    if (a.capabilities.includes('network.outbound')) {
      constraints.push('egress_allowlist: explicit HTTPS hosts only (block RFC1918 / IMDS 169.254.169.254)')
    }
    if (a.capabilities.includes('shell.exec')) {
      constraints.push('command_allowlist: enum only (no shell metacharacters)')
    }
    if (a.capabilities.includes('db.read') || a.capabilities.includes('db.write')) {
      constraints.push('enforce_rls: true; bind scoped database role')
    }
    if (a.unboundedParams.length > 0) {
      constraints.push(`bound_params: ${a.unboundedParams.join(', ')}`)
    }
    if (needsApproval) {
      constraints.push('human_approval: required')
    }

    policyTools[a.name] = {
      action: needsApproval ? 'require_human_approval' : a.capabilities.length > 0 ? 'allow_with_guardrails' : 'allow',
      capabilities: a.capabilities,
      constraints,
      recommendedSchemaPatch: {
        additionalProperties: false,
        ...(a.missingConfirmFlag ? { requiredConfirm: { type: 'boolean', const: true } } : {}),
      },
    }

    diffLines.push({ type: 'del', text: `  "tool:${a.name}": { "action": "allow", "constraints": [] }` })
    diffLines.push({
      type: 'add',
      text: `  "tool:${a.name}": { "action": "${policyTools[a.name].action}", "constraints": ${constraints.length} }`,
    })
  }
  diffLines.push({ type: 'ctx', text: `}` })

  return {
    serverName,
    toolCount: analyses.length,
    riskScore,
    grade,
    summary: {
      critical: criticalCount,
      high: highCount,
      medium: mediumCount,
      low: lowCount,
      capabilitiesDetected: allCaps,
      toxicPaths: toxicEdges.length,
    },
    tools: analyses,
    findings,
    graph: { nodes, edges },
    recommendedPolicy: {
      schemaVersion: 'scopegate/v1',
      server: serverName,
      defaultAction: 'deny',
      networkEgress: allCaps.includes('network.outbound') ? 'allowlist_required' : 'deny_all',
      tools: policyTools,
    },
    policyDiffLines: diffLines,
  }
}

/**
 * Deterministically hardens an MCP manifest's tool schemas (decision-support helper):
 * - closes open objects with additionalProperties: false
 * - bounds unbounded string parameters with maxLength/pattern
 * - adds a required confirm boolean gate on destructive tools missing one
 */
export function hardenManifest(manifest: McpManifestInput): {
  manifest: McpManifestInput
  changes: string[]
} {
  const changes: string[] = []
  const hardenedTools: McpToolInput[] = manifest.tools.map((tool) => {
    const analysis = classifyTool(tool)
    const schema: McpToolSchema = tool.inputSchema
      ? {
          ...tool.inputSchema,
          type: tool.inputSchema.type ?? 'object',
          properties: { ...(tool.inputSchema.properties ?? {}) },
          required: [...(tool.inputSchema.required ?? [])],
        }
      : { type: 'object', properties: {}, required: [] }

    if (schema.additionalProperties !== false) {
      schema.additionalProperties = false
      changes.push(`${tool.name}: set additionalProperties: false`)
    }

    const props = schema.properties ?? {}
    for (const param of analysis.unboundedParams) {
      const existing = props[param] ?? { type: 'string' }
      props[param] = {
        ...existing,
        type: 'string',
        maxLength: existing.maxLength ?? 120,
        pattern: existing.pattern ?? '^[a-zA-Z0-9_./:-]+$',
      }
      changes.push(`${tool.name}.${param}: added maxLength 120 + allowlist pattern`)
    }

    if (analysis.missingConfirmFlag) {
      props.confirm = { type: 'boolean', description: 'Explicit human approval required before execution.' }
      const req = schema.required ?? []
      if (!req.includes('confirm')) req.push('confirm')
      schema.required = req
      changes.push(`${tool.name}: added required confirm boolean gate`)
    }

    schema.properties = props
    return { ...tool, inputSchema: schema }
  })

  return {
    manifest: { ...manifest, tools: hardenedTools },
    changes,
  }
}

/**
 * Applies a deterministic single-finding remediation patch to one finding's tool(s).
 */
export function applyFindingFix(
  manifest: McpManifestInput,
  finding: Finding
): { manifest: McpManifestInput; applied: boolean; summary: string } {
  let applied = false
  let summary = ''
  const targetTools = new Set(finding.tools)

  const tools = manifest.tools.map((tool) => {
    if (!targetTools.has(tool.name)) return tool
    const schema: McpToolSchema = tool.inputSchema
      ? {
          ...tool.inputSchema,
          type: tool.inputSchema.type ?? 'object',
          properties: { ...(tool.inputSchema.properties ?? {}) },
          required: [...(tool.inputSchema.required ?? [])],
        }
      : { type: 'object', properties: {}, required: [] }

    if (finding.code === 'SCHEMA_ALLOWS_EXTRA_PROPS' && schema.additionalProperties !== false) {
      schema.additionalProperties = false
      applied = true
      summary = `Set additionalProperties: false on ${tool.name}`
    } else if (finding.code === 'UNBOUNDED_STRING_INPUT') {
      const props = schema.properties ?? {}
      const analysis = classifyTool(tool)
      for (const p of analysis.unboundedParams) {
        props[p] = {
          ...(props[p] ?? { type: 'string' }),
          type: 'string',
          maxLength: 120,
          pattern: '^[a-zA-Z0-9_./:-]+$',
        }
        applied = true
      }
      schema.properties = props
      summary = `Bounded string parameter(s) on ${tool.name}`
    } else if (finding.code === 'MISSING_CONFIRMATION_GATE') {
      const props = schema.properties ?? {}
      props.confirm = { type: 'boolean', description: 'Explicit human approval required.' }
      const req = schema.required ?? []
      if (!req.includes('confirm')) req.push('confirm')
      schema.properties = props
      schema.required = req
      applied = true
      summary = `Added required confirm gate on ${tool.name}`
    } else {
      return tool
    }

    return { ...tool, inputSchema: schema }
  })

  return { manifest: { ...manifest, tools }, applied, summary }
}
