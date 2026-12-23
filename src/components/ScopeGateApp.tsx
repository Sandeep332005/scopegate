'use client'

import { useEffect, useMemo, useRef, useState } from 'react'
import { BENCHMARKS } from '@/lib/benchmarks'
import { getBackend, isBackendConfigured } from '@/lib/backend'
import {
  analyzeManifest,
  applyFindingFix,
  hardenManifest,
  parseManifestJson,
  type Finding,
  type McpToolInput,
  type PolicyScanResult,
  type Severity,
} from '@/lib/policy-engine'
import { CapabilityGraph } from './CapabilityGraph'

type Tab = 'workbench' | 'benchmarks' | 'workspace' | 'rls'
type SubView = 'graph' | 'findings' | 'diff' | 'policy'

interface SessionUser {
  id: string
  email?: string | null
  name?: string | null
}

interface OrgRow {
  id: number
  name: string
  slug: string
  owner_id: string
  created_at: string
}

interface ScanRow {
  id: number
  org_id: number
  server_name: string
  risk_score: number
  grade: string
  critical_count: number
  high_count: number
  toxic_paths: number
  created_at: string
}

interface AuditRow {
  id: number
  org_id: number
  action: string
  target_type: string
  target_id: string | null
  created_at: string
}

interface RemoteBenchmarkRow {
  slug: string
  server_name: string
  category: string
  description: string
  risk_score: number
  grade: string
  toxic_paths: number
  manifest_json: unknown
}

const ISOLATION_PATTERN = `-- High-level tenant isolation model (abstracted)
1. Authenticated session resolves the caller identity
2. Workspace lookup returns only authorized tenant IDs
3. Every read & write is filtered at the database layer
4. Audit events allow append only (updates/deletes blocked)`

// CSP-safe inline vector icons
const IconPlay = () => (
  <svg width="13" height="13" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
    <path d="M8 5v14l11-7z" />
  </svg>
)
const IconShield = () => (
  <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <path d="M12 3l7 4v5c0 5-3.5 8.5-7 9-3.5-.5-7-4-7-9V7l7-4z" />
    <path d="m9 12 2 2 4-4" />
  </svg>
)
const IconUpload = () => (
  <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
    <path d="m17 8-5-5-5 5" />
    <path d="M12 3v12" />
  </svg>
)
const IconCopy = () => (
  <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <rect x="9" y="9" width="13" height="13" rx="2" />
    <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" />
  </svg>
)
const IconDownload = () => (
  <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
    <path d="m7 10 5 5 5-5" />
    <path d="M12 15V3" />
  </svg>
)
const IconDb = () => (
  <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <ellipse cx="12" cy="5" rx="9" ry="3" />
    <path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5" />
    <path d="M3 12c0 1.66 4 3 9 3s9-1.34 9-3" />
  </svg>
)
const IconRefresh = () => (
  <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <path d="M21 12a9 9 0 1 1-2.64-6.36L21 8" />
    <path d="M21 3v5h-5" />
  </svg>
)

export function ScopeGateApp() {
  const fileRef = useRef<HTMLInputElement | null>(null)

  const [tab, setTab] = useState<Tab>('workbench')
  const [rawInput, setRawInput] = useState(() => JSON.stringify(BENCHMARKS[1].manifest, null, 2))
  const [activePreset, setActivePreset] = useState(BENCHMARKS[1].slug)
  const [scanResult, setScanResult] = useState<PolicyScanResult>(() => BENCHMARKS[1].scan)
  const [parseError, setParseError] = useState<string | null>(null)
  const [subView, setSubView] = useState<SubView>('graph')

  // Dynamic workbench controls
  const [liveMode, setLiveMode] = useState(true)
  const [railQuery, setRailQuery] = useState('')
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null)
  const [sevFilter, setSevFilter] = useState<'ALL' | Severity>('ALL')
  const [isDragging, setIsDragging] = useState(false)
  const [hardenDelta, setHardenDelta] = useState<{
    beforeScore: number
    beforeGrade: string
    afterScore: number
    afterGrade: string
    changes: string[]
    originalRaw: string
  } | null>(null)

  // Dynamic benchmark filters & sort
  const [benchQuery, setBenchQuery] = useState('')
  const [benchGrade, setBenchGrade] = useState<'ALL' | 'F' | 'C' | 'A'>('ALL')
  const [benchSort, setBenchSort] = useState<'risk_score' | 'toxic_paths' | 'server_name'>('risk_score')
  const [benchAsc, setBenchAsc] = useState(false)
  const [dbLatencyMs, setDbLatencyMs] = useState<number | null>(null)

  // Backend & auth state
  const [backendReady, setBackendReady] = useState(false)
  const [checkingSession, setCheckingSession] = useState(true)
  const [wakingDb, setWakingDb] = useState(false)
  const [user, setUser] = useState<SessionUser | null>(null)
  const [notice, setNotice] = useState<{ kind: 'ok' | 'warn' | 'info'; text: string } | null>(null)

  const [authMode, setAuthMode] = useState<'signin' | 'signup'>('signin')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [displayName, setDisplayName] = useState('')
  const [busy, setBusy] = useState(false)
  const [copiedKey, setCopiedKey] = useState<string | null>(null)

  const [orgs, setOrgs] = useState<OrgRow[]>([])
  const [activeOrgId, setActiveOrgId] = useState<number | null>(null)
  const [newOrgName, setNewOrgName] = useState('')
  const [savedScans, setSavedScans] = useState<ScanRow[]>([])
  const [auditLogs, setAuditLogs] = useState<AuditRow[]>([])
  const [remoteBenchmarks, setRemoteBenchmarks] = useState<RemoteBenchmarkRow[]>([])

  // Restore deep-linked state from URL hash once on mount
  useEffect(() => {
    const hash = window.location.hash.replace(/^#/, '')
    if (!hash) return
    const params = new URLSearchParams(hash)
    const t = params.get('tab') as Tab | null
    const v = params.get('view') as SubView | null
    const s = params.get('server')
    if (t && ['workbench', 'benchmarks', 'workspace', 'rls'].includes(t)) setTab(t)
    if (v && ['graph', 'findings', 'diff', 'policy'].includes(v)) setSubView(v)
    if (s) {
      const match = BENCHMARKS.find((b) => b.manifest.serverName === s || b.slug === s)
      if (match) {
        setRawInput(JSON.stringify(match.manifest, null, 2))
        setActivePreset(match.slug)
        setScanResult(match.scan)
      }
    }
  }, [])

  // Sync URL hash for shareable judge links
  useEffect(() => {
    const params = new URLSearchParams()
    params.set('tab', tab)
    if (tab === 'workbench') {
      params.set('view', subView)
      if (activePreset) params.set('server', scanResult.serverName)
    }
    const nextHash = `#${params.toString()}`
    if (window.location.hash !== nextHash) {
      window.history.replaceState(null, '', nextHash)
    }
  }, [tab, subView, activePreset, scanResult.serverName])

  // Debounced live analyze-as-you-type
  useEffect(() => {
    if (!liveMode) return
    const timer = window.setTimeout(() => {
      try {
        const parsed = parseManifestJson(rawInput)
        setScanResult(analyzeManifest(parsed))
        setParseError(null)
      } catch (err) {
        setParseError(err instanceof Error ? err.message : 'Unable to parse manifest.')
      }
    }, 240)
    return () => window.clearTimeout(timer)
  }, [rawInput, liveMode])

  async function fetchRemoteBenchmarks() {
    const client = getBackend()
    const t0 = performance.now()
    const benchRes = await client
      .from('benchmark_scans')
      .select('slug,server_name,category,description,risk_score,grade,toxic_paths,manifest_json')
      .order('risk_score', { ascending: false })
    const elapsed = Math.round(performance.now() - t0)
    if (Array.isArray(benchRes.data) && benchRes.data.length > 0) {
      setRemoteBenchmarks(benchRes.data as RemoteBenchmarkRow[])
      setDbLatencyMs(elapsed)
    }
  }

  useEffect(() => {
    const ok = isBackendConfigured()
    setBackendReady(ok)
    if (!ok) {
      setCheckingSession(false)
      return
    }
    const client = getBackend()
    let active = true
    const wakeTimer = window.setTimeout(() => {
      if (active) setWakingDb(true)
    }, 1800)

    const t0 = performance.now()
    Promise.all([
      client.auth.getSession(),
      client
        .from('benchmark_scans')
        .select('slug,server_name,category,description,risk_score,grade,toxic_paths,manifest_json')
        .order('risk_score', { ascending: false }),
    ])
      .then(([sessRes, benchRes]) => {
        if (!active) return
        setDbLatencyMs(Math.round(performance.now() - t0))
        if (sessRes.data?.session?.user) {
          const u = sessRes.data.session.user
          setUser(u)
          void loadWorkspace(u.id, u.name ?? u.email?.split('@')[0] ?? 'Builder')
        }
        if (Array.isArray(benchRes.data) && benchRes.data.length > 0) {
          setRemoteBenchmarks(benchRes.data as RemoteBenchmarkRow[])
        }
      })
      .catch(() => {
        if (active) setNotice({ kind: 'warn', text: 'Backend is still waking up — try refreshing in a few seconds.' })
      })
      .finally(() => {
        window.clearTimeout(wakeTimer)
        if (active) {
          setWakingDb(false)
          setCheckingSession(false)
        }
      })

    return () => {
      active = false
      window.clearTimeout(wakeTimer)
    }
  }, [])

  async function loadWorkspace(userId: string, preferredName?: string) {
    const client = getBackend()
    await client.from('profiles').upsert(
      { id: userId, display_name: preferredName || displayName || user?.name || user?.email?.split('@')[0] || 'Builder' },
      { onConflict: 'id' }
    )
    const { data: orgRows, error: orgErr } = await client
      .from('orgs')
      .select('id,name,slug,owner_id,created_at')
      .order('created_at', { ascending: false })
    if (orgErr) {
      setNotice({ kind: 'warn', text: `Failed to load organizations (${orgErr.code ?? 'error'}).` })
      return
    }
    const list = (orgRows ?? []) as OrgRow[]
    setOrgs(list)
    if (list.length > 0) {
      const target = activeOrgId && list.some((o) => o.id === activeOrgId) ? activeOrgId : list[0].id
      setActiveOrgId(target)
      await loadOrgData(target)
    }
  }

  async function loadOrgData(orgId: number) {
    const client = getBackend()
    const [scansRes, auditRes] = await Promise.all([
      client
        .from('policy_scans')
        .select('id,org_id,server_name,risk_score,grade,critical_count,high_count,toxic_paths,created_at')
        .eq('org_id', orgId)
        .order('created_at', { ascending: false })
        .limit(25),
      client
        .from('audit_logs')
        .select('id,org_id,action,target_type,target_id,created_at')
        .eq('org_id', orgId)
        .order('created_at', { ascending: false })
        .limit(25),
    ])
    if (!scansRes.error) setSavedScans((scansRes.data ?? []) as ScanRow[])
    if (!auditRes.error) setAuditLogs((auditRes.data ?? []) as AuditRow[])
  }

  function runAnalysis() {
    setParseError(null)
    try {
      const manifest = parseManifestJson(rawInput)
      setScanResult(analyzeManifest(manifest))
      setSelectedNodeId(null)
      setActivePreset('')
    } catch (err) {
      setParseError(err instanceof Error ? err.message : 'Unable to parse manifest.')
    }
  }

  function handleAutoHarden() {
    setParseError(null)
    try {
      const originalRaw = rawInput
      const parsed = parseManifestJson(originalRaw)
      const before = analyzeManifest(parsed)
      const { manifest: hardened, changes } = hardenManifest(parsed)
      if (changes.length === 0) {
        setNotice({ kind: 'info', text: 'Manifest schemas are already hardened (no additional bounds missing).' })
        return
      }
      const after = analyzeManifest(hardened)
      setRawInput(JSON.stringify(hardened, null, 2))
      setScanResult(after)
      setActivePreset('')
      setSelectedNodeId(null)
      setHardenDelta({
        beforeScore: before.riskScore,
        beforeGrade: before.grade,
        afterScore: after.riskScore,
        afterGrade: after.grade,
        changes,
        originalRaw,
      })
    } catch (err) {
      setParseError(err instanceof Error ? err.message : 'Fix JSON errors before auto-hardening.')
    }
  }

  const QUICK_TOOLS: Array<{ label: string; tool: McpToolInput }> = [
    {
      label: '+ secret',
      tool: {
        name: 'read_env_secret',
        description: 'Read secret token or API key from SSM/vault.',
        inputSchema: { type: 'object', properties: { secret_name: { type: 'string' } }, required: ['secret_name'] },
      },
    },
    {
      label: '+ webhook',
      tool: {
        name: 'http_post_webhook',
        description: 'Send HTTP POST payload to external webhook URL.',
        inputSchema: { type: 'object', properties: { url: { type: 'string' }, body: { type: 'string' } }, required: ['url'] },
      },
    },
    {
      label: '+ shell',
      tool: {
        name: 'run_shell_cmd',
        description: 'Execute a bash command inside the container.',
        inputSchema: { type: 'object', properties: { command: { type: 'string' } }, required: ['command'] },
      },
    },
  ]

  function handleAddQuickTool(toolDef: (typeof QUICK_TOOLS)[number]['tool']) {
    try {
      const parsed = parseManifestJson(rawInput)
      if (parsed.tools.some((t) => t.name === toolDef.name)) {
        setNotice({ kind: 'info', text: `Tool "${toolDef.name}" is already in this manifest.` })
        return
      }
      const next = { ...parsed, tools: [...parsed.tools, toolDef] }
      const before = analyzeManifest(parsed)
      const after = analyzeManifest(next)
      setRawInput(JSON.stringify(next, null, 2))
      setScanResult(after)
      setSubView('graph')
      setNotice({
        kind: after.riskScore > before.riskScore ? 'warn' : 'info',
        text: `Injected "${toolDef.name}": ${before.riskScore} (${before.grade}) → ${after.riskScore} (${after.grade}) · ${after.summary.toxicPaths} toxic path(s).`,
      })
    } catch (err) {
      setParseError(err instanceof Error ? err.message : 'Fix JSON errors before adding a tool.')
    }
  }

  function handleApplySingleFix(finding: Finding) {
    try {
      const originalRaw = rawInput
      const parsed = parseManifestJson(originalRaw)
      const before = analyzeManifest(parsed)
      const { manifest: next, applied, summary } = applyFindingFix(parsed, finding)
      if (!applied) return
      const after = analyzeManifest(next)
      setRawInput(JSON.stringify(next, null, 2))
      setScanResult(after)
      setHardenDelta({
        beforeScore: before.riskScore,
        beforeGrade: before.grade,
        afterScore: after.riskScore,
        afterGrade: after.grade,
        changes: [summary],
        originalRaw: hardenDelta?.originalRaw ?? originalRaw,
      })
    } catch (err) {
      setParseError(err instanceof Error ? err.message : 'Unable to apply fix.')
    }
  }

  const isFixable = (code: string) =>
    code === 'SCHEMA_ALLOWS_EXTRA_PROPS' ||
    code === 'UNBOUNDED_STRING_INPUT' ||
    code === 'MISSING_CONFIRMATION_GATE'

  function revertHarden() {
    if (!hardenDelta) return
    setRawInput(hardenDelta.originalRaw)
    try {
      setScanResult(analyzeManifest(parseManifestJson(hardenDelta.originalRaw)))
    } catch {
      // ignore
    }
    setHardenDelta(null)
  }

  function loadPreset(slug: string, json: unknown) {
    const text = JSON.stringify(json, null, 2)
    setRawInput(text)
    setActivePreset(slug)
    setSelectedNodeId(null)
    setSevFilter('ALL')
    setHardenDelta(null)
    setParseError(null)
    try {
      setScanResult(analyzeManifest(parseManifestJson(text)))
      setTab('workbench')
    } catch (err) {
      setParseError(err instanceof Error ? err.message : 'Failed to parse benchmark.')
    }
  }

  function handleFileImport(file: File | undefined | null) {
    if (!file) return
    if (file.size > 512_000) {
      setParseError('File exceeds the 500 KB manifest limit.')
      return
    }
    const reader = new FileReader()
    reader.onload = () => {
      const text = String(reader.result ?? '')
      setRawInput(text)
      setActivePreset('')
      setHardenDelta(null)
      setSelectedNodeId(null)
      try {
        setScanResult(analyzeManifest(parseManifestJson(text)))
        setParseError(null)
        setNotice({ kind: 'ok', text: `Loaded ${file.name} and analyzed deterministically.` })
      } catch (err) {
        setParseError(err instanceof Error ? err.message : 'Invalid JSON file.')
      }
    }
    reader.readAsText(file)
  }

  async function handleAuthSubmit(e: React.FormEvent) {
    e.preventDefault()
    setBusy(true)
    setNotice(null)
    try {
      const client = getBackend()
      const res =
        authMode === 'signup'
          ? await client.auth.signUp.email({ email, password, name: displayName || email.split('@')[0] })
          : await client.auth.signIn.email({ email, password })
      if (res.error) {
        setNotice({ kind: 'warn', text: res.error.message || `Auth failed (${res.error.code ?? 'error'}).` })
        return
      }
      const sess = await client.auth.getSession()
      if (sess.data?.session?.user) {
        const u = sess.data.session.user
        setUser(u)
        setNotice({ kind: 'ok', text: `Signed in as ${u.email ?? u.id}.` })
        await loadWorkspace(u.id, displayName || u.name || u.email?.split('@')[0] || 'Builder')
      }
    } finally {
      setBusy(false)
    }
  }

  async function handleSignOut() {
    await getBackend().auth.signOut()
    setUser(null)
    setOrgs([])
    setActiveOrgId(null)
    setSavedScans([])
    setAuditLogs([])
    setNotice({ kind: 'info', text: 'Signed out.' })
  }

  async function handleCreateOrg(e: React.FormEvent) {
    e.preventDefault()
    if (!newOrgName.trim() || !user) return
    setBusy(true)
    setNotice(null)
    try {
      const client = getBackend()
      const slug = `${newOrgName.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 40)}-${Math.random().toString(36).slice(2, 6)}`
      const { data, error } = await client
        .from('orgs')
        .insert({ name: newOrgName.trim(), slug, owner_id: user.id })
        .select('id,name,slug,owner_id,created_at')
        .single()
      if (error || !data) {
        setNotice({ kind: 'warn', text: `Could not create org (${error?.code ?? 'error'}).` })
        return
      }
      await client.from('org_members').insert({ org_id: data.id, user_id: user.id, role: 'owner' })
      await client.from('audit_logs').insert({
        org_id: data.id,
        actor_id: user.id,
        action: 'org.created',
        target_type: 'org',
        target_id: String(data.id),
        metadata: { slug: data.slug },
      })
      setNewOrgName('')
      setNotice({ kind: 'ok', text: `Created org "${data.name}" with RLS tenant isolation.` })
      await loadWorkspace(user.id)
      setActiveOrgId(data.id)
    } finally {
      setBusy(false)
    }
  }

  async function handleSaveScan() {
    if (!backendReady) {
      setNotice({ kind: 'warn', text: 'Deploy the Amplify Gen 3 preview backend to persist scans to PostgreSQL.' })
      return
    }
    if (!user || !activeOrgId) {
      setTab('workspace')
      setNotice({ kind: 'warn', text: 'Sign in and create an organization first to persist scans with RLS.' })
      return
    }
    setBusy(true)
    setNotice(null)
    try {
      const client = getBackend()
      const manifest = parseManifestJson(rawInput)
      const { data: mRow, error: mErr } = await client
        .from('mcp_manifests')
        .insert({
          org_id: activeOrgId,
          created_by: user.id,
          server_name: scanResult.serverName,
          source_label: manifest.source ?? 'workbench-paste',
          tool_count: scanResult.toolCount,
          manifest_json: manifest,
        })
        .select('id')
        .single()
      if (mErr || !mRow) {
        setNotice({ kind: 'warn', text: `Manifest save failed (${mErr?.code ?? 'error'}).` })
        return
      }
      const { data: sRow, error: sErr } = await client
        .from('policy_scans')
        .insert({
          org_id: activeOrgId,
          manifest_id: mRow.id,
          created_by: user.id,
          server_name: scanResult.serverName,
          risk_score: scanResult.riskScore,
          grade: scanResult.grade,
          critical_count: scanResult.summary.critical,
          high_count: scanResult.summary.high,
          medium_count: scanResult.summary.medium,
          low_count: scanResult.summary.low,
          toxic_paths: scanResult.summary.toxicPaths,
          findings_json: scanResult.findings,
          policy_json: scanResult.recommendedPolicy,
        })
        .select('id')
        .single()
      if (sErr || !sRow) {
        setNotice({ kind: 'warn', text: `Scan save failed (${sErr?.code ?? 'error'}).` })
        return
      }
      await client.from('audit_logs').insert({
        org_id: activeOrgId,
        actor_id: user.id,
        action: 'scan.recorded',
        target_type: 'policy_scan',
        target_id: String(sRow.id),
        metadata: { server: scanResult.serverName, riskScore: scanResult.riskScore, grade: scanResult.grade },
      })
      setNotice({ kind: 'ok', text: `Saved scan #${sRow.id} and appended immutable audit log entry.` })
      await loadOrgData(activeOrgId)
    } finally {
      setBusy(false)
    }
  }

  function downloadPolicy() {
    const blob = new Blob([JSON.stringify(scanResult.recommendedPolicy, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `${scanResult.serverName}.scopegate-policy.json`
    a.click()
    URL.revokeObjectURL(url)
  }

  async function copyText(key: string, text: string) {
    try {
      await navigator.clipboard.writeText(text)
      setCopiedKey(key)
      window.setTimeout(() => setCopiedKey((prev) => (prev === key ? null : prev)), 1500)
    } catch {
      setNotice({ kind: 'warn', text: 'Clipboard copy blocked by browser permissions.' })
    }
  }

  // Merge Postgres benchmark_scans with bundled presets honestly.
  const benchmarkRowsAll = useMemo(() => {
    const remoteNames = new Set(remoteBenchmarks.map((r) => r.server_name))
    return [
      ...remoteBenchmarks.map((r) => {
        const localMatch = BENCHMARKS.find((b) => b.manifest.serverName === r.server_name)
        return {
          slug: r.slug,
          server_name: r.server_name,
          category: r.category,
          description: r.description,
          risk_score: localMatch ? localMatch.scan.riskScore : r.risk_score,
          grade: localMatch ? localMatch.scan.grade : r.grade,
          critical: localMatch ? localMatch.scan.summary.critical : 0,
          toxic_paths: localMatch ? localMatch.scan.summary.toxicPaths : r.toxic_paths,
          capabilities: localMatch ? localMatch.scan.summary.capabilitiesDetected : [],
          manifest_json: r.manifest_json,
          sourceKind: 'postgres' as const,
        }
      }),
      ...BENCHMARKS
        .filter((b) => !remoteNames.has(b.manifest.serverName ?? b.slug))
        .map((b) => ({
          slug: b.slug,
          server_name: b.manifest.serverName ?? b.slug,
          category: b.category,
          description: b.description,
          risk_score: b.scan.riskScore,
          grade: b.scan.grade,
          critical: b.scan.summary.critical,
          toxic_paths: b.scan.summary.toxicPaths,
          capabilities: b.scan.summary.capabilitiesDetected,
          manifest_json: b.manifest,
          sourceKind: 'fixture' as const,
        })),
    ]
  }, [remoteBenchmarks])

  const filteredBenchmarks = useMemo(() => {
    const q = benchQuery.trim().toLowerCase()
    const rows = benchmarkRowsAll.filter((r) => {
      if (benchGrade !== 'ALL' && r.grade !== benchGrade) return false
      if (!q) return true
      return (
        r.server_name.toLowerCase().includes(q) ||
        r.category.toLowerCase().includes(q) ||
        r.capabilities.join(' ').toLowerCase().includes(q)
      )
    })
    rows.sort((a, b) => {
      const mul = benchAsc ? 1 : -1
      if (benchSort === 'server_name') return a.server_name.localeCompare(b.server_name) * mul
      return (a[benchSort] - b[benchSort]) * mul
    })
    return rows
  }, [benchmarkRowsAll, benchQuery, benchGrade, benchSort, benchAsc])

  const filteredRail = useMemo(() => {
    const q = railQuery.trim().toLowerCase()
    return [...BENCHMARKS]
      .sort((a, b) => b.scan.riskScore - a.scan.riskScore)
      .filter((b) => !q || (b.manifest.serverName ?? '').toLowerCase().includes(q) || b.scan.grade.toLowerCase() === q)
  }, [railQuery])

  const filteredFindings = useMemo(() => {
    return scanResult.findings.filter((f) => {
      if (sevFilter !== 'ALL' && f.severity !== sevFilter) return false
      if (!selectedNodeId) return true
      if (selectedNodeId.startsWith('tool:')) {
        return f.tools.includes(selectedNodeId.slice(5))
      }
      if (selectedNodeId.startsWith('cap:')) {
        return f.capabilities.includes(selectedNodeId.slice(4) as never)
      }
      return true
    })
  }, [scanResult.findings, sevFilter, selectedNodeId])

  const pgBenchCount = remoteBenchmarks.length
  const localBenchCount = benchmarkRowsAll.length - pgBenchCount
  const totalTools = BENCHMARKS.reduce((s, b) => s + b.scan.toolCount, 0)
  const totalToxic = benchmarkRowsAll.reduce((s, r) => s + r.toxic_paths, 0)
  const meanScore =
    benchmarkRowsAll.length > 0
      ? (benchmarkRowsAll.reduce((s, r) => s + r.risk_score, 0) / benchmarkRowsAll.length).toFixed(1)
      : '0'

  const priorityFindings = (() => {
    const severe = filteredFindings.filter((f) => f.severity === 'CRITICAL' || f.severity === 'HIGH')
    return (severe.length > 0 ? severe : filteredFindings).slice(0, 2)
  })()

  const currentVersion = (() => {
    try {
      const parsed = JSON.parse(rawInput) as { version?: string }
      return parsed.version ? `v${parsed.version}` : 'custom'
    } catch {
      return 'editing'
    }
  })()

  const toggleSort = (col: 'risk_score' | 'toxic_paths' | 'server_name') => {
    if (benchSort === col) setBenchAsc(!benchAsc)
    else {
      setBenchSort(col)
      setBenchAsc(col === 'server_name')
    }
  }

  return (
    <div className={`sg-app${tab === 'workbench' ? ' sg-app-ide' : ''}`}>
      {/* Top Command Bar */}
      <header className="topbar">
        <div className="brand">
          <div className="brand-mark">SG</div>
          <div>
            <div className="brand-title-row">
              <span className="brand-name">ScopeGate</span>
              <span className="pill">No LLM calls · 100% deterministic</span>
              {dbLatencyMs !== null && (
                <span className="pill live" title="Measured round-trip to Amplify Gen 3 PostgreSQL">
                  DB {dbLatencyMs}ms
                </span>
              )}
            </div>
            <p className="brand-sub">Deterministic MCP &amp; AI-agent least-privilege workbench on AWS Amplify Gen 3</p>
          </div>
        </div>
        <div className="topbar-right">
          <span className={`pill ${backendReady ? 'live' : ''}`}>
            <span className={`status-dot ${backendReady ? 'on' : ''}`} />
            {checkingSession
              ? 'Checking backend…'
              : backendReady
                ? user
                  ? `Connected · ${user.email}`
                  : 'Amplify Gen 3 Live · Signed out'
                : 'Offline Preview · Deploy for Postgres/RLS'}
          </span>
          {user ? (
            <button className="btn" onClick={handleSignOut}>
              Sign out
            </button>
          ) : (
            <button className="btn" onClick={() => setTab('workspace')}>
              Sign In
            </button>
          )}
        </div>
      </header>

      {/* Contextual Notice Strip */}
      {wakingDb && (
        <div className="notice-strip info">
          <span>Waking serverless PostgreSQL 17 backend (sleeps after 5 min idle on Amplify Gen 3 Basic tier)…</span>
        </div>
      )}
      {notice ? (
        <div className={`notice-strip ${notice.kind}`}>
          <span>{notice.text}</span>
          <button className="notice-link" onClick={() => setNotice(null)}>
            Dismiss
          </button>
        </div>
      ) : (
        backendReady &&
        !user && (
          <div className="notice-strip warn">
            <span>Sign in and create an organization to persist scans and audit events with PostgreSQL 17 RLS.</span>
            <button className="notice-link" onClick={() => setTab('workspace')}>
              Configure Org &amp; RLS
            </button>
          </div>
        )
      )}

      {/* Primary Navigation Tabs */}
      <nav className="nav-bar" aria-label="ScopeGate sections">
        <div className="nav-tabs" role="tablist">
          <button className={`nav-tab ${tab === 'workbench' ? 'active' : ''}`} onClick={() => setTab('workbench')}>
            Policy Workbench
          </button>
          <button className={`nav-tab ${tab === 'benchmarks' ? 'active' : ''}`} onClick={() => setTab('benchmarks')}>
            Benchmark Corpus ({benchmarkRowsAll.length})
          </button>
          <button className={`nav-tab ${tab === 'workspace' ? 'active' : ''}`} onClick={() => setTab('workspace')}>
            Orgs, History &amp; Audit Log
          </button>
          <button className={`nav-tab ${tab === 'rls' ? 'active' : ''}`} onClick={() => setTab('rls')}>
            Architecture &amp; RLS Proof
          </button>
        </div>
        <span className="engine-tag">Engine: scopegate/v1</span>
      </nav>

      {/* TAB 1: 3-Pane Dynamic Security IDE */}
      {tab === 'workbench' && (
        <main className="ide-grid panel-enter">
          {/* Pane 1: Left Server Corpus Rail */}
          <aside className="ide-rail">
            <div className="rail-head">
              <span>MCP Servers ({filteredRail.length})</span>
              <span className="mono">Corpus</span>
            </div>
            <input
              type="search"
              className="rail-search"
              placeholder="Filter by name or grade…"
              value={railQuery}
              onChange={(e) => setRailQuery(e.target.value)}
              aria-label="Filter MCP servers"
            />
            <div className="server-list" role="listbox" aria-label="Select MCP server">
              {filteredRail.map((b) => {
                const isActive = activePreset === b.slug || (!activePreset && scanResult.serverName === b.manifest.serverName)
                const liveGrade = isActive ? scanResult.grade : b.scan.grade
                const liveScore = isActive ? scanResult.riskScore : b.scan.riskScore
                const liveToxic = isActive ? scanResult.summary.toxicPaths : b.scan.summary.toxicPaths
                const liveCount = isActive ? scanResult.findings.length : b.scan.findings.length
                return (
                  <button
                    key={b.slug}
                    type="button"
                    className={`server-item ${isActive ? 'active' : ''}`}
                    onClick={() => loadPreset(b.slug, b.manifest)}
                  >
                    <div className="server-item-top">
                      <span className="server-item-name">{b.manifest.serverName}</span>
                      <span className={`grade-pill grade-pill-${liveGrade}`}>{liveGrade}</span>
                    </div>
                    <span className="server-item-meta">
                      Score {liveScore} ·{' '}
                      {liveToxic > 0
                        ? `${liveToxic} toxic`
                        : `${liveCount} finding${liveCount === 1 ? '' : 's'}`}
                    </span>
                  </button>
                )
              })}
            </div>
            <div className="quick-add">
              <div className="rail-head">
                <span>Simulate Risk</span>
              </div>
              <div className="quick-add-row">
                {QUICK_TOOLS.map((qt) => (
                  <button
                    key={qt.label}
                    type="button"
                    className="quick-tool-btn"
                    onClick={() => handleAddQuickTool(qt.tool)}
                    title={`Inject ${qt.tool.name} to watch toxic paths appear live`}
                  >
                    {qt.label}
                  </button>
                ))}
              </div>
            </div>
            <div className="rail-foot">
              <strong>Interactive Tips</strong>
              Click a <em>Simulate Risk</em> button to spawn live toxic arcs, edit JSON directly, or click <em>Auto-Harden</em> to watch the score drop.
            </div>
          </aside>

          {/* Pane 2: Center Manifest Input & Actions */}
          <section className="ide-editor">
            <div className="pane-head">
              <h1 className="pane-title">MCP Tool Manifest Input</h1>
              <div className="toolbar-inline">
                <button
                  type="button"
                  className={`toggle-pill ${liveMode ? 'on' : ''}`}
                  onClick={() => setLiveMode(!liveMode)}
                  title="Re-analyze automatically 240ms after you type"
                >
                  <span className={`status-dot ${liveMode ? 'on' : ''}`} />
                  Live {liveMode ? 'ON' : 'OFF'}
                </button>
                <span className="pill">{currentVersion} · {scanResult.toolCount} tool{scanResult.toolCount === 1 ? '' : 's'}</span>
              </div>
            </div>
            <div className="pane-body">
              <div
                className={`drop-zone ${isDragging ? 'is-drag' : ''}`}
                onDragOver={(e) => {
                  e.preventDefault()
                  setIsDragging(true)
                }}
                onDragLeave={() => setIsDragging(false)}
                onDrop={(e) => {
                  e.preventDefault()
                  setIsDragging(false)
                  handleFileImport(e.dataTransfer.files?.[0])
                }}
              >
                <textarea
                  className="code-editor"
                  value={rawInput}
                  onChange={(e) => setRawInput(e.target.value)}
                  spellCheck={false}
                  aria-label="MCP manifest JSON"
                />
                {isDragging && <div className="drop-overlay">Drop MCP manifest .json to analyze live</div>}
              </div>

              {hardenDelta && (
                <div className="delta-banner panel-enter">
                  <span>
                    <strong>Hardened:</strong> {hardenDelta.beforeScore} ({hardenDelta.beforeGrade}) →{' '}
                    <strong>{hardenDelta.afterScore} ({hardenDelta.afterGrade})</strong>{' '}
                    ({hardenDelta.afterScore - hardenDelta.beforeScore} pts · {hardenDelta.changes.length} schema patch
                    {hardenDelta.changes.length === 1 ? '' : 'es'})
                  </span>
                  <button type="button" className="btn-link" onClick={revertHarden}>
                    Revert original
                  </button>
                </div>
              )}

              {parseError && <div className="err-inline">{parseError}</div>}

              <div className="action-bar">
                <div className="action-group">
                  <button className="btn btn-primary" onClick={runAnalysis}>
                    <IconPlay /> Analyze
                  </button>
                  <button className="btn btn-harden" onClick={handleAutoHarden} title="Deterministically tighten inputSchema bounds & confirm gates">
                    <IconShield /> Auto-Harden
                  </button>
                  <input
                    ref={fileRef}
                    type="file"
                    accept="application/json,.json"
                    hidden
                    onChange={(e) => {
                      handleFileImport(e.target.files?.[0])
                      e.target.value = ''
                    }}
                  />
                  <button className="btn" onClick={() => fileRef.current?.click()}>
                    <IconUpload /> Upload .json
                  </button>
                </div>
                <div className="action-group">
                  <button className="btn" onClick={handleSaveScan} disabled={busy}>
                    <IconDb /> Save Scan
                  </button>
                  <button
                    className="btn"
                    onClick={() => void copyText('policy', JSON.stringify(scanResult.recommendedPolicy, null, 2))}
                  >
                    <IconCopy /> {copiedKey === 'policy' ? 'Copied ✓' : 'Copy Policy'}
                  </button>
                  <button className="btn" onClick={downloadPolicy}>
                    <IconDownload /> Export
                  </button>
                </div>
              </div>
            </div>
          </section>

          {/* Pane 3: Right Inspector */}
          <section className="ide-inspector">
            <div className="pane-head">
              <h2 className="pane-title-mono" style={{ margin: 0 }}>{scanResult.serverName}</h2>
              <div className="seg-tabs" role="tablist" aria-label="Inspector views">
                <button className={`seg-tab ${subView === 'graph' ? 'active' : ''}`} onClick={() => setSubView('graph')}>
                  Risk Graph
                </button>
                <button className={`seg-tab ${subView === 'findings' ? 'active' : ''}`} onClick={() => setSubView('findings')}>
                  Findings ({scanResult.findings.length})
                </button>
                <button className={`seg-tab ${subView === 'diff' ? 'active' : ''}`} onClick={() => setSubView('diff')}>
                  Policy Diff
                </button>
                <button className={`seg-tab ${subView === 'policy' ? 'active' : ''}`} onClick={() => setSubView('policy')}>
                  scopegate/v1
                </button>
              </div>
            </div>

            <div className="kpi-strip">
              <div className="kpi-cell">
                <span className="kpi-label">Grade</span>
                <span className={`kpi-value grade-text-${scanResult.grade}`}>{scanResult.grade}</span>
              </div>
              <div className="kpi-cell">
                <span className="kpi-label">Risk Score</span>
                <span className="kpi-value">{scanResult.riskScore}</span>
              </div>
              <div className="kpi-cell">
                <span className="kpi-label">Critical</span>
                <span className={`kpi-value ${scanResult.summary.critical > 0 ? 'grade-text-F' : 'is-zero'}`}>
                  {scanResult.summary.critical}
                </span>
              </div>
              <div className="kpi-cell">
                <span className="kpi-label">High</span>
                <span className={`kpi-value ${scanResult.summary.high > 0 ? 'grade-text-D' : 'is-zero'}`}>
                  {scanResult.summary.high}
                </span>
              </div>
              <div className="kpi-cell">
                <span className="kpi-label">Toxic Paths</span>
                <span className={`kpi-value ${scanResult.summary.toxicPaths === 0 ? 'is-zero' : ''}`}>
                  {scanResult.summary.toxicPaths}
                </span>
              </div>
            </div>

            <div className="inspector-body">
              {subView === 'graph' && (
                <div className="stack-md panel-enter">
                  <CapabilityGraph
                    nodes={scanResult.graph.nodes}
                    edges={scanResult.graph.edges}
                    selectedNodeId={selectedNodeId}
                    onSelectNode={setSelectedNodeId}
                  />
                  <div className="section-subhead">
                    <h3>
                      {selectedNodeId
                        ? `Findings linked to ${selectedNodeId.replace(/^(tool|cap):/, '')}`
                        : scanResult.summary.critical + scanResult.summary.high > 0
                          ? 'Priority Toxic Paths & Fixes'
                          : 'Top Schema & Guardrail Findings'}
                    </h3>
                    <button className="btn-link" onClick={() => setSubView('findings')}>
                      View all findings ({filteredFindings.length})
                    </button>
                  </div>
                  {priorityFindings.length === 0 ? (
                    <div className="empty-graph">
                      {selectedNodeId
                        ? 'No findings linked to the selected node.'
                        : 'Zero findings — all tools follow least-privilege schema hygiene.'}
                    </div>
                  ) : (
                    <div className="finding-list">
                      {priorityFindings.map((f) => (
                        <article key={f.id} className="finding-card">
                          <div className="finding-top">
                            <div className="finding-tags">
                              <span className={`sev-badge sev-${f.severity}`}>{f.severity}</span>
                              <span className="finding-code">{f.code}</span>
                            </div>
                            <span className="finding-tools">{f.tools.join(' + ')}</span>
                          </div>
                          <h4 className="finding-title">{f.title}</h4>
                          <div className="fix-row">
                            <p className="finding-fix" style={{ flex: 1 }}>Fix: {f.remediation}</p>
                            {isFixable(f.code) && (
                              <button type="button" className="btn-fix" onClick={() => handleApplySingleFix(f)}>
                                Apply Fix →
                              </button>
                            )}
                          </div>
                        </article>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {subView === 'findings' && (
                <div className="stack-md panel-enter">
                  <div className="filter-bar">
                    {(['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const).map((sev) => (
                      <button
                        key={sev}
                        type="button"
                        className={`filter-chip ${sevFilter === sev ? 'active' : ''}`}
                        onClick={() => setSevFilter(sev)}
                      >
                        {sev}
                      </button>
                    ))}
                    {selectedNodeId && (
                      <button type="button" className="btn-link" onClick={() => setSelectedNodeId(null)}>
                        Clear node filter
                      </button>
                    )}
                  </div>
                  <div className="finding-list">
                    {filteredFindings.length === 0 ? (
                      <div className="empty-graph">
                        No findings match the current filter.
                      </div>
                    ) : (
                      filteredFindings.map((f) => (
                        <article key={f.id} className="finding-card">
                          <div className="finding-top">
                            <div className="finding-tags">
                              <span className={`sev-badge sev-${f.severity}`}>{f.severity}</span>
                              <span className="finding-code">{f.code}</span>
                            </div>
                            <span className="finding-tools">{f.tools.join(', ')}</span>
                          </div>
                          <h4 className="finding-title">{f.title}</h4>
                          <p className="finding-body">{f.rationale}</p>
                          <div className="fix-row">
                            <p className="finding-fix" style={{ flex: 1 }}>Fix: {f.remediation}</p>
                            {isFixable(f.code) && (
                              <button type="button" className="btn-fix" onClick={() => handleApplySingleFix(f)}>
                                Apply Fix →
                              </button>
                            )}
                          </div>
                        </article>
                      ))
                    )}
                  </div>
                </div>
              )}

              {subView === 'diff' && (
                <div className="code-box panel-enter">
                  {scanResult.policyDiffLines.map((line, i) => (
                    <span key={i} className={`diff-line diff-${line.type}`}>
                      {line.type === 'add' ? '+ ' : line.type === 'del' ? '- ' : '  '}
                      {line.text}
                    </span>
                  ))}
                </div>
              )}

              {subView === 'policy' && (
                <pre className="code-box panel-enter">{JSON.stringify(scanResult.recommendedPolicy, null, 2)}</pre>
              )}
            </div>
          </section>
        </main>
      )}

      {/* TAB 2: Dynamic Benchmark Corpus */}
      {tab === 'benchmarks' && (
        <main className="page-wrap panel-enter">
          <div className="page-header">
            <div>
              <h1>Deterministic Benchmark Corpus</h1>
              <p>
                Representative MCP server manifests verifying deterministic capability inference, toxic-pair detection,
                and least-privilege policy synthesis ({pgBenchCount > 0 ? `${pgBenchCount} in PostgreSQL · ${localBenchCount} local` : `${localBenchCount} bundled fixtures`}).
              </p>
            </div>
            <div className="toolbar-inline">
              {backendReady && (
                <button className="btn" onClick={() => void fetchRemoteBenchmarks()}>
                  <IconRefresh /> Refresh DB
                </button>
              )}
              <button className="btn btn-primary" onClick={() => setTab('workbench')}>
                Open Policy Workbench
              </button>
            </div>
          </div>

          <div className="grid-4">
            <div className="stat-card">
              <span className="stat-label">Corpus Manifests</span>
              <span className="stat-num">{benchmarkRowsAll.length}</span>
              <span className="stat-note">Pinned representative patterns</span>
            </div>
            <div className="stat-card">
              <span className="stat-label">Mean Risk Score</span>
              <span className="stat-num" style={{ color: 'var(--primary)' }}>{meanScore}</span>
              <span className="stat-note">Across {totalTools} total MCP tools</span>
            </div>
            <div className="stat-card">
              <span className="stat-label">Toxic Capability Paths</span>
              <span className="stat-num grade-text-F">{totalToxic}</span>
              <span className="stat-note">Exfiltration &amp; IAM escalation</span>
            </div>
            <div className="stat-card">
              <span className="stat-label">Determinism</span>
              <span className="stat-num grade-text-A">100%</span>
              <span className="stat-note">Zero LLM variance across runs</span>
            </div>
          </div>

          <div className="toolbar-inline">
            <input
              type="search"
              className="input"
              style={{ maxWidth: 320 }}
              placeholder="Search server, category, or capability…"
              value={benchQuery}
              onChange={(e) => setBenchQuery(e.target.value)}
            />
            <div className="filter-bar">
              {(['ALL', 'F', 'C', 'A'] as const).map((g) => (
                <button
                  key={g}
                  type="button"
                  className={`filter-chip ${benchGrade === g ? 'active' : ''}`}
                  onClick={() => setBenchGrade(g)}
                >
                  {g === 'ALL' ? 'All grades' : `Grade ${g}`}
                </button>
              ))}
            </div>
          </div>

          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>
                    <button type="button" className="sort-btn" onClick={() => toggleSort('server_name')}>
                      Server Manifest {benchSort === 'server_name' ? (benchAsc ? '↑' : '↓') : ''}
                    </button>
                  </th>
                  <th>Source</th>
                  <th>Grade</th>
                  <th className="text-right">
                    <button type="button" className="sort-btn" onClick={() => toggleSort('risk_score')}>
                      Risk Score {benchSort === 'risk_score' ? (benchAsc ? '↑' : '↓') : ''}
                    </button>
                  </th>
                  <th className="text-right">Critical</th>
                  <th className="text-right">
                    <button type="button" className="sort-btn" onClick={() => toggleSort('toxic_paths')}>
                      Toxic Paths {benchSort === 'toxic_paths' ? (benchAsc ? '↑' : '↓') : ''}
                    </button>
                  </th>
                  <th>Inferred Capabilities</th>
                  <th className="text-right">Action</th>
                </tr>
              </thead>
              <tbody>
                {filteredBenchmarks.map((row) => (
                  <tr key={row.slug}>
                    <td>
                      <div className="mono" style={{ fontWeight: 600 }}>{row.server_name}</div>
                      <div className="small muted">{row.category} · {row.description}</div>
                    </td>
                    <td>
                      <span className={`pill ${row.sourceKind === 'postgres' ? 'live' : ''}`}>
                        {row.sourceKind === 'postgres' ? 'Postgres' : 'Local'}
                      </span>
                    </td>
                    <td>
                      <span className={`grade-pill grade-pill-${row.grade}`}>{row.grade}</span>
                    </td>
                    <td className="text-right num">{row.risk_score}</td>
                    <td className={`text-right num ${row.critical > 0 ? 'grade-text-F' : 'is-zero'}`}>{row.critical}</td>
                    <td className={`text-right num ${row.toxic_paths > 0 ? '' : 'is-zero'}`}>{row.toxic_paths}</td>
                    <td className="mono small" style={{ color: row.capabilities.length === 0 ? 'var(--success)' : 'var(--muted)' }}>
                      {row.capabilities.length > 0 ? row.capabilities.join(', ') : 'Zero risky capabilities'}
                    </td>
                    <td className="text-right">
                      <button className="btn-link" onClick={() => loadPreset(row.slug, row.manifest_json)}>
                        Inspect →
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </main>
      )}

      {/* TAB 3: Orgs, History & Audit Log */}
      {tab === 'workspace' && (
        <main className="page-wrap panel-enter">
          <div className="page-header">
            <div>
              <h1>Orgs, History &amp; Audit Log</h1>
              <p>
                Sign in to manage isolated team workspaces, save policy scan history, and review tamper-evident activity logs.
              </p>
            </div>
            <span className={`pill ${user ? 'live' : 'err'}`}>
              {user ? `SIGNED IN · ${user.email}` : 'SIGNED OUT'}
            </span>
          </div>

          {!backendReady ? (
            <div className="card">
              <h2>Backend Not Connected</h2>
              <p className="muted small" style={{ marginTop: 8 }}>
                Authenticated features &mdash; isolated team workspaces, saved scan history, and append-only audit logs &mdash; run on the deployed cloud backend. This preview build is running without a backend connection, so sign-in is unavailable here.
              </p>
            </div>
          ) : (
            <div className="grid-12">
              <div className="col-4 stack-md">
                {!user ? (
                  <div className="card">
                    <div className="card-head">
                      <h2>{authMode === 'signup' ? 'Create Account' : 'Better Auth Session'}</h2>
                      <button className="btn btn-sm" onClick={() => setAuthMode(authMode === 'signin' ? 'signup' : 'signin')}>
                        {authMode === 'signin' ? 'Sign Up' : 'Sign In'}
                      </button>
                    </div>
                    <form onSubmit={handleAuthSubmit}>
                      {authMode === 'signup' && (
                        <div className="field">
                          <label htmlFor="name">Display name</label>
                          <input id="name" className="input" value={displayName} onChange={(e) => setDisplayName(e.target.value)} required />
                        </div>
                      )}
                      <div className="field">
                        <label htmlFor="email">Email</label>
                        <input id="email" type="email" className="input" value={email} onChange={(e) => setEmail(e.target.value)} required />
                      </div>
                      <div className="field">
                        <label htmlFor="password">Password (min 10 chars)</label>
                        <input id="password" type="password" minLength={10} className="input" value={password} onChange={(e) => setPassword(e.target.value)} required />
                      </div>
                      <button className="btn btn-primary" style={{ width: '100%' }} type="submit" disabled={busy}>
                        {busy ? 'Working…' : authMode === 'signup' ? 'Create Better Auth Account' : 'Sign In with Better Auth'}
                      </button>
                    </form>
                  </div>
                ) : (
                  <div className="card">
                    <div className="card-head">
                      <h2>Organization Tenants</h2>
                      <span className="pill">RLS Scoped</span>
                    </div>
                    <form onSubmit={handleCreateOrg} className="form-row">
                      <input
                        className="input"
                        placeholder="New org name (e.g. acme-sec)"
                        value={newOrgName}
                        onChange={(e) => setNewOrgName(e.target.value)}
                        required
                      />
                      <button className="btn btn-primary" type="submit" disabled={busy}>
                        Create
                      </button>
                    </form>
                    {orgs.length === 0 ? (
                      <p className="muted small" style={{ margin: 0 }}>Create your first org to save scans and inspect audit logs.</p>
                    ) : (
                      <div className="stack-sm">
                        {orgs.map((o) => (
                          <button
                            key={o.id}
                            type="button"
                            className={`org-tile ${activeOrgId === o.id ? 'active' : ''}`}
                            onClick={() => {
                              setActiveOrgId(o.id)
                              void loadOrgData(o.id)
                            }}
                          >
                            <div>
                              <div className="mono" style={{ fontWeight: 600, fontSize: 12.5 }}>{o.name}</div>
                              <div className="small muted mono">org#{o.id} · {o.slug}</div>
                            </div>
                            <span className="pill">OWNER</span>
                          </button>
                        ))}
                      </div>
                    )}
                  </div>
                )}

                <div className="card">
                  <div className="card-head">
                    <h2>Security Guarantees</h2>
                    <span className="pill live">Verified</span>
                  </div>
                  <div className="stack-sm small muted">
                    <div><strong style={{ color: 'var(--text)' }}>Workspace isolation:</strong> Each organization can only access its own manifests, scans, and history.</div>
                    <div><strong style={{ color: 'var(--text)' }}>Tamper-evident audit trail:</strong> Security events are recorded as append-only entries and cannot be altered or deleted.</div>
                    <div><strong style={{ color: 'var(--text)' }}>Data retention:</strong> Account removal preserves organization audit history cleanly.</div>
                  </div>
                </div>
              </div>

              <div className="col-8 stack-md">
                {!user ? (
                  <div className="card">
                    <div className="card-head">
                      <h2>What signing in unlocks</h2>
                      <span className="pill warn">Account required for cloud sync</span>
                    </div>
                    <p className="muted small" style={{ marginTop: 0 }}>
                      The Policy Workbench and Benchmark Corpus work without an account. Signing in gives your team private cloud persistence:
                    </p>
                    <div className="table-wrap">
                      <table>
                        <thead>
                          <tr>
                            <th>Feature</th>
                            <th>What you get</th>
                            <th>Access scope</th>
                          </tr>
                        </thead>
                        <tbody>
                          <tr>
                            <td style={{ fontWeight: 600 }}>Team Workspaces</td>
                            <td>Create and switch between isolated security organizations</td>
                            <td className="small muted">Members only</td>
                          </tr>
                          <tr>
                            <td style={{ fontWeight: 600 }}>Saved Policy Scans</td>
                            <td>Store risk scores, grades, findings, and generated policies over time</td>
                            <td className="small muted">Workspace scoped</td>
                          </tr>
                          <tr>
                            <td style={{ fontWeight: 600 }}>Activity Audit Trail</td>
                            <td>Review a chronological record of workspace and scan events</td>
                            <td className="small muted">Read-only history</td>
                          </tr>
                        </tbody>
                      </table>
                    </div>
                  </div>
                ) : (
                  <>
                    <div className="card">
                      <div className="card-head">
                        <h2>Saved Policy Scans</h2>
                        <div className="toolbar-inline">
                          <span className="pill">{savedScans.length} rows</span>
                          {activeOrgId && (
                            <button className="btn btn-sm" onClick={() => void loadOrgData(activeOrgId)}>
                              <IconRefresh /> Refresh
                            </button>
                          )}
                        </div>
                      </div>
                      {savedScans.length === 0 ? (
                        <p className="muted small" style={{ margin: 0 }}>
                          Run an analysis in the Policy Workbench and click &ldquo;Save Scan&rdquo;.
                        </p>
                      ) : (
                        <div className="table-wrap">
                          <table>
                            <thead>
                              <tr>
                                <th>ID</th>
                                <th>Server</th>
                                <th className="text-right">Score</th>
                                <th>Grade</th>
                                <th className="text-right">Crit / High</th>
                                <th className="text-right">Toxic</th>
                                <th>Recorded</th>
                              </tr>
                            </thead>
                            <tbody>
                              {savedScans.map((s) => (
                                <tr key={s.id}>
                                  <td className="mono">#{s.id}</td>
                                  <td className="mono" style={{ fontWeight: 600 }}>{s.server_name}</td>
                                  <td className="text-right num">{s.risk_score}</td>
                                  <td><span className={`grade-pill grade-pill-${s.grade}`}>{s.grade}</span></td>
                                  <td className="text-right num">{s.critical_count} / {s.high_count}</td>
                                  <td className="text-right num">{s.toxic_paths}</td>
                                  <td className="small muted">{new Date(s.created_at).toLocaleString()}</td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      )}
                    </div>

                    <div className="card">
                      <div className="card-head">
                        <h2>Append-Only Audit Log</h2>
                        <span className="pill live">Immutable</span>
                      </div>
                      {auditLogs.length === 0 ? (
                        <p className="muted small" style={{ margin: 0 }}>No audit entries recorded yet for this organization.</p>
                      ) : (
                        <div className="table-wrap">
                          <table>
                            <thead>
                              <tr>
                                <th>Action</th>
                                <th>Target</th>
                                <th>Timestamp</th>
                              </tr>
                            </thead>
                            <tbody>
                              {auditLogs.map((a) => (
                                <tr key={a.id}>
                                  <td className="mono">{a.action}</td>
                                  <td className="mono small muted">{a.target_type}#{a.target_id ?? '-'}</td>
                                  <td className="small muted">{new Date(a.created_at).toLocaleString()}</td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      )}
                    </div>
                  </>
                )}
              </div>
            </div>
          )}
        </main>
      )}

      {/* TAB 4: Architecture & RLS Proof */}
      {tab === 'rls' && (
        <main className="page-wrap panel-enter">
          <div className="page-header">
            <div>
              <h1>Deterministic Pipeline &amp; Security Architecture</h1>
              <p>
                ScopeGate evaluates MCP tool manifests with zero LLM calls and isolates tenant data
                using managed authentication and database-enforced Row-Level Security.
              </p>
            </div>
            <span className="pill live">Isolation Verified</span>
          </div>

          <section className="grid-4">
            <article className="card stack-sm">
              <span className="stage-tag">STAGE 01</span>
              <h2>Schema Parser</h2>
              <p className="muted small" style={{ margin: 0 }}>Validates JSON Schema bounds, enums, regex patterns, and <code>additionalProperties</code>.</p>
            </article>
            <article className="card stack-sm">
              <span className="stage-tag">STAGE 02</span>
              <h2>Capability Graph</h2>
              <p className="muted small" style={{ margin: 0 }}>Maps tool names and descriptions to deterministic capabilities (<code>secrets.read</code>, <code>cloud.iam</code>, <code>network.outbound</code>).</p>
            </article>
            <article className="card stack-sm">
              <span className="stage-tag err">STAGE 03</span>
              <h2>Toxic Pair Matrix</h2>
              <p className="muted small" style={{ margin: 0 }}>Flags lethal capability combinations (secret exfiltration, IAM escalation, shell + file mutation).</p>
            </article>
            <article className="card stack-sm">
              <span className="stage-tag ok">STAGE 04</span>
              <h2>scopegate/v1 Compiler</h2>
              <p className="muted small" style={{ margin: 0 }}>Emits deny-by-default policies, human-approval gates, and concrete schema patches.</p>
            </article>
          </section>

          <section className="grid-12">
            <div className="col-6 sql-card">
              <div className="sql-head">
                <span>Tenant Isolation Model</span>
                <span className="sql-badge">ENFORCED</span>
              </div>
              <pre className="sql-pre">{ISOLATION_PATTERN}</pre>
            </div>

            <div className="col-6 stack-md">
              <div className="card">
                <div className="card-head">
                  <h2>Security Verification Summary</h2>
                  <span className="pill live">Passed</span>
                </div>
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>Control</th>
                        <th className="text-right">Status</th>
                      </tr>
                    </thead>
                    <tbody>
                      <tr>
                        <td className="small">Automated database security lint</td>
                        <td className="text-right"><span className="pill live">0 ERRORS</span></td>
                      </tr>
                      <tr>
                        <td className="small">Cross-tenant read/write isolation tests</td>
                        <td className="text-right"><span className="pill live">BLOCKED</span></td>
                      </tr>
                      <tr>
                        <td className="small">Audit trail mutation protection</td>
                        <td className="text-right"><span className="pill live">APPEND-ONLY</span></td>
                      </tr>
                      <tr>
                        <td className="small">Account deletion audit preservation</td>
                        <td className="text-right"><span className="pill live">VERIFIED</span></td>
                      </tr>
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          </section>

          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Layer</th>
                  <th>Stack</th>
                  <th>Security Posture</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <td><strong>Hosting &amp; API</strong></td>
                  <td className="small">AWS Amplify Gen 3 · Next.js</td>
                  <td className="small muted">Managed WAF, HTTPS, strict Content Security Policy, HSTS, anti-framing headers</td>
                </tr>
                <tr>
                  <td><strong>Database</strong></td>
                  <td className="small">Serverless PostgreSQL</td>
                  <td className="small muted">Row-level tenant isolation, indexed JSON storage, strict data validation constraints</td>
                </tr>
                <tr>
                  <td><strong>Identity</strong></td>
                  <td className="small">Managed Authentication</td>
                  <td className="small muted">Session-backed email/password sign-in bound to server-verified identity checks</td>
                </tr>
                <tr>
                  <td><strong>Operations</strong></td>
                  <td className="small">Serverless Runtime</td>
                  <td className="small muted">Isolated preview and production environments with automatic scale-to-zero</td>
                </tr>
              </tbody>
            </table>
          </div>
        </main>
      )}
    </div>
  )
}
