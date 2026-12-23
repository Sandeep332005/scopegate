'use client'

import { useState } from 'react'
import type { GraphEdge, GraphNode, Severity } from '@/lib/policy-engine'

const SEV_STROKE: Record<Severity, string> = {
  CRITICAL: '#ba1a1a',
  HIGH: '#c2410c',
  MEDIUM: '#64748b',
  LOW: '#4338ca',
}

interface Props {
  nodes: GraphNode[]
  edges: GraphEdge[]
  selectedNodeId?: string | null
  onSelectNode?: (id: string | null) => void
}

export function CapabilityGraph({ nodes, edges, selectedNodeId = null, onSelectNode }: Props) {
  const [hoveredId, setHoveredId] = useState<string | null>(null)
  const focusId = hoveredId ?? selectedNodeId

  const toolNodes = nodes.filter((n) => n.kind === 'tool')
  const capNodes = nodes.filter((n) => n.kind === 'capability')

  if (capNodes.length === 0) {
    return (
      <div className="empty-graph">
        Zero risky capabilities detected across {toolNodes.length} tool(s).
      </div>
    )
  }

  const connected = new Set<string>()
  if (focusId) {
    connected.add(focusId)
    for (const e of edges) {
      if (e.from === focusId) connected.add(e.to)
      if (e.to === focusId) connected.add(e.from)
    }
  }

  const rows = Math.max(toolNodes.length, capNodes.length, 1)
  const height = Math.max(210, rows * 58 + 36)
  const width = 620
  const toolW = 190
  const capW = 175
  const toolX = 12
  const capX = 365

  const pos = new Map<string, { x: number; y: number }>()
  const toolGap = (height - 24) / Math.max(toolNodes.length, 1)
  toolNodes.forEach((n, i) => {
    pos.set(n.id, { x: toolX, y: 12 + toolGap * i + toolGap / 2 })
  })
  const capGap = (height - 24) / Math.max(capNodes.length, 1)
  capNodes.forEach((n, i) => {
    pos.set(n.id, { x: capX, y: 12 + capGap * i + capGap / 2 })
  })

  const toggleSelect = (id: string) => {
    if (!onSelectNode) return
    onSelectNode(selectedNodeId === id ? null : id)
  }

  return (
    <div className="graph-card">
      <div className="graph-head">
        <span>MCP Tools</span>
        <span>
          {selectedNodeId ? (
            <button
              type="button"
              className="btn-link"
              onClick={() => onSelectNode?.(null)}
            >
              Clear filter ({selectedNodeId.replace(/^(tool|cap):/, '')})
            </button>
          ) : (
            'Inferred Capabilities & Toxic Pairs (click node to filter)'
          )}
        </span>
      </div>
      <svg
        viewBox={`0 0 ${width} ${height}`}
        className="risk-svg"
        role="img"
        aria-label="MCP tool to capability risk graph"
      >
        <defs>
          <marker id="sg-arrow-norm" markerWidth="7" markerHeight="7" refX="6" refY="3.5" orient="auto">
            <path d="M0,1 L6,3.5 L0,6 z" fill="#64748b" />
          </marker>
          <marker id="sg-arrow-active" markerWidth="7" markerHeight="7" refX="6" refY="3.5" orient="auto">
            <path d="M0,1 L6,3.5 L0,6 z" fill="#4338ca" />
          </marker>
          <marker id="sg-arrow-toxic" markerWidth="7" markerHeight="7" refX="6" refY="3.5" orient="auto">
            <path d="M0,1 L6,3.5 L0,6 z" fill="#ba1a1a" />
          </marker>
        </defs>

        {edges
          .filter((e) => e.kind === 'grants')
          .map((e, idx) => {
            const a = pos.get(e.from)
            const b = pos.get(e.to)
            if (!a || !b) return null
            const isActive = !focusId || e.from === focusId || e.to === focusId
            const x1 = a.x + toolW
            const x2 = b.x
            const mid = (x1 + x2) / 2
            return (
              <path
                key={`g-${idx}`}
                d={`M ${x1} ${a.y} C ${mid} ${a.y}, ${mid} ${b.y}, ${x2} ${b.y}`}
                fill="none"
                stroke={focusId && isActive ? '#4338ca' : '#64748b'}
                strokeWidth={focusId && isActive ? '2.2' : '1.4'}
                opacity={isActive ? 1 : 0.18}
                markerEnd={focusId && isActive ? 'url(#sg-arrow-active)' : 'url(#sg-arrow-norm)'}
                className="svg-edge"
              />
            )
          })}

        {edges
          .filter((e) => e.kind === 'toxic')
          .map((e, idx) => {
            const a = pos.get(e.from)
            const b = pos.get(e.to)
            if (!a || !b) return null
            const isActive = !focusId || e.from === focusId || e.to === focusId
            const x = capX + capW
            const curveX = Math.min(width - 54, x + 28 + (idx % 3) * 14)
            const midY = (a.y + b.y) / 2
            return (
              <g key={`t-${idx}`} opacity={isActive ? 1 : 0.18} className="svg-edge">
                <path
                  d={`M ${x} ${a.y} C ${curveX} ${a.y}, ${curveX} ${b.y}, ${x} ${b.y}`}
                  fill="none"
                  stroke="#ba1a1a"
                  strokeWidth={isActive && focusId ? '2.2' : '1.75'}
                  strokeDasharray="5 3"
                  markerEnd="url(#sg-arrow-toxic)"
                  className="svg-toxic-flow"
                />
                {e.label && (
                  <text x={Math.min(width - 6, curveX + 4)} y={midY + 3} className="svg-toxic-label">
                    {e.label}
                  </text>
                )}
              </g>
            )
          })}

        {toolNodes.map((n) => {
          const p = pos.get(n.id)!
          const stroke = selectedNodeId === n.id ? '#4338ca' : SEV_STROKE[n.severity]
          const active = !focusId || connected.has(n.id)
          return (
            <g
              key={n.id}
              transform={`translate(${p.x}, ${p.y - 17})`}
              opacity={active ? 1 : 0.32}
              className="svg-node"
              onMouseEnter={() => setHoveredId(n.id)}
              onMouseLeave={() => setHoveredId(null)}
              onClick={() => toggleSelect(n.id)}
            >
              <rect
                width={toolW}
                height="34"
                rx="4"
                fill={selectedNodeId === n.id ? '#eef2ff' : '#ffffff'}
                stroke={stroke}
                strokeWidth={selectedNodeId === n.id ? '2' : '1.25'}
              />
              <circle cx="14" cy="17" r="3.5" fill={stroke} />
              <text x="25" y="21" className="svg-node-label">
                {n.label.length > 22 ? `${n.label.slice(0, 21)}…` : n.label}
              </text>
            </g>
          )
        })}

        {capNodes.map((n) => {
          const p = pos.get(n.id)!
          const isSelected = selectedNodeId === n.id
          const stroke = isSelected ? '#4338ca' : SEV_STROKE[n.severity]
          const isCrit = n.severity === 'CRITICAL'
          const isHigh = n.severity === 'HIGH'
          const fill = isSelected ? '#eef2ff' : isCrit ? '#fee2e2' : isHigh ? '#ffedd5' : '#f1f5f9'
          const textCls = isCrit ? 'svg-cap-label-crit' : isHigh ? 'svg-cap-label-high' : 'svg-node-label'
          const active = !focusId || connected.has(n.id)
          return (
            <g
              key={n.id}
              transform={`translate(${p.x}, ${p.y - 17})`}
              opacity={active ? 1 : 0.32}
              className="svg-node"
              onMouseEnter={() => setHoveredId(n.id)}
              onMouseLeave={() => setHoveredId(null)}
              onClick={() => toggleSelect(n.id)}
            >
              <rect width={capW} height="34" rx="4" fill={fill} stroke={stroke} strokeWidth={isSelected ? '2' : '1.25'} />
              <circle cx="14" cy="17" r="3.5" fill={stroke} />
              <text x="25" y="21" className={textCls}>
                {n.label}
              </text>
            </g>
          )
        })}
      </svg>
      <div className="graph-legend">
        <span><i className="leg-solid" /> Solid arrow = tool grants capability</span>
        <span><i className="leg-toxic" /> Animated dashed arc = toxic pair</span>
        <span className="muted">Tip: click any node to filter findings</span>
      </div>
    </div>
  )
}
