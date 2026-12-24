import { useMemo, useState } from 'react';
import { Background, Controls, Handle, MarkerType, MiniMap, Position, ReactFlow, type Edge, type Node, type NodeProps } from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import { Bot, Server, Wrench } from 'lucide-react';
import { useGraph } from '@/api/queries';
import type { Graph, GraphNode, RiskTier } from '@/api/schemas';
import { useTokenColors } from '@/lib/theme';
import { cn } from '@/lib/utils';
import { Card } from '@/components/ui/card';
import { PageHeader } from '@/components/ui/misc';
import { Segmented } from '@/components/ui/tabs';
import { RiskChip } from '@/components/domain/decision';
import { EmptyState, ErrorState, LoadingRows } from '@/components/domain/states';

type NodeData = { node: GraphNode };
const COL_X = { agent: 0, tool: 380, server: 760 } as const;
const ROW_H = 76;

function EntityNode({ data }: NodeProps<Node<NodeData>>) {
  const n = data.node;
  const Icon = n.type === 'agent' ? Bot : n.type === 'tool' ? Wrench : Server;
  const off = n.status && ['disabled', 'suspended', 'quarantined', 'pending_review'].includes(n.status);
  return (
    <div className={cn('w-[230px] rounded-md border bg-panel px-3 py-2 shadow-sm', off ? 'border-dashed border-deny/60' : 'border-border-strong')}>
      {n.type !== 'agent' && <Handle type="target" position={Position.Left} className="!size-1.5 !border-0 !bg-border-strong" />}
      <div className="flex items-center gap-2">
        <Icon className={cn('size-3.5 shrink-0', n.type === 'agent' ? 'text-info' : n.type === 'tool' ? 'text-muted' : 'text-subtle')} aria-hidden />
        <span className="mono truncate text-[12px] text-fg" title={n.label}>{n.label}</span>
      </div>
      <div className="mt-1 flex items-center gap-1.5">
        <span className="text-2xs uppercase tracking-wide text-subtle">{n.type}</span>
        {n.risk_tier && <RiskChip tier={n.risk_tier as RiskTier} />}
        {n.status && <span className={cn('text-2xs', off ? 'text-deny' : 'text-subtle')}>{n.status.replace(/_/g, ' ')}</span>}
      </div>
      {n.type !== 'server' && <Handle type="source" position={Position.Right} className="!size-1.5 !border-0 !bg-border-strong" />}
    </div>
  );
}
const nodeTypes = { entity: EntityNode };

type Mode = 'all' | 'call' | 'grant';

export default function GraphPage() {
  const q = useGraph();
  const [mode, setMode] = useState<Mode>('all');
  return (
    <>
      <PageHeader
        title="Permission Graph"
        description="Which agent can reach which tool on which MCP server, and what policy actually decided. Call edges take the colour of the strictest decision observed."
        actions={<Segmented label="Edge filter" value={mode} onChange={setMode} options={[{ value: 'all', label: 'All edges' }, { value: 'call', label: 'Observed calls' }, { value: 'grant', label: 'Grants' }]} />}
      />
      <Card className="relative h-[calc(100vh-190px)] min-h-[460px] overflow-hidden">
        {q.isPending ? <LoadingRows rows={8} /> : q.isError ? <ErrorState error={q.error} onRetry={() => void q.refetch()} /> : q.data.nodes.length === 0 ? <EmptyState title="Nothing to graph yet" className="h-full">Register agents and tools to see their relationships.</EmptyState> : <Flow graph={q.data} mode={mode} />}
        <Legend />
      </Card>
    </>
  );
}

function Flow({ graph, mode }: { graph: Graph; mode: Mode }) {
  const c = useTokenColors();
  const { nodes, edges } = useMemo(() => {
    const byType = { agent: [] as GraphNode[], tool: [] as GraphNode[], server: [] as GraphNode[] };
    for (const n of graph.nodes) byType[n.type].push(n);
    for (const k of Object.keys(byType) as (keyof typeof byType)[]) byType[k].sort((a, b) => a.label.localeCompare(b.label));
    const maxRows = Math.max(byType.agent.length, byType.tool.length, byType.server.length);
    const nodes: Node<NodeData>[] = [];
    for (const k of Object.keys(byType) as (keyof typeof byType)[]) {
      const list = byType[k];
      const offset = ((maxRows - list.length) * ROW_H) / 2;
      list.forEach((n, i) => nodes.push({ id: n.id, type: 'entity', position: { x: COL_X[k], y: offset + i * ROW_H }, data: { node: n }, draggable: true }));
    }
    // Grant edges already aggregate the call mix for that pair. A call edge with no
    // matching grant means the agent called a tool outside its allowlist: highlight it.
    const granted = new Set(graph.edges.filter((e) => e.kind === 'grant').map((e) => `${e.source}|${e.target}`));
    const edges: Edge[] = graph.edges
      .filter((e) => {
        if (mode === 'grant') return e.kind === 'grant';
        if (mode === 'call') return e.kind === 'call';
        return e.kind === 'grant' || !granted.has(`${e.source}|${e.target}`);
      })
      .map((e, i) => {
        const m = e.decision_mix ?? {};
        const allow = m.ALLOW ?? 0;
        const deny = m.DENY ?? 0;
        const appr = m.REQUIRE_APPROVAL ?? 0;
        const total = allow + deny + appr;
        const outside = e.kind === 'call' && !granted.has(`${e.source}|${e.target}`);
        const color = total === 0 ? c.subtle : deny > 0 ? c.deny : appr > 0 ? c.approval : c.allow;
        const label = total > 0 ? `${outside ? 'NOT GRANTED · ' : ''}${allow} allow · ${appr} appr · ${deny} deny` : undefined;
        return {
          id: `${e.source}->${e.target}-${e.kind}-${i}`,
          source: e.source,
          target: e.target,
          label,
          animated: outside,
          labelStyle: { fontSize: 10, fill: outside ? c.deny : c.muted, fontFamily: 'JetBrains Mono, monospace' },
          labelBgStyle: { fill: c.panel },
          labelBgPadding: [4, 2] as [number, number],
          style: { stroke: color, strokeWidth: total > 0 ? Math.min(1.5 + Math.log2(total + 1), 5) : 1.25, strokeDasharray: total === 0 ? '5 4' : undefined },
          markerEnd: { type: MarkerType.ArrowClosed, color, width: 14, height: 14 },
          ariaLabel: `${outside ? 'call outside allowlist' : e.kind} edge${label ? `: ${label}` : ''}`,
        } satisfies Edge;
      });
    // Tool -> server "hosted on" edges, derived from tool.server_id (the API sends no such edge).
    const ids = new Set(graph.nodes.map((n) => n.id));
    for (const n of byType.tool) {
      if (n.server_id && ids.has(n.server_id)) {
        edges.push({ id: `${n.id}->${n.server_id}-hosted`, source: n.id, target: n.server_id, style: { stroke: c['border-strong'], strokeWidth: 1 }, ariaLabel: 'hosted on server' });
      }
    }
    return { nodes, edges };
  }, [graph, mode, c]);

  return (
    <ReactFlow nodes={nodes} edges={edges} nodeTypes={nodeTypes} fitView fitViewOptions={{ padding: 0.15 }} minZoom={0.2} proOptions={{ hideAttribution: true }} nodesConnectable={false} colorMode="system">
      <Background gap={22} size={1} color={c.border} />
      <Controls showInteractive={false} />
      <MiniMap pannable zoomable nodeColor={(n) => ((n.data as NodeData).node.type === 'agent' ? c.info : (n.data as NodeData).node.type === 'tool' ? c.muted : c.subtle)} maskColor="rgba(0,0,0,0.35)" />
    </ReactFlow>
  );
}

function Legend() {
  const item = (cls: string, text: string, dashed = false) => (
    <li className="flex items-center gap-2">
      <span className={cn('inline-block h-0 w-6 border-t-2', cls, dashed && 'border-dashed')} aria-hidden />
      {text}
    </li>
  );
  return (
    <div className="pointer-events-none absolute left-3 top-3 z-10 rounded border border-border bg-panel/95 px-3 py-2 text-2xs text-muted shadow">
      <p className="label-caps mb-1">Edges</p>
      <ul className="space-y-1">
        {item('border-allow', 'Calls, all ALLOW')}
        {item('border-approval', 'Some REQUIRE_APPROVAL')}
        {item('border-deny', 'Some DENY')}
        {item('border-subtle', 'Grant, no calls yet', true)}
        {item('border-border-strong', 'Tool hosted on server')}
        <li className="text-deny">Animated + “NOT GRANTED” = call outside the allowlist</li>
      </ul>
      <p className="mt-1.5 text-subtle">Thicker = more calls</p>
    </div>
  );
}
