import { Link } from 'react-router-dom';
import type { CallSummary } from '@/api/schemas';
import { Table, Td, Th, Tr } from '@/components/ui/table';
import { DecisionBadge, RiskChip } from './decision';
import { EmptyState } from './states';
import { formatRelative } from '@/lib/utils';

export function RecentCalls({ calls, showTool = true, showAgent = false }: { calls: CallSummary[] | null | undefined; showTool?: boolean; showAgent?: boolean }) {
  if (!calls || calls.length === 0) return <EmptyState title="No recent calls" className="py-6" />;
  return (
    <Table>
      <thead>
        <tr>
          <Th>When</Th>
          {showTool && <Th>Tool</Th>}
          {showAgent && <Th>Agent</Th>}
          <Th>Decision</Th>
          <Th>Risk</Th>
          <Th>Policy</Th>
        </tr>
      </thead>
      <tbody>
        {calls.map((c, i) => (
          <Tr key={c.decision_id ?? c.id ?? i}>
            <Td className="whitespace-nowrap text-xs text-muted">{formatRelative(c.ts ?? c.created_at)}</Td>
            {showTool && <Td className="mono">{c.tool_name ?? '—'}</Td>}
            {showAgent && <Td className="mono">{c.agent_name ?? c.agent_id ?? '—'}</Td>}
            <Td><DecisionBadge decision={c.decision} /></Td>
            <Td><RiskChip tier={c.risk_tier} /></Td>
            <Td className="mono text-xs">
              {(c.policy_ids ?? c.matched_rules?.map((r) => r.id) ?? []).join(', ') || '—'}
              {c.correlation_id && (
                <Link className="ml-2 text-accent hover:underline" to={`/audit?correlation_id=${encodeURIComponent(c.correlation_id)}`}>
                  audit
                </Link>
              )}
            </Td>
          </Tr>
        ))}
      </tbody>
    </Table>
  );
}
