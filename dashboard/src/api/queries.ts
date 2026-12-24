import { keepPreviousData, useInfiniteQuery, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api } from './client';
import * as S from './schemas';
import { useLivePollInterval } from './stream';

export const qk = {
  health: ['health'] as const,
  me: ['me'] as const,
  overview: (w: string) => ['overview', w] as const,
  approvals: (status: string) => ['approvals', status] as const,
  approval: (id: string) => ['approval', id] as const,
  audit: (f: Record<string, string>) => ['audit', f] as const,
  auditEvent: (id: string) => ['audit-event', id] as const,
  agents: ['agents'] as const,
  agent: (id: string) => ['agent', id] as const,
  tools: ['tools'] as const,
  tool: (id: string) => ['tool', id] as const,
  servers: ['mcp-servers'] as const,
  graph: ['graph'] as const,
  policies: ['policies'] as const,
  policy: (id: string, diffTo?: string) => ['policy', id, diffTo ?? null] as const,
  investigations: ['investigations'] as const,
  investigation: (id: string) => ['investigation', id] as const,
  evaluations: ['evaluations'] as const,
  evaluation: (id: string) => ['evaluation', id] as const,
  settings: ['settings'] as const,
};

export function useHealth() {
  return useQuery({
    queryKey: qk.health,
    queryFn: ({ signal }) => api('/health', S.Health, { anonymous: true, signal }),
    refetchInterval: 15_000,
    retry: false,
  });
}

export function useMe(enabled = true) {
  return useQuery({ queryKey: qk.me, queryFn: ({ signal }) => api('/v1/me', S.Me, { signal }), enabled, staleTime: 60_000 });
}

export function useOverview(window: string) {
  const poll = useLivePollInterval();
  return useQuery({
    queryKey: qk.overview(window),
    queryFn: ({ signal }) => api('/v1/stats/overview', S.Overview, { query: { window }, signal }),
    refetchInterval: poll,
    placeholderData: keepPreviousData,
  });
}

export function useApprovals(status: string, enabled = true) {
  const poll = useLivePollInterval();
  return useQuery({
    queryKey: qk.approvals(status),
    queryFn: ({ signal }) => api('/v1/approvals', S.ApprovalList, { query: { status: status === 'all' ? undefined : status, limit: 100 }, signal }),
    refetchInterval: poll,
    refetchOnWindowFocus: 'always',
    enabled,
  });
}

export function useApproval(id: string | null) {
  return useQuery({
    queryKey: qk.approval(id ?? ''),
    queryFn: ({ signal }) => api(`/v1/approvals/${encodeURIComponent(id!)}`, S.Approval, { signal }),
    enabled: !!id,
    refetchOnWindowFocus: 'always',
    refetchInterval: 15_000,
  });
}

export function useApprovalDecision(id: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (v: { decision: 'approve' | 'reject'; action_hash: string; note: string; stepUpToken: string }) =>
      api(`/v1/approvals/${encodeURIComponent(id)}/decision`, S.Approval, {
        method: 'POST',
        body: { decision: v.decision, action_hash: v.action_hash, note: v.note },
        token: v.stepUpToken,
      }),
    onSettled: () => {
      void qc.invalidateQueries({ queryKey: ['approvals'] });
      void qc.invalidateQueries({ queryKey: qk.approval(id) });
      void qc.invalidateQueries({ queryKey: ['overview'] });
    },
  });
}

export function useStepUp() {
  return useMutation({
    mutationFn: (password: string) => api('/v1/auth/step-up', S.StepUpResponse, { method: 'POST', body: { password }, keepSessionOn401: true }),
  });
}

export const AUDIT_PAGE = 100;
export function useAuditEvents(filters: Record<string, string>) {
  const poll = useLivePollInterval();
  return useInfiniteQuery({
    queryKey: qk.audit(filters),
    initialPageParam: null as string | null,
    queryFn: ({ pageParam, signal }) =>
      api('/v1/audit-events', S.page(S.AuditEvent), { query: { ...filters, limit: AUDIT_PAGE, cursor: pageParam ?? undefined }, signal }),
    getNextPageParam: (last) => last.next_cursor ?? null,
    refetchInterval: poll,
    // only the first page is refreshed by polling; deeper pages stay stable while reading
    maxPages: 50,
  });
}

export function useAuditEvent(id: string | null) {
  return useQuery({
    queryKey: qk.auditEvent(id ?? ''),
    queryFn: ({ signal }) => api(`/v1/audit-events/${encodeURIComponent(id!)}`, S.AuditEvent, { signal }),
    enabled: !!id,
  });
}

export function useAuditVerify() {
  return useMutation({ mutationFn: () => api('/v1/audit-events/verify', S.AuditVerify) });
}

export function useAgents() {
  return useQuery({ queryKey: qk.agents, queryFn: ({ signal }) => api('/v1/agents', S.page(S.Agent), { query: { limit: 100 }, signal }) });
}
export function useAgent(id: string | null) {
  return useQuery({
    queryKey: qk.agent(id ?? ''),
    queryFn: ({ signal }) => api(`/v1/agents/${encodeURIComponent(id!)}`, S.AgentDetail, { signal }),
    enabled: !!id,
  });
}

export function useTools() {
  return useQuery({ queryKey: qk.tools, queryFn: ({ signal }) => api('/v1/tools', S.page(S.Tool), { query: { limit: 100 }, signal }) });
}
export function useTool(id: string | null) {
  return useQuery({
    queryKey: qk.tool(id ?? ''),
    queryFn: ({ signal }) => api(`/v1/tools/${encodeURIComponent(id!)}`, S.ToolDetail, { signal }),
    enabled: !!id,
  });
}
export function usePatchTool(id: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: { enabled?: boolean; review_status?: string }) => api(`/v1/tools/${encodeURIComponent(id)}`, S.Tool, { method: 'PATCH', body }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: qk.tools });
      void qc.invalidateQueries({ queryKey: qk.tool(id) });
      void qc.invalidateQueries({ queryKey: qk.graph });
    },
  });
}

export function useMcpServers(enabled = true) {
  return useQuery({
    queryKey: qk.servers,
    queryFn: ({ signal }) => api('/v1/mcp-servers', S.page(S.McpServer), { query: { limit: 100 }, signal }),
    enabled,
  });
}
/** POST /v1/mcp-servers needs a step-up token (D-024); it is sent as the Bearer on this call only (D-023 pattern). */
export function useRegisterServer() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (v: { name: string; url: string; upstream_ref?: string; stepUpToken: string }) =>
      api('/v1/mcp-servers', S.McpServer, {
        method: 'POST',
        body: { name: v.name, url: v.url, transport: 'http', ...(v.upstream_ref ? { upstream_ref: v.upstream_ref } : {}) },
        token: v.stepUpToken,
      }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: qk.servers });
      void qc.invalidateQueries({ queryKey: qk.graph });
    },
  });
}

export function useDiscover() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (serverId: string) => api(`/v1/mcp-servers/${encodeURIComponent(serverId)}/discover`, S.DiscoverResult, { method: 'POST', body: {} }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: qk.tools });
      void qc.invalidateQueries({ queryKey: qk.servers });
      void qc.invalidateQueries({ queryKey: qk.graph });
    },
  });
}

export function useGraph() {
  return useQuery({ queryKey: qk.graph, queryFn: ({ signal }) => api('/v1/graph', S.Graph, { signal }) });
}

export function usePolicies() {
  return useQuery({ queryKey: qk.policies, queryFn: ({ signal }) => api('/v1/policies', S.page(S.PolicyBundle), { query: { limit: 100 }, signal }) });
}
export function usePolicy(id: string | null, diffTo?: string) {
  return useQuery({
    queryKey: qk.policy(id ?? '', diffTo),
    queryFn: ({ signal }) => api(`/v1/policies/${encodeURIComponent(id!)}`, S.PolicyBundleDetail, { query: { diff_to: diffTo }, signal }),
    enabled: !!id,
  });
}
export function useCreateDraft() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (yaml_source: string) => api('/v1/policies/drafts', S.PolicyBundleDetail, { method: 'POST', body: { yaml_source } }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: qk.policies }),
  });
}
export function useDryRun(id: string) {
  return useMutation({
    mutationFn: (calls: unknown[]) => api(`/v1/policies/${encodeURIComponent(id)}/dry-run`, S.DryRunResult, { method: 'POST', body: { calls } }),
  });
}
export function useActivate(id: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () => api(`/v1/policies/${encodeURIComponent(id)}/activate`, S.PolicyBundle, { method: 'POST', body: {} }),
    onSettled: () => {
      void qc.invalidateQueries({ queryKey: qk.policies });
      void qc.invalidateQueries({ queryKey: ['policy'] });
    },
  });
}

export function useInvestigations() {
  return useQuery({
    queryKey: qk.investigations,
    queryFn: ({ signal }) => api('/v1/investigations', S.page(S.Investigation), { query: { limit: 100 }, signal }),
    refetchInterval: (q) => (q.state.data?.items.some((i) => isRunning(i.status)) ? 3000 : false),
  });
}
export function useInvestigation(id: string | null) {
  return useQuery({
    queryKey: qk.investigation(id ?? ''),
    queryFn: ({ signal }) => api(`/v1/investigations/${encodeURIComponent(id!)}`, S.Investigation, { signal }),
    enabled: !!id,
    refetchInterval: (q) => (q.state.data && isRunning(q.state.data.status) ? 2000 : false),
  });
}
export function useCreateInvestigation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: { question: string; scope: Record<string, string> }) => api('/v1/investigations', S.Created, { method: 'POST', body }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: qk.investigations }),
  });
}
export function useReviewInvestigation(id: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: { review_status: 'accepted' | 'rejected'; note: string }) =>
      api(`/v1/investigations/${encodeURIComponent(id)}/review`, S.AnyJson, { method: 'POST', body }),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: qk.investigation(id) });
      void qc.invalidateQueries({ queryKey: qk.investigations });
    },
  });
}

export function useEvaluations() {
  return useQuery({
    queryKey: qk.evaluations,
    queryFn: ({ signal }) => api('/v1/evaluations', S.page(S.Evaluation), { query: { limit: 100 }, signal }),
    refetchInterval: (q) => (q.state.data?.items.some((i) => isRunning(i.status)) ? 3000 : false),
  });
}
export function useEvaluation(id: string | null) {
  return useQuery({
    queryKey: qk.evaluation(id ?? ''),
    queryFn: ({ signal }) => api(`/v1/evaluations/${encodeURIComponent(id!)}`, S.Evaluation, { signal }),
    enabled: !!id,
    refetchInterval: (q) => (q.state.data && isRunning(q.state.data.status) ? 2000 : false),
  });
}
export function useRunEvaluation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: { policy_bundle_id: string; dataset: string }) => api('/v1/evaluations', S.Created, { method: 'POST', body }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: qk.evaluations }),
  });
}

export function useSettings(enabled: boolean) {
  return useQuery({ queryKey: qk.settings, queryFn: ({ signal }) => api('/v1/settings', S.Settings, { signal }), enabled });
}

export function isRunning(status: string | null | undefined): boolean {
  return !!status && ['queued', 'pending', 'running', 'in_progress', 'started'].includes(status.toLowerCase());
}
