/** Normalise the policy lint_report (contract leaves its exact shape to the backend). */
export interface LintItem {
  severity: 'error' | 'warning' | 'info';
  code: string | null;
  message: string;
  rule_id: string | null;
  line: number | null;
}

function sev(v: unknown, fallback: LintItem['severity']): LintItem['severity'] {
  const s = String(v ?? '').toLowerCase();
  if (s.startsWith('err') || s === 'high' || s === 'critical') return 'error';
  if (s.startsWith('warn') || s === 'medium') return 'warning';
  if (s) return 'info';
  return fallback;
}

function item(x: unknown, fallback: LintItem['severity']): LintItem {
  if (typeof x === 'string') return { severity: fallback, code: null, message: x, rule_id: null, line: null };
  const o = (x ?? {}) as Record<string, unknown>;
  const line = typeof o.line === 'number' ? o.line : typeof o.lineno === 'number' ? o.lineno : null;
  return {
    severity: sev(o.severity ?? o.level, fallback),
    code: typeof o.code === 'string' ? o.code : null,
    message: String(o.message ?? o.msg ?? o.detail ?? JSON.stringify(o)),
    rule_id: typeof o.rule_id === 'string' ? o.rule_id : typeof o.rule === 'string' ? o.rule : null,
    line,
  };
}

export function normalizeLint(report: unknown): { ok: boolean | null; items: LintItem[] } {
  if (report === null || report === undefined) return { ok: null, items: [] };
  if (Array.isArray(report)) {
    const items = report.map((x) => item(x, 'error'));
    return { ok: !items.some((i) => i.severity === 'error'), items };
  }
  if (typeof report === 'object') {
    const o = report as Record<string, unknown>;
    const items: LintItem[] = [];
    for (const [k, s] of [['errors', 'error'], ['warnings', 'warning'], ['issues', 'error'], ['findings', 'warning'], ['infos', 'info']] as const) {
      const v = o[k];
      if (Array.isArray(v)) items.push(...v.map((x) => item(x, s)));
    }
    const ok = typeof o.ok === 'boolean' ? o.ok : typeof o.valid === 'boolean' ? o.valid : !items.some((i) => i.severity === 'error');
    return { ok, items };
  }
  return { ok: null, items: [item(report, 'info')] };
}
