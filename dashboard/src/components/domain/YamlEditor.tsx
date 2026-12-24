import { useMemo } from 'react';
import CodeMirror from '@uiw/react-codemirror';
import { yaml } from '@codemirror/lang-yaml';
import { linter, lintGutter, type Diagnostic } from '@codemirror/lint';
import { EditorView } from '@codemirror/view';
import { useTheme } from '@/lib/theme';
import type { LintItem } from '@/lib/lint';

export function YamlEditor({ value, onChange, readOnly, lint, height = '100%', label }: { value: string; onChange?: (v: string) => void; readOnly?: boolean; lint?: LintItem[]; height?: string; label: string }) {
  const [theme] = useTheme();
  const extensions = useMemo(() => {
    const ext = [yaml(), EditorView.lineWrapping, EditorView.contentAttributes.of({ 'aria-label': label })];
    if (lint && lint.length) {
      ext.push(
        lintGutter(),
        linter((view) => {
          const out: Diagnostic[] = [];
          for (const l of lint) {
            if (!l.line || l.line < 1 || l.line > view.state.doc.lines) continue;
            const line = view.state.doc.line(l.line);
            out.push({ from: line.from, to: line.to, severity: l.severity === 'error' ? 'error' : l.severity === 'warning' ? 'warning' : 'info', message: `${l.code ? `${l.code}: ` : ''}${l.message}` });
          }
          return out;
        }),
      );
    }
    return ext;
  }, [lint, label]);
  return (
    <CodeMirror
      value={value}
      onChange={onChange}
      readOnly={readOnly}
      editable={!readOnly}
      height={height}
      theme={theme}
      basicSetup={{ foldGutter: true, highlightActiveLine: !readOnly, autocompletion: false }}
      extensions={extensions}
      className="h-full overflow-hidden rounded border border-border"
    />
  );
}
