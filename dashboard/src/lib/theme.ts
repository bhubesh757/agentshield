import { useCallback, useEffect, useState } from 'react';

export type Theme = 'dark' | 'light';
const KEY = 'agentshield.theme';

function readTheme(): Theme {
  return document.documentElement.dataset.theme === 'light' ? 'light' : 'dark';
}

export function applyTheme(t: Theme): void {
  const root = document.documentElement;
  root.dataset.theme = t;
  root.classList.toggle('dark', t === 'dark');
  try {
    sessionStorage.setItem(KEY, t);
  } catch {
    /* storage may be unavailable */
  }
  window.dispatchEvent(new CustomEvent('agentshield:theme', { detail: t }));
}

export function useTheme(): [Theme, () => void] {
  const [theme, setTheme] = useState<Theme>(readTheme);
  useEffect(() => {
    const on = () => setTheme(readTheme());
    window.addEventListener('agentshield:theme', on);
    return () => window.removeEventListener('agentshield:theme', on);
  }, []);
  const toggle = useCallback(() => applyTheme(readTheme() === 'dark' ? 'light' : 'dark'), []);
  return [theme, toggle];
}

/** Resolved token colours for libraries that need literal colour strings (Recharts, React Flow). */
export function useTokenColors() {
  const [theme] = useTheme();
  const [colors, setColors] = useState(() => resolve());
  useEffect(() => {
    setColors(resolve());
  }, [theme]);
  return colors;
}

const TOKENS = ['bg', 'panel', 'raised', 'border', 'border-strong', 'fg', 'muted', 'subtle', 'accent', 'allow', 'deny', 'approval', 'info', 'r0', 'r1', 'r2', 'r3', 'r4'] as const;
type Token = (typeof TOKENS)[number];

function resolve(): Record<Token, string> {
  const cs = getComputedStyle(document.documentElement);
  const out = {} as Record<Token, string>;
  for (const t of TOKENS) {
    const raw = cs.getPropertyValue(`--${t}`).trim();
    out[t] = raw ? `rgb(${raw.split(/\s+/).join(',')})` : '#888';
  }
  return out;
}
