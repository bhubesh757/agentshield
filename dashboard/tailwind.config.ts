import type { Config } from 'tailwindcss';

const v = (name: string) => `rgb(var(--${name}) / <alpha-value>)`;

export default {
  darkMode: ['class', '[data-theme="dark"]'],
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        bg: v('bg'),
        panel: v('panel'),
        raised: v('raised'),
        border: v('border'),
        'border-strong': v('border-strong'),
        fg: v('fg'),
        muted: v('muted'),
        subtle: v('subtle'),
        accent: v('accent'),
        'accent-fg': v('accent-fg'),
        allow: v('allow'),
        deny: v('deny'),
        approval: v('approval'),
        info: v('info'),
        r0: v('r0'),
        r1: v('r1'),
        r2: v('r2'),
        r3: v('r3'),
        r4: v('r4'),
      },
      fontFamily: {
        sans: ['"Inter Variable"', 'Inter', 'system-ui', 'sans-serif'],
        mono: ['"JetBrains Mono Variable"', '"JetBrains Mono"', 'ui-monospace', 'monospace'],
      },
      fontSize: { '2xs': ['0.6875rem', { lineHeight: '1rem' }] },
      borderRadius: { DEFAULT: '6px' },
      keyframes: {
        pulseDot: { '0%,100%': { opacity: '1' }, '50%': { opacity: '0.35' } },
        fadeIn: { from: { opacity: '0', transform: 'translateY(2px)' }, to: { opacity: '1', transform: 'none' } },
      },
      animation: { 'pulse-dot': 'pulseDot 1.6s ease-in-out infinite', 'fade-in': 'fadeIn 160ms ease-out' },
    },
  },
  plugins: [],
} satisfies Config;
