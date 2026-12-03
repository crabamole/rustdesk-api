import { ref } from 'vue';

export type ThemeMode = 'dark' | 'light' | 'system';
const KEY = 'console-theme';
const mode = ref<ThemeMode>('dark');

function read(): ThemeMode {
  try {
    const v = localStorage.getItem(KEY);
    return v === 'light' || v === 'system' || v === 'dark' ? v : 'dark';
  } catch { return 'dark'; }
}

function apply(m: ThemeMode): void {
  const light = m === 'light' || (m === 'system' && window.matchMedia('(prefers-color-scheme: light)').matches);
  document.documentElement.dataset.theme = light ? 'light' : 'dark';
}

/** Call once before mounting the app. */
export function applyStoredTheme(): void {
  mode.value = read();
  apply(mode.value);
  window.matchMedia('(prefers-color-scheme: light)').addEventListener('change', () => apply(mode.value));
}

export function useTheme() {
  function cycle(): void {
    mode.value = mode.value === 'dark' ? 'light' : mode.value === 'light' ? 'system' : 'dark';
    try { localStorage.setItem(KEY, mode.value); } catch { /* keep in memory only */ }
    apply(mode.value);
  }
  return { mode, cycle };
}
