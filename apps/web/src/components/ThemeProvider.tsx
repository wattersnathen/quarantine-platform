'use client';

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from 'react';

export type ThemeMode = 'light' | 'dark';

const STORAGE_KEY = 'qg-theme';

interface ThemeContextValue {
  theme: ThemeMode;
  setTheme: (next: ThemeMode) => void;
  toggleTheme: () => void;
}

const ThemeContext = createContext<ThemeContextValue>({
  theme: 'light',
  setTheme: () => {},
  toggleTheme: () => {},
});

const useIsomorphicLayoutEffect =
  typeof window !== 'undefined' ? useLayoutEffect : useEffect;

function applyThemeToDocument(mode: ThemeMode) {
  const root = document.documentElement;
  root.classList.toggle('dark', mode === 'dark');
  root.dataset.theme = mode;
  root.style.colorScheme = mode;
}

function readStoredTheme(): ThemeMode | null {
  try {
    const stored = window.localStorage.getItem(STORAGE_KEY);
    if (stored === 'dark' || stored === 'light') {
      return stored;
    }
  } catch {
    // Ignore storage access errors (private browsing / restricted storage).
  }
  return null;
}

function persistTheme(mode: ThemeMode) {
  try {
    window.localStorage.setItem(STORAGE_KEY, mode);
  } catch {
    // Ignore storage quota / security errors.
  }
  try {
    const secure = window.location.protocol === 'https:' ? '; Secure' : '';
    document.cookie = `${STORAGE_KEY}=${mode}; Path=/; Max-Age=31536000; SameSite=Lax${secure}`;
  } catch {
    // Ignore cookie access errors.
  }
}

export function ThemeProvider({
  initialTheme = 'light',
  children,
}: {
  initialTheme?: ThemeMode;
  children: React.ReactNode;
}) {
  const [theme, setThemeState] = useState<ThemeMode>(initialTheme);
  const themeRef = useRef<ThemeMode>(initialTheme);
  const hydratedRef = useRef(false);

  // Sync SSR cookie preference with localStorage on mount and keep DOM attributes aligned.
  useIsomorphicLayoutEffect(() => {
    if (!hydratedRef.current) {
      hydratedRef.current = true;
      const stored = readStoredTheme();
      const resolved = stored ?? initialTheme;
      themeRef.current = resolved;
      if (resolved !== theme) {
        setThemeState(resolved);
      }
      if (stored && stored !== initialTheme) {
        persistTheme(stored);
      }
      applyThemeToDocument(resolved);
      return;
    }
    themeRef.current = theme;
    applyThemeToDocument(theme);
  }, [theme, initialTheme]);

  useEffect(() => {
    const onStorage = (e: StorageEvent) => {
      if (e.key !== STORAGE_KEY) return;
      const next: ThemeMode = e.newValue === 'dark' ? 'dark' : 'light';
      themeRef.current = next;
      setThemeState(next);
    };
    window.addEventListener('storage', onStorage);
    return () => window.removeEventListener('storage', onStorage);
  }, []);

  const setTheme = useCallback((next: ThemeMode) => {
    themeRef.current = next;
    persistTheme(next);
    setThemeState(next);
  }, []);

  const toggleTheme = useCallback(() => {
    const next: ThemeMode = themeRef.current === 'light' ? 'dark' : 'light';
    themeRef.current = next;
    persistTheme(next);
    setThemeState(next);
  }, []);

  const value = useMemo(
    () => ({ theme, setTheme, toggleTheme }),
    [theme, setTheme, toggleTheme],
  );

  return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>;
}

export function useTheme() {
  return useContext(ThemeContext);
}
