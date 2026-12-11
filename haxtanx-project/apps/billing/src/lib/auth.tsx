import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode
} from 'react';
import type { AuthenticatedUser } from '@haxtanx/shared';
import {
  fetchCurrentUser,
  logoutBillingSession,
  refreshBillingSession,
  setBillingAccessToken
} from './api';

type AuthStatus = 'loading' | 'authenticated' | 'unauthenticated';

interface AuthContextValue {
  status: AuthStatus;
  user: AuthenticatedUser | null;
  refreshAuth: () => Promise<boolean>;
  logout: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<AuthStatus>('loading');
  const [user, setUser] = useState<AuthenticatedUser | null>(null);

  const hydrateSession = useCallback(async (): Promise<boolean> => {
    setStatus((prev) => (prev === 'authenticated' ? prev : 'loading'));
    const refreshed = await refreshBillingSession();
    if (!refreshed) {
      setUser(null);
      setStatus('unauthenticated');
      return false;
    }

    try {
      const me = await fetchCurrentUser();
      setUser(me.user);
      setStatus('authenticated');
      return true;
    } catch {
      setBillingAccessToken(null);
      setUser(null);
      setStatus('unauthenticated');
      return false;
    }
  }, []);

  useEffect(() => {
    void hydrateSession();
  }, [hydrateSession]);

  const logout = useCallback(async () => {
    await logoutBillingSession();
    setUser(null);
    setStatus('unauthenticated');
  }, []);

  const value = useMemo<AuthContextValue>(
    () => ({
      status,
      user,
      refreshAuth: hydrateSession,
      logout
    }),
    [status, user, hydrateSession, logout]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used inside AuthProvider');
  }
  return ctx;
}
