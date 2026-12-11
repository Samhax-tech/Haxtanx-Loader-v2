import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode
} from 'react';
import { isFullOwner, type AuthenticatedUser } from '@haxtanx/shared';
import {
  fetchMe,
  loginAccount,
  logoutAccount,
  refreshPanelSession,
  setPanelAccessToken
} from './api';

type AuthStatus = 'loading' | 'authenticated' | 'unauthenticated';

interface AuthContextValue {
  status: AuthStatus;
  user: AuthenticatedUser | null;
  isOwner: boolean;
  login: (identifier: string, password: string) => Promise<AuthenticatedUser>;
  refreshAuth: () => Promise<boolean>;
  logout: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<AuthStatus>('loading');
  const [user, setUser] = useState<AuthenticatedUser | null>(null);

  const hydrateSession = useCallback(async (): Promise<boolean> => {
    setStatus((prev) => (prev === 'authenticated' ? prev : 'loading'));
    const refreshed = await refreshPanelSession();
    if (!refreshed) {
      setUser(null);
      setStatus('unauthenticated');
      return false;
    }

    try {
      const me = await fetchMe();
      setUser(me.user);
      setStatus('authenticated');
      return true;
    } catch {
      setPanelAccessToken(null);
      setUser(null);
      setStatus('unauthenticated');
      return false;
    }
  }, []);

  useEffect(() => {
    void hydrateSession();
  }, [hydrateSession]);

  const login = useCallback(async (identifier: string, password: string) => {
    const res = await loginAccount({ identifier, password });
    setUser(res.user);
    setStatus('authenticated');
    return res.user;
  }, []);

  const logout = useCallback(async () => {
    await logoutAccount();
    setUser(null);
    setStatus('unauthenticated');
  }, []);

  const isOwner = useMemo(() => (user ? isFullOwner(user.roles) : false), [user]);

  const value = useMemo<AuthContextValue>(
    () => ({
      status,
      user,
      isOwner,
      login,
      refreshAuth: hydrateSession,
      logout
    }),
    [status, user, isOwner, login, hydrateSession, logout]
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
