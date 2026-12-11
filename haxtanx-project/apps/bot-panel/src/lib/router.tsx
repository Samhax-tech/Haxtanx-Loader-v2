import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type AnchorHTMLAttributes,
  type MouseEvent,
  type ReactNode
} from 'react';
import { isSafeInternalPath } from '@haxtanx/shared';

interface RouterContextValue {
  pathname: string;
  search: string;
  query: URLSearchParams;
  navigate: (to: string, options?: { replace?: boolean }) => void;
}

const RouterContext = createContext<RouterContextValue | null>(null);

function readWindowLocation(): { pathname: string; search: string } {
  if (typeof window === 'undefined') {
    return { pathname: '/login', search: '' };
  }
  return {
    pathname: window.location.pathname || '/',
    search: window.location.search || ''
  };
}

export function RouterProvider({ children }: { children: ReactNode }) {
  const [location, setLocation] = useState(() => readWindowLocation());

  useEffect(() => {
    const onPopState = () => {
      setLocation(readWindowLocation());
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  const navigate = useCallback((to: string, options?: { replace?: boolean }) => {
    const safeTo = isSafeInternalPath(to) ? to : '/dashboard';
    if (options?.replace) {
      window.history.replaceState(null, '', safeTo);
    } else {
      window.history.pushState(null, '', safeTo);
    }
    const parsed = new URL(safeTo, window.location.origin);
    setLocation({ pathname: parsed.pathname, search: parsed.search });
    window.scrollTo({ top: 0, behavior: 'auto' });
  }, []);

  const value = useMemo<RouterContextValue>(
    () => ({
      pathname: location.pathname,
      search: location.search,
      query: new URLSearchParams(location.search),
      navigate
    }),
    [location, navigate]
  );

  return <RouterContext.Provider value={value}>{children}</RouterContext.Provider>;
}

export function useRouter(): RouterContextValue {
  const ctx = useContext(RouterContext);
  if (!ctx) {
    throw new Error('useRouter must be used inside RouterProvider');
  }
  return ctx;
}

interface LinkProps extends Omit<AnchorHTMLAttributes<HTMLAnchorElement>, 'href'> {
  to: string;
  replace?: boolean;
}

export function Link({ to, replace, onClick, children, ...rest }: LinkProps) {
  const { navigate } = useRouter();

  const handleClick = (event: MouseEvent<HTMLAnchorElement>) => {
    onClick?.(event);
    if (
      event.defaultPrevented ||
      event.button !== 0 ||
      event.metaKey ||
      event.ctrlKey ||
      event.shiftKey ||
      event.altKey
    ) {
      return;
    }
    event.preventDefault();
    navigate(to, { replace });
  };

  return (
    <a href={isSafeInternalPath(to) ? to : '/dashboard'} onClick={handleClick} {...rest}>
      {children}
    </a>
  );
}

export function matchBotDetailRoute(pathname: string): string | null {
  const match = /^\/dashboard\/bots\/([a-zA-Z0-9-]{2,64})\/?$/.exec(pathname);
  return match?.[1] ?? null;
}
