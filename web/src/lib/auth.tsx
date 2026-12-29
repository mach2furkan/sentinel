import { useQueryClient } from "@tanstack/react-query";
import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { api, setUnauthorizedHandler, tokenStore } from "./api";
import type { AccountUser } from "./assurance";

interface AuthState {
  user: AccountUser | null;
  loading: boolean;
  isAdmin: boolean;
  /** Resolves to true when the account also needs a one-time code. */
  login: (username: string, password: string, code?: string) => Promise<boolean>;
  logout: () => void;
  /** Reads the own account again, after something about it changed. */
  reload: () => Promise<void>;
}

const AuthContext = createContext<AuthState | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const queryClient = useQueryClient();
  const [user, setUser] = useState<AccountUser | null>(null);
  const [loading, setLoading] = useState(Boolean(tokenStore.get()));

  const forget = useCallback(() => {
    tokenStore.clear();
    setUser(null);
    queryClient.clear();
  }, [queryClient]);

  const logout = useCallback(() => {
    // The request is built with the token before it is cleared. Without a connection the session still
    // ends here, and on the server when it expires.
    api.post("/auth/logout").catch(() => {});
    forget();
  }, [forget]);

  useEffect(() => {
    setUnauthorizedHandler(forget);
    if (!tokenStore.get()) return;
    api
      .get<AccountUser>("/auth/me")
      .then(setUser)
      .catch(() => tokenStore.clear())
      .finally(() => setLoading(false));
  }, [forget]);

  const login = useCallback(async (username: string, password: string, code?: string) => {
    const result = await api.post<{ token: string; user: AccountUser; mfa_required?: undefined } | { mfa_required: true }>("/auth/login", {
      username,
      password,
      code,
    });
    if (result.mfa_required) return true;
    tokenStore.set(result.token);
    setUser(result.user);
    return false;
  }, []);

  const reload = useCallback(async () => setUser(await api.get<AccountUser>("/auth/me")), []);

  const value = useMemo(
    () => ({ user, loading, isAdmin: user?.role === "admin", login, logout, reload }),
    [user, loading, login, logout, reload],
  );
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthState {
  const context = useContext(AuthContext);
  if (!context) throw new Error("useAuth must be used inside AuthProvider");
  return context;
}
