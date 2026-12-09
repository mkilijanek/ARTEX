import type { Role } from "@/lib/access";

const TOKEN_KEY = "artex_token";
const COOKIE_MAX_AGE = 7 * 24 * 60 * 60; // 7 days (seconds)

// Me is the answer of GET /api/auth/me: the authoritative current account. The role is taken from here and
// nowhere else; the token payload is never read for it.
export interface Me {
  id: number;
  username: string;
  display_name: string;
  role: Role;
  must_change_password: boolean;
}

export interface CurrentUser {
  id: string;
  name: string;
  username: string;
  email: string;
  avatar: string;
  // null while /api/auth/me has not answered: callers must treat an unknown role as no privilege.
  role: Role | null;
  mustChangePassword: boolean;
}

// A small client store for the loaded account (no React here; hooks/use-current-user.ts subscribes).
let me: Me | null = null;
const listeners = new Set<() => void>();
function emit() {
  for (const l of listeners) l();
}

export const auth = {
  getToken(): string | null {
    if (typeof window === "undefined") return null;
    // Mock demo: no real login; return a fake token so the route guard allows going straight into the main UI.
    return localStorage.getItem(TOKEN_KEY) ?? (process.env.NEXT_PUBLIC_MOCK === "1" ? "mock-demo" : null);
  },

  setToken(token: string): void {
    localStorage.setItem(TOKEN_KEY, token);
    // Also write a cookie for the Next.js middleware to read server-side.
    // Secure on HTTPS so the session token is never sent over plain HTTP; a
    // plain-HTTP deployment (local use) keeps working without the attribute.
    const secure = window.location.protocol === "https:" ? "; Secure" : "";
    document.cookie = `${TOKEN_KEY}=${encodeURIComponent(token)}; path=/; max-age=${COOKIE_MAX_AGE}; SameSite=Lax${secure}`;
  },

  clearToken(): void {
    localStorage.removeItem(TOKEN_KEY);
    document.cookie = `${TOKEN_KEY}=; path=/; max-age=0`;
    me = null;
    emit();
  },

  getMe(): Me | null {
    return me;
  },

  setMe(next: Me | null): void {
    me = next;
    emit();
  },

  subscribeMe(listener: () => void): () => void {
    listeners.add(listener);
    return () => {
      listeners.delete(listener);
    };
  },

  // The current user from the loaded /api/auth/me answer; null until it has loaded. Never derived from the token.
  getCurrentUser(): CurrentUser | null {
    if (!me) return null;
    const name = me.display_name || me.username;
    return {
      id: String(me.id),
      name,
      username: me.username,
      email: me.username,
      avatar: "",
      role: me.role === "admin" || me.role === "analyst" ? me.role : null,
      mustChangePassword: me.must_change_password,
    };
  },
};
