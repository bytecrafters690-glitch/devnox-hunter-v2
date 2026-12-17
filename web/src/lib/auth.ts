const TOKEN_KEY = "artex_token";
const COOKIE_MAX_AGE = 7 * 24 * 60 * 60; // 7 days (seconds)

export type Role = "admin" | "member";

export interface CurrentUser {
  id: string;
  name: string;
  username: string;
  email: string;
  avatar: string;
  role: Role;
  // Legacy tokens (issued before RBAC) carry no uid; they always map to the
  // built-in administrator row (id 1) and the global settings password.
  legacy: boolean;
}

interface SessionClaims {
  uid?: number;
  role?: string;
  name?: string;
  sub?: string;
}

function decodeClaims(token: string): SessionClaims | null {
  try {
    const parts = token.split(".");
    if (parts.length !== 3) return null;
    // base64url → base64
    return JSON.parse(atob(parts[1].replace(/-/g, "+").replace(/_/g, "/"))) as SessionClaims;
  } catch {
    return null;
  }
}

const LEGACY_USER: CurrentUser = {
  id: "1",
  name: "DEVNOX HUNTER",
  username: "devnox-hunter",
  email: "",
  avatar: "",
  role: "admin",
  legacy: true,
};

export const auth = {
  getToken(): string | null {
    if (typeof window === "undefined") return null;
    // Mock demo: no real login; return a fake token so the route guard allows going straight into the main UI.
    return localStorage.getItem(TOKEN_KEY) ?? (process.env.NEXT_PUBLIC_MOCK === "1" ? "mock-demo" : null);
  },

  setToken(token: string): void {
    localStorage.setItem(TOKEN_KEY, token);
    // Also write a cookie for the Next.js middleware to read server-side
    document.cookie = `${TOKEN_KEY}=${encodeURIComponent(token)}; path=/; max-age=${COOKIE_MAX_AGE}; SameSite=Lax`;
  },

  clearToken(): void {
    localStorage.removeItem(TOKEN_KEY);
    document.cookie = `${TOKEN_KEY}=; path=/; max-age=0`;
  },

  // Parse the current user from the JWT payload; display-only, no signature verification.
  // The backend is the source of truth for access control — this only shapes the UI.
  getCurrentUser(): CurrentUser | null {
    const token = this.getToken();
    if (!token) return null;
    if (token === "mock-demo") return LEGACY_USER;
    const claims = decodeClaims(token);
    if (!claims) return null;
    if (!claims.uid) return LEGACY_USER;
    // Tokens issued before the rebrand carry subject "ARTEX"; display the product name.
    const subject: string = claims.sub ?? "DEVNOX HUNTER";
    return {
      id: String(claims.uid),
      name: claims.name || subject,
      username: subject.toLowerCase(),
      email: "",
      avatar: "",
      role: claims.role === "member" ? "member" : "admin",
      legacy: false,
    };
  },

  isAdmin(): boolean {
    return this.getCurrentUser()?.role !== "member";
  },
};
