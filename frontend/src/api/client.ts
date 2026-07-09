import type { ConfigAudit, SinceWindow, SortKey, TrackedIP, UserStatus } from "../types";

// Same-origin in production (Nginx proxies /api); Vite proxies in dev.
const BASE = "/api";
const TOKEN_KEY = "wiri_token";

// --- shared-secret token (no username) ---
export function getToken(): string {
  return sessionStorage.getItem(TOKEN_KEY) ?? "";
}
export function setToken(t: string): void {
  sessionStorage.setItem(TOKEN_KEY, t);
}
export function clearToken(): void {
  sessionStorage.removeItem(TOKEN_KEY);
}

// AuthError signals a 401 so the UI can show the secret gate.
export class AuthError extends Error {}

function authHeaders(extra?: Record<string, string>): Record<string, string> {
  const h: Record<string, string> = { ...(extra ?? {}) };
  const t = getToken();
  if (t) h["Authorization"] = `Bearer ${t}`;
  return h;
}

async function json<T>(res: Response): Promise<T> {
  if (res.status === 401) {
    clearToken();
    throw new AuthError("unauthorized");
  }
  if (!res.ok) {
    throw new Error(await errorMessage(res));
  }
  return res.json() as Promise<T>;
}

async function errorMessage(res: Response): Promise<string> {
  const ct = res.headers.get("content-type") ?? "";
  if (ct.includes("application/json")) {
    const body = await res.json().catch(() => null);
    if (body && typeof body.error === "string") {
      return `${res.status}: ${body.error}`;
    }
  }
  if (res.status === 502 || res.status === 503 || res.status === 504) {
    return `${res.status} ${res.statusText} — backend unreachable. Check the wiri-backend container (docker compose ps / logs).`;
  }
  return `${res.status} ${res.statusText}`;
}

export async function fetchIPs(
  since: SinceWindow,
  sort: SortKey,
  order: "asc" | "desc",
): Promise<{ ips: TrackedIP[]; count: number }> {
  const q = new URLSearchParams({ since, sort, order });
  return json(await fetch(`${BASE}/ips?${q.toString()}`, { headers: authHeaders() }));
}

export async function setStatus(ip: string, status: UserStatus): Promise<void> {
  await json(
    await fetch(`${BASE}/ips/${encodeURIComponent(ip)}/status`, {
      method: "POST",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ status }),
    }),
  );
}

export async function runScan(): Promise<{ last_scan: ConfigAudit | null }> {
  return json(await fetch(`${BASE}/scan/run`, { method: "POST", headers: authHeaders() }));
}

export async function fetchHealth(): Promise<{ status: string; last_scan: ConfigAudit | null }> {
  return json(await fetch(`${BASE}/health`));
}

// exportCSV downloads the current view as a CSV file (auth header attached).
export async function exportCSV(
  since: SinceWindow,
  sort: SortKey,
  order: "asc" | "desc",
): Promise<void> {
  const q = new URLSearchParams({ since, sort, order });
  const res = await fetch(`${BASE}/export?${q.toString()}`, { headers: authHeaders() });
  if (res.status === 401) {
    clearToken();
    throw new AuthError("unauthorized");
  }
  if (!res.ok) throw new Error(await errorMessage(res));

  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "wiri-export.csv";
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

// verifySecret stores the secret and probes a protected endpoint. Returns true
// if accepted. If the backend has auth disabled, any/empty secret works.
export async function verifySecret(secret: string): Promise<boolean> {
  setToken(secret);
  try {
    await fetchIPs("24h", "score", "desc");
    return true;
  } catch (e) {
    if (e instanceof AuthError) return false;
    // Non-auth errors (e.g. backend down) shouldn't reject the secret.
    return true;
  }
}
