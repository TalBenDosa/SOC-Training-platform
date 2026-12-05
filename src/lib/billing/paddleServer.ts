import "server-only";
/**
 * Server-side Paddle API client (Paddle Billing). SERVER-ONLY: it holds the API
 * key, which must never reach a browser bundle.
 *
 * Deliberately small: the webhook is the source of truth for subscription
 * state, so the only calls made are the two a webhook cannot answer —
 *   - who the customer is (the notification carries a customer id, not an email)
 *   - a customer-portal link (cancel / change card / invoices), minted per click
 *
 * The environment comes from the same NEXT_PUBLIC_PADDLE_ENV the checkout uses,
 * and the key's own prefix must agree with it: a sandbox key sent to the live
 * API (or the reverse) is refused here with a clear message instead of failing
 * as an opaque 403 on the first paying customer.
 */
import { paddlePublicConfig, type PaddleEnvironment } from "./publicConfig";

const API_BASE: Record<PaddleEnvironment, string> = {
  production: "https://api.paddle.com",
  sandbox: "https://sandbox-api.paddle.com",
};
const KEY_PREFIX: Record<PaddleEnvironment, string> = {
  production: "pdl_live_apikey_",
  sandbox: "pdl_sdbx_apikey_",
};

/** Paddle wants a webhook answered within five seconds; no single call may eat that. */
const REQUEST_TIMEOUT_MS = 3500;

export class PaddleConfigError extends Error {}
export class PaddleApiError extends Error {
  constructor(message: string, readonly status: number) { super(message); }
}

export function paddleEnvironment(): PaddleEnvironment {
  return paddlePublicConfig?.environment ?? (process.env.NEXT_PUBLIC_PADDLE_ENV?.trim() === "production" ? "production" : "sandbox");
}

/** The webhook secret for the configured notification destination, or null. */
export function paddleWebhookSecret(): string | null {
  return process.env.PADDLE_WEBHOOK_SECRET?.trim() || null;
}

function apiKey(): string {
  const key = process.env.PADDLE_API_KEY?.trim();
  if (!key) throw new PaddleConfigError("PADDLE_API_KEY is not set.");
  const env = paddleEnvironment();
  if (!key.startsWith(KEY_PREFIX[env])) {
    throw new PaddleConfigError(`PADDLE_API_KEY is not a ${env} key (NEXT_PUBLIC_PADDLE_ENV=${env}).`);
  }
  return key;
}

export function isPaddleServerConfigured(): boolean {
  try { apiKey(); return Boolean(paddleWebhookSecret()); } catch { return false; }
}

async function paddleFetch<T>(path: string, init: { method?: "GET" | "POST"; body?: unknown } = {}): Promise<T> {
  const key = apiKey();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  try {
    const res = await fetch(`${API_BASE[paddleEnvironment()]}${path}`, {
      method: init.method ?? "GET",
      headers: {
        Authorization: `Bearer ${key}`,
        "Paddle-Version": "1",
        ...(init.body !== undefined ? { "Content-Type": "application/json" } : {}),
      },
      body: init.body !== undefined ? JSON.stringify(init.body) : undefined,
      signal: controller.signal,
      cache: "no-store",
    });
    if (!res.ok) {
      // Paddle's error body names the problem (e.g. forbidden, not_found); it
      // never contains the key. Keep only the code for the log.
      let code = "";
      try { code = String(((await res.json()) as { error?: { code?: unknown } })?.error?.code ?? ""); } catch { /* not JSON */ }
      throw new PaddleApiError(`Paddle API ${init.method ?? "GET"} ${path.replace(/(ctm|sub)_[a-z0-9]+/g, "$1_…")} → ${res.status}${code ? ` (${code})` : ""}`, res.status);
    }
    return (await res.json()) as T;
  } catch (e) {
    if (e instanceof PaddleApiError) throw e;
    if (e instanceof Error && e.name === "AbortError") throw new PaddleApiError(`Paddle API ${path.split("/")[1]} timed out`, 504);
    throw e;
  } finally {
    clearTimeout(timer);
  }
}

const CUSTOMER_ID = /^ctm_[a-z0-9]{26}$/;
const SUBSCRIPTION_ID = /^sub_[a-z0-9]{26}$/;

export interface PaddleCustomer { id: string; email: string; name: string | null }

export async function getPaddleCustomer(customerId: string): Promise<PaddleCustomer> {
  if (!CUSTOMER_ID.test(customerId)) throw new PaddleApiError("Invalid customer id.", 400);
  const body = await paddleFetch<{ data?: { id?: string; email?: string; name?: string | null } }>(`/customers/${customerId}`);
  const email = String(body.data?.email ?? "").trim().toLowerCase();
  if (!email) throw new PaddleApiError("Paddle customer has no email.", 502);
  return { id: customerId, email, name: body.data?.name?.trim() || null };
}

/**
 * A short-lived customer-portal link. It carries a temporary token, so it is
 * created at click time and never stored (Paddle's own guidance).
 * Needs the `customer_portal_session.write` permission on the API key.
 */
export async function createPortalUrl(customerId: string, subscriptionId: string | null): Promise<string> {
  if (!CUSTOMER_ID.test(customerId)) throw new PaddleApiError("Invalid customer id.", 400);
  const ids = subscriptionId && SUBSCRIPTION_ID.test(subscriptionId) ? [subscriptionId] : [];
  const body = await paddleFetch<{ data?: { urls?: { general?: { overview?: string } } } }>(
    `/customers/${customerId}/portal-sessions`, { method: "POST", body: { subscription_ids: ids } });
  const url = body.data?.urls?.general?.overview ?? "";
  // Only ever hand the browser a Paddle-hosted https link.
  let host = "";
  try { const u = new URL(url); if (u.protocol === "https:") host = u.hostname; } catch { /* fall through */ }
  if (!host || !(host === "paddle.com" || host.endsWith(".paddle.com"))) throw new PaddleApiError("Unexpected portal URL.", 502);
  return url;
}
