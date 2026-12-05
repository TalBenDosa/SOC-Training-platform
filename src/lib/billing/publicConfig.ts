/**
 * Paddle settings that are safe in the browser (all NEXT_PUBLIC_*).
 *
 * The client-side token only lets Paddle.js open a checkout and preview prices
 * for this seller — it is public by design. The API key and the webhook secret
 * are NOT here (see ./paddleServer.ts) and must never get a NEXT_PUBLIC_ name.
 *
 * Billing follows the same rule as every other optional integration in this
 * app: when it is not configured, the feature is simply absent (the pricing
 * page is a 404, the webhook answers 503) and nothing else changes.
 */
export type PaddleEnvironment = "sandbox" | "production";

export interface PaddlePlan {
  key: "pro-monthly" | "pro-yearly";
  priceId: string;
  interval: "month" | "year";
}

export interface PaddlePublicConfig {
  environment: PaddleEnvironment;
  clientToken: string;
  plans: PaddlePlan[];
}

// Each variable is read by its literal name so Next.js inlines it into the
// client bundle (process.env[name] with a computed name is not inlined).
const ENVIRONMENT = process.env.NEXT_PUBLIC_PADDLE_ENV;
const CLIENT_TOKEN = process.env.NEXT_PUBLIC_PADDLE_CLIENT_TOKEN;
const PRICE_PRO_MONTHLY = process.env.NEXT_PUBLIC_PADDLE_PRICE_PRO_MONTHLY;
const PRICE_PRO_YEARLY = process.env.NEXT_PUBLIC_PADDLE_PRICE_PRO_YEARLY;

const PRICE_ID = /^pri_[a-z0-9]{20,40}$/;

export function parsePaddlePublicConfig(env: {
  environment?: string; clientToken?: string; priceProMonthly?: string; priceProYearly?: string;
}): PaddlePublicConfig | null {
  const clientToken = env.clientToken?.trim() ?? "";
  if (!clientToken) return null;
  const environment: PaddleEnvironment = env.environment?.trim() === "production" ? "production" : "sandbox";
  // A sandbox token against the live environment (or the reverse) opens a
  // checkout that fails for the customer. Refuse the mismatch outright.
  if (environment === "production" && !clientToken.startsWith("live_")) return null;
  if (environment === "sandbox" && !clientToken.startsWith("test_")) return null;

  const plans: PaddlePlan[] = [];
  const monthly = env.priceProMonthly?.trim() ?? "";
  const yearly = env.priceProYearly?.trim() ?? "";
  if (PRICE_ID.test(monthly)) plans.push({ key: "pro-monthly", priceId: monthly, interval: "month" });
  if (PRICE_ID.test(yearly)) plans.push({ key: "pro-yearly", priceId: yearly, interval: "year" });
  if (plans.length === 0) return null;
  return { environment, clientToken, plans };
}

/** Null when checkout is not configured (or is configured inconsistently). */
export const paddlePublicConfig: PaddlePublicConfig | null = parsePaddlePublicConfig({
  environment: ENVIRONMENT,
  clientToken: CLIENT_TOKEN,
  priceProMonthly: PRICE_PRO_MONTHLY,
  priceProYearly: PRICE_PRO_YEARLY,
});

/** The price ids a webhook may provision an environment for. */
export function sellablePriceIds(config: PaddlePublicConfig | null = paddlePublicConfig): Set<string> {
  return new Set((config?.plans ?? []).map(p => p.priceId));
}

export function planForPrice(priceId: string | null | undefined, config: PaddlePublicConfig | null = paddlePublicConfig): PaddlePlan | null {
  if (!priceId) return null;
  return config?.plans.find(p => p.priceId === priceId) ?? null;
}
