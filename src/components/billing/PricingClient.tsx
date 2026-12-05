"use client";
/**
 * The plans and the Paddle checkout (Paddle.js v2, overlay).
 *
 * Paddle.js is loaded from Paddle's CDN at runtime, as Paddle requires (it is
 * the PCI-scoped part and must not be bundled). The <script> is created by this
 * component rather than written into the HTML, so the page's nonce-based CSP
 * trusts it through 'strict-dynamic'; the few extra hosts it talks to are
 * allowed on this page only (src/lib/security/csp.ts).
 *
 * Prices are NOT written here. They are asked of Paddle (PricePreview) and shown
 * as Paddle will charge them — localised currency, tax handled — so changing a
 * price in the Paddle dashboard changes this page with no deploy.
 *
 * Nothing here grants access. Access comes only from Paddle's signed webhook
 * (src/app/api/billing/paddle/webhook); the "payment received" panel below is
 * a message, not a state change.
 */
import { useCallback, useEffect, useRef, useState } from "react";
import { Check, Loader2, MailCheck, AlertTriangle } from "lucide-react";
import { Button } from "@/components/ui/Button";
import { cn } from "@/lib/utils";
import type { PaddlePlan, PaddlePublicConfig } from "@/lib/billing/publicConfig";

const PADDLE_JS = "https://cdn.paddle.com/paddle/v2/paddle.js";

interface PaddleEvent { name?: string; data?: { customer?: { email?: string } } }
interface PricePreviewResult {
  data?: { details?: { lineItems?: { price?: { id?: string }; formattedTotals?: { total?: string } }[] } };
}
interface PaddleGlobal {
  Environment: { set(env: "sandbox" | "production"): void };
  Initialize(opts: { token: string; eventCallback?: (e: PaddleEvent) => void }): void;
  PricePreview(req: { items: { priceId: string; quantity: number }[] }): Promise<PricePreviewResult>;
  Checkout: {
    open(opts: {
      items: { priceId: string; quantity: number }[];
      settings?: { displayMode?: "overlay"; theme?: "dark" | "light"; variant?: "one-page" | "multi-page"; allowLogout?: boolean };
    }): void;
  };
}
declare global {
  interface Window { Paddle?: PaddleGlobal }
}

const FEATURES = [
  "The live SOC console and every attack scenario",
  "The full guided curriculum, start to finish",
  "AI-graded incident reports with ground-truth feedback",
  "A private environment, isolated from every other tenant",
  "Cancel any time from your account page",
];

const PLAN_COPY: Record<PaddlePlan["key"], { name: string; per: string; note: string }> = {
  "pro-monthly": { name: "Monthly", per: "per month", note: "Billed every month." },
  "pro-yearly": { name: "Yearly", per: "per year", note: "Billed once a year." },
};

type LoadState = "loading" | "ready" | "failed";

export function PricingClient({ config }: { config: PaddlePublicConfig }) {
  const [state, setState] = useState<LoadState>("loading");
  const [prices, setPrices] = useState<Record<string, string>>({});
  const [paidEmail, setPaidEmail] = useState<string | null | undefined>(undefined);
  const doneRef = useRef<HTMLHeadingElement>(null);
  const initialised = useRef(false);

  const init = useCallback(() => {
    const paddle = window.Paddle;
    if (!paddle || initialised.current) return;
    initialised.current = true;
    try {
      if (config.environment === "sandbox") paddle.Environment.set("sandbox");
      paddle.Initialize({
        token: config.clientToken,
        eventCallback: e => {
          if (e?.name === "checkout.completed") setPaidEmail(e.data?.customer?.email ?? null);
        },
      });
      setState("ready");
      paddle.PricePreview({ items: config.plans.map(p => ({ priceId: p.priceId, quantity: 1 })) })
        .then(r => {
          const out: Record<string, string> = {};
          for (const li of r?.data?.details?.lineItems ?? []) {
            if (li?.price?.id && li.formattedTotals?.total) out[li.price.id] = li.formattedTotals.total;
          }
          setPrices(out);
        })
        // The price is still shown by the checkout itself; the card just omits it.
        .catch(() => undefined);
    } catch {
      setState("failed");
    }
  }, [config]);

  useEffect(() => {
    if (window.Paddle) { init(); return; }
    let script = document.querySelector<HTMLScriptElement>(`script[src="${PADDLE_JS}"]`);
    if (!script) {
      script = document.createElement("script");
      script.src = PADDLE_JS;
      script.async = true;
      document.head.appendChild(script);
    }
    const onLoad = () => init();
    const onError = () => setState("failed");
    script.addEventListener("load", onLoad);
    script.addEventListener("error", onError);
    return () => { script?.removeEventListener("load", onLoad); script?.removeEventListener("error", onError); };
  }, [init]);

  // The confirmation replaces the plans; move focus to it (WCAG 2.4.3 / 4.1.3).
  useEffect(() => { if (paidEmail !== undefined) doneRef.current?.focus(); }, [paidEmail]);

  function buy(plan: PaddlePlan) {
    window.Paddle?.Checkout.open({
      items: [{ priceId: plan.priceId, quantity: 1 }],
      settings: { displayMode: "overlay", theme: "dark", variant: "one-page", allowLogout: true },
    });
  }

  if (paidEmail !== undefined) {
    return (
      <div className="mx-auto mt-12 max-w-xl rounded-xl border border-cyber-500/40 bg-bg-elevated p-8 text-center shadow-glow" role="status">
        <MailCheck className="mx-auto h-10 w-10 text-cyber-300" aria-hidden="true" />
        <h2 ref={doneRef} tabIndex={-1} className="mt-4 text-xl font-bold text-white outline-none">Payment received</h2>
        <p className="mt-3 text-sm leading-relaxed text-slate-300">
          Your private environment is being prepared. In a minute or two you&apos;ll get an email
          {paidEmail ? <> at <span className="font-semibold text-white">{paidEmail}</span></> : null} with your personal access link.
          Open it to create your account.
        </p>
        <p className="mt-3 text-xs text-slate-400">
          Nothing after a few minutes? Check your spam folder. The link is tied to the email address you paid with.
        </p>
      </div>
    );
  }

  return (
    <div className="mt-12">
      {state === "failed" && (
        <p role="alert" className="mx-auto mb-6 flex max-w-xl items-start gap-2 rounded-lg border border-neon-amber/40 bg-neon-amber/10 p-3 text-sm text-slate-200">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-neon-amber" aria-hidden="true" />
          The checkout couldn&apos;t load. An ad or script blocker may be stopping it — allow paddle.com for this page and reload.
        </p>
      )}
      <div className={cn("mx-auto grid max-w-3xl gap-6", config.plans.length > 1 ? "md:grid-cols-2" : "max-w-md")}>
        {config.plans.map(plan => {
          const copy = PLAN_COPY[plan.key];
          const price = prices[plan.priceId];
          return (
            <section key={plan.key} aria-labelledby={`plan-${plan.key}`}
              className="relative overflow-hidden rounded-xl border border-cyber-500/40 bg-bg-elevated p-8">
              <div className="pointer-events-none absolute inset-0 bg-gradient-to-br from-cyber-500/10 to-transparent" />
              <div className="relative">
                <p className="font-mono text-[11px] font-semibold uppercase tracking-[0.2em] text-cyber-300">Pro</p>
                <h2 id={`plan-${plan.key}`} className="mt-3 text-xl font-bold text-white">{copy.name}</h2>
                <p className="mt-4 flex min-h-[2.5rem] items-baseline gap-2" aria-live="polite">
                  {price
                    ? <><span className="font-mono text-3xl font-bold text-white">{price}</span><span className="text-sm text-slate-400">{copy.per}</span></>
                    : <span className="text-sm text-slate-400">{state === "loading" ? "Loading price…" : "Price shown at checkout"}</span>}
                </p>
                <p className="mt-1 text-xs text-slate-400">{copy.note} Taxes, where they apply, are shown at checkout.</p>
                <ul className="mt-6 space-y-2.5 text-sm text-slate-300">
                  {FEATURES.map(f => (
                    <li key={f} className="flex gap-2.5">
                      <Check className="mt-0.5 h-4 w-4 shrink-0 text-cyber-400" aria-hidden="true" />
                      <span>{f}</span>
                    </li>
                  ))}
                </ul>
                <Button className="mt-8 w-full" size="lg" disabled={state !== "ready"} onClick={() => buy(plan)}>
                  {state === "loading" ? <><Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> Loading…</> : `Subscribe ${copy.name.toLowerCase()}`}
                </Button>
              </div>
            </section>
          );
        })}
      </div>
      <p className="mx-auto mt-6 max-w-xl text-center text-xs text-slate-400">
        Use the email address you want your account on: your access link is sent to it and only works for it.
      </p>
    </div>
  );
}
