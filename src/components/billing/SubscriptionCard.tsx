"use client";
/**
 * "Subscription" — shown ONLY to the person who pays for the environment they
 * are in (GET /api/billing/subscription → managed: true). College students,
 * staff and the super-admin never see it; for them the request answers
 * { managed: false } and this renders nothing.
 *
 * Card details, invoices and cancellation live on Paddle's customer portal
 * (Paddle is the merchant of record). The button asks the server for a
 * one-time portal link and opens it.
 */
import { useEffect, useState } from "react";
import { CreditCard, ExternalLink, Loader2 } from "lucide-react";
import { Card } from "@/components/ui/Card";
import { Button } from "@/components/ui/Button";

interface SubscriptionInfo {
  managed: boolean;
  status?: string;
  interval?: string | null;
  renewsAt?: string | null;
  endsAt?: string | null;
}

const STATUS_LABEL: Record<string, string> = {
  active: "Active",
  trialing: "Trial",
  past_due: "Payment failed",
  paused: "Paused",
  canceled: "Cancelled",
};

function formatDate(iso: string | null | undefined): string | null {
  if (!iso) return null;
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return null;
  return new Date(t).toLocaleDateString(undefined, { year: "numeric", month: "long", day: "numeric" });
}

export function useSubscription(): SubscriptionInfo | null {
  const [info, setInfo] = useState<SubscriptionInfo | null>(null);
  useEffect(() => {
    let alive = true;
    fetch("/api/billing/subscription", { cache: "no-store" })
      .then(r => (r.ok ? r.json() : { managed: false }))
      .then((d: SubscriptionInfo) => { if (alive) setInfo(d); })
      .catch(() => { if (alive) setInfo({ managed: false }); });
    return () => { alive = false; };
  }, []);
  return info;
}

/** Ask for a portal link and go there. Returns an error message, or null. */
export async function openBillingPortal(): Promise<string | null> {
  try {
    const res = await fetch("/api/billing/portal", { method: "POST" });
    const body = (await res.json().catch(() => ({}))) as { url?: string; error?: string };
    if (!res.ok || !body.url) return body.error ?? "Couldn't open the billing portal — please try again.";
    window.location.assign(body.url);
    return null;
  } catch {
    return "Couldn't reach the server — check your connection and try again.";
  }
}

export function ManageBillingButton({ label = "Manage subscription", variant = "outline" as "outline" | "primary" }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  return (
    <div>
      <Button
        size="sm" variant={variant} disabled={busy}
        onClick={async () => { setBusy(true); setError(null); const e = await openBillingPortal(); if (e) { setError(e); setBusy(false); } }}
      >
        {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" /> : <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />}
        {label}
      </Button>
      {error && <p role="alert" className="mt-2 text-xs text-severity-high">{error}</p>}
    </div>
  );
}

export function SubscriptionCard() {
  const info = useSubscription();
  if (!info?.managed) return null;

  const status = info.status ?? "";
  const renews = formatDate(info.renewsAt);
  const ends = formatDate(info.endsAt);
  const plan = info.interval === "year" ? "Pro, billed yearly" : info.interval === "month" ? "Pro, billed monthly" : "Pro";

  let line: string;
  if (status === "past_due") line = "Your last payment didn't go through. Update your payment method to keep your access.";
  else if (status === "canceled") line = "This subscription has ended.";
  else if (status === "paused") line = "This subscription is paused.";
  else if (ends) line = `Cancelled. Your access continues until ${ends}.`;
  else if (renews) line = `Renews on ${renews}.`;
  else line = "Your subscription is active.";

  return (
    <Card className={status === "past_due" ? "mt-6 border-neon-amber/40" : "mt-6"}>
      <h2 className="flex items-center gap-2 text-sm font-bold text-white">
        <CreditCard className="h-4 w-4 text-cyber-300" aria-hidden="true" /> Subscription
      </h2>
      <dl className="mt-4 space-y-3 text-sm">
        <div className="flex items-start justify-between gap-4">
          <dt className="text-slate-400">Plan</dt>
          <dd className="text-right text-slate-200">{plan}</dd>
        </div>
        <div className="flex items-start justify-between gap-4">
          <dt className="text-slate-400">Status</dt>
          <dd className="text-right text-slate-200">{STATUS_LABEL[status] ?? status}</dd>
        </div>
      </dl>
      <p className="mt-3 text-xs text-slate-400">{line}</p>
      <div className="mt-4">
        <ManageBillingButton label={status === "past_due" ? "Update payment method" : "Manage subscription"} variant={status === "past_due" ? "primary" : "outline"} />
      </div>
      <p className="mt-3 text-[11px] text-slate-500">
        Payment details, invoices and cancellation are handled by Paddle, our reseller and merchant of record.
      </p>
    </Card>
  );
}
