"use client";
/**
 * Shown when a college's license has expired or been suspended. Middleware
 * redirects every app route here for members of a locked org, so it must stand
 * on its own — the only actions are "contact your admin" and sign out.
 */
import { usePageTitle } from "@/lib/hooks/usePageTitle";
import { useAuth } from "@/lib/auth/AuthContext";
import { Card } from "@/components/ui/Card";
import { Button } from "@/components/ui/Button";
import { Lock } from "lucide-react";
import { useBrand } from "@/lib/brand/BrandContext";
import Link from "next/link";
import { buttonClasses } from "@/components/ui/Button";
import { ManageBillingButton, useSubscription } from "@/components/billing/SubscriptionCard";

export default function LicensePage() {
  usePageTitle("Access paused");
  const { signOut } = useAuth();
  const brand = useBrand();
  // Someone who pays for their own environment (Paddle, 0138) has no course
  // administrator to contact — they fix it themselves: update the card while
  // Paddle is still retrying, or subscribe again once it has ended.
  const subscription = useSubscription();

  // Until we know which of the two notices applies, show neither: telling a
  // paying individual to "contact your course administrator" would be wrong.
  if (subscription === null) {
    return (
      <Card className="w-full max-w-md text-center" aria-busy="true">
        <span className="mx-auto flex h-12 w-12 items-center justify-center rounded-xl border border-neon-amber/40 bg-neon-amber/10">
          <Lock className="h-6 w-6 text-neon-amber" />
        </span>
        <h1 className="mt-4 text-lg font-bold text-white">Your access is paused</h1>
        <p className="mt-2 text-sm text-slate-400">Checking your access…</p>
      </Card>
    );
  }

  if (subscription.managed) {
    const ended = subscription.status === "canceled";
    return (
      <Card className="w-full max-w-md text-center">
        <span className="mx-auto flex h-12 w-12 items-center justify-center rounded-xl border border-neon-amber/40 bg-neon-amber/10">
          <Lock className="h-6 w-6 text-neon-amber" />
        </span>
        <h1 className="mt-4 text-lg font-bold text-white">Your access is paused</h1>
        <p className="mt-2 text-sm text-slate-400">
          {ended
            ? `Your ${brand.productName} subscription has ended. Your progress is safe and comes back the moment you subscribe again with the same email address.`
            : `Your ${brand.productName} subscription needs attention — the last payment didn't go through or the subscription is paused. Your progress is safe.`}
        </p>
        <div className="mt-6 flex flex-col items-center gap-3">
          {ended
            ? <Link href="/pricing" className={buttonClasses("primary", "md")}>Subscribe again</Link>
            : <ManageBillingButton label="Update payment method" variant="primary" />}
          <Button variant="ghost" size="sm" onClick={() => signOut()}>Sign out</Button>
        </div>
      </Card>
    );
  }

  return (
    <Card className="w-full max-w-md text-center">
      <span className="mx-auto flex h-12 w-12 items-center justify-center rounded-xl border border-neon-amber/40 bg-neon-amber/10">
        <Lock className="h-6 w-6 text-neon-amber" />
      </span>
      <h1 className="mt-4 text-lg font-bold text-white">Your access is paused</h1>
      <p className="mt-2 text-sm text-slate-400">
        Your organization&apos;s access to {brand.productName} is currently inactive — the
        license has expired or been suspended. Your progress is safe and will be
        restored the moment access is renewed.
      </p>
      <p className="mt-3 text-sm text-slate-400">
        Please contact your course administrator to renew it.
      </p>
      <Button variant="outline" className="mt-6" onClick={() => signOut()}>
        Sign out
      </Button>
    </Card>
  );
}
