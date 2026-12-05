import type { Metadata } from "next";
import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { getRequestBrand } from "@/lib/brand/server";
import { PLATFORM_NAME } from "@/lib/brand/brand";
import { Logo } from "@/components/Logo";
import { buttonClasses } from "@/components/ui/Button";
import { paddlePublicConfig } from "@/lib/billing/publicConfig";
import { PricingClient } from "@/components/billing/PricingClient";

export const metadata: Metadata = {
  title: "Pricing", // the root layout's template adds the platform name
  description: "Individual access to the live SOC console, every attack scenario and the full guided curriculum.",
};

// Rendered per request: the middleware issues a per-request CSP nonce, and the
// page must disappear the moment billing is switched off in the environment.
export const dynamic = "force-dynamic";

/**
 * Self-serve pricing (Paddle billing, migration 0138). An individual buys a
 * subscription here and receives a private environment plus a personal
 * invitation by email — the same one-door entry as everyone else, with the
 * invitation issued by the payment instead of by an administrator.
 *
 * This is also the account's Paddle "default payment link": Paddle sends
 * customers here with ?_ptxn=… (for example from a payment-update email) and
 * Paddle.js, loaded by <PricingClient>, opens that transaction by itself.
 *
 * Not configured → 404, so deploying this file changes nothing until the
 * NEXT_PUBLIC_PADDLE_* variables are set (see docs/PADDLE-BILLING-SETUP.md).
 */
export default async function PricingPage() {
  if (!paddlePublicConfig) notFound();
  // A white-label organization's domain is that organization's front door.
  if ((await getRequestBrand()).whiteLabel) redirect("/login");

  return (
    <div className="relative min-h-screen overflow-hidden">
      <div className="pointer-events-none absolute inset-x-0 top-0 -z-10 h-[800px] bg-cyber-grid" />
      <div className="pointer-events-none absolute inset-x-0 top-0 -z-10 h-[800px] bg-cyber-glow" />

      <header className="container mx-auto flex max-w-7xl items-center justify-between px-6 py-5">
        <Link href="/" aria-label={`${PLATFORM_NAME} home`}><Logo /></Link>
        <div className="flex items-center gap-3">
          <Link href="/login" className="hidden whitespace-nowrap text-sm text-slate-300 transition hover:text-cyber-300 sm:block">Sign in</Link>
          <Link href="/demo" className={buttonClasses("outline", "md", "whitespace-nowrap")}>Book a demo</Link>
        </div>
      </header>

      <main id="main-content" className="container mx-auto max-w-5xl px-6 pb-20 pt-10">
        <div className="mx-auto max-w-2xl text-center">
          <p className="font-mono text-[11px] font-semibold uppercase tracking-[0.25em] text-cyber-400/80">Individual access</p>
          <h1 className="mt-4 text-balance font-mono text-4xl font-extrabold leading-tight tracking-tight text-white md:text-5xl">
            Your own seat in the SOC
          </h1>
          <p className="mt-5 text-pretty text-base leading-relaxed text-slate-300 md:text-lg">
            A private environment for one analyst. Subscribe, and your personal access link arrives by email.
          </p>
        </div>

        <PricingClient config={paddlePublicConfig} />

        <p className="mx-auto mt-10 max-w-2xl text-center text-sm text-slate-400">
          Training a class or a SOC team?{" "}
          <Link href="/demo" className="text-cyber-300 underline underline-offset-2 hover:text-cyber-200">Book a demo</Link>{" "}
          for cohort licences with an instructor console.
        </p>
        <p className="mx-auto mt-3 max-w-2xl text-center text-xs text-slate-500">
          Payments are processed by Paddle, our reseller and merchant of record, which also handles tax and invoices.{" "}
          <Link href="/privacy" className="underline underline-offset-2 hover:text-slate-300">Privacy &amp; data</Link>
        </p>
      </main>
    </div>
  );
}
