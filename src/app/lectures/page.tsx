import type { Metadata } from "next";
import Link from "next/link";
import { redirect } from "next/navigation";
import { getRequestBrand } from "@/lib/brand/server";
import { PLATFORM_NAME } from "@/lib/brand/brand";
import { Logo } from "@/components/Logo";
import { LectureSignupForm } from "@/components/lectures/LectureSignupForm";

export const metadata: Metadata = {
  title: "Lectures", // the root layout's template adds the platform name
  description: "Sign up for the live lectures and get an invitation to our WhatsApp group, where lecture links will be shared.",
};

/**
 * Lecture sign-up (Tal, 2026-12-15): the logo and one form, nothing else. A visitor leaves an email, a role in their
 * own words and a company if they work at one (src/app/api/lectures/signup), then gets the WhatsApp group invite.
 */
export default async function LecturesPage() {
  // A white-label organization's domain is that organization's front door: no HACK THE SOC page there.
  if ((await getRequestBrand()).whiteLabel) redirect("/login");
  return (
    <div className="relative flex min-h-screen flex-col items-center justify-center overflow-hidden px-4 py-12">
      <div className="pointer-events-none absolute inset-x-0 top-0 -z-10 h-[800px] bg-cyber-grid" />
      <div className="pointer-events-none absolute inset-x-0 top-0 -z-10 h-[800px] bg-cyber-glow" />

      <Link href="/" aria-label={`${PLATFORM_NAME} home`} className="mb-10"><Logo size="lg" /></Link>

      <main id="main-content" className="w-full max-w-md rounded-xl border border-cyber-400/35 bg-bg-elevated/80 p-2 shadow-[0_0_40px_rgb(var(--cyber-400)/0.22)]">
        <div className="flex items-center gap-2 border-b border-border px-3 pb-3 pt-2" aria-hidden="true">
          <span className="h-2.5 w-2.5 rounded-full bg-rose-500" />
          <span className="h-2.5 w-2.5 rounded-full bg-amber-500" />
          <span className="h-2.5 w-2.5 rounded-full bg-green-500" />
          <span className="ml-auto flex items-center gap-2 font-mono text-[11px] font-semibold tracking-[0.16em] text-slate-300">
            <span className="h-1.5 w-1.5 rounded-full bg-neon-green shadow-[0_0_8px_currentColor]" /> REGISTRATION OPEN
          </span>
        </div>
        <div className="p-5 sm:p-7">
          <LectureSignupForm />
        </div>
      </main>
    </div>
  );
}
