"use client";
/**
 * "Continue with Google" (Tal, 2026-11-25; docs/b2c/AUTH-SPEC-2026-11-24.md).
 *
 * Since 2026-12-07 the OAuth leg is ours, not Supabase's hosted page (src/lib/auth/googleOAuth.ts):
 * the button sends the browser to /auth/google/start, Google's account chooser names OUR domain and
 * returns to /auth/google/callback, and Supabase only receives the Google ID token. With the hosted
 * flow Google said "continue to <project>.supabase.co", a domain learners do not know: teaching
 * people to sign in through a strange domain is what phishing pages rely on. Scopes: openid, email,
 * profile. The Google client secret stays on the server.
 * Sign-in only in production: a Google address with no account comes back as ?oauth=no_account.
 *
 * Shown only when NEXT_PUBLIC_AUTH_GOOGLE === "1", so a deployment without Google configured never
 * shows a button that fails.
 */
import { useEffect, useState } from "react";
import { isSupabaseConfigured } from "@/lib/supabase/config";
import { cn } from "@/lib/utils";

export function googleSignInEnabled(): boolean {
  return process.env.NEXT_PUBLIC_AUTH_GOOGLE === "1" && isSupabaseConfigured;
}

/** Same-origin relative path only (mirrors the guard in /auth/callback). */
function safeNext(next: string): string {
  return /^\/(?![/\\])/.test(next) && !/[\s\u0000-\u001f\u007f]/.test(next) ? next : "/welcome";
}

/**
 * Signs in an EXISTING account (an access code or invitation is still the only way to register).
 * Not shown on a white-label organization's domain: the caller decides.
 */
export function GoogleSignInButton({ next = "/welcome", label = "Sign in with Google", className }: { next?: string; label?: string; className?: string }) {
  const [busy, setBusy] = useState(false);
  // Back from Google's page (browser back-forward cache): the button is usable again.
  useEffect(() => {
    const reset = (e: PageTransitionEvent) => { if (e.persisted) setBusy(false); };
    window.addEventListener("pageshow", reset);
    return () => window.removeEventListener("pageshow", reset);
  }, []);
  if (!googleSignInEnabled()) return null;

  function start() {
    setBusy(true);
    const q = new URLSearchParams({ next: safeNext(next) });
    // A full navigation: the start route sets the flow cookie and redirects to Google.
    window.location.assign(`/auth/google/start?${q}`);
  }

  return (
    <div className={className}>
      <button
        type="button"
        onClick={start}
        disabled={busy}
        className={cn(
          // Outlined on the dark card (Tal, 2026-12-07, after the Hack The Box sign-in): a quiet second way in
          // under the email form, with Google's own coloured mark.
          "flex h-11 w-full items-center justify-center gap-3 rounded-lg border border-white/20 bg-white/[0.03] text-sm font-semibold text-white transition",
          "hover:border-white/40 hover:bg-white/[0.07] focus:outline-none focus-visible:ring-2 focus-visible:ring-cyber-400 disabled:opacity-60",
        )}
      >
        <svg viewBox="0 0 48 48" className="h-5 w-5" aria-hidden>
          <path fill="#FFC107" d="M43.6 20.5H42V20H24v8h11.3C33.7 32.7 29.2 36 24 36c-6.6 0-12-5.4-12-12s5.4-12 12-12c3.1 0 5.9 1.2 8 3.1l5.7-5.7C34 6.1 29.3 4 24 4 12.9 4 4 12.9 4 24s8.9 20 20 20 20-8.9 20-20c0-1.3-.1-2.4-.4-3.5z" />
          <path fill="#FF3D00" d="M6.3 14.7l6.6 4.8C14.7 15.1 19 12 24 12c3.1 0 5.9 1.2 8 3.1l5.7-5.7C34 6.1 29.3 4 24 4 16.3 4 9.7 8.3 6.3 14.7z" />
          <path fill="#4CAF50" d="M24 44c5.2 0 9.9-2 13.4-5.2l-6.2-5.2C29.2 35.1 26.7 36 24 36c-5.2 0-9.6-3.3-11.3-7.9l-6.5 5C9.5 39.6 16.2 44 24 44z" />
          <path fill="#1976D2" d="M43.6 20.5H42V20H24v8h11.3c-.8 2.2-2.2 4.2-4.1 5.6l6.2 5.2C37 39.2 44 34 44 24c0-1.3-.1-2.4-.4-3.5z" />
        </svg>
        {busy ? "Opening Google…" : label}
      </button>
    </div>
  );
}

/** A thin "or" rule between the email form and the Google button. */
export function OrDivider() {
  if (!googleSignInEnabled()) return null;
  return (
    <div className="my-5 flex items-center gap-3 text-[11px] uppercase tracking-widest text-slate-500" aria-hidden>
      <span className="h-px flex-1 bg-white/10" />or<span className="h-px flex-1 bg-white/10" />
    </div>
  );
}
