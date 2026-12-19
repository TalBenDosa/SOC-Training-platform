"use client";
import { useState } from "react";
import { CheckCircle2, MessageCircle } from "lucide-react";
import { Button } from "@/components/ui/Button";

const FIELD = "h-11 w-full rounded-md border border-border bg-bg px-3 text-base text-white placeholder-slate-500 focus:border-cyber-500/50 focus:outline-none focus:ring-2 focus:ring-cyber-500/30 aria-[invalid=true]:border-severity-high";
const LABEL = "mb-1.5 block text-sm font-semibold text-slate-300";
const CHOICE = "flex h-11 flex-1 cursor-pointer items-center justify-center rounded-md border text-sm font-semibold transition";

/** The /lectures sign-up form: posts to /api/lectures/signup, then offers the WhatsApp group the answer carries. */
export function LectureSignupForm() {
  const [form, setForm] = useState({ email: "", role: "", company: "", website: "" });
  const [employed, setEmployed] = useState<boolean | null>(null);
  const [status, setStatus] = useState<"idle" | "sending" | "done">("idle");
  const [whatsapp, setWhatsapp] = useState<string | null>(null);
  const [error, setError] = useState<{ text: string; field?: string } | null>(null);
  const set = (k: keyof typeof form) => (e: React.ChangeEvent<HTMLInputElement>) => setForm(f => ({ ...f, [k]: e.target.value }));

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setStatus("sending");
    try {
      const res = await fetch("/api/lectures/signup", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ...form, employed }),
      });
      const data = await res.json().catch(() => ({})) as { ok?: boolean; error?: string; field?: string; whatsapp?: string | null };
      if (res.ok && data.ok) { setWhatsapp(data.whatsapp ?? null); setStatus("done"); return; }
      setError({ text: data.error ?? "Something went wrong. Please try again.", field: data.field });
    } catch {
      setError({ text: "Couldn't reach the server. Check your connection and try again." });
    }
    setStatus("idle");
  }

  if (status === "done") {
    return (
      <div role="status" className="space-y-4">
        <CheckCircle2 className="h-10 w-10 text-neon-green" aria-hidden="true" />
        <h2 className="font-mono text-2xl font-bold text-white">You&apos;re signed up</h2>
          Here        <p className="text-sm leading-relaxed text-slate-300">apos;s your invitation to our WhatsApp group, where lecture links will be shared.
          One last step: join the WhatsApp group. The link to watch each lecture is posted there.
        </p>
        {whatsapp && (
          <a href={whatsapp} target="_blank" rel="noopener noreferrer" className="inline-flex h-12 w-full items-center justify-center gap-2 rounded-md bg-cyber-500 text-base font-semibold text-bg shadow-[0_0_22px_rgb(var(--cyber-400)/0.45)] transition hover:bg-cyber-400">
            <MessageCircle className="h-5 w-5" aria-hidden="true" /> Join the WhatsApp group
          </a>
        )}
      </div>
    );
  }

  const invalid = (f: string) => error?.field === f ? { "aria-invalid": true as const, "aria-describedby": "lec-error" } : {};
  const choice = (on: boolean) => `${CHOICE} ${on ? "border-cyber-500/60 bg-cyber-500/10 text-cyber-200" : "border-border bg-bg text-slate-300 hover:border-slate-500"}`;
  return (
    <form onSubmit={submit} className="space-y-5" noValidate>
      <div>
        <h1 className="font-mono text-2xl font-bold text-white">Sign up for the lectures</h1>
        <p className="mt-1.5 text-sm text-slate-400">Once registered, you&apos;ll receive an invitation to our WhatsApp group, where lecture links will be shared.</p>
      </div>
      <div>
        <label htmlFor="lec-email" className={LABEL}>Email</label>
        <input id="lec-email" type="email" required autoComplete="email" value={form.email} onChange={set("email")} maxLength={254} placeholder="you@company.com" className={FIELD} {...invalid("email")} />
      </div>
      <div>
        <label htmlFor="lec-role" className={LABEL}>Role</label>
        <input id="lec-role" required autoComplete="organization-title" value={form.role} onChange={set("role")} maxLength={100} placeholder="SOC analyst, student, IT manager ..." className={FIELD} {...invalid("role")} />
      </div>
      <fieldset>
        <legend className={LABEL}>Do you work at a company?</legend>
        <div className="flex gap-3" {...(error?.field === "employed" ? { "aria-describedby": "lec-error" } : {})}>
          <label className={choice(employed === true)}>
            <input type="radio" name="employed" className="sr-only" checked={employed === true} onChange={() => setEmployed(true)} /> Yes
          </label>
          <label className={choice(employed === false)}>
            <input type="radio" name="employed" className="sr-only" checked={employed === false} onChange={() => { setEmployed(false); setForm(f => ({ ...f, company: "" })); }} /> No
          </label>
        </div>
      </fieldset>
      {employed && (
        <div>
          <label htmlFor="lec-company" className={LABEL}>Which company?</label>
          <input id="lec-company" required autoComplete="organization" value={form.company} onChange={set("company")} maxLength={120} className={FIELD} {...invalid("company")} />
        </div>
      )}
      {/* Honeypot: hidden from people and screen readers; a bot that fills it is not stored. */}
      <div aria-hidden="true" className="absolute left-[-9999px] top-auto h-px w-px overflow-hidden">
        <label htmlFor="lec-website">Website</label>
        <input id="lec-website" tabIndex={-1} autoComplete="off" value={form.website} onChange={set("website")} />
      </div>
      {error && (
        <div id="lec-error" role="alert" className="rounded border border-severity-high/40 bg-severity-high/10 px-3 py-2 text-sm text-severity-high">
          {error.text}
        </div>
      )}
      <Button type="submit" variant="primary" size="lg" className="w-full" disabled={status === "sending"}>
        {status === "sending" ? "Signing up..." : "Sign up"}
      </Button>
      <p className="text-xs leading-relaxed text-slate-500">
        We keep these details only to run the lectures. See{" "}
        <a href="/privacy" className="text-cyber-300 underline underline-offset-2 hover:text-cyber-200">Privacy &amp; data</a>.
      </p>
    </form>
  );
}
