import { notFound } from "next/navigation";
import { phishLibrary } from "@/lib/team/phish/library";
import { PhishPreviewClient } from "./PhishPreviewClient";

/**
 * Preview of the Tier-3 "Reported messages" window with the whole library (Tal asked to see it before it is
 * wired into a shift, 2026-12-06). Never served in production; it shows the answer key.
 */
export default async function PhishPreviewPage({ searchParams }: { searchParams: Promise<{ company?: string; seed?: string }> }) {
  if (process.env.VERCEL_ENV === "production") notFound();
  const { company, seed } = await searchParams;
  const c = company ?? "nexacorp", sd = seed ?? "preview";
  const lib = phishLibrary(c, undefined, sd);
  return (
    <main className="mx-auto max-w-7xl space-y-4 p-4">
      <header>
        <h1 className="text-xl font-bold text-white">Tier-3: reported messages (preview)</h1>
        <p className="text-sm text-slate-400">Users pressed &quot;Report phishing&quot;. Open each message, read the message as the user saw it, run the checks you need, fill the authentication worksheet, then decide and cite your evidence. Add ?company=rocketstack&amp;seed=s2 to the address for other variants.</p>
      </header>
      <PhishPreviewClient samples={lib} company={c} seed={sd} />
    </main>
  );
}
