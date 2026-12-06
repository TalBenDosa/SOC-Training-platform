import { notFound } from "next/navigation";
import { phishLibrary, publicReport } from "@/lib/team/phish/library";
import { PhishReportWindow } from "../[id]/_components/PhishReportWindow";

/**
 * Preview of the Tier-3 "Reported messages" window with the whole library (Tal asked to see it before it is
 * wired into a shift, 2026-12-06). Never served in production; it shows the answer key.
 */
export default async function PhishPreviewPage({ searchParams }: { searchParams: Promise<{ company?: string }> }) {
  if (process.env.VERCEL_ENV === "production") notFound();
  const { company } = await searchParams;
  const lib = phishLibrary(company ?? "nexacorp");
  return (
    <main className="mx-auto max-w-7xl space-y-4 p-4">
      <header>
        <h1 className="text-xl font-bold text-white">Tier-3: reported messages (preview)</h1>
        <p className="text-sm text-slate-400">Users pressed &quot;Report phishing&quot;. Open each message, check the headers, the links and files and the domains, then decide.</p>
      </header>
      <PhishReportWindow reports={lib.map(publicReport)} answers={lib} />
    </main>
  );
}
