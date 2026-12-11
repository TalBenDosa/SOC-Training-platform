import { notFound } from "next/navigation";
import { Topbar } from "@/components/nav/Topbar";
import { PhishInvestigation } from "@/components/phishing/PhishInvestigation";
import { getPhishCase, PHISH_CASES } from "@/lib/phishing/cases";
import { clientCase } from "@/lib/phishing/clientCase";
import { orderedPhishCases } from "@/lib/phishing/order";

// The visible case only (no verdict, no indicators). The key stays on the server and is read
// by /api/phishing/[id]/grade after the analyst closes the case. clientCase() applies the
// level rules (W2-1): our gateway's stamp ships only at beginner and intermediate.
export default async function Page({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const c = getPhishCase(id);
  if (!c) notFound();
  const order = orderedPhishCases(PHISH_CASES);
  const i = order.findIndex(x => x.id === id);
  const next = order[i + 1]?.id;
  return (
    <>
      <Topbar title="Phishing Investigation" />
      <PhishInvestigation c={clientCase(c)} nextId={next} />
    </>
  );
}
