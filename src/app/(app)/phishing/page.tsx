import { Topbar } from "@/components/nav/Topbar";
import { PhishList } from "@/components/phishing/PhishList";
import { PHISH_CASES } from "@/lib/phishing/cases";
import { orderedPhishCases } from "@/lib/phishing/order";
import { caseOrgName } from "@/lib/phishing/company";
import type { PhishCaseSummary } from "@/lib/phishing/clientCase";

// Server component: the list ships card data only (W2-1). The case files stay on the server,
// so no artifact, tool data or hidden gateway stamp reaches the list page's bundle.
export default function PhishingPage() {
  const cases: PhishCaseSummary[] = orderedPhishCases(PHISH_CASES).map(c => ({
    id: c.id, title: c.title, channel: c.channel, level: c.level, org: caseOrgName(c), brief: c.brief,
  }));
  return (
    <>
      <Topbar title="Phishing Investigation" />
      <PhishList cases={cases} />
    </>
  );
}
