import { brandMetadata } from "@/lib/brand/metadata";
import { requireFeature } from "@/lib/brand/requireFeature";
import { PhishIntroGate } from "@/components/phishing/PhishIntroGate";

export const generateMetadata = brandMetadata("Phishing Investigation", "app");

// Only when this environment's plan includes it (tenant config features). Every page here sits
// behind the mandatory intro (the demo of a full investigation) until it was watched on this device.
export default async function Layout({ children }: { children: React.ReactNode }) {
  await requireFeature("phishing");
  return (
    <>
      {children}
      <PhishIntroGate />
    </>
  );
}
