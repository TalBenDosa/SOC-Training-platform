import { brandMetadata } from "@/lib/brand/metadata";
import { requireFeature } from "@/lib/brand/requireFeature";

export const generateMetadata = brandMetadata("Phishing Investigation", "app");

// Only when this environment's plan includes it (tenant config features).
export default async function Layout({ children }: { children: React.ReactNode }) {
  await requireFeature("phishing");
  return children;
}
