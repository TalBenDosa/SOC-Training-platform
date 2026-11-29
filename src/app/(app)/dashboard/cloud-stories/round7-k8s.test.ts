// Cloud round 7, Kubernetes on Google Cloud (round7-k8s.ts): the checks of round7-shared.testkit.ts for the GKE family.
// Kubernetes audit rows render through k8s_audit and the cloud side through gcp_audit; a named organization needs both
// the Google Cloud and the Kubernetes platform in its Environment to be offered the team variant.
import { vi } from "vitest";
vi.mock("server-only", () => ({}));
import { CLOUD_ROUND7_K8S } from "./round7-k8s";
import { round7Suite } from "./round7-shared.testkit";

round7Suite("Cloud round 7: Kubernetes on Google Cloud", CLOUD_ROUND7_K8S, {
  families: ["cloud-gke-workload-compromise"],
  needs: ["gcp", "k8s"],
  sources: { k8s_audit: 3, gcp_audit: 3 },
});
