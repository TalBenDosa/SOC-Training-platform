// Cloud round 7, Google Cloud (round7-gcp.ts): the checks of round7-shared.testkit.ts for the OAuth credential, Secret
// Manager and broad-binding families. A named organization needs only the Google Cloud platform in its Environment to
// be offered the team variants; endpoint and sign-in rows follow the session's own products.
import { describe, expect, it, vi } from "vitest";
vi.mock("server-only", () => ({}));
import { CLOUD_ROUND7_GCP } from "./round7-gcp";
import { env, offered, round7Suite } from "./round7-shared.testkit";

const FAMILIES = [...new Set(CLOUD_ROUND7_GCP.map(s => s.family!))];

round7Suite("Cloud round 7: Google Cloud", CLOUD_ROUND7_GCP, {
  families: FAMILIES,
  needs: ["gcp"],
  sources: { gcp_audit: 4 },
});

describe("Cloud round 7: what the Google Cloud platform adds to a named organization's storyline list", () => {
  it("offers a Google Cloud story at Easy and at Medium, where there was none", () => {
    const team = CLOUD_ROUND7_GCP.filter(s => s.mode === "team");
    const added = (d: "easy" | "medium") => { const base = new Set(offered(env("azure", "linux"), d)); return offered(env("azure", "linux", "gcp"), d).filter(id => !base.has(id)); };
    const medium = added("medium"), easy = added("easy");
    for (const s of team) {
      expect(medium, `${s.id} at medium`).toContain(s.id);
      if (s.complexity === "foundation") expect(easy, `${s.id} at easy`).toContain(s.id);
      else expect(easy, `${s.id} not at easy`).not.toContain(s.id);
    }
  }, 240_000);
});
