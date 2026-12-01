import { describe, it, expect } from "vitest";
import { envForChoice, fittingCount, reconcileSlots, storyOptionText } from "./storyPlatforms";
import { DEFAULT_ENV, platformLabels, withPlatforms, type TeamEnv } from "@/lib/team/environment";

const OFF = "__off__";
const env = (): TeamEnv => ({ ...DEFAULT_ENV, platforms: [...DEFAULT_ENV.platforms] });
const s3 = { id: "s3", title: "S3 Bucket Exposure", needs: ["aws" as const] };
const gke = { id: "gke", title: "GKE Pod Escape", needs: ["gcp" as const, "k8s" as const] };
const kv = { id: "kv", title: "Key Vault Secret Theft", needs: [] };

describe("storyline list: platforms a storyline needs", () => {
  it("marks the option in plain text with the PLATFORM_CHOICES labels", () => {
    expect(storyOptionText(s3)).toBe("S3 Bucket Exposure (needs AWS)");
    expect(storyOptionText(gke)).toBe("GKE Pod Escape (needs Google Cloud and Kubernetes)");
    expect(storyOptionText(kv)).toBe("Key Vault Secret Theft");
    expect(storyOptionText({ id: "x", title: "Old client row" })).toBe("Old client row");
    expect(platformLabels(["k8s", "aws", "gcp"])).toBe("AWS, Google Cloud and Kubernetes");
  });

  it("counts the storylines that fit the Environment as it is", () => {
    expect(fittingCount([s3, gke, kv, { id: "y", title: "Y" }])).toBe(2);
  });

  it("choosing a storyline adds its missing platforms in PLATFORM_CHOICES order and says which", () => {
    const r = envForChoice(env(), gke);
    expect(r.env.platforms).toEqual(["azure", "gcp", "k8s", "linux"]);
    expect(r.note).toBe("Google Cloud and Kubernetes added to the Environment for this storyline.");
    expect(envForChoice(env(), s3).note).toBe("AWS added to the Environment for this storyline.");
  });

  it("choosing one that fits, Random or No attack leaves the Environment alone, with no note", () => {
    const e = env();
    for (const story of [kv, undefined]) {
      const r = envForChoice(e, story);
      expect(r.env).toBe(e);
      expect(r.note).toBeNull();
    }
    expect(withPlatforms(e, ["azure"]).added).toEqual([]);
  });

  it("after an untick, a chosen storyline that now needs a platform goes back to Random with a note", () => {
    const r = reconcileSlots(["s3", "kv", OFF], [s3, kv], OFF);
    expect(r.slots).toEqual(["", "kv", OFF]);
    expect(r.note).toBe("A chosen storyline needs AWS, no longer in the Environment. Back to Random.");
  });

  it("a chosen storyline no longer listed (difficulty or products changed) goes back to Random too", () => {
    const r = reconcileSlots(["gone", "", "s3"], [{ ...s3, needs: [] }], OFF);
    expect(r.slots).toEqual(["", "", "s3"]);
    expect(r.note).toBe("A chosen storyline isn't offered at this difficulty and on these products. Back to Random.");
    const both = reconcileSlots(["gone", "gke", "s3"], [s3, gke], OFF);
    expect(both.slots).toEqual(["", "", ""]);
    expect(both.note).toBe("A chosen storyline isn't offered at this difficulty and on these products. 2 chosen storylines need AWS, Google Cloud and Kubernetes, no longer in the Environment. Back to Random.");
  });

  it("nothing to change: same slots, no note", () => {
    const slots = ["kv", "", OFF];
    const r = reconcileSlots(slots, [kv, s3], OFF);
    expect(r.slots).toBe(slots);
    expect(r.note).toBeNull();
  });
});
