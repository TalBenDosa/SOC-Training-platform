/**
 * Isometric illustration for a Recommended Track card: one platform per level,
 * lit in the level's own chip colour (sky / yellow / orange, violet for specialist tracks).
 */
import type { TrackLevel } from "@/data/recommendedTracks";
import { IsoScene, type IsoSceneKind } from "@/components/illustrations/IsoScene";

/**
 * Specialist tracks share one look (a hologram on a pedestal) but each has its own object and colour,
 * so no two cards repeat: AI core (violet), the IR I playbook clipboard (cyan), the IR II evidence
 * lens (amber) and the IR III contained threat with its recovery orbit (emerald).
 */
const SPECIALIST_SCENE: Record<string, { kind: IsoSceneKind; accent: string }> = {
  "ai-security": { kind: "core", accent: "#A78BFA" },
  "ir-prepare-lead": { kind: "clipboard", accent: "#22D3EE" },
  "ir-investigate": { kind: "evidence", accent: "#FBBF24" },
  "ir-respond-recover": { kind: "contain", accent: "#34D399" },
};

export function TrackIllustration({ id, level, specialty, className }: { id?: string; level: TrackLevel; specialty?: string; className?: string }) {
  if (specialty) {
    const scene = (id && SPECIALIST_SCENE[id]) || { kind: "core" as const, accent: "#A78BFA" };
    return <IsoScene kind={scene.kind} accent={scene.accent} className={className} />;
  }
  if (level === "beginner") return <IsoScene kind="rack" accent="#38BDF8" className={className} />;
  if (level === "intermediate") return <IsoScene kind="desk" accent="#FACC15" className={className} />;
  return <IsoScene kind="shield" accent="#F97316" className={className} />;
}
