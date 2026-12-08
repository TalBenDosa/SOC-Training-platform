/**
 * Isometric illustration for a Recommended Track card: one platform per level,
 * lit in the level's own chip colour (sky / yellow / orange, violet for specialist tracks).
 */
import type { TrackLevel } from "@/data/recommendedTracks";
import { IsoScene, type IsoSceneKind } from "@/components/illustrations/IsoScene";

/**
 * Specialist tracks share one look (violet hologram on a pedestal) but each shows its own object,
 * so no two cards repeat: AI core, the IR I playbook clipboard, the IR II evidence lens and the
 * IR III contained threat with its recovery orbit.
 */
const SPECIALIST_SCENE: Record<string, IsoSceneKind> = {
  "ai-security": "core",
  "ir-prepare-lead": "clipboard",
  "ir-investigate": "evidence",
  "ir-respond-recover": "contain",
};

export function TrackIllustration({ id, level, specialty, className }: { id?: string; level: TrackLevel; specialty?: string; className?: string }) {
  if (specialty) return <IsoScene kind={(id && SPECIALIST_SCENE[id]) || "core"} accent="#A78BFA" className={className} />;
  if (level === "beginner") return <IsoScene kind="rack" accent="#38BDF8" className={className} />;
  if (level === "intermediate") return <IsoScene kind="desk" accent="#FACC15" className={className} />;
  return <IsoScene kind="shield" accent="#F97316" className={className} />;
}
