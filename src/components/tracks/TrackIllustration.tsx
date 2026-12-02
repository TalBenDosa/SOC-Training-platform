/**
 * Isometric illustration for a Recommended Track card: one platform per level,
 * lit in the level's own chip colour (sky / yellow / orange, violet for specialist tracks).
 */
import type { TrackLevel } from "@/data/recommendedTracks";
import { IsoScene } from "@/components/illustrations/IsoScene";

export function TrackIllustration({ level, specialty, className }: { level: TrackLevel; specialty?: string; className?: string }) {
  if (specialty) return <IsoScene kind="core" accent="#A78BFA" className={className} />;
  if (level === "beginner") return <IsoScene kind="rack" accent="#38BDF8" className={className} />;
  if (level === "intermediate") return <IsoScene kind="desk" accent="#FACC15" className={className} />;
  return <IsoScene kind="shield" accent="#F97316" className={className} />;
}
