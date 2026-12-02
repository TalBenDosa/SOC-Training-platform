"use client";
/** Local design preview of every isometric scene. Not linked from the app; remove before shipping. */
import { IsoScene, ISO_SCENE_KINDS } from "@/components/illustrations/IsoScene";

const ACCENTS = ["#38BDF8", "#FACC15", "#F97316", "#00FF9D", "#FFB020", "#FF6B35", "#A78BFA"];

export default function IsoGallery() {
  return (
    <main className="min-h-screen bg-bg p-8">
      <div className="grid grid-cols-4 gap-5">
        {ISO_SCENE_KINDS.map((k, i) => (
          <div key={k} className="overflow-hidden rounded-xl border border-border-strong bg-bg-panel">
            <div className="flex h-44 items-center justify-center border-b border-border bg-bg/40">
              <IsoScene kind={k} accent={ACCENTS[i % ACCENTS.length]} className="h-full w-full max-w-[280px]" />
            </div>
            <p className="px-4 py-2 font-mono text-[13px] text-slate-300">{k}</p>
          </div>
        ))}
      </div>
    </main>
  );
}
