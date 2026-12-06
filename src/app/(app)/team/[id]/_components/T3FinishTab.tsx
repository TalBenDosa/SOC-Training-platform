"use client";
import { useState } from "react";
import type { Ev } from "@/lib/team/types";
import type { T3CaseInfo } from "@/lib/team/t3Cases";
import { buildRegister } from "@/lib/team/t3Case";
import { T3UpdateView } from "./T3StatusBar";
import { T3CloseoutTab } from "./T3CloseoutTab";

/**
 * Tier-3 step 3, "Finish the case" (Tal, 2026-12-06: "why update the manager and then come back to close the
 * same case?"). One choice, one form:
 *  - False positive: the Tier-3 closes it here, and it ends.
 *  - Real attack: one hand-over (what is known, how they got in, where it started, safe to contain, what is
 *    needed) and the case is the SOC Manager's. With no manager on the team, the same form closes it.
 */
export function T3FinishTab(props: {
  events: Ev[]; feed: Ev[]; meId: string; nameOf: (u: string | null) => string;
  act: (t: string, p: Record<string, unknown>) => Promise<boolean>; onSent: (msg: string) => void;
  noManager: boolean; caseInfo: T3CaseInfo | null; resolveOnSend: string[];
  otherOpen: { seq: number; label: string }[]; onPickCase: (seq: number) => void;
}) {
  const confirmed = buildRegister(props.events).some(r => r.state === "confirmed");
  const [mode, setMode] = useState<"attack" | "fp" | null>(confirmed ? "attack" : null);
  return (
    <div className="space-y-3">
      <div role="radiogroup" aria-label="How does this case end?" className="grid gap-2 sm:grid-cols-2">
        {([
          ["attack", "Real attack", props.noManager ? "Decide containment and close the case." : "Hand it to the SOC Manager in one update. They take it from there."],
          ["fp", "False positive", "Nothing malicious: you close it here and it ends."],
        ] as const).map(([k, title, sub]) => (
          <button key={k} type="button" role="radio" aria-checked={mode === k} onClick={() => setMode(k)}
            className={`rounded-lg border px-3 py-2.5 text-left ${mode === k ? (k === "fp" ? "border-neon-green/60 bg-neon-green/10" : "border-cyber-500/60 bg-cyber-500/10") : "border-border bg-bg hover:border-slate-500"}`}>
            <span className={`block text-sm font-bold ${mode === k ? "text-white" : "text-slate-300"}`}>{title}</span>
            <span className="mt-0.5 block text-xs text-slate-400">{sub}</span>
          </button>
        ))}
      </div>
      {mode === null && <p className="text-xs text-slate-400">Choose how this case ends.</p>}
      {mode === "attack" && <T3UpdateView events={props.events} feed={props.feed} meId={props.meId} nameOf={props.nameOf} act={props.act} onSent={props.onSent} noManager={props.noManager} caseLabel={props.caseInfo?.label} resolveOnSend={props.noManager ? props.resolveOnSend : []} />}
      {mode === "fp" && <T3CloseoutTab fpOnly events={props.events} feed={props.feed} nameOf={props.nameOf} act={props.act} caseInfo={props.caseInfo} noManager={props.noManager} otherOpen={props.otherOpen} onPickCase={props.onPickCase} resolveOnSend={props.resolveOnSend} />}
    </div>
  );
}
