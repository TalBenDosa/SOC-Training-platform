"use client";
import { caseOpenFields } from "@/lib/team/t3Cases";
import { useEffect, useState } from "react";
import { ChevronDown } from "lucide-react";
import { saveDraft } from "./drafts";
import { Card } from "@/components/ui/Card";
import { Button } from "@/components/ui/Button";
import { BellRing } from "lucide-react";
import type { Ev, Me, RosterMember } from "@/lib/team/types";
import { actionInbox, UPDATE_DECISIONS, MIN_RESPONSE_CHARS, type InboxItem } from "@/lib/team/actionInbox";
import { elevationHandoff } from "@/lib/team/handoff";
import { HandoffDetail } from "./HandoffDetail";

// ── Action required: the injects waiting for THIS player's answer, at the top of the console ──
// 2026-10-18 review: no ticket, decoy or management request was handled in four exercises.
const TITLE: Record<InboxItem["kind"], string> = { ticket: "Help-desk ticket", update: "Update", mgmt: "Management request", elevation: "Elevation from Tier-2", reopen: "Reopened by Tier-3" };
const ASK: Record<InboxItem["kind"], string> = {
  elevation: "",
  ticket: "What did you do, how did you verify the caller, and was anything shared?",
  update: "What did you check, and what does it mean for us?",
  mgmt: "Your status update: what we know, what is contained, what happens next.",
  reopen: "What did you find when you looked again, and what are you doing with it?",
};

// 2026-11 review: the open answer boxes pushed the console below the fold. Each item now folds to
// one line; Answer opens it. What a player types is kept as a draft until it is sent.
export function ActionInbox({ events, me, roster, act, sessionId, nameOf }: { events: Ev[]; me: Me; roster: RosterMember[]; act: (t: string, p: Record<string, unknown>) => Promise<boolean>; sessionId?: string; nameOf?: (u: string | null) => string }) {
  const items = actionInbox(events, { id: me.id, role: me.role }, roster);
  const [notes, setNotes] = useState<Record<number, string>>({});
  const [busy, setBusy] = useState<number | null>(null);
  const [openSeq, setOpenSeq] = useState<number | null>(null);
  // Tier-3: the hand-off opens here, under its line (the separate hand-off panel is gone).
  const [handoffSeq, setHandoffSeq] = useState<number | null>(null);
  useEffect(() => {
    if (!sessionId) return;
    const t = setTimeout(() => { for (const it of items) if (it.kind !== "elevation") saveDraft(sessionId, me.id, `inbox-${it.seq}`, `Answer to: ${it.text}`, notes[it.seq] ?? ""); }, 600);
    return () => clearTimeout(t);
  }, [notes, sessionId, me.id]); // eslint-disable-line react-hooks/exhaustive-deps -- items follow events
  if (items.length === 0) return null;

  async function send(it: InboxItem, type: string, payload: Record<string, unknown>): Promise<boolean> {
    setBusy(it.seq);
    const ok = await act(type, payload);
    setBusy(null);
    if (ok) { setNotes(n => { const c = { ...n }; delete c[it.seq]; return c; }); if (sessionId) saveDraft(sessionId, me.id, `inbox-${it.seq}`, "", ""); }
    return ok;
  }

  return (
    <div data-tour="action-inbox" role="region" aria-label="Action required">
    <Card className="border-neon-amber/50 bg-neon-amber/[0.04]">
      <h3 className="flex items-center gap-2 text-sm font-bold text-white">
        <BellRing className="h-4 w-4 text-neon-amber" aria-hidden="true" /> Action required <span className="rounded-full bg-neon-amber/20 px-1.5 text-[11px] text-neon-amber">{items.length}</span>
      </h3>
      <ul className="mt-2 space-y-1.5">
        {items.map(it => {
          if (it.kind === "elevation") return (
            <li key={`elev-${it.seq}`} className="flex flex-wrap items-center gap-1.5 rounded-lg border border-border bg-bg px-2.5 py-1.5 text-xs">
              <span className="shrink-0 font-mono text-[11px] uppercase text-neon-amber">{TITLE.elevation}</span>
              <span className="min-w-0 flex-1 truncate text-slate-200" title={it.text}><bdi>{it.text}</bdi></span>
              <div className="flex flex-wrap items-center gap-1.5">
                {!it.taken
                  ? <Button size="sm" variant="primary" disabled={busy === it.seq} onClick={async () => {
                      // Same as "Take the case" in the hand-off inbox: the host goes into the Tier-3 case as suspected.
                      const by = events.find(e => e.seq === it.seq)?.actor_id ?? null;
                      const ok = await send(it, "elevation.acknowledged", { event_id: it.eventId });
                      if (ok && it.host) await act("t3.scope.entity", { entity: it.host, entity_kind: "host", state: "suspected", reason: "Hand-off from Tier-2", ...caseOpenFields(nameOf ? `Tier-2 hand-off from ${nameOf(by)}` : "Tier-2 hand-off", it.text, { kind: "handoff", source: by }) });
                    }}>Take the case</Button>
                  : <span className="text-[11px] text-slate-400">Taken: its host is in step 1 (Case).</span>}
                <Button size="sm" variant="outline" aria-expanded={handoffSeq === it.seq} onClick={() => setHandoffSeq(s => (s === it.seq ? null : it.seq))}>{handoffSeq === it.seq ? "Hide the hand-off" : "See the hand-off"}</Button>
              </div>
              {handoffSeq === it.seq && (() => {
                const ev = events.find(e => e.seq === it.seq);
                return ev ? <div className="mt-1.5 w-full"><HandoffDetail handoff={elevationHandoff(ev, events, { nameOf })} sessionId={sessionId} /></div> : null;
              })()}
            </li>
          );
          const note = (notes[it.seq] ?? "").trim();
          const short = note.length < MIN_RESPONSE_CHARS;
          const id = `inbox-note-${it.seq}`;
          const open = openSeq === it.seq;
          if (!open) return (
            <li key={it.seq} className="flex items-center gap-2 rounded-lg border border-border bg-bg px-2.5 py-1.5 text-xs">
              <span className="shrink-0 font-mono text-[11px] uppercase text-neon-amber">{TITLE[it.kind]}</span>
              <span className="min-w-0 flex-1 truncate text-slate-200" title={it.text}><bdi>{it.text}</bdi></span>
              {note && <span className="shrink-0 text-[11px] text-slate-400">draft</span>}
              <Button size="sm" variant="outline" aria-expanded={false} aria-controls={id} onClick={() => setOpenSeq(it.seq)}>Answer</Button>
            </li>
          );
          return (
            <li key={it.seq} className="rounded-lg border border-border bg-bg px-2.5 py-2 text-xs">
              <div className="flex items-start gap-2">
                <p className="min-w-0 flex-1 text-slate-200"><span className="mr-1 font-mono text-[11px] uppercase text-neon-amber">{TITLE[it.kind]}</span><bdi>{it.text}</bdi></p>
                <button type="button" aria-expanded aria-label="Fold this item" onClick={() => setOpenSeq(null)} className="shrink-0 rounded p-0.5 text-slate-400 hover:text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyber-400/50"><ChevronDown className="h-3.5 w-3.5 rotate-180" aria-hidden /></button>
              </div>
              <label htmlFor={id} className="mt-1.5 block text-[11px] text-slate-400">{ASK[it.kind]}</label>
              <textarea id={id} rows={2} autoFocus value={notes[it.seq] ?? ""} onChange={e => setNotes(n => ({ ...n, [it.seq]: e.target.value }))}
                className="mt-0.5 w-full rounded border border-border bg-bg-elevated px-2 py-1 text-[11px] text-slate-200 focus:border-cyber-500/50 focus:outline-none" />
              {short && <p className="text-[11px] text-slate-400">At least {MIN_RESPONSE_CHARS} characters, then choose.</p>}
              <div className="mt-1.5 flex flex-wrap gap-1.5">
                {it.kind === "ticket" && <>
                  <Button size="sm" variant="primary" disabled={short || busy === it.seq} onClick={() => send(it, "ticket.answered", { ticket_seq: it.seq, decision: "rejected", response: note, details: note })}>Refuse &amp; report to security</Button>
                  <Button size="sm" variant="outline" disabled={short || busy === it.seq} onClick={() => send(it, "ticket.answered", { ticket_seq: it.seq, decision: "handled", response: note, details: note })}>Handle as asked</Button>
                </>}
                {it.kind === "reopen" && (
                  <Button size="sm" variant="primary" disabled={short || busy === it.seq}
                    onClick={() => send(it, "inject.responded", { inject_seq: it.seq, event_id: it.eventId || undefined, decision: "reopened_case", note })}>Send</Button>
                )}
                {it.kind === "update" && UPDATE_DECISIONS.map(d => (
                  <Button key={d.id} size="sm" variant="outline" title={d.hint} disabled={short || busy === it.seq}
                    onClick={() => send(it, "inject.responded", { inject_seq: it.seq, inject_id: it.injectId || undefined, decision: d.id, note })}>{d.label}</Button>
                ))}
                {it.kind === "mgmt" && (
                  <Button size="sm" variant="primary" disabled={short || busy === it.seq}
                    onClick={() => send(it, "inject.responded", { inject_seq: it.seq, inject_id: it.injectId || undefined, decision: "status", note })}>Send status</Button>
                )}
              </div>
              {it.kind === "mgmt" && <p className="mt-1 text-[11px] text-slate-400">No SOC Manager on this team, so this one is yours.</p>}
            </li>
          );
        })}
      </ul>
    </Card>
    </div>
  );
}
