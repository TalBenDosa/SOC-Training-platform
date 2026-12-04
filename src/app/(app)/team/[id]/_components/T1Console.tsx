"use client";
import { useEffect, useState, useMemo, useRef } from "react";
import { AttachImageButton, PendingImages, uploadTeamImage, useImageAttachments, type TeamImage } from "./teamImages";
import { Card } from "@/components/ui/Card";
import { Button } from "@/components/ui/Button";
import { ArrowUpRight, ShieldAlert, X } from "lucide-react";
import type { Ev, Ioc } from "@/lib/team/types";
import { asStr, detectIocType, isValidIoc, IOC_HELP, type ActR } from "@/lib/team/format";
import { useServerNow } from "@/lib/team/clock";
import { activeClaims, escalationStates } from "@/lib/team/projections";
import { useDraft, clearDraft } from "./drafts";
import { attachedLogs, hostKeyOf, openCasesByHost } from "@/lib/team/hostCases";
import { relatedLogs, entityLabel } from "@/lib/team/correlate";
import { rationaleProblem } from "@/lib/team/escalationCheck";
import { useFocusTrap } from "@/lib/a11y/useFocusTrap";
import { escalationSnapshot } from "@/lib/team/handoff";

// ── T1 console: pick a log → disposition + structured escalation report ───────
const REQUESTED_ACTIONS = ["investigate", "contain", "monitor", "escalate-to-mgr"];
const SEVERITIES = ["low", "medium", "high", "critical"];

const EMPTY_FORM = { summary: "", observations: "", assessment: "", requested_action: "investigate", severity: "medium", recommend_isolation: false };

export function T1Console({ sessionId, feed, dispositions, events, meId, iocDraft, setIocDraft, nameOf, act, actR, sel, setSel, reportOpen, setReportOpen, caseTier = "Tier-2" }: {
  /** Who takes the escalations on this shift: Tier-3 when the team has no Tier-2. */
  caseTier?: "Tier-2" | "Tier-3";
  sessionId: string;
  feed: Ev[]; dispositions: Map<string, string>; events: Ev[]; meId: string;
  iocDraft: Ioc[]; setIocDraft: React.Dispatch<React.SetStateAction<Ioc[]>>;
  nameOf: (u: string | null) => string; act: (t: string, p: Record<string, unknown>) => Promise<boolean>;
  /** Outcome-returning act — lets the console see a `claim_held` rejection and offer a take-over. */
  actR: ActR;
  // sel + reportOpen live in the parent so the 🚩 button on a LOG (in the feed's
  // DetailPanel) can select that event and open this report modal directly.
  sel: string; setSel: (v: string) => void; reportOpen: boolean; setReportOpen: (v: boolean) => void;
}) {
  const [form, setForm] = useState(EMPTY_FORM);
  // Screenshots that travel with the escalation (EDR view, a query result, a header…).
  const shots = useImageAttachments(3);
  // One draft PER LOG: escalating a new log used to reopen the last log's summary and
  // observations (Tal, 2026-10-08). Switching logs parks the current draft under its log and
  // loads the new log's own draft (empty the first time). Indicators already picked that occur
  // in the new log come along: they were clicked (＋IOC) on that log's fields just before.
  const drafts = useRef(new Map<string, { form: typeof EMPTY_FORM; iocs: Ioc[] }>());
  const draftSel = useRef(sel);
  const formNow = useRef(form); formNow.current = form;
  const iocsNow = useRef(iocDraft); iocsNow.current = iocDraft;
  useEffect(() => {
    const prev = draftSel.current;
    if (prev === sel) return;
    draftSel.current = sel;
    if (prev) drafts.current.set(prev, { form: formNow.current, iocs: iocsNow.current });
    const logText = sel ? JSON.stringify(feed.find(e => String((e.payload as { id?: string }).id ?? e.seq) === sel)?.payload ?? {}).toLowerCase() : "";
    const saved = sel ? drafts.current.get(sel) : undefined;
    const carried = iocsNow.current.filter(i => i.source === "picked" && logText.includes(i.value.toLowerCase()));
    const iocs = [...(saved?.iocs ?? [])];
    for (const i of carried) if (!iocs.some(x => x.value.toLowerCase() === i.value.toLowerCase())) iocs.push(i);
    setForm(saved?.form ?? EMPTY_FORM);
    setIocDraft(iocs);
    setIocText("");
    shots.clear();
    // eslint-disable-next-line react-hooks/exhaustive-deps -- runs on a log switch only
  }, [sel]);
  const [iocText, setIocText] = useState("");
  const [busy, setBusy] = useState(false);
  // The escalation in progress survives the end of the shift (shown with the player's card).
  useDraft(sessionId, meId, sel ? `t1-escalation-${sel}` : null, `Escalation you were writing on log ${sel}`,
    [form.summary && `Summary: ${form.summary}`, form.observations && `Observations: ${form.observations}`, form.assessment && `Assessment: ${form.assessment}`, iocDraft.length ? `Indicators: ${iocDraft.map(i => i.value).join(", ")}` : ""].filter(Boolean).join("\n"));
  const selDisp = sel ? dispositions.get(sel) : undefined;
  // The alert queue is no longer a card here: it is the "Needs triage" view of the
  // SIEM table itself (page.tsx + src/lib/team/alertQueue.ts), with SLA age badges on
  // the SIEM rows — one alert list, not two. C5: ages / claim TTL on the SERVER clock.
  const nowMs = useServerNow(15_000);
  // Selecting an alert (feed, Take next, dropdown) opens its report — count it
  // as an open so a verdict given from this console isn't scored as "unread".
  useEffect(() => { if (sel) void act("event.opened", { event_id: sel, dwell_ms: 0 }); }, [sel, act]);
  const isLowConf = selDisp === "suspicious"; // T1-2: Suspicious → low-confidence lead

  // T1-3: soft-lock claims — the room's ONE claims projection (A3): latest claim per
  // alert, cleared by release/disposition, expired after 5 min on the server clock.
  const claims = useMemo(() => activeClaims(events, nowMs), [events, nowMs]);
  // The projection already applies the server's rule (a later disposition / release /
  // escalation ends the claim), so a re-claim after a TP call shows correctly.
  const claimerOf = (eid: string): { by: string; at: number } | null => claims.get(eid) ?? null;
  const options = feed.map(e => {
    const p = e.payload as { id?: string; description?: unknown; event_type?: unknown }; const id = String(p.id ?? e.seq);
    const c = claimerOf(id); const lock = c ? (c.by === meId ? "🔎 you · " : `🔎 ${nameOf(c.by)} · `) : "";
    return { id, label: `${lock}#${e.seq} ${asStr(p.description) || asStr(p.event_type) || "event"}` };
  });
  const selClaim = sel ? claimerOf(sel) : null;
  // An alert I took is "my alert": pick it up here when nothing is selected (taken
  // from the feed, or after a reload), so the console never sits empty mid-investigation.
  const myClaim = [...claims.entries()].find(([, c]) => c.by === meId)?.[0] ?? null;
  useEffect(() => { if (!sel && myClaim) setSel(myClaim); }, [myClaim]); // eslint-disable-line react-hooks/exhaustive-deps
  // The claim is a 5-minute soft lock. While I still have the alert open here, renew it
  // so the team keeps seeing "Investigating · <me>" through a long investigation.
  const selMine = !!selClaim && selClaim.by === meId;
  const selAt = selClaim?.at ?? 0;
  useEffect(() => {
    if (!selMine || !sel) return;
    const t = setTimeout(() => { void actR("alert.claimed", { event_id: sel }, { handled: ["claim_held"] }); },
      Math.max(5_000, selAt + 4 * 60_000 - nowMs));
    return () => clearTimeout(t);
  }, [selMine, sel, selAt]); // eslint-disable-line react-hooks/exhaustive-deps
  // P0-3: the server rejects a claim on an alert a teammate holds (`claim_held`).
  // `heldFor` covers the race where our view hasn't received their claim yet; a
  // take-over is an explicit, confirmed action that resends with `takeover: true`.
  const [heldFor, setHeldFor] = useState<string | null>(null);
  const [confirmTake, setConfirmTake] = useState<string | null>(null);
  useEffect(() => { setConfirmTake(null); setHeldFor(h => (h && h !== sel ? null : h)); }, [sel]);
  // Once their claim reaches our view the projection shows it — drop the race marker so
  // a later release by them isn't masked by a stale "claimed just now".
  useEffect(() => { if (selClaim) setHeldFor(null); }, [selClaim?.by, selClaim?.at]); // eslint-disable-line react-hooks/exhaustive-deps
  async function claim(takeover = false) {
    if (!sel) return;
    setBusy(true);
    const r = await actR("alert.claimed", takeover ? { event_id: sel, takeover: true } : { event_id: sel }, { handled: ["claim_held"] });
    setBusy(false);
    if (r.ok) { setHeldFor(null); setConfirmTake(null); }
    else if (r.code === "claim_held") setHeldFor(sel);
  }
  async function release() { if (!sel) return; setBusy(true); await act("alert.released", { event_id: sel }); setBusy(false); }
  const ago = (at: number) => { const s = Math.max(0, Math.round((nowMs - at) / 1000)); return s < 60 ? `${s}s ago` : `${Math.floor(s / 60)}m ago`; };
  // One claim banner for the console + the report modal: who holds it, since when,
  // and a two-step take-over (so taking a teammate's alert is never an accident).
  const heldByOther = !!sel && ((!!selClaim && selClaim.by !== meId) || heldFor === sel);
  const claimBanner = (inModal: boolean) => {
    if (!sel) return null;
    if (heldByOther) {
      const theirs = selClaim && selClaim.by !== meId ? selClaim : null;
      return (
        <div className="mt-2 rounded border border-neon-amber/40 bg-neon-amber/[0.08] px-2 py-1.5 text-[11px]">
          <div className="flex items-center gap-2">
            <span className="text-neon-amber"><span aria-hidden="true">🔒</span> {theirs ? <bdi>{nameOf(theirs.by)}</bdi> : "A teammate"} is working this alert ({theirs ? `claimed ${ago(theirs.at)}` : "claimed just now"}).</span>
            {confirmTake !== sel && <Button variant="outline" size="sm" className="ml-auto" disabled={busy} onClick={() => setConfirmTake(sel)}>Take over</Button>}
          </div>
          {confirmTake === sel && (
            <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
              <span className="text-slate-300">Take it over? Agree it in the war room first: they&apos;ll see it moved to you.</span>
              <Button variant="primary" size="sm" disabled={busy} onClick={() => claim(true)}>Confirm take-over</Button>
              <Button variant="outline" size="sm" onClick={() => setConfirmTake(null)}>Cancel</Button>
            </div>
          )}
        </div>
      );
    }
    if (selClaim && selClaim.by === meId) return inModal
      ? <p className="mt-2 text-[11px] text-neon-green">✓ you claimed this alert</p>
      : <div className="mt-2 flex items-center gap-2 text-[11px] text-neon-green"><span>✓ you claimed this alert</span><Button variant="outline" size="sm" className="ml-auto" disabled={busy} onClick={release}>Release</Button></div>;
    return inModal ? null : <div className="mt-2"><Button variant="outline" size="sm" disabled={busy} onClick={() => claim()}>Take this alert</Button></div>;
  };

  // T1-7: my escalations with live status (sent → acknowledged → bounced/resolved).
  // Status is per ROUND: only what happened to this log after THIS request (and before
  // it was escalated again) counts — a re-escalation after a bounce has its own row.
  const myEsc = useMemo(() => {
    const eidOfEv = (e: Ev) => String((e.payload as { event_id?: string }).event_id);
    return events.filter(e => e.type === "escalation.requested" && e.actor_id === meId).map(e => {
      const p = e.payload as { event_id?: string; summary?: string; what?: string }; const eid = String(p.event_id);
      let status = "sent", reason = "";
      for (const e2 of events) {
        if (e2.seq <= e.seq || eidOfEv(e2) !== eid) continue;
        if (e2.type === "escalation.requested") break;               // next round starts
        if (e2.type === "escalation.resolved") status = "resolved";
        else if (e2.type === "escalation.bounced") { status = "bounced"; reason = asStr((e2.payload as { reason?: string }).reason); }
        else if (e2.type === "escalation.acknowledged" && status === "sent") status = "acknowledged";
      }
      return { seq: e.seq, eid, label: asStr(p.summary) || asStr(p.what) || "escalation", status, reason };
    });
  }, [events, meId]);

  const [iocErr, setIocErr] = useState("");
  function addIoc(value: string, source: "picked" | "manual") {
    const v = value.trim(); if (!v) return;
    // A4: a MANUAL indicator must look like a real IOC; picked-from-log values are trusted.
    if (source === "manual" && !isValidIoc(v)) { setIocErr(`"${v.length > 80 ? v.slice(0, 80) + "…" : v}" isn't a valid indicator (${IOC_HELP}).`); return; }
    setIocErr("");
    setIocDraft(d => d.some(x => x.value.toLowerCase() === v.toLowerCase()) ? d : [...d, { type: detectIocType(v), value: v, source }]);
  }
  // T1-6 checklist: what a good escalation carries. Advisory, never a gate (Tal, 2026-10-25:
  // "escalation must be free"); the end-of-shift report grades the quality.
  const selPayload = sel ? (feed.find(e => String((e.payload as { id?: string }).id ?? e.seq) === sel)?.payload as Record<string, unknown> | undefined) : undefined;
  const rationaleIssue = rationaleProblem(form.observations, selPayload, iocDraft);
  const gate = {
    // No length minimums (0079): the fields must be filled, not a word count.
    summary: !!form.summary.trim(),
    rationale: rationaleIssue == null,
    ioc: iocDraft.length >= 1,
    severity: !!form.severity,
    // A4: escalate only an attack-ish call — you can't escalate a log you marked benign/FP.
    disposition: selDisp === "true_positive" || selDisp === "suspicious",
  };
  const allSet = gate.summary && gate.rationale && gate.ioc && gate.severity && gate.disposition;
  const canEscalate = !!sel && !busy;

  // When the report opens (from the 🚩 on a log OR the dropdown button), take the
  // soft-claim automatically so two Tier-1s don't work the same log — unless a
  // teammate already holds it (then the modal shows a "Take over" banner instead).
  useEffect(() => {
    if (reportOpen && sel && !selClaim) void claim();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [reportOpen, sel]);

  const [closeNote, setCloseNote] = useState("");
  useEffect(() => { setCloseNote(""); }, [sel]);
  // Read before you close (2026-10-18 review: benign calls made with a 0.5 s average dwell):
  // closing as benign / false positive unlocks once the log has been open READ_FIRST_MS.
  const READ_FIRST_MS = 4000;
  const [openedAt, setOpenedAt] = useState<number>(0);
  const [readTick, setReadTick] = useState(0);
  useEffect(() => { setOpenedAt(sel ? Date.now() : 0); }, [sel]);
  useEffect(() => { if (!sel) return; const t = setTimeout(() => setReadTick(x => x + 1), READ_FIRST_MS + 50); return () => clearTimeout(t); }, [sel]);
  void readTick;
  const readEnough = !!sel && openedAt > 0 && Date.now() - openedAt >= READ_FIRST_MS;
  async function disp(v: string) {
    if (!sel) return;
    setBusy(true);
    const note = (v === "false_positive" || v === "benign") ? closeNote.trim().slice(0, 500) : "";
    const r = await actR("disposition.set", note ? { event_id: sel, verdict: v, note } : { event_id: sel, verdict: v }, { handled: ["claim_held"] });
    if (!r.ok) { setBusy(false); if (r.code === "claim_held") setHeldFor(sel); return; }
    // FP/Benign close at T1 and release any soft claim so a teammate can reuse the row.
    if (v === "false_positive" || v === "benign") await act("alert.released", { event_id: sel });
    // TP / suspicious → you're about to write the escalation: re-take the claim (a
    // disposition ends it server-side) so a teammate can't grab the log mid-report.
    else await actR("alert.claimed", { event_id: sel }, { handled: ["claim_held"] });
    setBusy(false);
  }
  async function escalate() {
    if (!canEscalate) return;
    setBusy(true);
    // Carry the FULL original log with the escalation so Tier-2 investigates the
    // real event (all raw fields), not just T1's words — and independent of feed state.
    const full = feed.find(e => String((e.payload as { id?: string }).id ?? e.seq) === sel)?.payload as Record<string, unknown> | undefined;
    // L8: the escalation payload is capped at 16 KiB server-side: trim an oversized
    // raw block (Tier-2 still has the complete log in the shared feed).
    const snapshot = escalationSnapshot(full);
    let images: TeamImage[] = [];
    if (shots.items.length) {
      try { images = await Promise.all(shots.items.map(it => uploadTeamImage(sessionId, it))); }
      catch (e) { setBusy(false); shots.setError(e instanceof Error ? e.message : "The screenshots couldn't be uploaded."); return; }
    }
    const fe = full as { hostname?: string; user_email?: string; user?: { email?: string } } | undefined;
    const entity = asStr(fe?.hostname) || asStr(fe?.user_email) || asStr(fe?.user?.email) || "the affected asset";
    const res = await actR("escalation.requested", {
      // A summary is the one field the server needs; an empty one falls back to the log itself.
      event_id: sel, summary: form.summary.trim() || `Escalated for a second look: ${asStr((full as { description?: unknown } | undefined)?.description) || asStr((full as { event_type?: unknown } | undefined)?.event_type) || "this log"} (${entity})`,
      observations: form.observations, assessment: form.assessment,
      iocs: iocDraft, requested_action: form.requested_action, severity: form.severity,
      // No confidence number: the form has no confidence picker, so a number would be a default
      // presented as the analyst's call (2026-11-08 review). "Suspicious" is the analyst's own call.
      low_confidence: isLowConf || undefined,
      hostname: asStr(fe?.hostname) || undefined, entity, snapshot,
      // When the row was released in the feed: the time the analyst saw, which the hand-off shows.
      log_time: feed.find(e => String((e.payload as { id?: string }).id ?? e.seq) === sel)?.occurred_at || undefined,
      // The sender's own call and the affected user travel with the report, so every receiver
      // (Tier-2, the Manager, Sentinel) opens it with the disposition and the user, not only the host.
      disposition: selDisp || undefined, user_email: asStr(fe?.user_email) || asStr(fe?.user?.email) || undefined,
      // Isolation is the senior analyst's call (Tal, 2026-10-27): Tier-1 can only recommend it.
      ...(form.recommend_isolation && asStr(fe?.hostname) ? { recommend_isolation: true } : {}),
      ...(images.length ? { images } : {}),
      what: form.summary, why: form.observations, // back-compat aliases
    }, { handled: ["claim_held"] });
    const ok = res.ok;
    if (res.code === "claim_held") setHeldFor(sel);
    if (ok) await act("alert.released", { event_id: sel }); // escalated → hand off the claim (the load replay reads the release)
    setBusy(false);
    if (ok) { clearDraft(sessionId, meId, `t1-escalation-${sel}`); drafts.current.delete(sel); draftSel.current = ""; setForm(EMPTY_FORM); setIocDraft([]); shots.clear(); setSel(""); setReportOpen(false); }
  }
  // The selected log's payload — powers the modal's log-summary header + the escalate snapshot.
  const selRaw = sel ? feed.find(e => String((e.payload as { id?: string }).id ?? e.seq) === sel) : undefined;
  const selP = selRaw?.payload as { id?: string; description?: unknown; event_type?: unknown; hostname?: unknown; user_email?: unknown; user?: { email?: unknown }; severity?: unknown; source?: unknown } | undefined;
  const selDesc = asStr(selP?.description) || asStr(selP?.event_type) || "event";
  const related = useMemo(() => (selRaw ? relatedLogs(feed, selRaw) : []), [feed, selRaw]);
  const selHost = asStr(selP?.hostname);
  const selUser = asStr(selP?.user_email) || asStr(selP?.user?.email);
  const selSev = asStr(selP?.severity);
  const selSource = asStr(selP?.source);
  // The host already has an open case (Sdema review 2026-10-25: three escalations for one host):
  // offer to add this log to it instead of opening another.
  const hostCase = useMemo(() => { const c = openCasesByHost(events).get(hostKeyOf(selHost)); return c && c.caseEid !== sel ? c : null; }, [events, selHost, sel]);
  const selAttached = useMemo(() => (sel ? attachedLogs(events).has(sel) : false), [events, sel]);
  const [caseBusy, setCaseBusy] = useState(false);
  const [caseErr, setCaseErr] = useState<string | null>(null);
  // Every case still open (not resolved or bounced), for the "already handled" exit: a log that
  // belongs to an attack the team already works goes into that case, not into a new escalation.
  const openCases = useMemo(() => {
    const st = escalationStates(events);
    return [...st.entries()].filter(([eid, x]) => x.rounds > 0 && !x.resolved && !x.bounced && eid !== sel).map(([eid, x]) => {
      const p = x.request.payload as { summary?: unknown; what?: unknown; hostname?: unknown; snapshot?: { hostname?: unknown } };
      return { eid, label: (asStr(p.summary) || asStr(p.what) || `case on log ${eid}`).slice(0, 120), host: asStr(p.hostname) || asStr(p.snapshot?.hostname), owner: x.owner };
    });
  }, [events, sel]);
  const [pickCase, setPickCase] = useState("");
  useEffect(() => { setPickCase(""); setCaseErr(null); }, [sel]);
  async function addToCase(target?: { eid: string; host: string }) {
    const c = target ?? (hostCase ? { eid: hostCase.caseEid, host: hostCase.host } : null);
    if (!sel || !c) return;
    setCaseBusy(true); setCaseErr(null);
    const r = await actR("evidence.pinned", { event_id: sel, case_event_id: c.eid, host: c.host || selHost || undefined, label: selDesc.slice(0, 140), summary: selDesc.slice(0, 140), attached: true });
    if (r.ok) { await act("alert.released", { event_id: sel }); setReportOpen(false); }
    else setCaseErr(r.message ?? "Couldn't add it to the case. Try again.");
    setCaseBusy(false);
  }
  const reportRef = useRef<HTMLDivElement>(null);
  useFocusTrap(reportOpen && !!sel, reportRef, { onEscape: () => setReportOpen(false) });
  return (
    <>
    <Card className="border-neon-amber/30 bg-neon-amber/[0.04]">
      <h3 className="flex items-center gap-2 text-sm font-bold text-white"><ShieldAlert className="h-4 w-4 text-neon-amber" /> Tier-1 triage and escalation</h3>
      <ol className="mt-2 grid gap-1 text-[11px] text-slate-300">
        <li><span className="mr-1 rounded bg-cyber-500/20 px-1.5 font-bold text-cyber-300">1</span><b>Take</b> an alert: <span className="text-slate-400">Take next alert above the feed opens the most urgent log and claims it for you.</span></li>
        <li><span className="mr-1 rounded bg-cyber-500/20 px-1.5 font-bold text-cyber-300">2</span><b>Investigate</b>: <span className="text-slate-400">read the log, pivot on the host or user, check the indicators, open EDR.</span></li>
        <li><span className="mr-1 rounded bg-cyber-500/20 px-1.5 font-bold text-cyber-300">3</span><b>Close</b> it, <b>escalate</b> it to {caseTier}, or <b>add it</b> to a case that already covers it.</li>
      </ol>

      {/* T1-7: my escalations + status tracking (sent/ack/bounced/resolved) */}
      {myEsc.length > 0 && (
        <div className="mt-2 space-y-1">
          <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">My escalations ({myEsc.length})</p>
          {myEsc.slice().reverse().slice(0, 6).map(e => (
            <div key={e.seq} className="flex items-center gap-2 rounded border border-border/60 bg-bg px-2 py-1 text-[11px]">
              <span className={`min-w-0 flex-1 text-slate-300 ${e.status === "bounced" && e.reason ? "whitespace-pre-wrap break-words" : "truncate"}`}><bdi>{e.label}</bdi>{e.status === "bounced" && e.reason ? <>: <span className="text-neon-amber">bounced back: <bdi>{e.reason}</bdi></span></> : ""}</span>
              <span className={`shrink-0 rounded border px-1 py-0.5 text-[11px] font-bold uppercase ${e.status === "resolved" ? "border-neon-green/40 bg-neon-green/10 text-neon-green" : e.status === "bounced" ? "border-neon-amber/40 bg-neon-amber/10 text-neon-amber" : e.status === "acknowledged" ? "border-cyber-500/40 bg-cyber-500/10 text-cyber-300" : "border-border text-slate-400"}`}>{e.status}</span>
            </div>
          ))}
        </div>
      )}

      <label className="mt-3 block text-xs">
        <span className="mb-1 block uppercase tracking-wider text-slate-400">Your alert</span>
        <select value={sel} onChange={e => setSel(e.target.value)} className="w-full rounded-lg border border-border bg-bg px-2 py-1.5 text-sm text-slate-200 focus:border-cyber-500/50 focus:outline-none">
          <option value="">Select an event</option>
          {options.map(o => <option key={o.id} value={o.id}>{o.label}{dispositions.get(o.id) ? ` · ${dispositions.get(o.id)}` : ""}</option>)}
        </select>
      </label>
      {/* T1-3: soft-claim so two Tier-1 analysts don't work the same alert (server-enforced, P0-3) */}
      {claimBanner(false)}
      {selRaw && (
        <div className="mt-1.5 flex justify-end">
          <Button variant="outline" size="sm" disabled={busy}
            onClick={() => void act("message.sent", { text: `Take a look at #${selRaw.seq}: ${selDesc}`.slice(0, 400), log_ref: { event_id: sel, seq: selRaw.seq, label: selDesc.slice(0, 160) } })}>
            Share this log in the team chat
          </Button>
        </div>
      )}
      {/* Related activity: the other logs about this host / user / external address (2026-10-18 review:
          the quiet steps of an attack were skipped once one alert of it was found). */}
      {selRaw && related.length > 0 && (
        <div className="mt-2 rounded-lg border border-cyber-500/30 bg-cyber-500/[0.05] p-2">
          <p className="text-[11px] font-semibold uppercase tracking-wider text-cyber-300">Related activity ({related.length})</p>
          <ul className="mt-1 max-h-40 space-y-0.5 overflow-y-auto">
            {related.map(r => {
              const rp = r.e.payload as { description?: unknown; event_type?: unknown; severity?: unknown };
              const d = dispositions.get(r.eid);
              return (
                <li key={r.eid}>
                  <button type="button" onClick={() => setSel(r.eid)} className="flex w-full items-center gap-1.5 rounded px-1 py-0.5 text-left text-[11px] hover:bg-white/5 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-cyber-400/60">
                    <span className="shrink-0 font-mono text-slate-500">#{r.e.seq}</span>
                    <span className="shrink-0 font-mono uppercase text-slate-400">{asStr(rp.severity) || "info"}</span>
                    <span className="min-w-0 flex-1 truncate text-slate-300">{asStr(rp.description) || asStr(rp.event_type)}</span>
                    <span className="shrink-0 text-slate-500">{r.shared.map(entityLabel).join(", ")}</span>
                    <span className={`shrink-0 font-mono ${d ? "text-neon-green" : "text-neon-amber"}`}>{d ? d.replace("_", " ") : "untriaged"}</span>
                  </button>
                </li>
              );
            })}
          </ul>
        </div>
      )}
      {/* T1-2: the decision, as two plain paths: close it, or escalate it. */}
      {sel && (selDisp === "false_positive" || selDisp === "benign") ? (
        <p className="mt-3 rounded-lg border border-neon-green/30 bg-neon-green/5 px-3 py-2 text-xs text-neon-green">
          ✓ Closed as {selDisp === "benign" ? "benign" : "false positive"}. It left the triage queue. Pick the next alert.
        </p>
      ) : (
        <div className="mt-3 grid gap-2">
          <div className="rounded-lg border border-slate-600/60 bg-slate-800/30 p-2.5">
            <p className="text-xs font-semibold text-slate-100">Not an attack? Close the alert</p>
            <input id="t1-close-note" value={closeNote} onChange={e => setCloseNote(e.target.value)} dir="auto" maxLength={500} disabled={!sel}
              placeholder="Closing note (optional): why it's safe"
              className="mt-1.5 w-full rounded border border-border bg-bg px-2 py-1 text-[11px] text-slate-200 placeholder:text-slate-500 focus:border-cyber-500/50 focus:outline-none disabled:opacity-50" />
            <div className="mt-1.5 flex flex-wrap gap-1.5">
              <Button variant="outline" size="sm" disabled={!sel || busy || !readEnough} onClick={() => disp("false_positive")} title="The rule fired, but it is not malicious">Close as false positive</Button>
              <Button variant="outline" size="sm" disabled={!sel || busy || !readEnough} onClick={() => disp("benign")} title="Expected, normal activity">Close as benign</Button>
            </div>
            {sel && !readEnough && <p className="mt-1 text-[11px] text-slate-400">Read the log first: closing unlocks in a few seconds.</p>}
          </div>
          <div className="rounded-lg border border-amber-500/40 bg-amber-500/[0.06] p-2.5">
            <p className="text-xs font-semibold text-amber-200">Attack, or not sure? Escalate to {caseTier}</p>
            <div className="mt-1.5 flex flex-wrap gap-1.5">
              {[["true_positive", "It's an attack (true positive)"], ["suspicious", "Suspicious, needs a deeper look"]].map(([v, label]) => (
                <Button key={v} variant={selDisp === v ? "primary" : "outline"} size="sm" aria-pressed={selDisp === v} disabled={!sel || busy} onClick={() => disp(v)}>{label}</Button>
              ))}
            </div>
            <Button variant="primary" size="sm" className="mt-2 w-full" disabled={!sel} onClick={() => setReportOpen(true)}>
              <ArrowUpRight className="mr-1.5 h-4 w-4" /> Write escalation report{sel ? ` · #${selRaw?.seq}` : ""}
            </Button>
          </div>
          <div className="rounded-lg border border-cyber-500/40 bg-cyber-500/[0.05] p-2.5">
            <p className="text-xs font-semibold text-cyber-100">Already handled? Add it to an open case</p>
            <p className="mt-0.5 text-[11px] text-slate-400">Part of an attack the team already works, or the host already has a case: it goes to that case owner as evidence, with no new escalation.</p>
            {selAttached ? <p className="mt-1.5 text-[11px] text-neon-green">Added to a case. Take the next alert.</p>
              : openCases.length === 0 ? <p className="mt-1.5 text-[11px] text-slate-400">No case is open yet.</p> : (
              <div className="mt-1.5 flex flex-wrap gap-1.5">
                <label htmlFor="t1-pick-case" className="sr-only">Open case</label>
                <select id="t1-pick-case" value={pickCase || (hostCase?.caseEid ?? "")} onChange={e => setPickCase(e.target.value)} disabled={!sel}
                  className="min-w-0 flex-1 rounded border border-border bg-bg px-2 py-1 text-[11px] text-slate-200 focus:border-cyber-500/50 focus:outline-none disabled:opacity-50">
                  <option value="">Choose the case</option>
                  {openCases.map(c => <option key={c.eid} value={c.eid}>{c.host ? `${c.host}: ` : ""}{c.label}{c.owner ? ` (${c.owner === meId ? "you" : nameOf(c.owner)})` : ""}</option>)}
                </select>
                <Button variant="outline" size="sm" disabled={!sel || caseBusy || !(pickCase || hostCase?.caseEid)} onClick={() => { const c = openCases.find(x => x.eid === (pickCase || hostCase?.caseEid)); if (c) void addToCase({ eid: c.eid, host: c.host }); }}>Add to case</Button>
              </div>
            )}
            {caseErr && !reportOpen && <p role="alert" className="mt-1 text-[11px] text-neon-amber">{caseErr}</p>}
          </div>
          {!sel && <p className="text-[11px] text-slate-400">Take an alert first: Take next alert, a row in the feed, or the list above.</p>}
        </div>
      )}
    </Card>

    {/* ── Escalation report modal — opens ON the log (🚩) or via "Write escalation report" ── */}
    {reportOpen && sel && (
      <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4" onClick={() => setReportOpen(false)}>
        <div ref={reportRef} role="dialog" aria-modal="true" aria-labelledby="t1-report-title" tabIndex={-1} className="max-h-[88vh] w-full max-w-lg overflow-y-auto rounded-xl border border-border bg-bg-elevated p-5" onClick={e => e.stopPropagation()}>
          <div className="flex items-center justify-between">
            <h2 id="t1-report-title" className="flex items-center gap-2 text-base font-bold text-white"><span aria-hidden="true" className="text-lg leading-none">🚩</span> Escalation report → {caseTier}</h2>
            <button onClick={() => setReportOpen(false)} aria-label="Close" className="text-xl leading-none text-slate-400 hover:text-white">&times;</button>
          </div>

          {/* Which log you're reporting on — pulled straight from the flagged event */}
          <div className="mt-3 rounded-lg border border-amber-500/30 bg-amber-500/[0.06] px-3 py-2">
            <p className="text-[11px] font-semibold uppercase tracking-wider text-amber-300/80">Flagged log · #{selRaw?.seq}</p>
            <p className="mt-0.5 text-sm text-slate-200">{selDesc}</p>
            <div className="mt-1 flex flex-wrap gap-1.5 text-[11px]">
              {selSev && <span className="rounded border border-border bg-bg px-1.5 py-0.5 font-mono text-slate-300">severity: {selSev}</span>}
              {selSource && <span className="rounded border border-border bg-bg px-1.5 py-0.5 font-mono text-slate-300">{selSource}</span>}
              {selHost && <span className="rounded border border-border bg-bg px-1.5 py-0.5 font-mono text-slate-300">host: {selHost}</span>}
              {selUser && <span className="rounded border border-border bg-bg px-1.5 py-0.5 font-mono text-slate-300">user: {selUser}</span>}
            </div>
          </div>

          {/* Claim status — surfaced INSIDE the modal so the 🚩 path can't hide a teammate's lock */}
          {claimBanner(true)}

          {hostCase && (
            <div className="mt-2 rounded-lg border border-cyber-500/50 bg-cyber-500/10 px-3 py-2">
              <p className="text-xs font-semibold text-cyber-100"><bdi className="font-mono">{hostCase.host}</bdi> already has an open case{hostCase.owner ? <> with <bdi>{hostCase.owner === meId ? "you" : nameOf(hostCase.owner)}</bdi></> : ` waiting for ${caseTier}`}</p>
              <p className="mt-0.5 text-[11px] text-cyber-300/80">Case: <bdi>{hostCase.label}</bdi>. If this log is part of the same attack, add it to that case. Escalate only if it is a different incident.</p>
              {selAttached ? <p className="mt-1 text-[11px] text-neon-green">Already added to the case.</p> : (
                <Button variant="outline" size="sm" className="mt-1.5" disabled={caseBusy} onClick={() => addToCase()}>Add to the case instead</Button>
              )}
              {caseErr && <p role="alert" className="mt-1 text-[11px] text-neon-amber">{caseErr}</p>}
            </div>
          )}

          {/* Disposition — triage before escalate. Set it right here if it isn't yet. */}
          <div className="mt-2">
            {selDisp ? (
              <p className="text-[11px] text-slate-400">Disposition: <span className="font-semibold text-slate-200">{selDisp.replace("_", " ")}</span></p>
            ) : (
              <>
                <p className="text-[11px] text-neon-amber">Set a disposition first (triage → escalate):</p>
                <div className="mt-1 flex flex-wrap gap-1.5">
                  {[["true_positive", "true positive"], ["suspicious", "suspicious"]].map(([v, label]) => (
                    <Button key={v} variant="outline" size="sm" disabled={busy} onClick={() => disp(v)}>{label}</Button>
                  ))}
                </div>
              </>
            )}
          </div>

          <div className="mt-3 space-y-2">
            {isLowConf && <p className="rounded border border-neon-amber/30 bg-neon-amber/[0.06] px-2 py-1 text-[11px] text-neon-amber">Low-confidence lead: sending to {caseTier} for a second look.</p>}
            <input aria-label="Summary" value={form.summary} onChange={e => setForm(f => ({ ...f, summary: e.target.value }))} placeholder="Summary: one line, what happened and on what" className="w-full rounded-lg border border-border bg-bg px-2 py-1.5 text-sm text-slate-200 placeholder:text-slate-500 focus:border-cyber-500/50 focus:outline-none" />
            <textarea aria-label="Observations" value={form.observations} onChange={e => setForm(f => ({ ...f, observations: e.target.value }))} onPaste={shots.onPaste} placeholder="Observations: the process, sequence and evidence (paste a screenshot with Ctrl+V)" rows={3} className="w-full resize-y rounded-lg border border-border bg-bg px-2 py-1.5 text-sm text-slate-200 placeholder:text-slate-500 focus:border-cyber-500/50 focus:outline-none" />
            {/* Screenshots as evidence: paste into Observations, drop here, or use the button (up to 3). */}
            <div className="rounded-lg border border-dashed border-border bg-bg px-2 py-1.5" {...shots.dropProps}>
              <div className="flex items-center gap-2">
                <AttachImageButton onPick={f => void shots.add(f)} label="Attach a screenshot to the escalation" />
                <p className="text-[11px] text-slate-400">Screenshots (optional, up to 3): paste, drop, or attach. {caseTier} sees them on the ticket.</p>
              </div>
              {shots.items.length > 0 && <div className="mt-1.5"><PendingImages items={shots.items} onRemove={shots.remove} /></div>}
              {shots.error && <p role="alert" className="mt-1 text-[11px] text-severity-high">{shots.error}</p>}
            </div>
            {/* T1-5: IOCs — pre-seeded from the flagged log; click "+IOC" on raw fields, or type here */}
            <div className="rounded-lg border border-border bg-bg px-2 py-1.5">
              <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">Indicators (IOCs): click ＋IOC on the log&apos;s fields, or add below</p>
              {iocDraft.length > 0 && (
                <ul className="mt-1 flex min-w-0 flex-wrap gap-1" aria-label="Indicators in this escalation">
                  {iocDraft.map(i => (
                    // A long value (a sha256) breaks inside the chip, so the chip never overflows the
                    // modal and its remove button stays visible and reachable (2026-11-08 review).
                    <li key={i.value} data-ioc-chip className="flex min-w-0 max-w-full items-start gap-1 rounded border border-cyber-500/40 bg-cyber-500/10 px-1.5 py-0.5 font-mono text-[11px] text-cyber-300">
                      <span className="min-w-0 break-all"><span className="text-slate-400">{i.type}: </span><bdi>{i.value}</bdi></span>
                      <button type="button" onClick={() => setIocDraft(d => d.filter(x => x.value !== i.value))} aria-label={`Remove IOC ${i.value}`} title="Remove" className="shrink-0 rounded text-slate-400 hover:text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyber-400/60"><X className="h-3.5 w-3.5" aria-hidden="true" /></button>
                    </li>
                  ))}
                </ul>
              )}
              <div className="mt-1 flex gap-1.5">
                <input aria-label="Add an IOC" value={iocText} onChange={e => setIocText(e.target.value)} onKeyDown={e => { if (e.key === "Enter") { addIoc(iocText, "manual"); setIocText(""); } }} placeholder="add an IOC (ip / domain / hash / user)…" className="flex-1 rounded border border-border bg-bg px-2 py-1 font-mono text-[11px] text-slate-200 placeholder:text-slate-500 focus:border-cyber-500/50 focus:outline-none" />
                <Button variant="outline" size="sm" onClick={() => { addIoc(iocText, "manual"); setIocText(""); }}>Add</Button>
              </div>
              {iocErr && <p className="mt-1 text-[11px] text-severity-high">{iocErr}</p>}
            </div>
            <input aria-label="Assessment" value={form.assessment} onChange={e => setForm(f => ({ ...f, assessment: e.target.value }))} placeholder="Assessment: what you think this is" className="w-full rounded-lg border border-border bg-bg px-2 py-1.5 text-sm text-slate-200 placeholder:text-slate-500 focus:border-cyber-500/50 focus:outline-none" />
            <div className="flex gap-2">
              <select aria-label="Severity" value={form.severity} onChange={e => setForm(f => ({ ...f, severity: e.target.value }))} className="flex-1 rounded-lg border border-border bg-bg px-2 py-1.5 text-xs text-slate-200 focus:outline-none">{SEVERITIES.map(s => <option key={s} value={s}>severity: {s}</option>)}</select>
              <select aria-label="Requested action" value={form.requested_action} onChange={e => setForm(f => ({ ...f, requested_action: e.target.value }))} className="flex-1 rounded-lg border border-border bg-bg px-2 py-1.5 text-xs text-slate-200 focus:outline-none">{REQUESTED_ACTIONS.map(a => <option key={a} value={a}>action: {a}</option>)}</select>
            </div>
            {asStr(selP?.hostname) && (
              <label className="flex items-start gap-2 rounded-lg border border-border bg-bg px-2 py-1.5 text-xs text-slate-200">
                <input type="checkbox" id="t1-recommend-isolation" checked={!!form.recommend_isolation} onChange={e => setForm(f => ({ ...f, recommend_isolation: e.target.checked }))} className="mt-0.5" />
                <span>Recommend isolating <bdi className="font-mono">{asStr(selP?.hostname)}</bdi>
                  <span className="block text-[11px] text-slate-500">Isolation is the senior analyst&apos;s decision (Tier-2 / Tier-3). Your recommendation goes with the escalation.</span>
                </span>
              </label>
            )}
            {/* T1-6: advisory checklist, ✓/○ per item; escalation is never blocked by it */}
            <div className="text-[11px] leading-relaxed text-slate-500">
              {allSet ? (
                <span className="font-semibold text-neon-green">✓ all set: a complete escalation</span>
              ) : (
                <>A strong escalation has (optional):{" "}
                  {([[gate.disposition, "disposition"], [gate.summary, "summary"], [gate.rationale, "observations with evidence"], [gate.ioc, "≥1 IOC"], [gate.severity, "severity"]] as [boolean, string][]).map(([ok, label]) => (
                    <span key={label} className={ok ? "text-neon-green" : ""}>{ok ? "✓" : "○"} {label}&nbsp;&nbsp;</span>
                  ))}
                  {rationaleIssue && form.observations.trim() && <span className="block text-neon-amber">{rationaleIssue}</span>}
                </>
              )}
            </div>
            <div className="flex gap-2 pt-1">
              <Button variant="outline" size="sm" className="flex-1" onClick={() => setReportOpen(false)}>Cancel</Button>
              <Button variant="primary" size="sm" className="flex-1" disabled={!canEscalate} onClick={escalate}><ArrowUpRight className="mr-1.5 h-4 w-4" /> Escalate to {caseTier}</Button>
            </div>
          </div>
        </div>
      </div>
    )}
    </>
  );
}
