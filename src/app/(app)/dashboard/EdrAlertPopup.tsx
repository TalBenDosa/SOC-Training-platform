"use client";
/**
 * The red EDR alert pop-up (Tal, 2026-12-01: "the logs run, and when an EDR alert comes in, pop it up in red").
 * In a real SOC the endpoint product's own alert interrupts the analyst: it lands on top of the queue, red,
 * and stays until someone acknowledges it. This card does that for every EDR product alert the feed receives
 * (isEdrAlert: the EDR or its antivirus raised it), noise and attack alike, so a pop-up never tells the
 * trainee which one is the attack. It shows only what the row itself shows (no answer field exists on a row).
 */
import { useEffect, useRef, useState } from "react";
import { Cpu, ShieldAlert, X } from "lucide-react";
import { isEdrAlert } from "@/lib/edr/endpointRows";
import type { WireRow } from "./wireRow";

/** At most this many cards on screen; the rest wait behind a "+N more" line. */
const MAX_VISIBLE = 3;

type Row = WireRow & { id: string };

/** The ids of the rows to pop: EDR alerts not yet popped, oldest first. Pure, for tests. */
export function newEdrAlertIds(rows: readonly Row[], popped: ReadonlySet<string>): string[] {
  const out: string[] = [];
  for (const r of rows) if (isEdrAlert(r) && !popped.has(r.id)) out.push(r.id);
  return out;
}

const field = (v: unknown): string | null => (typeof v === "string" && v.trim() ? v.trim() : null);
const processName = (r: Row): string | null => {
  const p = (r as { process?: { name?: unknown; image?: unknown } | null }).process;
  return field(p?.name) ?? field(p?.image);
};
const timeOf = (ts: unknown): string => {
  const d = new Date(typeof ts === "string" || typeof ts === "number" ? ts : NaN);
  // Same clock as the feed rows (EventFeed prints local time, en-GB, 24h).
  return Number.isNaN(d.getTime()) ? "" : d.toLocaleTimeString("en-GB", { hour12: false });
};

export function EdrAlertPopup({ events, active, onInvestigate }: {
  /** The feed rows, as the page holds them. */
  events: readonly Row[];
  /** A training is running (nothing pops before it starts or after it ends). */
  active: boolean;
  /** Open the EDR console on the alert's host (called from the click, so the new tab is not blocked). */
  onInvestigate: (host: string) => void;
}) {
  const poppedRef = useRef<Set<string>>(new Set());
  const [queue, setQueue] = useState<string[]>([]);

  // A new training starts with an empty set; a stopped one clears the cards.
  useEffect(() => {
    if (!active) { poppedRef.current = new Set(); setQueue([]); }
  }, [active]);

  useEffect(() => {
    if (!active) return;
    const fresh = newEdrAlertIds(events, poppedRef.current);
    if (fresh.length === 0) return;
    for (const id of fresh) poppedRef.current.add(id);
    setQueue(q => [...q, ...fresh]);
  }, [events, active]);

  if (!active || queue.length === 0) return null;
  const byId = new Map(events.map(e => [e.id, e]));
  const live = queue.filter(id => byId.has(id));
  if (live.length === 0) return null;
  // Newest on top, like a console's alert tray.
  const shown = live.slice(-MAX_VISIBLE).reverse();
  const waiting = live.length - shown.length;
  const dismiss = (id: string) => setQueue(q => q.filter(x => x !== id));

  return (
    <div className="pointer-events-none fixed right-4 top-20 z-[60] flex w-[min(24rem,calc(100vw-2rem))] flex-col gap-2" data-testid="edr-alert-popups">
      {shown.map(id => {
        const r = byId.get(id)!;
        const host = field(r.hostname);
        const user = field(r.user);
        const proc = processName(r);
        const sev = field(r.severity)?.toUpperCase() ?? "ALERT";
        return (
          <div
            key={id}
            role="alert"
            className="pointer-events-auto overflow-hidden rounded-lg border-2 border-severity-critical bg-[#2a0b0e]/95 text-white shadow-[0_0_24px_rgba(239,68,68,0.45)] backdrop-blur"
          >
            <div className="flex items-center gap-2 bg-severity-critical px-3 py-1.5">
              <span className="relative flex h-2.5 w-2.5" aria-hidden="true">
                <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-white opacity-75 motion-reduce:animate-none" />
                <span className="relative inline-flex h-2.5 w-2.5 rounded-full bg-white" />
              </span>
              <ShieldAlert className="h-4 w-4" aria-hidden="true" />
              <span className="text-xs font-bold tracking-wider">EDR ALERT</span>
              <span className="ml-auto rounded bg-black/30 px-1.5 py-0.5 text-[10px] font-bold">{sev}</span>
              <button
                type="button"
                onClick={() => dismiss(id)}
                className="rounded p-0.5 hover:bg-black/30"
                aria-label="Dismiss this EDR alert"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
            <div className="space-y-1.5 px-3 py-2.5 text-xs">
              <p className="text-sm font-semibold leading-snug text-red-50">{r.displayDescription || r.event_type || "Endpoint detection"}</p>
              <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 text-red-100/90">
                {host && (<><dt className="text-red-200/60">Host</dt><dd className="font-mono">{host}</dd></>)}
                {user && (<><dt className="text-red-200/60">User</dt><dd className="font-mono">{user}</dd></>)}
                {proc && (<><dt className="text-red-200/60">Process</dt><dd className="truncate font-mono">{proc}</dd></>)}
                {field(r.vendor) && (<><dt className="text-red-200/60">Sensor</dt><dd>{r.vendor}</dd></>)}
                {timeOf(r.ts) && (<><dt className="text-red-200/60">Time</dt><dd className="font-mono">{timeOf(r.ts)}</dd></>)}
              </dl>
              <div className="flex gap-2 pt-1">
                {host && (
                  <button
                    type="button"
                    onClick={() => { onInvestigate(host); dismiss(id); }}
                    className="flex items-center gap-1.5 rounded bg-severity-critical px-2.5 py-1 font-semibold hover:brightness-110"
                  >
                    <Cpu className="h-3.5 w-3.5" aria-hidden="true" />
                    Investigate in EDR
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => dismiss(id)}
                  className="rounded border border-red-300/40 px-2.5 py-1 text-red-100 hover:bg-white/10"
                >
                  Acknowledge
                </button>
              </div>
            </div>
          </div>
        );
      })}
      {waiting > 0 && (
        <div className="pointer-events-auto rounded border border-severity-critical/60 bg-[#2a0b0e]/95 px-3 py-1.5 text-center text-xs font-semibold text-red-100">
          +{waiting} more EDR alert{waiting > 1 ? "s" : ""}
        </div>
      )}
    </div>
  );
}
