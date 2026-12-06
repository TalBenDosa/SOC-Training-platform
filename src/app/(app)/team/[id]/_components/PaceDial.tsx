"use client";
import { useCallback, useEffect, useState } from "react";
import { Card } from "@/components/ui/Card";
import { Gauge } from "lucide-react";
import { PACE_LEVELS, PACE_LABEL, PACE_NAME, PACE_TIMES, type PaceLevel } from "@/lib/team/pace";

// ── The log pace dial (Tal, 2026-12-03) ────────────────────────────────────────
// Five levels; 3 is the pace the room is sized to. Moves only the routine noise, so attacks
// keep their schedule. Used in the Session Builder (value/onChange) and live in the instructor
// panel (sessionId: reads and writes /pace, the change lands at once).

export function PaceSteps({ value, onChange, disabled, idPrefix = "pace" }: { value: PaceLevel; onChange: (l: PaceLevel) => void; disabled?: boolean; idPrefix?: string }) {
  return (
    <div role="radiogroup" aria-label="Log pace" className="grid grid-cols-5 gap-1">
      {PACE_LEVELS.map(l => {
        const on = l === value;
        return (
          <button key={l} id={`${idPrefix}-${l}`} type="button" role="radio" aria-checked={on} aria-label={`${l}: ${PACE_NAME[l]}`} title={PACE_NAME[l]} disabled={disabled}
            onClick={() => onChange(l)}
            className={`rounded-md border px-1 py-1.5 text-center text-[11px] leading-tight transition-colors disabled:opacity-50 ${on ? "border-cyber-400 bg-cyber-500/20 text-white" : "border-border bg-bg text-slate-400 hover:border-cyber-500/50 hover:text-slate-200"}`}>
            <span className="block font-mono text-sm font-bold">{l}</span>
            <span className="block min-h-[1.25em] break-words text-[10px]">{PACE_LABEL[l]}</span>
            <span className="block font-mono text-[10px] text-slate-500">{PACE_TIMES[l]}</span>
          </button>
        );
      })}
    </div>
  );
}

type PaceData = { level: PaceLevel; logsPerMin: number; baseLogsPerMin: number; nextLogsPerMin: number | null };

export function PaceDial({ sessionId, onError, playing = false }: { sessionId: string; onError?: (m: string) => void; /** Run and play: the admin also plays; one line says what they still run. */ playing?: boolean }) {
  const [data, setData] = useState<PaceData | null>(null);
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    const res = await fetch(`/api/team/sessions/${sessionId}/pace`).catch(() => null);
    if (!res || !res.ok) return;
    const d = await res.json().catch(() => null);
    if (d && typeof d.level === "number") setData(d);
  }, [sessionId]);
  // The real rate drifts as attacks come and go, so read it again every half minute.
  useEffect(() => { void refresh(); const iv = setInterval(() => { void refresh(); }, 30_000); return () => clearInterval(iv); }, [refresh]);

  async function set(level: PaceLevel) {
    if (!data || level === data.level) return;
    setBusy(true); setNote(null);
    const was = data.nextLogsPerMin;
    const res = await fetch(`/api/team/sessions/${sessionId}/pace`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ level }) }).catch(() => null);
    setBusy(false);
    const d = await res?.json().catch(() => null);
    if (!res || !res.ok) { onError?.(d?.error ?? "Couldn't change the pace."); return; }
    setData({ level: d.level, logsPerMin: d.logsPerMin, baseLogsPerMin: d.baseLogsPerMin, nextLogsPerMin: d.nextLogsPerMin ?? null });
    const now = d.nextLogsPerMin;
    setNote(was != null && now != null && level < data.level && now >= was
      ? "Background logs are cut back. The rest of the next minutes are attack and work rows, which keep their schedule, so the count can't drop further now."
      : was != null && now != null
      ? `${level < data.level ? "Slower" : "Faster"}: from about ${was} to about ${now} logs per minute, starting in 10 seconds. Attacks keep their schedule.`
      : `${level < data.level ? "Slower" : "Faster"} from now on. Attacks keep their schedule.`);
  }

  if (!data) return null;
  return (
    <Card className="border-cyber-500/30">
      <div className="flex flex-wrap items-center gap-2">
        <h3 className="flex items-center gap-2 text-sm font-bold text-white"><Gauge className="h-4 w-4 text-cyber-300" aria-hidden="true" /> Log pace</h3>
        {data.nextLogsPerMin != null && <span className="font-mono text-[11px] text-slate-300">next 5 min: about <b className="text-white">{data.nextLogsPerMin}</b> logs/min</span>}
        <span className="ml-auto rounded border border-neon-amber/40 px-1 py-0.5 text-[11px] font-bold uppercase text-neon-amber">staff only</span>
      </div>
      {playing && <p className="mt-1 text-[11px] text-slate-400">You run this exercise and play in it. Pause and End shift are in the bar at the top; the answers open when the shift ends.</p>}
      <div className="mt-2"><PaceSteps value={data.level} onChange={set} disabled={busy} idPrefix="live-pace" /></div>
      <p className="mt-1.5 text-[11px] text-slate-500" aria-live="polite">{note ?? "Every shift starts at Middle. A move changes the background logs at once; attacks and requests keep their schedule."}</p>
    </Card>
  );
}
