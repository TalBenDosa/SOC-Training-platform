"use client";
/**
 * Notebook tab "Case file": the room's missions assembled into one document from what the learner
 * passed (see caseFile.ts). Copy as text or download as Markdown, both in the browser (no route).
 */
import { useMemo, useState } from "react";
import { Copy, Download, CheckCircle2, CircleDashed } from "lucide-react";
import { defang } from "@/lib/missions/normalize";
import { assembleCaseFile, caseFileMarkdown } from "./caseFile";
import { useCaseFile } from "./caseFileStore";
import { useNotebook } from "./notebookStore";
import type { IocType } from "@/lib/missions/types";

const IOC_LABEL: Record<IocType, string> = {
  ip: "IP", domain: "Domain", url: "URL", email: "Email", sha256: "SHA256", sha1: "SHA1", md5: "MD5", filename: "File name", host: "Host", account: "Account",
};

export function CaseFileView({ roomId, caseId }: { roomId: string; caseId?: string }) {
  const store = useCaseFile(roomId);
  const { nb } = useNotebook(roomId);
  const doc = useMemo(() => assembleCaseFile({ missions: store.missions, pins: nb.pins, iocs: nb.iocs }), [store.missions, nb.pins, nb.iocs]);
  const [status, setStatus] = useState<string | null>(null);

  const markdown = () => caseFileMarkdown(doc, { title: "Case file", caseId, date: new Date().toISOString().slice(0, 10) });

  async function copy() {
    try {
      await navigator.clipboard.writeText(markdown());
      setStatus("Copied to the clipboard.");
    } catch {
      setStatus("Copy is blocked in this browser. Use Download instead.");
    }
  }

  function download() {
    const url = URL.createObjectURL(new Blob([markdown()], { type: "text/markdown;charset=utf-8" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = `case-file-${(caseId ?? roomId).replace(/[^a-z0-9-]+/gi, "-")}.md`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 0);
    setStatus("Downloaded as Markdown.");
  }

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-1.5">
        <p className="mr-auto text-[11px] text-slate-400">{doc.passed} of {doc.total} steps passed</p>
        <button type="button" onClick={copy} disabled={doc.isEmpty}
          className="inline-flex items-center gap-1 rounded-md border border-border px-2 py-1 text-xs text-slate-300 hover:border-cyber-500/50 hover:text-cyber-100 disabled:opacity-50">
          <Copy className="h-3 w-3" aria-hidden /> Copy as text
        </button>
        <button type="button" onClick={download} disabled={doc.isEmpty}
          className="inline-flex items-center gap-1 rounded-md border border-cyber-500/40 px-2 py-1 text-xs text-cyber-200 hover:bg-cyber-500/15 disabled:opacity-50">
          <Download className="h-3 w-3" aria-hidden /> Download .md
        </button>
      </div>
      <p aria-live="polite" className="text-[11px] text-neon-green empty:hidden">{status}</p>

      {doc.isEmpty ? (
        <p className="text-xs text-slate-500">
          Your case file builds itself as you work. Each step you pass adds what you found, wrote or did here, mission by mission, with your pinned timeline and indicators at the end.
        </p>
      ) : (
        <div className="max-h-[32rem] space-y-3 overflow-y-auto pr-1">
          {doc.sections.map(s => (
            <section key={s.id} aria-labelledby={`cf-${s.id}`} className="space-y-1.5 border-t border-border/60 pt-2 first:border-t-0 first:pt-0">
              <h4 id={`cf-${s.id}`} className="flex items-start gap-1.5 text-xs font-semibold text-white">
                {s.kind === "mission" && (s.passed === s.total
                  ? <CheckCircle2 className="mt-px h-3.5 w-3.5 shrink-0 text-neon-green" aria-hidden />
                  : <CircleDashed className="mt-px h-3.5 w-3.5 shrink-0 text-slate-500" aria-hidden />)}
                <span className="min-w-0 flex-1">{s.title}</span>
                {s.kind === "mission" && <span className="shrink-0 font-mono text-[10px] font-normal text-slate-500">{s.passed}/{s.total}</span>}
              </h4>

              {s.kind === "mission" && (
                <>
                  {s.steps.length === 0 && <p className="text-[11px] text-slate-500">No step passed yet.</p>}
                  {s.steps.map(st => (
                    <div key={st.title} className="rounded-md bg-bg-elevated/70 px-2 py-1.5">
                      <p className="mb-1 text-[10px] font-semibold uppercase tracking-wide text-cyber-300">{st.title}</p>
                      <dl className="space-y-1">
                        {st.entries.map((e, i) => (
                          <div key={i}>
                            <dt className="text-[10px] text-slate-400">{e.label}</dt>
                            {e.code
                              ? <dd><pre dir="ltr" className="overflow-x-auto whitespace-pre-wrap break-all rounded bg-[#0b1220] px-1.5 py-1 font-mono text-[10.5px] leading-4 text-slate-200">{e.value}</pre></dd>
                              : <dd dir="auto" className="whitespace-pre-wrap break-words text-[11.5px] text-slate-200">{e.value}</dd>}
                          </div>
                        ))}
                      </dl>
                    </div>
                  ))}
                  {s.passed < s.total && s.steps.length > 0 && (
                    <p className="text-[10.5px] text-slate-500">{s.total - s.passed} step{s.total - s.passed === 1 ? "" : "s"} not passed yet, so not in the file.</p>
                  )}
                </>
              )}

              {s.kind === "timeline" && (
                <ol className="space-y-1">
                  {s.rows.map((r, i) => (
                    <li key={i} className="flex items-start gap-2 rounded-md bg-bg-elevated/70 px-2 py-1">
                      <span className="shrink-0 font-mono text-[10px] text-cyber-200">{r.time ?? "no time"}</span>
                      <span className="min-w-0 flex-1 break-all font-mono text-[10.5px] text-slate-300">{r.text}</span>
                    </li>
                  ))}
                </ol>
              )}

              {s.kind === "indicators" && (
                <ul className="space-y-1">
                  {s.rows.map((r, i) => (
                    <li key={i} className="flex items-center gap-2 rounded-md bg-bg-elevated/70 px-2 py-1">
                      <span className="shrink-0 rounded bg-cyber-500/15 px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-cyber-200">{IOC_LABEL[r.type] ?? r.type}</span>
                      <span className="min-w-0 flex-1 truncate font-mono text-[11px] text-slate-200" title={r.value}>{defang(r.type, r.value)}</span>
                    </li>
                  ))}
                </ul>
              )}
            </section>
          ))}
        </div>
      )}
    </div>
  );
}
