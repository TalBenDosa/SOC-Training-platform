"use client";
/**
 * The analysis workstation: a terminal over the mission's evidence image,
 * running the simulated shell (src/lib/machine) entirely in the browser.
 * Our own design on the platform's dark tokens: a title bar, a collapsible
 * evidence tree (a click puts the path at the prompt), the terminal (history,
 * Tab completion, Ctrl+L) and the step's suggestion chips, which type a
 * command for the learner to run with Enter.
 *
 * The image is fetched once per page, when the bench first mounts. The shell
 * session (cwd, history, /tmp, scrollback) lives in memory per machine id, so it
 * carries on across the steps and the missions of a room.
 */
import { useEffect, useId, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { ChevronRight, FileText, Folder, FolderOpen, Maximize2, Minimize2, PanelLeftClose, PanelLeftOpen, TerminalSquare, Loader2 } from "lucide-react";
import { complete, createShell, prompt, run } from "@/lib/machine/shell";
import type { MachineImage, ShellState } from "@/lib/machine/types";
import { cn } from "@/lib/utils";

interface Entry { id: number; prompt?: string; cmd?: string; out?: string; kind: "cmd" | "out" | "sys" }
interface Session { state: ShellState; entries: Entry[]; booted: boolean; nextId: number }

const images = new Map<string, Promise<MachineImage>>();
const sessions = new Map<string, Session>();
const MAX_ENTRIES = 300;

function loadImage(id: string): Promise<MachineImage> {
  let p = images.get(id);
  if (!p) {
    p = fetch(`/api/missions/machines/${encodeURIComponent(id)}`).then(async r => {
      if (!r.ok) throw new Error(`The workstation could not be loaded (${r.status}).`);
      return r.json() as Promise<MachineImage>;
    });
    p.catch(() => images.delete(id));
    images.set(id, p);
  }
  return p;
}

function sessionFor(id: string, image: MachineImage): Session {
  let s = sessions.get(id);
  if (!s) {
    s = { state: createShell(image), entries: [], booted: false, nextId: 1 };
    sessions.set(id, s);
  }
  return s;
}

const reducedMotion = () => typeof window !== "undefined" && !!window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;

interface TreeNode { name: string; path: string; dir: boolean; children: TreeNode[] }

function buildTree(image: MachineImage, root: string): TreeNode {
  const top: TreeNode = { name: root.split("/").pop() || root, path: root, dir: true, children: [] };
  const ensure = (parts: string[]): TreeNode => {
    let node = top;
    let path = root;
    for (const p of parts) {
      path = `${path}/${p}`;
      let next = node.children.find(c => c.name === p && c.dir);
      if (!next) { next = { name: p, path, dir: true, children: [] }; node.children.push(next); }
      node = next;
    }
    return node;
  };
  for (const d of Object.keys(image.dirs ?? {})) if (d.startsWith(root + "/")) ensure(d.slice(root.length + 1).split("/"));
  for (const f of Object.keys(image.files)) {
    if (!f.startsWith(root + "/")) continue;
    const parts = f.slice(root.length + 1).split("/");
    const name = parts.pop()!;
    ensure(parts).children.push({ name, path: f, dir: false, children: [] });
  }
  const sort = (n: TreeNode) => { n.children.sort((a, b) => (a.dir === b.dir ? a.name.localeCompare(b.name) : a.dir ? -1 : 1)); n.children.forEach(sort); };
  sort(top);
  return top;
}

function TreeView({ node, depth, open, toggle, onPick }: { node: TreeNode; depth: number; open: Set<string>; toggle: (p: string) => void; onPick: (n: TreeNode) => void }) {
  return (
    <ul aria-label={depth === 0 ? "Evidence files" : undefined} className="space-y-px">
      {node.children.map(c => {
        const isOpen = open.has(c.path);
        return (
          <li key={c.path}>
            <button type="button"
              onClick={() => (c.dir ? toggle(c.path) : onPick(c))}
              aria-expanded={c.dir ? isOpen : undefined}
              title={c.dir ? `Open ${c.name}` : `Put ${c.name} at the prompt`}
              className="flex w-full items-center gap-1 rounded px-1 py-0.5 text-left font-mono text-[11.5px] text-slate-300 hover:bg-cyber-500/10 hover:text-white focus:outline-none focus-visible:ring-2 focus-visible:ring-cyber-400/50"
              style={{ paddingLeft: `${depth * 10 + 4}px` }}>
              {c.dir
                ? <><ChevronRight className={cn("h-3 w-3 shrink-0 text-slate-500 transition-transform", isOpen && "rotate-90")} aria-hidden />{isOpen ? <FolderOpen className="h-3.5 w-3.5 shrink-0 text-cyber-300" aria-hidden /> : <Folder className="h-3.5 w-3.5 shrink-0 text-cyber-300" aria-hidden />}</>
                : <><span className="w-3 shrink-0" /><FileText className="h-3.5 w-3.5 shrink-0 text-slate-500" aria-hidden /></>}
              <span className="truncate">{c.name}</span>
            </button>
            {c.dir && isOpen && <TreeView node={c} depth={depth + 1} open={open} toggle={toggle} onPick={onPick} />}
          </li>
        );
      })}
    </ul>
  );
}

export function MachineBench({ machineId, suggestions }: { machineId: string; suggestions?: string[] }) {
  const [image, setImage] = useState<MachineImage | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [attempt, setAttempt] = useState(0);
  const [, force] = useState(0);
  const [booting, setBooting] = useState(false);
  const [line, setLine] = useState("");
  const [hint, setHint] = useState<string[]>([]);
  const [treeOpen, setTreeOpen] = useState(true);
  /** Wide view: the workstation over the whole window, for wide tables (last -F, vol, tshark). */
  const [wide, setWide] = useState(false);
  const [openDirs, setOpenDirs] = useState<Set<string>>(() => new Set());
  const [announce, setAnnounce] = useState("");
  const histPos = useRef<number | null>(null);
  const draft = useRef("");
  const input = useRef<HTMLInputElement>(null);
  const scroller = useRef<HTMLDivElement>(null);
  const inputId = useId();

  useEffect(() => {
    let live = true;
    setError(null);
    loadImage(machineId).then(img => {
      if (!live) return;
      const s = sessionFor(machineId, img);
      setImage(img);
      setOpenDirs(new Set([img.cwd, `${img.cwd}/var`, `${img.cwd}/var/log`]));
      if (!s.booted) {
        s.booted = true;
        const banner = () => {
          s.entries.push({ id: s.nextId++, kind: "sys", out: img.banner ?? "" });
          force(n => n + 1);
        };
        if (reducedMotion()) banner();
        else { setBooting(true); window.setTimeout(() => { if (live) { setBooting(false); banner(); } else banner(); }, 800); }
      }
    }, e => { if (live) setError(e instanceof Error ? e.message : String(e)); });
    return () => { live = false; };
  }, [machineId, attempt]);

  const session = image ? sessionFor(machineId, image) : null;

  useEffect(() => {
    const el = scroller.current;
    if (el) el.scrollTop = el.scrollHeight;
  });

  const tree = useMemo(() => (image ? buildTree(image, image.cwd) : null), [image]);

  // Esc leaves the wide view; the page behind it does not scroll while it is open.
  useEffect(() => {
    if (!wide) return;
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") setWide(false); };
    const prev = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    window.addEventListener("keydown", onKey);
    window.setTimeout(() => input.current?.focus(), 0);
    return () => { window.removeEventListener("keydown", onKey); document.body.style.overflow = prev; };
  }, [wide]);

  function exec(cmdLine: string) {
    if (!session) return;
    const p = prompt(session.state);
    const r = run(cmdLine, session.state);
    session.state = r.state;
    if (r.clear) session.entries = [];
    else {
      session.entries.push({ id: session.nextId++, kind: "cmd", prompt: p, cmd: cmdLine });
      if (r.output) session.entries.push({ id: session.nextId++, kind: "out", out: r.output });
      if (session.entries.length > MAX_ENTRIES) session.entries.splice(0, session.entries.length - MAX_ENTRIES);
    }
    const lines = r.output ? r.output.split("\n").length : 0;
    setAnnounce(r.output ? `${lines} line${lines === 1 ? "" : "s"} of output. ${r.output.slice(0, 400)}` : "Done, no output.");
    histPos.current = null;
    setHint([]);
    setLine("");
    force(n => n + 1);
  }

  function onKeyDown(e: React.KeyboardEvent<HTMLInputElement>) {
    if (!session) return;
    const hist = session.state.history;
    if (e.key === "Enter") { e.preventDefault(); exec(line); return; }
    if (e.key === "ArrowUp") {
      e.preventDefault();
      if (!hist.length) return;
      if (histPos.current === null) { draft.current = line; histPos.current = hist.length; }
      histPos.current = Math.max(0, histPos.current - 1);
      setLine(hist[histPos.current]);
      return;
    }
    if (e.key === "ArrowDown") {
      e.preventDefault();
      if (histPos.current === null) return;
      histPos.current += 1;
      if (histPos.current >= hist.length) { histPos.current = null; setLine(draft.current); }
      else setLine(hist[histPos.current]);
      return;
    }
    if (e.key === "Tab") {
      e.preventDefault();
      const c = complete(line, session.state);
      setLine(c.line);
      setHint(c.options.slice(0, 40));
      return;
    }
    if ((e.key === "l" || e.key === "L") && e.ctrlKey) { e.preventDefault(); session.entries = []; setAnnounce("Screen cleared."); force(n => n + 1); return; }
    if ((e.key === "c" || e.key === "C") && e.ctrlKey && !window.getSelection()?.toString()) {
      e.preventDefault();
      session.entries.push({ id: session.nextId++, kind: "cmd", prompt: prompt(session.state), cmd: line + "^C" });
      setLine("");
      force(n => n + 1);
    }
  }

  function put(text: string) {
    setLine(l => (l && !/\s$/.test(l) ? `${l} ${text}` : `${l}${text}`));
    window.setTimeout(() => input.current?.focus(), 0);
  }

  function pickFile(n: TreeNode) {
    if (!session) return;
    const cwd = session.state.cwd;
    const p = n.path.startsWith(cwd + "/") ? n.path.slice(cwd.length + 1) : n.path;
    // A name with $ or a space ('C/$MFT') goes in single quotes, so the shell takes it literally.
    put(/[$\s"\\`]/.test(p) && !p.includes("'") ? `'${p}'` : p);
  }

  const toggle = (p: string) => setOpenDirs(s => { const n = new Set(s); if (n.has(p)) n.delete(p); else n.add(p); return n; });

  // The wide view is portalled to <body>: the operation panel is transformed, which would
  // otherwise make `fixed` relative to the panel instead of the window.
  const bench = (
    <section aria-label="Analysis workstation" role={wide ? "dialog" : undefined} aria-modal={wide || undefined}
      className={cn("overflow-hidden rounded-xl border border-cyber-500/30 bg-[#070c16] shadow-glow",
        wide && "flex min-h-0 flex-1 flex-col")}>
      <header className="flex flex-wrap items-center gap-2 border-b border-border bg-bg-panel/80 px-3 py-2">
        <TerminalSquare className="h-4 w-4 text-cyber-300" aria-hidden />
        <h4 className="text-xs font-semibold tracking-wide text-slate-100">Analysis workstation · {image?.host ?? "starting"}</h4>
        <span className="hidden font-mono text-[10px] text-slate-500 sm:inline">evidence read-only · scratch in /tmp</span>
        <button type="button" onClick={() => setTreeOpen(o => !o)} aria-expanded={treeOpen} aria-controls={`${inputId}-tree`}
          className="ml-auto inline-flex items-center gap-1 rounded-md border border-border px-2 py-0.5 text-[11px] text-slate-300 hover:border-cyber-400/60 hover:text-white">
          {treeOpen ? <PanelLeftClose className="h-3.5 w-3.5" aria-hidden /> : <PanelLeftOpen className="h-3.5 w-3.5" aria-hidden />} Evidence
        </button>
        <button type="button" onClick={() => setWide(w => !w)} aria-pressed={wide}
          title={wide ? "Back to the task (Esc)" : "Open the workstation over the whole window"}
          className="inline-flex items-center gap-1 rounded-md border border-border px-2 py-0.5 text-[11px] text-slate-300 hover:border-cyber-400/60 hover:text-white">
          {wide ? <Minimize2 className="h-3.5 w-3.5" aria-hidden /> : <Maximize2 className="h-3.5 w-3.5" aria-hidden />} {wide ? "Back to the task" : "Wide view"}
        </button>
      </header>

      {error ? (
        <p className="p-4 text-sm text-neon-amber">{error} <button type="button" className="underline" onClick={() => setAttempt(n => n + 1)}>Try again</button></p>
      ) : !image || !session ? (
        <p className="flex items-center gap-2 p-4 text-sm text-slate-400"><Loader2 className="h-4 w-4 animate-spin" aria-hidden /> Loading the evidence...</p>
      ) : (
        <div className={cn("grid", treeOpen && "md:grid-cols-[13rem_minmax(0,1fr)]", wide && "min-h-0 flex-1")}>
          {treeOpen && tree && (
            <div id={`${inputId}-tree`} className={cn("max-h-44 overflow-auto border-b border-border bg-bg-panel/40 p-2 md:border-b-0 md:border-r", wide ? "md:max-h-none" : "md:max-h-[26rem]")}>
              <p className="mb-1 px-1 text-[10px] font-semibold uppercase tracking-wider text-slate-500">{image.cwd}</p>
              <TreeView node={tree} depth={0} open={openDirs} toggle={toggle} onPick={pickFile} />
            </div>
          )}
          <div className={cn("min-w-0", wide && "flex min-h-0 flex-col")} onClick={e => { if (!(e.target as HTMLElement).closest("button") && !window.getSelection()?.toString()) input.current?.focus(); }}>
            <div ref={scroller} className={cn("overflow-auto px-3 py-2 font-mono text-[12px] leading-[1.45] text-slate-200", wide ? "min-h-0 flex-1" : "h-72 md:h-[22rem]")}>
              {booting && (
                <p className="flex items-center gap-2 text-cyber-300"><Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden /> Starting workstation, mounting the evidence read-only...</p>
              )}
              {session.entries.map(e => e.kind === "cmd" ? (
                <div key={e.id} className="whitespace-pre-wrap break-all"><span className="text-neon-green">{e.prompt}</span> <span className="text-white">{e.cmd}</span></div>
              ) : (
                <pre key={e.id} className={cn("font-mono", wide ? "whitespace-pre" : "whitespace-pre-wrap break-words", e.kind === "sys" ? "text-cyber-200" : "text-slate-300")}>{e.out}</pre>
              ))}
              <div className="flex flex-wrap items-center gap-x-1.5">
                <label htmlFor={inputId} className="max-w-full shrink-0 break-all text-neon-green">{prompt(session.state)}</label>
                <input ref={input} id={inputId} value={line} disabled={booting}
                  onChange={e => { setLine(e.target.value); histPos.current = null; }}
                  onKeyDown={onKeyDown}
                  autoComplete="off" autoCapitalize="off" autoCorrect="off" spellCheck={false} enterKeyHint="go"
                  aria-label="Command" aria-describedby={`${inputId}-help`}
                  className="min-w-[9rem] flex-1 bg-transparent font-mono text-[12px] text-white caret-neon-green outline-none placeholder:text-slate-500"
                  placeholder={session.entries.length <= 1 ? "type a command, e.g. ls -la" : ""} />
              </div>
              {hint.length > 0 && <p className="mt-1 whitespace-pre-wrap text-slate-500">{hint.join("  ")}</p>}
            </div>
            <p id={`${inputId}-help`} className="sr-only">Enter runs the command. Up and Down walk your history, Tab completes a path, Control plus L clears the screen.</p>
            <div aria-live="polite" className="sr-only">{announce}</div>
          </div>
        </div>
      )}

      {suggestions && suggestions.length > 0 && image && (
        <div className="flex flex-wrap items-center gap-1.5 border-t border-border bg-bg-panel/60 px-3 py-2">
          <span className="text-[11px] font-medium text-slate-400">Try:</span>
          {suggestions.map(s => (
            <button key={s} type="button" onClick={() => { setLine(s); setHint([]); window.setTimeout(() => input.current?.focus(), 0); }}
              title="Puts the command at the prompt; press Enter to run it"
              className="max-w-full truncate rounded-md border border-cyber-500/30 bg-cyber-500/10 px-2 py-0.5 font-mono text-[11px] text-cyber-100 hover:border-cyber-400 hover:text-white">
              {s}
            </button>
          ))}
        </div>
      )}
    </section>
  );

  if (!wide || typeof document === "undefined") return bench;
  return (
    <>
      <div className="flex h-24 items-center justify-center rounded-xl border border-dashed border-cyber-500/30 text-xs text-slate-500">
        The workstation is open in wide view. Press Esc to come back.
      </div>
      {createPortal(
        <>
          <div className="fixed inset-0 z-[90] bg-black/70" aria-hidden onClick={() => setWide(false)} />
          <div className="fixed inset-2 z-[91] flex flex-col md:inset-6">{bench}</div>
        </>,
        document.body,
      )}
    </>
  );
}
