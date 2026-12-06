/**
 * Remote-access tool variation (Tal, 2026-12-06: "I see AnyDesk over and over; vary the systems and tools").
 * Many help-desk / vishing / extortion stories were authored around AnyDesk. Real operators use several
 * legitimate remote-support tools the same way (CISA AA23-025A; vendor IR reports): the user is talked into
 * running a portable, signed client from Downloads, and the session goes out through the vendor's relay.
 *
 * Per render, a story that uses AnyDesk is re-cast with one tool from the pool, the same way variation.ts
 * re-draws attacker addresses: one seeded draw, applied to every row, raw value and text of the story, so the
 * plot stays coherent (binary name, signer, download host, relay host, data folder and its connection log,
 * detection name). A tool the story already uses elsewhere (for example the company's sanctioned
 * ScreenConnect in the benign control) is never drawn, so the attack and the control never share a tool.
 *
 * Never touched: event ids and other identifiers, hashes, and anything outside the story.
 */
import type { TelemetryEvent } from "./types";

export interface RemoteTool {
  key: "anydesk" | "teamviewer" | "screenconnect";
  /** Product name as people write it. */
  name: string;
  /** The portable client a user is told to run. */
  exe: string;
  /** The code-signing subject. */
  signer: string;
  /** Where the user downloads it. */
  download: string;
  /** A relay / broker host of the vendor (the session's outbound connection). */
  relay: (n: number) => string;
  /** The vendor's own domain (for "*.vendor.com" style mentions). */
  domain: string;
  /** Folder name under ProgramData / AppData, and the file there that logs incoming sessions. */
  dataDir: string; trace: string;
  /**
   * Where the tool lives once installed as a service, its service binary, and the files that record sessions
   * (checked 2026-12-06 against DFIR references: TeamViewer writes Connections_incoming.txt in its program
   * folder and a per-user log under AppData\Roaming\TeamViewer; ScreenConnect installs to a
   * "ScreenConnect Client (<instance id>)" folder and keeps its settings in system.config / user.config).
   */
  installDir: string; installedExe: string; systemTrace: string; userTrace: string;
}

export const REMOTE_TOOLS: RemoteTool[] = [
  { key: "anydesk", name: "AnyDesk", exe: "AnyDesk.exe", signer: "AnyDesk Software GmbH", download: "download.anydesk.com",
    relay: n => `relay-${(0x3f82a1c0 + n * 7919).toString(16).slice(0, 8)}.net.anydesk.com`, domain: "anydesk.com", dataDir: "AnyDesk", trace: "connection_trace.txt",
    installDir: "C:\\ProgramData\\AnyDesk", installedExe: "AnyDesk.exe", systemTrace: "C:\\ProgramData\\AnyDesk\\connection_trace.txt", userTrace: "AppData\\Roaming\\AnyDesk\\connection_trace.txt" },
  { key: "teamviewer", name: "TeamViewer", exe: "TeamViewerQS.exe", signer: "TeamViewer Germany GmbH", download: "download.teamviewer.com",
    relay: n => `router${10 + (n % 15)}.teamviewer.com`, domain: "teamviewer.com", dataDir: "TeamViewer", trace: "Connections_incoming.txt",
    installDir: "C:\\Program Files\\TeamViewer", installedExe: "TeamViewer_Service.exe", systemTrace: "C:\\Program Files\\TeamViewer\\Connections_incoming.txt", userTrace: "AppData\\Roaming\\TeamViewer\\TeamViewer15_Logfile.log" },
  { key: "screenconnect", name: "ScreenConnect", exe: "ScreenConnect.WindowsClient.exe", signer: "ConnectWise, LLC", download: "support-desk.screenconnect.com",
    relay: n => `instance-${(0x5a17c3 + n * 104729).toString(16).slice(0, 6)}-relay.screenconnect.com`, domain: "screenconnect.com", dataDir: "ScreenConnect Client (5a17c3e09b2d41f8)", trace: "system.config",
    installDir: "C:\\Program Files (x86)\\ScreenConnect Client (5a17c3e09b2d41f8)", installedExe: "ScreenConnect.ClientService.exe",
    systemTrace: "C:\\ProgramData\\ScreenConnect Client (5a17c3e09b2d41f8)\\system.config", userTrace: "AppData\\Local\\ScreenConnect Client (5a17c3e09b2d41f8)\\user.config" },
];

const ANYDESK = /anydesk/i;
/** Keys whose values are identifiers or hashes: never rewritten. */
const KEEP_KEY = /(^|_)(id|ids|event_id|story_id|chain|sha256|sha1|md5|hash|imphash|seq)$/i;

function storyText(events: TelemetryEvent[]): string { return JSON.stringify(events); }

/** The tool a story is re-cast with, or null when the story has no AnyDesk in it. */
export function pickRemoteTool(events: TelemetryEvent[], rnd: () => number): RemoteTool | null {
  const text = storyText(events);
  if (!ANYDESK.test(text)) return null;
  const pool = REMOTE_TOOLS.filter(t => t.key === "anydesk" || !new RegExp(t.name.replace(/\s+/g, "\\s*"), "i").test(text));
  return pool[Math.floor(rnd() * pool.length) % pool.length];
}

/** Rewrite one string for the tool. */
export function recastText(s: string, t: RemoteTool): string {
  if (t.key === "anydesk" || !ANYDESK.test(s) || /^evt_/.test(s)) return s;
  let n = 0;
  return s
    .replace(/[a-z0-9-]+\.net\.anydesk\.com/gi, () => t.relay(n++))
    .replace(/download\.anydesk\.com/gi, t.download)
    .replace(/\banydesk\.com\b/gi, t.domain)
    .replace(/C:\\ProgramData\\AnyDesk\\connection_trace\.txt/gi, () => t.systemTrace)
    .replace(/AppData\\Roaming\\AnyDesk\\connection_trace\.txt/gi, () => t.userTrace)
    .replace(/C:\\ProgramData\\AnyDesk\\AnyDesk\.exe/gi, () => `${t.installDir}\\${t.installedExe}`)
    .replace(/C:\\ProgramData\\AnyDesk(?=\\|\b)/gi, () => t.installDir)
    .replace(/\\AnyDesk\\connection_trace\.txt/gi, () => `\\${t.dataDir}\\${t.trace}`)
    .replace(/\bAnyDesk Software GmbH\b|\bAnyDesk GmbH\b|\bphilandro Software GmbH\b/g, t.signer)
    .replace(/\bAnyDesk\.exe\b/gi, t.exe)
    .replace(/\\AnyDesk\\/g, `\\${t.dataDir}\\`)
    .replace(/\bANYDESK\b/g, t.name.toUpperCase().replace(/\s+/g, "_"))
    .replace(/\banydesk(?=[-_])/g, t.key)
    .replace(/\bAnyDesk\b/g, t.name)
    .replace(/\banydesk\b/g, t.key);
}

function deep(v: unknown, t: RemoteTool, key = ""): unknown {
  if (typeof v === "string") return KEEP_KEY.test(key) ? v : recastText(v, t);
  if (Array.isArray(v)) return v.map(x => deep(x, t, key));
  if (v && typeof v === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v as Record<string, unknown>)) out[k] = deep(x, t, k);
    return out;
  }
  return v;
}

/** The story re-cast with a drawn remote-access tool (unchanged when it has no AnyDesk or AnyDesk is drawn). */
export function varyRemoteTool<S extends { id: string; events: TelemetryEvent[] }>(story: S, rnd: () => number): { story: S; tool: RemoteTool | null } {
  const tool = pickRemoteTool(story.events, rnd);
  if (!tool || tool.key === "anydesk") return { story, tool };
  return { story: { ...story, events: story.events.map(e => deep(e, tool) as TelemetryEvent) }, tool };
}
