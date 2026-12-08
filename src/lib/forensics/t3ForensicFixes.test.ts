// Tier-3 forensic audit fixes (T3V-001..005, 2026-12-08): the endpoint picture follows the story's own
// rows. Pinned on the pilot stories as a team session deals them (core-dll-sideload,
// core-byovd-edr-killer, net-c2-tunnel-connector-rdp-loopback, web-inj-proto-shell).
import { describe, expect, it, vi } from "vitest";
vi.mock("server-only", () => ({}));
import type { TelemetryEvent } from "@/lib/sim/types";
import { ATTACK_STORIES } from "@/app/(app)/dashboard/attackStories";
import { buildTeamTimeline } from "@/lib/team/buildTimeline";
import { withRebasedTime } from "@/lib/sim/rebaseTime";
import { hostKey } from "@/lib/team/format";
import { COMPANY_STACKS } from "@/lib/logs/native/stack";
import { buildInvestigationFromStory } from "@/lib/edr/fromLiveStory";
import { processModules } from "@/lib/edr/modules";
import { regQuery } from "@/lib/edr/registry";
import { candidateIocs, capaOutput, flossOutput, labLookup, peInfo, sampleFromPath, stringsOutput } from "@/lib/edr/staticLab";
import { buildEvidenceView, hostInvestigation, type FeedRow } from "./workbench";

const T0 = Date.parse("2026-10-10T08:00:00.000Z");
type Row = { r: FeedRow; orig: string; verdict: string };
/** A story as a team session on `company` (with its EDR product) deals it: every feed row with its release time. */
function deal(storyId: string, company: string, edr: string, seed = "t3v-fix") {
  const story = ATTACK_STORIES.find(s => s.id === storyId)!;
  const diff = story.complexity === "advanced" ? "hard" : story.complexity === "foundation" ? "easy" : "medium";
  const tl = buildTeamTimeline(company, diff, seed, storyId, undefined, { ...COMPANY_STACKS[company], edr: edr as never })
    .filter(e => e.channel === "feed").sort((a, b) => a.due_offset_ms - b.due_offset_ms);
  const ids = new Set(story.events.map(e => e.id));
  const feed: FeedRow[] = tl.map(e => { const at = T0 + e.due_offset_ms; return { ev: withRebasedTime(e.body as unknown as TelemetryEvent, new Date(at).toISOString()), atMs: at }; });
  // The test reads the answer key to find the story's own rows; the engine never sees it.
  const rows: Row[] = tl.map((e, i) => ({ r: feed[i], orig: String((e.answer as { original_id?: string } | undefined)?.original_id ?? "").replace(/__\d+$/, ""), verdict: String(e.answer?.expected_verdict ?? "") }))
    .filter(x => ids.has(x.orig));
  const byId = (id: string) => rows.find(x => x.orig === id)!.r;
  return { feed, rows, byId };
}
const lastOn = (rows: Row[], host: string) => Math.max(...rows.filter(x => hostKey(String(x.r.ev.hostname)) === hostKey(host)).map(x => x.r.atMs));

describe.each([["nexacorp", "mde"], ["globallogis", "crowdstrike"], ["globallogis", "sophos"]])("pilot stories on %s (%s)", (company, edr) => {
  // ── T3V-001 ──
  describe("T3V-001: a Windows host whose only row is a Sysmon 6 driver load", () => {
    const { feed, byId } = deal("core-byovd-edr-killer", company, edr);
    const fp = byId("cbv01");
    const host = String(fp.ev.hostname);
    const inv = hostInvestigation(feed, host, fp.atMs + 60_000, "s")!;
    it("is Windows, with the kernel's System at PID 4 from boot", () => {
      expect(inv.host.os).toMatch(/^Windows/);
      const sys = inv.processes.find(p => p.name === "System")!;
      expect(sys.pid).toBe(4);
      expect(sys.ppid).toBe(0);
      expect(sys.startedAt).toBe("-");
    });
    it("gets Windows memory views, never a Linux process list", () => {
      const mem = buildEvidenceView({ feed, host, evidenceId: "MEM-1", kind: "memory", snapshotMs: fp.atMs + 60_000, state: { isolatedAtMs: null, kills: [] }, sessionId: "s" });
      const names = mem.tables.find(t => t.plugin === "windows.pslist")!.rows.map(r => String(r[2]));
      expect(names).toContain("lsass.exe");
      expect(names.filter(n => n === "System")).toHaveLength(1);
      for (const nix of ["systemd", "kthreadd", "bash", "falcon-sensor"]) expect(names).not.toContain(nix);
      expect(mem.tables.some(t => t.plugin === "windows.dlllist")).toBe(true);
    });
  });

  // ── T3V-002 / T3V-003 / T3V-004 on the side-load ──
  describe("core-dll-sideload: Static Lab, Modules and Registry follow the rows", () => {
    const { feed, rows, byId } = deal("core-dll-sideload", company, edr);
    const load = byId("csl05");                       // Sysmon 7: the signed EXE loads the unsigned DLL
    const drop = byId("csl03");                       // the DLL written to Downloads, with hash and size
    const run = byId("csl10");                        // the Run value
    const host = String(load.ev.hostname);
    const end = lastOn(rows, host) + 60_000;
    const inv = hostInvestigation(feed, host, end, "s")!;
    const dll = String(drop.ev.file!.path);
    const exe = inv.processes.find(p => p.pid === load.ev.process!.pid)!;
    const copyDll = String(byId("csl09b").ev.file!.path);
    const copyExe = String(byId("csl09").ev.file!.path);

    it("T3V-002: the DLL's hash, size and signature are the logged ones, on every copy", () => {
      for (const path of [dll, copyDll]) {
        const s = sampleFromPath(inv, path)!;
        expect(s.sha256).toBe(drop.ev.file!.sha256);
        expect(s.sizeBytes).toBe(drop.ev.file!.size);
        expect(s.signed).toBe(false);
        expect(peInfo(s)).toMatch(/UNSIGNED/);
      }
    });
    it("T3V-002: the renamed updater keeps its own hash and the signer the logs name, never Microsoft", () => {
      for (const path of [exe.path, copyExe]) {
        const s = sampleFromPath(inv, path)!;
        expect(s.sha256).toBe(exe.sha256);
        expect(s.signed).toBe(true);
        expect(s.signer).toBe("Notepad++");
        expect(peInfo(s)).not.toMatch(/Microsoft/);
      }
    });
    it("T3V-002: the DLL's hash looks up the same from either folder, never as a clean signed file", () => {
      const a = labLookup(inv, sampleFromPath(inv, dll)!, "hash", String(drop.ev.file!.sha256));
      const b = labLookup(inv, sampleFromPath(inv, copyDll)!, "hash", String(drop.ev.file!.sha256));
      if (a.type !== "hash" || b.type !== "hash") throw new Error("hash lookup expected");
      expect(a.data.verdict).toBe(b.data.verdict);
      expect(a.data.verdict).not.toBe("clean");
    });
    it("T3V-003: the C2 and the capabilities sit in the side-loaded DLL; the signed EXE reads benign", () => {
      const c2 = String(byId("csl07").ev.dns?.query ?? byId("csl07").ev.network?.domain);
      const d = sampleFromPath(inv, dll)!;
      expect(stringsOutput(d)).toContain(c2);
      expect(flossOutput(d)).toContain(c2);
      expect(capaOutput(d)).toMatch(/connect to HTTP server/);   // T3V-022: the real rule (MBC C0002.009, no ATT&CK mapping)
      expect(capaOutput(d)).toMatch(/T1547\.001/);
      expect(candidateIocs(d).map(i => i.value)).toContain(c2);
      const e = sampleFromPath(inv, exe.path)!;
      expect(stringsOutput(e)).not.toContain(c2);
      expect(flossOutput(e)).not.toContain(c2);
      expect(capaOutput(e)).not.toMatch(/T1071|T1547|communication\//);
      expect(candidateIocs(e)).toEqual([]);
    });
    it("T3V-004: the Modules tab lists the side-loaded DLL, unsigned, from its load time only", () => {
      const m = processModules(exe).find(x => x.path.toLowerCase() === dll.toLowerCase())!;
      expect(m).toBeDefined();
      expect(m.signed).toBe(false);
      expect(m.signer).toBeUndefined();
      expect(m.loadedMs).toBe(load.atMs);
      const before = hostInvestigation(feed, host, load.atMs - 1, "s")!;
      const early = before.processes.find(p => p.pid === exe.pid);
      expect((early?.modules ?? []).some(x => x.path.toLowerCase() === dll.toLowerCase())).toBe(false);
    });
    it("T3V-004: the Registry tab holds the Run write, at its time, on the writer", () => {
      const ops = inv.processes.flatMap(p => (p.registry ?? []).map(o => ({ p, o })));
      const hit = ops.find(({ o }) => /\\Run\\UpdateSvc$/i.test(o.path))!;
      expect(hit).toBeDefined();
      expect(hit.p.pid).toBe(exe.pid);
      expect(hit.o.details).toBe(run.ev.registry!.value);
      expect(regQuery(inv, "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run")).toContain("UpdateSvc");
      const before = hostInvestigation(feed, host, run.atMs - 1, "s")!;
      expect(before.processes.some(p => (p.registry ?? []).length > 0)).toBe(false);
      // Raw tool data only: no verdict word rides on a module or a registry write.
      expect(JSON.stringify([exe.modules, exe.registry]).toLowerCase()).not.toMatch(/malicious|verdict|suspicious/);
    });
    it("T3V-004: the workbench dlllist lists the DLL once, at its load time", () => {
      const mem = buildEvidenceView({ feed, host, evidenceId: "MEM-1", kind: "memory", snapshotMs: end, state: { isolatedAtMs: null, kills: [] }, sessionId: "s" });
      const dl = mem.tables.find(t => t.plugin === "windows.dlllist")!;
      const hits = dl.rows.filter(r => String(r[5]).toLowerCase() === dll.toLowerCase());
      expect(hits).toHaveLength(1);
      expect(String(hits[0][7])).toBe(`${new Date(load.atMs).toISOString().replace("T", " ").slice(0, 19)}.000000 UTC`);
    });
    it("T3V-006: an image load is never a file write; only the file-create rows are", () => {
      const writes = (p: { files?: { action: string; path: string }[] }) => (p.files ?? []).filter(f => f.action === "write").map(f => f.path.toLowerCase());
      expect(writes(exe)).not.toContain(dll.toLowerCase());               // loaded, not written
      expect(writes(exe)).toContain(copyDll.toLowerCase());               // the real file-create row
      expect(writes(exe)).toContain(copyExe.toLowerCase());
      const s = sampleFromPath(inv, dll)!;                                // still reachable as a loaded module
      expect(s.sha256).toBe(drop.ev.file!.sha256);
      // The benign updater on the look-alike host only LOADED its library.
      const fp = byId("csl01");
      const fpInv = hostInvestigation(feed, String(fp.ev.hostname), fp.atMs + 60_000, "s")!;
      const gup = fpInv.processes.find(p => p.pid === fp.ev.process!.pid)!;
      expect(gup.files ?? []).toEqual([]);
      const g = sampleFromPath(fpInv, gup.path)!;
      expect(g.touched).toEqual([]);
      expect(capaOutput(g)).not.toMatch(/write and read files/);
      expect((gup.modules ?? []).map(m => m.path)).toContain(String(fp.ev.file!.path));
    });
    it("signer: a signed file always names its publisher from the story's facts or its folder, never an empty or a guessed Microsoft one", () => {
      const fp = byId("csl01");
      const fpInv = hostInvestigation(feed, String(fp.ev.hostname), fp.atMs + 60_000, "s")!;
      const gup = fpInv.processes.find(p => p.pid === fp.ev.process!.pid)!;
      const g = sampleFromPath(fpInv, gup.path)!;
      expect(g.signer).toBe("Notepad++");                                  // Program Files\Notepad++ install folder
      expect(peInfo(g)).toMatch(/Publisher: {4}Notepad\+\+/);
      for (const i of [inv, fpInv]) for (const p of i.processes) {
        const s = sampleFromPath(i, p.path);
        if (!s?.signed) continue;
        expect(peInfo(s)).toMatch(/Publisher: {4}\S/);
        if (s.signer && /Microsoft/.test(s.signer)) expect(p.path).toMatch(/^[A-Z]:\\(Windows|Program Files( \(x86\))?\\(Microsoft|WindowsApps\\MSTeams_))/i);
        for (const m of processModules(p)) if (m.signed) expect(m.signer).toBeTruthy();
      }
    });
  });

  // ── T3V-004 (writer named only by the authored vendor) + T3V-005 ──
  describe("core-byovd-edr-killer: the registry writer and unattributed browsing", () => {
    const { feed, rows, byId } = deal("core-byovd-edr-killer", company, edr);
    const payloadRow = byId("cbv02");
    const host = String(payloadRow.ev.hostname);
    const end = lastOn(rows, host) + 60_000;
    it("T3V-004: the Defender policy write is on regedit.exe's Registry tab", () => {
      const inv = hostInvestigation(feed, host, end, "s")!;
      const reg = inv.processes.find(p => p.name.toLowerCase() === "regedit.exe")!;
      expect((reg.registry ?? []).some(o => /Windows Defender\\DisableAntiSpyware$/i.test(o.path) && o.details === "1")).toBe(true);
    });
    it("T3V-006: a driver load is never a file write; each driver is written once, by its file-create row", () => {
      const inv = hostInvestigation(feed, host, end, "s")!;
      const loader = inv.processes.find(p => p.pid === payloadRow.ev.process!.pid)!;
      for (const id of ["cbv03", "cbv06"]) {
        const path = String(byId(id).ev.file!.path).toLowerCase();
        expect((loader.files ?? []).filter(f => f.path.toLowerCase() === path)).toHaveLength(1);
      }
      // The look-alike host: its one row is a driver load, so nothing there wrote a file.
      const fp = byId("cbv01");
      const fpInv = hostInvestigation(feed, String(fp.ev.hostname), fp.atMs + 60_000, "s")!;
      expect(fpInv.processes.flatMap(p => p.files ?? [])).toEqual([]);
    });
    it("T3V-005: a browsing line with no PID never lands on the payload or among its IOCs", () => {
      // An ordinary proxy line on the same host after the payload started: no PID, no address.
      const at = payloadRow.atMs + 30_000;
      const browse: TelemetryEvent = { id: "noise-browse", ts: new Date(at).toISOString(), source: "proxy", vendor: "Zscaler", event_type: "http_request",
        severity: "low", hostname: host, src_ip: String(payloadRow.ev.src_ip ?? ""), user_email: payloadRow.ev.user_email,
        network: { url: "https://stackoverflow.com/questions/77823", domain: "stackoverflow.com", method: "GET", status: 200, bytes_in: 44_200 }, raw: {} } as TelemetryEvent;
      const withNoise = [...feed, { ev: browse, atMs: at }].sort((a, b) => a.atMs - b.atMs);
      const inv = hostInvestigation(withNoise, host, end, "s")!;
      const payload = inv.processes.find(p => p.pid === payloadRow.ev.process!.pid)!;
      expect((payload.network ?? []).some(c => c.domain === "stackoverflow.com")).toBe(false);
      expect(inv.processes.flatMap(p => p.network ?? []).some(c => c.remote_ip === "-")).toBe(false);
      const s = sampleFromPath(inv, payload.path)!;
      expect(candidateIocs(s).map(i => i.value)).not.toContain("stackoverflow.com");
      expect(candidateIocs(s).map(i => i.value)).not.toContain("-");
      const mem = buildEvidenceView({ feed: withNoise, host, evidenceId: "MEM-1", kind: "memory", snapshotMs: end, state: { isolatedAtMs: null, kills: [] }, sessionId: "s" });
      expect(mem.tables.find(t => t.plugin === "windows.netscan")!.rows.some(r => r[4] === "-")).toBe(false);
    });
  });
});

describe("T3V-005: a perimeter line the logs tie to a process goes to that process", () => {
  const base = { vendor: "CrowdStrike Falcon", hostname: "WS-9", src_ip: "10.0.0.9", raw: {} };
  const inv = buildInvestigationFromStory({ id: "tie", title: "tie", events: [
    { ...base, id: "p0", ts: "2026-09-01T10:00:00Z", source: "edr", event_type: "process_create", severity: "low", process: { pid: 3000, name: "explorer.exe", cmdline: "explorer.exe" } },
    { ...base, id: "p1", ts: "2026-09-01T10:01:00Z", source: "edr", event_type: "process_create", severity: "high", is_detection: true, process: { pid: 4200, name: "dropper.exe", path: "C:\\Users\\u\\AppData\\Local\\Temp\\dropper.exe", parent_pid: 3000, parent_name: "explorer.exe", cmdline: "dropper.exe" } },
    { ...base, id: "p2", ts: "2026-09-01T10:01:10Z", source: "edr", event_type: "process_create", severity: "low", process: { pid: 4300, name: "chrome.exe", parent_pid: 3000, parent_name: "explorer.exe", cmdline: "chrome.exe" } },
    { ...base, id: "d1", ts: "2026-09-01T10:02:00Z", source: "edr", event_type: "dns_query", severity: "low", process: { pid: 4300, name: "chrome.exe" }, dns: { query: "news.example", response: "198.51.100.50" }, network: { domain: "news.example" } },
    // the firewall's line for chrome's lookup target: tied by the DNS answer, not the payload's
    { ...base, id: "f1", ts: "2026-09-01T10:02:01Z", source: "firewall", event_type: "net_connection", severity: "medium", dst_ip: "198.51.100.50", dst_port: 443, network: { domain: "news.example" } },
  ] as TelemetryEvent[] })!;
  it("is chrome's, not the payload's", () => {
    expect(inv.processes.find(p => p.pid === 4300)!.network!.some(c => c.remote_ip === "198.51.100.50")).toBe(true);
    expect(inv.processes.find(p => p.pid === 4200)!.network ?? []).toEqual([]);
  });
});

describe("OS of the other pilot hosts is unchanged", () => {
  it("web-inj-proto-shell stays Linux, net-c2 stays Windows Server", () => {
    const w = deal("web-inj-proto-shell", "nexacorp", "mde");
    const wh = String(w.rows.find(x => x.r.ev.source === "edr")!.r.ev.hostname);
    expect(hostInvestigation(w.feed, wh, lastOn(w.rows, wh) + 60_000, "s")!.host.os).toBe("Linux");
    const n = deal("net-c2-tunnel-connector-rdp-loopback", "nexacorp", "mde");
    for (const h of new Set(n.rows.filter(x => x.r.ev.source === "edr").map(x => String(x.r.ev.hostname)))) {
      expect(hostInvestigation(n.feed, h, lastOn(n.rows, h) + 60_000, "s")!.host.os).toMatch(/^Windows Server/);
    }
  });
});
