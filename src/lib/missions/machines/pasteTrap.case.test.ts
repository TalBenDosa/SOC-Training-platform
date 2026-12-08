// The Paste Trap case, checked end to end on the workstation itself:
//  - the evidence is realistic and self-consistent (native EventData, record ids and times in order,
//    one process per ProcessGuid, the registry, Sysmon, PowerShell and the proxy agree on the minute);
//  - the authored loader really does what the case says, and nothing more: run in a stubbed sandbox it
//    writes the Edge command for Edge and the other command for other Windows browsers, and only that;
//  - the commands a learner would run (js-beautify, decode, rip, chainsaw, grep) produce exactly the
//    answers the missions accept, and the traps are what the classic mistakes give;
//  - the image is fictional and inert (documentation/private addresses, .example attacker hosts, no em dashes).
import { describe, it, expect } from "vitest";
import vm from "node:vm";
import { buildPasteTrap, PASTE_TRAP_INTERNAL as PI } from "./pasteTrap";
import { getMachine, machineIds } from "./index";
import { createShell, run } from "@/lib/machine/shell";
import type { ShellState } from "@/lib/machine/types";
import type { EvtxRecord } from "@/lib/machine/tools/evtx";
import type { RegHive } from "@/lib/machine/tools/regripper";
import { PASTE_TRAP_M1, PASTE_TRAP_M2, PASTE_TRAP_M3, PASTE_TRAP_M4, PASTE_TRAP_M5, PT } from "../rooms/pasteTrap";
import type { MissionField, MissionTask } from "../types";
import { gradeMissionStep } from "../grade";

const image = buildPasteTrap();
const BASE = "/cases/paste-trap";
const L = "WS-RECEP-07/C/Windows/System32/winevt/Logs";
const JS = "lure/static.cartmetrics.example/v2/cm-loader.js";
const HTML = "lure/shop.brouwer-medsupply.example/catalogus/handschoenen/nitril-onderzoekshandschoenen/index.html";
const P = "proxy/SRV-MEDCORE-PRX01_access_20261123.log";
const HIVE = "WS-RECEP-07/C/Users/s.visser/NTUSER.DAT";
const LIST = `js-beautify -x ${JS} | sed -n 2p | grep -o "'[^']*'"`;
let state: ShellState = createShell(image);
const sh = (line: string) => { const r = run(line, state); state = r.state; return r.output; };
const field = (task: MissionTask, step: string, id: string): MissionField => {
  const s = task.steps.find(x => x.id === step)!;
  return (s as { fields: MissionField[] }).fields.find(f => f.id === id)!;
};
const logs = () => Object.entries(image.files).filter(([p]) => p.endsWith(".evtx")).map(([p, f]) => ({ path: p, records: f.records as EvtxRecord[] }));
const all = () => logs().flatMap(l => l.records);
const v = (r: EvtxRecord, k: string) => r.data.find(([n]) => n === k)?.[1];
const sysmon = () => all().filter(r => r.prov === "Microsoft-Windows-Sysmon");
const utcMs = (s: string) => Date.parse(s.replace(" ", "T") + "Z");
/** Squid %tl "[23/Nov/2026:10:13:43 +0100]" to epoch ms. */
const squidMs = (line: string) => {
  const m = /\[(\d\d)\/(\w{3})\/(\d{4}):(\d\d):(\d\d):(\d\d) \+0100\]/.exec(line)!;
  return Date.UTC(+m[3], ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"].indexOf(m[2]), +m[1], +m[4] - 1, +m[5], +m[6]);
};

/** Runs the loader in a sandbox with a fake browser; returns what it wrote to the clipboard and what it requested. */
function runLoader(ua: string, click = true) {
  const js = image.files[`${BASE}/${JS}`].content;
  let clip: string | null = null, handler: (() => void) | null = null;
  const pixels: string[] = [], stored: Record<string, string> = {};
  const el = () => ({ style: {} as Record<string, string>, id: "", innerHTML: "", addEventListener: (_e: string, f: () => void) => { handler = f; } });
  const byId: Record<string, ReturnType<typeof el>> = {};
  const ctx = {
    navigator: { userAgent: ua, clipboard: { writeText: (s: string) => { clip = s; } } },
    window: { localStorage: { getItem: (k: string) => stored[k] ?? null, setItem: (k: string, x: string) => { stored[k] = x; } } },
    document: {
      createElement: () => el(),
      body: { appendChild: (e: { innerHTML: string }) => { for (const id of ["cm-chk", "cm-step2"]) if (e.innerHTML.includes(`id="${id}"`)) byId[id] = el(); } },
      getElementById: (id: string) => byId[id],
    },
    Image: class { set src(u: string) { pixels.push(u); } },
    atob: (s: string) => Buffer.from(s, "base64").toString("latin1"),
    String, parseInt, Math,
  };
  vm.runInNewContext(js, ctx, { timeout: 1000 });
  if (click && handler) (handler as () => void)();
  return { clip, pixels, stored, overlay: !!byId["cm-chk"] };
}

const EDGE_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36 Edg/142.0.0.0";
const CHROME_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36";

describe("paste-trap image: the lure script is inert and does what the case says", () => {
  it("Edge gets the PowerShell command, other Windows browsers the mshta one, other systems nothing", () => {
    const e = runLoader(EDGE_UA);
    expect(e.overlay).toBe(true);
    expect(e.clip).toBe(PI.CMD_EDGE);
    expect(e.clip).toBe(PT.cmdEdge);
    expect(e.pixels.map(p => p.replace(/&r=.*$/, ""))).toEqual(["https://static.cartmetrics.example/v2/e?t=shown", "https://static.cartmetrics.example/v2/e?t=copied"]);
    expect(e.stored).toEqual({ cm_v: "1" });
    expect(runLoader(CHROME_UA).clip).toBe(PT.cmdOther);
    const mac = runLoader("Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15");
    expect(mac.overlay).toBe(false);
    expect(mac.clip).toBe(null);
    // Every host the script and its commands name is under .example; the overlay asks for Win+R, Ctrl+V, Enter.
    const { declared } = PI.buildLoader();
    const text = declared.join(" ") + Buffer.from(declared.find(s => s.startsWith("PGRp"))!, "base64").toString();
    for (const h of text.match(/https?:\/\/[^/'" ]+/g) ?? []) expect(h).toMatch(/\.example$/);
    expect(text).toContain("Press <b>Windows</b> + <b>R</b>");
    expect(PI.STAGE_C).toContain("https://cfg.tasknode-cdn.example/p/euh-2611.bin");
  });

  it("the rotation, the offset and the classic mistakes resolve to the values the missions use", () => {
    const { declared, R, L: len } = PI.buildLoader();
    expect(len).toBe(41);
    expect(R).toBe(0x1d6 % 41);
    const call = (x: number) => declared[((x - PI.OFF) + R) % len];
    expect(call(0x19)).toBe("Edg/");
    expect(call(0x12)).toBe("userAgent");
    const traps = field(PASTE_TRAP_M2, "branch", "string").traps!.map(t => t.value);
    expect(traps).toContain(declared[0x19 - PI.OFF]);           // offset applied, rotation forgotten
    expect(traps).toContain(declared[0x19]);                    // neither applied
    expect(traps).toContain(PI.STRINGS[0x19][1]);               // rotation applied, offset forgotten
    expect(declared.indexOf(PI.STRINGS.find(([k]) => k === "cmdEdge")![1])).toBe(9); // listing line 10
  });

  it("the second stage, XORed with its key, is exactly the third block", () => {
    const b64 = /FromBase64String\('([^']+)'\)/.exec(PI.STAGE_B)![1];
    expect(Array.from(Buffer.from(b64, "base64"), c => String.fromCharCode(c ^ PI.XOR_KEY)).join("")).toBe(PI.STAGE_C);
  });
});

describe("paste-trap image: realism and consistency", () => {
  it("is registered and deterministic, with the case tools", () => {
    expect(machineIds()).toContain("paste-trap");
    expect(JSON.stringify(getMachine("paste-trap"))).toBe(JSON.stringify(buildPasteTrap()));
    expect(image.tools).toEqual(["js-beautify", "decode", "rip", "rip.pl", "regripper", "chainsaw", "EvtxECmd", "evtx_dump"]);
  });

  it("two channels with ordered record ids and times, and a realistic volume", () => {
    const ls = logs();
    expect(ls.map(l => l.path.split("/").pop()).sort()).toEqual(["Microsoft-Windows-PowerShell%4Operational.evtx", "Microsoft-Windows-Sysmon%4Operational.evtx"]);
    for (const l of ls) for (let i = 1; i < l.records.length; i++) {
      expect(l.records[i].rid).toBe(l.records[i - 1].rid + 1);
      expect(l.records[i].t >= l.records[i - 1].t, `${l.path} ${l.records[i].rid}`).toBe(true);
    }
    expect(sysmon().length).toBeGreaterThan(400);
    expect(image.files[`${BASE}/${P}`].content.split("\n").length).toBeGreaterThan(1500);
  });

  it("every Sysmon and 4104 event has its native fields, in order", () => {
    const SCHEMA: Record<number, string[]> = {
      1: ["RuleName", "UtcTime", "ProcessGuid", "ProcessId", "Image", "FileVersion", "Description", "Product", "Company", "OriginalFileName", "CommandLine", "CurrentDirectory", "User", "LogonGuid", "LogonId", "TerminalSessionId", "IntegrityLevel", "Hashes", "ParentProcessGuid", "ParentProcessId", "ParentImage", "ParentCommandLine", "ParentUser"],
      3: ["RuleName", "UtcTime", "ProcessGuid", "ProcessId", "Image", "User", "Protocol", "Initiated", "SourceIsIpv6", "SourceIp", "SourceHostname", "SourcePort", "SourcePortName", "DestinationIsIpv6", "DestinationIp", "DestinationHostname", "DestinationPort", "DestinationPortName"],
      5: ["RuleName", "UtcTime", "ProcessGuid", "ProcessId", "Image", "User"],
      11: ["RuleName", "UtcTime", "ProcessGuid", "ProcessId", "Image", "TargetFilename", "CreationUtcTime", "User"],
      13: ["RuleName", "EventType", "UtcTime", "ProcessGuid", "ProcessId", "Image", "TargetObject", "Details", "User"],
      22: ["RuleName", "UtcTime", "ProcessGuid", "ProcessId", "QueryName", "QueryStatus", "QueryResults", "Image", "User"],
    };
    const bad: string[] = [];
    for (const r of sysmon()) {
      if (JSON.stringify(r.data.map(([n]) => n)) !== JSON.stringify(SCHEMA[r.id])) bad.push(`${r.id} ${r.rid}`);
      const tc = Date.parse(r.t.slice(0, 23) + "Z"), u = utcMs(v(r, "UtcTime")!);
      if (tc < u || tc - u > 3000) bad.push(`time ${r.rid}`);
    }
    for (const r of all().filter(x => x.id === 4104)) if (JSON.stringify(r.data.map(([n]) => n)) !== JSON.stringify(["MessageNumber", "MessageTotal", "ScriptBlockText", "ScriptBlockId", "Path"])) bad.push(`4104 ${r.rid}`);
    expect(bad.slice(0, 5)).toEqual([]);
  });

  it("one process, one ProcessGuid; the chain explorer > PowerShell > helper > cmd is linked; 4104 names the same PID", () => {
    const procs = new Map<string, { pid: string; image: string }>();
    for (const r of sysmon().filter(x => x.id === 1)) procs.set(v(r, "ProcessGuid")!, { pid: v(r, "ProcessId")!, image: v(r, "Image")! });
    const bad: string[] = [];
    for (const r of sysmon().filter(x => x.id !== 1)) {
      const p = procs.get(v(r, "ProcessGuid")!);
      if (p && (p.pid !== v(r, "ProcessId") || p.image !== v(r, "Image"))) bad.push(`${r.id} ${r.rid}`);
    }
    expect(bad).toEqual([]);
    const s1 = sysmon().filter(r => r.id === 1);
    const ps = s1.find(r => v(r, "CommandLine")!.includes("iex (irm"))!;
    expect(v(ps, "ParentImage")).toBe("C:\\Windows\\explorer.exe");
    expect(v(ps, "ProcessId")).toBe(PT.psPid);
    expect(v(ps, "CommandLine")).toBe(PT.sysmonCmd);
    const helper = s1.find(r => /EdgeUpdateHelper\.exe$/.test(v(r, "Image")!))!;
    expect(v(helper, "ParentProcessGuid")).toBe(v(ps, "ProcessGuid"));
    const cmd = s1.find(r => v(r, "CommandLine") === "C:\\WINDOWS\\system32\\cmd.exe /c systeminfo")!;
    expect(v(cmd, "ParentProcessGuid")).toBe(v(helper, "ProcessGuid"));
    const blocks = all().filter(r => r.id === 4104 && String(r.pid) === PT.psPid);
    expect(blocks.map(b => v(b, "ScriptBlockText"))).toEqual([PI.STAGE_A, PI.STAGE_B, PI.STAGE_C]);
    expect(blocks.map(b => b.lvl)).toEqual([5, 3, 5]);
    // The other hidden PowerShells are IT's logon task, under the Schedule service.
    const hidden = s1.filter(r => /WindowStyle Hidden/.test(v(r, "CommandLine")!));
    expect(hidden.length).toBe(3);
    for (const h of hidden) expect(v(h, "ParentCommandLine")).toBe("C:\\Windows\\system32\\svchost.exe -k netsvcs -p -s Schedule");
  });

  it("the registry, Sysmon, PowerShell and the proxy agree on the minute", () => {
    const hive = image.files[`${BASE}/${HIVE}`].records as RegHive;
    const mru = hive.keys.find(k => k.path.endsWith("RunMRU"))!;
    const ps = sysmon().find(r => r.id === 1 && v(r, "CommandLine")!.includes("iex (irm"))!;
    const tRun = utcMs(v(ps, "UtcTime")!);
    const tKey = Date.parse(mru.lastWrite);
    // Explorer writes RunMRU only after the program started (no entry when the launch fails).
    expect(tKey - tRun).toBeGreaterThanOrEqual(0);
    expect(tKey - tRun).toBeLessThan(1000);
    expect(mru.values.find(x => x.name === "f")!.data).toBe(`${PI.CMD_EDGE}\\1`);
    expect(mru.values.find(x => x.name === "MRUList")!.data[0]).toBe("f");
    const fetch = image.files[`${BASE}/${P}`].content.split("\n").find(l => l.includes("/v/e7741"))!;
    expect(squidMs(fetch) - tRun).toBeGreaterThan(0);
    expect(squidMs(fetch) - tRun).toBeLessThan(4000);
    expect(fetch).toContain("WindowsPowerShell/5.1");
    const run13 = sysmon().find(r => r.id === 13)!;
    const runKey = hive.keys.find(k => k.path.endsWith("CurrentVersion\\Run"))!;
    expect(Math.abs(Date.parse(runKey.lastWrite) - utcMs(v(run13, "UtcTime")!))).toBeLessThan(5);
    // The proxy log is in time order, every line in Squid's combined format.
    const lines = image.files[`${BASE}/${P}`].content.trim().split("\n");
    for (let i = 1; i < lines.length; i++) expect(squidMs(lines[i]) >= squidMs(lines[i - 1])).toBe(true);
    for (const l of lines) expect(l).toMatch(/^192\.168\.10\.\d+ - - \[\d\d\/Nov\/2026:\d\d:\d\d:\d\d \+0100\] "(GET|POST|CONNECT) \S+ HTTP\/1\.1" \d{3} \d+ "[^"]*" "[^"]*" [A-Z_]+:[A-Z_]+$/);
    // Nothing from WS-RECEP-07 reaches the proxy after the isolation.
    expect(lines.filter(l => l.startsWith("192.168.10.87 ") && squidMs(l) > PI.T_ISOLATE)).toEqual([]);
  });

  it("is fictional and inert: documentation/private addresses, .example attacker hosts, no em dashes, no labels", () => {
    const blob = JSON.stringify(image);
    const ips = [...new Set([...blob.matchAll(/(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])/g)].map(m => m[1]))];
    const ok = (ip: string) => /^(10\.|172\.16\.|192\.168\.|203\.0\.113\.|198\.51\.100\.|192\.0\.2\.|127\.|0\.0\.0\.0$)/.test(ip) || /^(10\.0\.|1\.4\.2|1\.3\.0|142\.0\.|16\.0\.|25\.|8\.4\.)/.test(ip);
    expect(ips.filter(ip => !ok(ip))).toEqual([]);
    for (const d of ["shop.brouwer-medsupply.example", "static.cartmetrics.example", "cfg.tasknode-cdn.example", "api.meshpoint-sync.example"]) expect(blob).toContain(d);
    expect(blob).not.toMatch(/(cartmetrics|tasknode-cdn|meshpoint-sync|brouwer-medsupply)\.(com|net|io|nl)/);
    expect(blob.includes(String.fromCharCode(0x2014))).toBe(false);
    expect(Object.keys(image.files).join("\n")).not.toMatch(/malware|malicious|attacker|implant|c2|beacon|payload|lure-/i);
  });
});

describe("paste-trap: the learner's commands give the missions' answers", () => {
  it("m1: the page's scripts and the proxy name the site, the injected loader and the other client", () => {
    const scripts = sh(`grep -n '<script' ${HTML}`);
    expect(scripts).toContain('60:<script src="https://static.cartmetrics.example/v2/cm-loader.js" id="cm-loader-js" async></script>');
    expect(scripts).toContain("11:<script src=\"https://shop.brouwer-medsupply.example/wp-includes/js/jquery/jquery.min.js?ver=3.7.1\"");
    expect(field(PASTE_TRAP_M1, "lure", "script").accept[0]).toBe(PI.LOADER);
    expect(sh(`grep cm-loader ${P} | cut -d' ' -f1 | sort | uniq -c`).split("\n").map(s => s.trim())).toEqual(["1 192.168.10.45", "1 192.168.10.87"]);
    const marks = sh(`grep 'e?t=' ${P} | cut -d' ' -f1,4,7`).split("\n");
    expect(marks.map(m => m.split(" ")[0] + " " + /t=(\w+)/.exec(m)![1])).toEqual(["192.168.10.45 shown", "192.168.10.87 shown", "192.168.10.87 copied"]);
    expect(sh(`grep 192.168.10.45 ${P} | grep -c PowerShell`)).toBe("0");
    expect(sh(`grep 192.168.10.45 ${P} | grep cm-loader | grep -c Edg/`)).toBe("0");
  });

  it("m2: beautify, list, rotate, decode: the Edge branch and its exact command", () => {
    const b = sh(`js-beautify ${JS}`);
    expect(b).toContain("}(_0x5e1b, 0x1d6));");
    expect(b).toContain("    _0x3f1d = _0x3f1d - 0x12;");
    expect(b).toContain("var _0x3b0d = _0x77a1[_0x4a2c(0x13)](_0x4a2c(0x19)) !== -0x1;");
    expect(b).toContain("var _0x1a9c = _0x3b0d ? _0x2e41(_0x4a2c(0x31), 0x1f) : _0x2e41(_0x4a2c(0x32), 0x17);");
    expect(sh(`${LIST} | cat -n | sed -n 27p`)).toBe("    27\t'Edg/'");
    expect(sh(`${LIST} | sed -n 10p | tr -d "'" | decode 'from-base64 | charcode -31'`)).toBe(PT.cmdEdge);
    expect(sh(`${LIST} | sed -n 11p | tr -d "'" | decode 'from-base64 | charcode -23'`)).toBe(PT.cmdOther);
    expect(sh(`${LIST} | sed -n 11p | tr -d "'" | decode 'from-base64 | charcode -31'`)).toMatch(/not text/);
    expect(sh(`${LIST} | sed -n 2p | tr -d "'" | decode from-base64`)).toContain("Press <b>Ctrl</b> + <b>V</b>");
    // Without -x, decode unescape peels the hex layer the same way.
    expect(sh(`js-beautify ${JS} | sed -n 2p | grep -o "'[^']*'" | sed -n 27p | decode unescape`)).toBe("'Edg/'");
    expect(sh(`grep 192.168.10.87 ${P} | grep cm-loader | grep -o '"Mozilla[^"]*"'`)).toContain("Edg/142.0.0.0");
    expect(field(PASTE_TRAP_M2, "command", "cmd").accept).toEqual([PI.CMD_EDGE]);
  });

  it("m3: RunMRU gives the value, the command and the minute; the proxy gives the second stage and its fetcher", () => {
    const r = sh(`rip -r ${HIVE} -p runmru`);
    expect(r).toContain("LastWrite Time 2026-11-23 09:13:41Z");
    expect(r).toContain("MRUList = fcbeda");
    expect(r).toContain(`f   ${PT.cmdEdge}\\1`);
    expect(sh(`rip -r ${HIVE} -p typedpaths`)).toContain("LastWrite Time 2026-11-23 08:21:07Z");
    expect(field(PASTE_TRAP_M3, "runmru", "time").accept[0]).toBe("2026-11-23 09:13");
    const t = sh(`grep tasknode ${P}`).split("\n");
    expect(t.length).toBe(2);
    expect(t[0]).toContain('[23/Nov/2026:10:13:43 +0100] "GET https://cfg.tasknode-cdn.example/v/e7741 HTTP/1.1" 200');
    expect(t[1]).toContain("/p/euh-2611.bin");
    expect(sh(`grep -c c7741 ${P}`)).toBe("0");
  });

  it("m4: the chain, the three blocks and the call-out", () => {
    const kids = sh(`chainsaw search -q -t 'Event.System.EventID: =1' -t 'Event.EventData.ParentImage: i*powershell.exe' ${L} | grep -E '^    (Image|UtcTime):' | tail -4`);
    expect(kids).toContain("Image: C:\\Users\\s.visser\\AppData\\Local\\EdgeUpdateHelper\\EdgeUpdateHelper.exe");
    expect(kids).toContain('UtcTime: "2026-11-23 09:13:47.656"');
    const blocks = sh(`chainsaw search -q -t 'Event.System.EventID: =4104' ${L} | grep -o "FromBase64String('[^']*')" | cut -d"'" -f2 | decode 'from-base64 | xor 0x4d'`);
    expect(blocks).toBe(PI.STAGE_C);
    expect(sh(`chainsaw search -q -t 'Event.System.EventID: =4104' ${L} | grep -c 'Level: 3'`)).toBe("1");
    const q = sh(`chainsaw search -q -t 'Event.System.EventID: =22' -t 'Event.EventData.Image: i*EdgeUpdateHelper.exe' ${L} | grep -E 'QueryName' | sort | uniq -c`).trim();
    expect(q).toMatch(/^\d+ +QueryName: api\.meshpoint-sync\.example$/);
    const times = sh(`grep meshpoint ${P} | grep '/v2/hb' | cut -d' ' -f4`).split("\n").map(x => squidMs(x + " +0100]"));
    const gaps = times.slice(1).map((x, i) => (x - times[i]) / 1000);
    expect(Math.min(...gaps)).toBeGreaterThanOrEqual(54);
    expect(Math.max(...gaps)).toBeLessThanOrEqual(66);
    expect(sh(`grep meshpoint ${P} | grep -v CONNECT | cut -d' ' -f4,6,7 | head -4`)).toBe([
      "[23/Nov/2026:10:13:49 \"GET https://api.meshpoint-sync.example/v2/cfg?h=WS-RECEP-07&u=s.visser",
      "[23/Nov/2026:10:14:49 \"POST https://api.meshpoint-sync.example/v2/hb",
      "[23/Nov/2026:10:15:02 \"POST https://api.meshpoint-sync.example/v2/up",
      "[23/Nov/2026:10:15:52 \"POST https://api.meshpoint-sync.example/v2/hb",
    ].join("\n"));
    expect(sh(`chainsaw search -q -t 'Event.System.EventID: =22' -t 'Event.EventData.QueryStatus: 1460' ${L} | grep -c 'QueryName: api.meshpoint-sync.example'`)).not.toBe("0");
  });

  it("grading: the accepted answers pass, the classic wrong ones are coached", () => {
    const say = (g: ReturnType<typeof gradeMissionStep>, id: string) => (g.ok ? (g.reveal.fields as { id: string; say?: string }[]).find(f => f.id === id)!.say : "") ?? "";
    expect((g => g.ok && g.correct)(gradeMissionStep(PASTE_TRAP_M1, 0, { values: { site: "shop[.]brouwer-medsupply[.]example", script: "hxxps://static.cartmetrics[.]example/v2/cm-loader.js" } }, 1, 0))).toBe(true);
    expect((g => g.ok && g.correct)(gradeMissionStep(PASTE_TRAP_M2, 1, { values: { cmd: `  ${PT.cmdEdge.toUpperCase()} ` } }, 1, 0))).toBe(true);
    expect(say(gradeMissionStep(PASTE_TRAP_M2, 1, { values: { cmd: `${PT.cmdEdge}\\1` } }, 1, 0), "cmd")).toMatch(/Explorer appends/);
    expect(say(gradeMissionStep(PASTE_TRAP_M2, 1, { values: { cmd: PT.cmdOther } }, 1, 0), "cmd")).toMatch(/other branch/);
    expect(say(gradeMissionStep(PASTE_TRAP_M2, 0, { values: { string: "addEventListener", offset: "31", browser: "Microsoft Edge" } }, 1, 0), "string")).toMatch(/rotation/);
    expect(say(gradeMissionStep(PASTE_TRAP_M3, 0, { values: { letter: "f", time: "10:13" } }, 1, 0), "time")).toMatch(/local time/);
    expect((g => g.ok && g.correct)(gradeMissionStep(PASTE_TRAP_M3, 0, { values: { letter: "F", time: "09:13" } }, 1, 0))).toBe(true);
    expect((g => g.ok && g.correct)(gradeMissionStep(PASTE_TRAP_M4, 2, { values: { domain: "api.meshpoint-sync.example" } }, 1, 0))).toBe(true);
    const blockList = ["static.cartmetrics.example", "cfg.tasknode-cdn.example", "api.meshpoint-sync.example", "203.0.113.140", "203.0.113.58"].map(value => ({ value })).concat([{ value: "EdgeUpdateHelper.exe", type: "filename" } as { value: string; type?: string }]);
    expect((g => g.ok && g.correct)(gradeMissionStep(PASTE_TRAP_M5, 0, { iocs: blockList }, 1, 0))).toBe(true);
    const withShop = gradeMissionStep(PASTE_TRAP_M5, 0, { iocs: [...blockList, { value: "shop.brouwer-medsupply.example" }] }, 1, 0);
    expect(withShop.ok && !withShop.correct && JSON.stringify(withShop.reveal.iocs)).toMatch(/compromised/);
  });
});
