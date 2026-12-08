// The EVTX tools over a tiny hand-made image: EvtxECmd's columns and maps, Chainsaw's search
// (strings, regexes, tau) and hunt (Sigma through a mapping, Chainsaw rules, a learner's own rule
// in /tmp), Hayabusa's levels and Details, evtx_dump's XML.
import { describe, it, expect } from "vitest";
import { createShell, run } from "../shell";
import type { MachineImage, ShellState } from "../types";
import { evtxecmdRow, evtxecmdCsv, yamlDump, type EvtxRecord } from "./evtx";

const SYSMON = { prov: "Microsoft-Windows-Sysmon", guid: "{5770385f-c22a-43e0-bf4c-06f5698ffbd9}", ch: "Microsoft-Windows-Sysmon/Operational" };
const rec = (rid: number, t: string, id: number, data: [string, string][], o: Partial<EvtxRecord> = {}): EvtxRecord =>
  ({ rid, t, id, lvl: 4, kw: "0x8000000000000000", ...SYSMON, pid: 2900, tid: 4410, comp: "WS-17", sid: "S-1-5-18", data, ...o });

const P1 = rec(501, "2026-03-04T08:00:01.1234567Z", 1, [
  ["RuleName", "-"], ["UtcTime", "2026-03-04 08:00:01.120"], ["ProcessGuid", "{aa11bb22-0001-0002-0003-000000000a00}"], ["ProcessId", "4120"],
  ["Image", "C:\\Windows\\System32\\whoami.exe"], ["CommandLine", "whoami /all"], ["User", "LAB\\kim"], ["Hashes", "SHA1=AB,MD5=CD,SHA256=EF,IMPHASH=01"],
  ["ParentProcessGuid", "{aa11bb22-0001-0002-0003-000000000900}"], ["ParentProcessId", "3300"], ["ParentImage", "C:\\Windows\\System32\\cmd.exe"], ["ParentCommandLine", "cmd.exe /c whoami /all"],
]);
const D22 = rec(502, "2026-03-04T08:00:05.0000001Z", 22, [
  ["RuleName", "-"], ["UtcTime", "2026-03-04 08:00:04.990"], ["ProcessGuid", "{aa11bb22-0001-0002-0003-000000000a00}"], ["ProcessId", "4120"],
  ["QueryName", "updates.lab.example"], ["QueryStatus", "0"], ["QueryResults", "::ffff:192.0.2.9;"], ["Image", "C:\\Windows\\System32\\whoami.exe"], ["User", "LAB\\kim"],
]);
const TASK = rec(77, "2026-03-04T08:01:00.0000000Z", 4698, [
  ["SubjectUserName", "kim"], ["SubjectDomainName", "LAB"], ["TaskName", "\\Nightly"], ["TaskContent", "<Task>\r\n  <Exec>C:\\Users\\kim\\AppData\\x.exe</Exec>\r\n</Task>"],
], { prov: "Microsoft-Windows-Security-Auditing", guid: "{54849625-5478-4994-a5ba-3e3b0328c30d}", ch: "Security", lvl: 0, kw: "0x8020000000000000" });
const DEF = rec(9, "2026-03-04T09:00:00.0000000Z", 1116, [["Threat Name", "Trojan:Win32/Example"], ["Path", "file:_C:\\x.exe"], ["Detection User", "LAB\\kim"], ["Detection Time", "2026-03-04T09:00:00.000Z"]],
  { prov: "Microsoft-Windows-Windows Defender", guid: undefined, ch: "Microsoft-Windows-Windows Defender/Operational", lvl: 3 });

const RULE = `title: Whoami All
id: 0b3a1f00-1111-4222-8333-944455556666
status: test
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\\whoami.exe'
    CommandLine|contains: '/all'
  condition: selection
level: medium
`;
const AV = `---
title: Defender
group: Antivirus
kind: evtx
level: critical
status: stable
fields:
  - name: Event ID
    to: Event.System.EventID
  - name: Threat Name
    to: Event.EventData."Threat Name"
filter:
  condition: av
  av:
    Event.System.Provider: Microsoft-Windows-Windows Defender
    Event.System.EventID:
      - 1116
`;

const image: MachineImage = {
  id: "t", host: "casebench", user: "analyst", home: "/home/analyst", cwd: "/c", now: "2026-03-05T10:00:00Z",
  tools: ["chainsaw", "hayabusa", "EvtxECmd", "evtx_dump"],
  files: {
    "/c/Logs/Microsoft-Windows-Sysmon%4Operational.evtx": { content: "ElfFile\0", binary: true, records: [P1, D22] },
    "/c/Logs/Security.evtx": { content: "ElfFile\0", binary: true, records: [TASK] },
    "/c/Logs/Microsoft-Windows-Windows Defender%4Operational.evtx": { content: "ElfFile\0", binary: true, records: [DEF] },
    "/c/notes.txt": { content: "not a log\n" },
    "/r/sigma/whoami.yml": { content: RULE },
    "/r/map.yml": { content: "name: mapping\n" },
    "/r/cs/av.yml": { content: AV },
    "/h/rules/whoami.yml": { content: RULE },
  },
  dirs: { "/tmp": { mode: "drwxrwxrwt" } },
};
let st: ShellState = createShell(image);
const sh = (l: string) => { const r = run(l, st); st = r.state; return r.output; };

describe("EvtxECmd CSV", () => {
  it("fills the map columns from the event's own fields and quotes like CsvHelper", () => {
    const row = evtxecmdRow(P1, 1, "E:\\x\\Sysmon.evtx");
    expect(row.startsWith("1,501,2026-03-04 08:00:01.1234567,1,Info,Microsoft-Windows-Sysmon,Microsoft-Windows-Sysmon/Operational,2900,4410,WS-17,0,S-1-5-18,Process creation,LAB\\kim,,")).toBe(true);
    expect(row).toContain('"ProcessID: 4120, ProcessGUID: {aa11bb22-0001-0002-0003-000000000a00}",RuleName: -,"SHA1=AB,MD5=CD,SHA256=EF,IMPHASH=01",ParentProcess: C:\\Windows\\System32\\cmd.exe');
    expect(row).toContain(",whoami /all,False,E:\\x\\Sysmon.evtx,Classic,0,");
    // Json.NET's SerializeXmlNode, Formatting.None: compact, no spaces
    expect(row).toContain('"{""EventData"":{""Data"":[{""@Name"":""RuleName"",""#text"":""-""},{""@Name"":""UtcTime""');
    const t = evtxecmdRow(TASK, 1, "S.evtx");
    expect(t).toContain(",LogAlways,");
    expect(t).toContain(",Audit success,");
    expect(t).toContain('"TaskContent: <Task>\r\n  <Exec>'); // a multi-line field stays inside its quotes
    expect(evtxecmdRow(DEF, 1, "D.evtx")).toContain(",Warning,");
    expect(evtxecmdCsv([{ sourceFile: "a", records: [P1] }]).startsWith("\ufeffRecordNumber,EventRecordId,TimeCreated,")).toBe(true);
  });

  it("the EvtxECmd tool writes the CSV to /tmp, with --inc filtering by event ID", () => {
    const out = sh("EvtxECmd -d Logs --csv /tmp --csvf out.csv --inc 1,4698");
    expect(out).toContain("CSV output will be saved to /tmp/out.csv");
    expect(out).toContain("Records included: 1 Errors: 0 Events dropped: 1");
    expect(sh("grep -c 'Process creation' /tmp/out.csv")).toBe("1");
    expect(sh("EvtxECmd -d Logs --csv /cases")).toMatch(/Read-only file system/);
  });
});

describe("chainsaw", () => {
  it("search: a string, case-insensitive, prints evtx-crate YAML (GUIDs upper case, no braces) and a hit count", () => {
    const out = sh("chainsaw search -q -i WHOAMI.EXE Logs");
    expect(out).toContain("[+] Found 2 hits");
    expect(out).toContain("ProcessGuid: AA11BB22-0001-0002-0003-000000000A00");
    expect(out).toContain('UtcTime: "2026-03-04 08:00:01.120"');
    expect(out).toContain("Provider_attributes:\n      Guid: 5770385F-C22A-43E0-BF4C-06F5698FFBD9");
  });

  it("search: tau expressions combine with AND; -e is a regex; --json is a JSON array", () => {
    expect(sh("chainsaw search -q -t 'Event.System.EventID: =22' Logs | grep QueryName")).toBe("    QueryName: updates.lab.example");
    expect(sh("chainsaw search -q -t 'Event.System.EventID: >1000' -t 'Event.EventData.TaskName: \\Nightly' Logs | grep -c TaskName")).toBe("1");
    expect(sh("chainsaw search -q -t 'Event.EventData.Image: i*WHOAMI.exe' Logs | grep -c EventRecordID")).toBe("2");
    expect(sh("chainsaw search -q -e 'updates\\.lab\\.[a-z]+' Logs | grep -c EventRecordID")).toBe("1");
    const j = JSON.parse(sh("chainsaw search --json -t 'Event.System.EventID: =4698' Logs"));
    expect(j[0].Event.EventData.TaskName).toBe("\\Nightly");
    expect(sh("chainsaw search -q -t 'Event.System.EventID: =4698' Logs | grep -A2 'TaskContent'")).toBe("    TaskContent: |-\n      <Task>\n        <Exec>C:\\Users\\kim\\AppData\\x.exe</Exec>");
  });

  it("hunt: needs a mapping for Sigma; groups Chainsaw rules and Sigma; a learner's rule from /tmp works", () => {
    expect(sh("chainsaw hunt Logs -s /r/sigma")).toContain("A mapping file must be specified");
    const out = sh("chainsaw hunt Logs -s /r/sigma --mapping /r/map.yml -r /r/cs");
    expect(out).toContain("[+] Loaded 2 detection rules");
    expect(out.indexOf("[+] Group: Antivirus")).toBeLessThan(out.indexOf("[+] Group: Sigma"));
    expect(out).toContain("│ Trojan:Win32/Example │");
    expect(out).toMatch(/‣ Whoami All/);
    expect(out.trim().endsWith("[+] 2 Detections found on 2 documents")).toBe(true);
    expect(sh("chainsaw hunt Logs -s /r/sigma --mapping /r/map.yml -r /r/cs --level critical -q")).toContain("[+] 1 Detections found on 1 documents");
    sh("printf 'title: Lab DNS\\nlogsource:\\n  category: dns_query\\n  product: windows\\ndetection:\\n  sel:\\n    QueryName|endswith: .lab.example\\n  condition: sel\\nlevel: high\\n' > /tmp/mine.yml");
    expect(sh("chainsaw hunt Logs -s /tmp/mine.yml --mapping /r/map.yml -q")).toContain("[+] 1 Detections found on 1 documents");
    const j = JSON.parse(sh("chainsaw hunt Logs -s /r/sigma --mapping /r/map.yml --json"));
    expect(j[0]).toMatchObject({ group: "Sigma", name: "Whoami All", level: "medium", source: "sigma" });
  });
});

describe("hayabusa and evtx_dump", () => {
  it("csv-timeline: abbreviated level and channel, Details then ExtraFieldInfo, -m filters levels, -o refuses to clobber", () => {
    const out = sh("hayabusa csv-timeline -d Logs -r /h/rules -w -q");
    expect(out).toContain("Timestamp · RuleTitle · Level · Computer · Channel · EventID · RecordID · Details · ExtraFieldInfo · RuleID");
    expect(out).toContain("2026-03-04 08:00:01.123 +00:00 · Whoami All · med · WS-17 · Sysmon · 1 · 501 · Cmdline: whoami /all ¦ Proc: C:\\Windows\\System32\\whoami.exe ¦ User: LAB\\kim");
    expect(out).toContain("PGUID: AA11BB22-0001-0002-0003-000000000A00");
    expect(sh("hayabusa csv-timeline -d Logs -r /h/rules -w -q -m high")).toContain("Total | Unique detections: 0 | 0");
    sh("hayabusa csv-timeline -d Logs -r /h/rules -w -q -o /tmp/tl.csv");
    expect(sh("head -1 /tmp/tl.csv")).toBe("Timestamp,RuleTitle,Level,Computer,Channel,EventID,RecordID,Details,ExtraFieldInfo,RuleID");
    expect(sh("hayabusa csv-timeline -d Logs -r /h/rules -w -q -o /tmp/tl.csv")).toContain("already exists");
    expect(sh("hayabusa eid-metrics -d Logs -q")).toContain("Total Event Records: 4");
  });

  it("evtx_dump prints XML records, and refuses what is not an event log", () => {
    const x = sh("evtx_dump Logs/Security.evtx");
    expect(x).toContain("Record 77\n<?xml version=\"1.0\" encoding=\"utf-8\"?>");
    expect(x).toContain("<Data Name=\"TaskName\">\\Nightly</Data>");
    expect(x).toContain('<Provider Name="Microsoft-Windows-Security-Auditing" Guid="54849625-5478-4994-A5BA-3E3B0328C30D">');
    expect(sh("evtx_dump notes.txt")).toContain("invalid EVTX file header");
  });

  it("evtx_dump JSON: #attributes by default, X_attributes with --separate-json-attributes (evtx 0.8)", () => {
    const j = JSON.parse(sh("evtx_dump -o jsonl Logs/Security.evtx").split("\n")[0]);
    expect(Object.keys(j.Event)[0]).toBe("#attributes");
    expect(j.Event.System.Provider["#attributes"].Guid).toBe("54849625-5478-4994-A5BA-3E3B0328C30D");
    expect(j.Event.System.TimeCreated["#attributes"].SystemTime).toMatch(/\.\d{6}Z$/);
    expect(j.Event.System.Correlation).toBeNull();
    const s = JSON.parse(sh("evtx_dump -o jsonl --separate-json-attributes Logs/Security.evtx").split("\n")[0]);
    expect(Object.keys(s)).toEqual(["Event_attributes", "Event"]);
    expect(s.Event.System.Execution_attributes.ProcessID).toBeTypeOf("number");
  });

  it("yamlDump quotes what YAML would misread", () => {
    expect(yamlDump({ b: "-", a: "2026-01-01 00:00:00", c: "C:\\x", d: 4, e: "0x3e7" })).toBe('a: "2026-01-01 00:00:00"\nb: "-"\nc: C:\\x\nd: 4\ne: "0x3e7"\n');
  });
});
