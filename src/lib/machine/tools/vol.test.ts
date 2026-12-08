// `vol` (Volatility 3's command line) over a tiny hand-made memory record: the CLI's own rules
// (global options before the plugin, substring plugin names, --pid lists, renderers) and the
// output shapes of the plugins the case rooms use.
import { describe, it, expect } from "vitest";
import { createShell, run } from "../shell";
import type { MachineImage, ShellState } from "../types";
import type { VolMemory } from "./vol";

const mem: VolMemory = {
  framework: "2.7.0",
  os: { kernelBase: 0xf80000000000, dtb: 0x1ad000, symbols: "file:///x.json.xz", kdvb: 0xf80000a0f400, processors: 2, systemTime: "2026-01-02T03:04:05Z", peTimeDateStamp: "Thu Jan  1 00:00:00 2037", systemRoot: "C:\\WINDOWS" },
  procs: [
    { pid: 4, ppid: 0, name: "System", off: 0xa0000040, threads: 100, session: null, create: "2026-01-02T01:00:00Z", listed: true, sids: "sys" },
    { pid: 600, ppid: 500, name: "services.exe", off: 0xa0001080, threads: 7, session: 0, create: "2026-01-02T01:00:05Z", listed: true, cmd: "C:\\WINDOWS\\system32\\services.exe", path: "C:\\WINDOWS\\system32\\services.exe", sids: "sys", mods: "svc", handles: "h" },
    { pid: 700, ppid: 600, name: "svchost.exe", off: 0xa00020c0, threads: 9, session: 0, create: "2026-01-02T01:00:06Z", listed: true, cmd: "C:\\WINDOWS\\system32\\svchost.exe -k netsvcs -p -s Schedule", path: "C:\\WINDOWS\\system32\\svchost.exe", sids: "sys", mods: "svc", extra: ["schedsvc.dll"] },
    { pid: 900, ppid: 800, name: "AVeryLongProcessName.exe", off: 0xa0003040, threads: 0, session: 1, create: "2026-01-02T02:00:00Z", exit: "2026-01-02T02:00:03Z", listed: false },
  ],
  modules: { "exe:svc": ["x.exe", "C:\\x.exe", 0x7ff600000000, 0x1000], "ntdll.dll": ["ntdll.dll", "C:\\WINDOWS\\SYSTEM32\\ntdll.dll", 0x7ffd00000000, 0x1f8000], "schedsvc.dll": ["schedsvc.dll", "c:\\windows\\system32\\schedsvc.dll", 0x7ffd10000000, 0x10a000] },
  modSets: { svc: ["exe:svc", "ntdll.dll"] },
  vads: [{ pid: 700, start: 0x10000, end: 0x10fff, tag: "VadS", protection: "PAGE_EXECUTE_READWRITE", commit: 1, priv: 1, bytes: "4d5a" + "00".repeat(62), disasm: [[0x10000, "pop", "r10"], [0x10002, "add", "byte ptr [rax], al"]] }],
  net: [[0x2000, "TCPv4", "10.0.0.5", 50000, "203.0.113.9", 443, "ESTABLISHED", 700, "2026-01-02T03:00:00Z"], [0x1000, "TCPv4", "10.0.0.5", 49999, "203.0.113.9", 443, "TIME_WAIT", null, null]],
  services: [[0x3000, 1, 700, "SERVICE_AUTO_START", "SERVICE_RUNNING", "SERVICE_WIN32_SHARE_PROCESS", "Schedule", "Task Scheduler", "C:\\WINDOWS\\system32\\svchost.exe -k netsvcs -p", "%SystemRoot%\\system32\\svchost.exe -k netsvcs -p", "%systemroot%\\system32\\schedsvc.dll"]],
  files: [[0x5000, "\\Windows\\System32\\ntdll.dll", 2000000]],
  sidSets: { sys: [["S-1-5-18", "Local System"]] },
  handleSets: { h: [["Key", 0x20019, "MACHINE\\SYSTEM"], ["File", 0x100020, "\\Device\\HarddiskVolume3\\Windows\\System32"]] },
  hives: [[0xb000, "\\??\\C:\\Users\\u\\ntuser.dat"]],
  keys: [{ hive: 0xb000, path: "Software\\Microsoft\\Windows\\CurrentVersion\\Run", lw: "2026-01-02T02:00:01Z", values: [["Thing", "REG_SZ", "C:\\thing.exe"]] }],
};

const image: MachineImage = { id: "t", host: "bench", user: "a", home: "/home/a", cwd: "/c", now: "2026-01-03T00:00:00Z", tools: ["vol"], files: { "/c/m.raw": { content: "\0\0", binary: true, records: mem }, "/c/note.txt": { content: "hi\n" } } };
let state: ShellState = createShell(image);
const sh = (line: string) => { const r = run(line, state); state = r.state; return { out: r.output, code: r.state.status }; };

describe("vol: the command line", () => {
  it("prints the banner, the progress line (terminal only) and a quick table", () => {
    const { out, code } = sh("vol -f m.raw windows.pslist");
    expect(code).toBe(0);
    expect(out.split("\n").slice(0, 4)).toEqual(["Volatility 3 Framework 2.7.0", "Progress:  100.00\t\tPDB scanning finished", "PID\tPPID\tImageFileName\tOffset(V)\tThreads\tHandles\tSessionId\tWow64\tCreateTime\tExitTime\tFile output", ""]);
    expect(out).toContain("700\t600\tsvchost.exe\t0xa00020c0\t9\t-\t0\tFalse\t2026-01-02 01:00:06.000000 UTC\tN/A\tDisabled");
    expect(out).not.toContain("AVeryLong");
  });

  it("through a pipe the progress goes to the screen, the table to the pipe; -q drops it", () => {
    expect(sh("vol -f m.raw windows.pslist | head -2").out).toBe("Progress:  100.00\t\tPDB scanning finished\nVolatility 3 Framework 2.7.0\n");
    expect(sh("vol -q -f m.raw windows.pslist | grep -c svchost").out).toBe("1");
  });

  it("psscan finds the exited process, with its name cut to 14 characters", () => {
    expect(sh("vol -q -f m.raw windows.psscan | grep -w 900").out).toBe("900\t800\tAVeryLongProce\t0xa0003040\t0\t-\t1\tFalse\t2026-01-02 02:00:00.000000 UTC\t2026-01-02 02:00:03.000000 UTC\tDisabled");
  });

  it("matches plugin names as substrings and refuses ambiguous ones", () => {
    expect(sh("vol -q -f m.raw netscan").code).toBe(0);
    const amb = sh("vol -f m.raw pslist");
    expect(amb.code).toBe(2);
    expect(amb.out).toContain("plugin pslist matches multiple plugins (linux.pslist.PsList, mac.pslist.PsList, windows.pslist.PsList)");
    expect(sh("vol -f m.raw windows.nosuch").out).toContain("invalid choice windows.nosuch (choose from banners.Banners, configwriter.ConfigWriter,");
    expect(sh("vol -f m.raw").out).toContain("vol: error: Please select a plugin to run");
    // 2.7.0 ships no windows.registry.certificates plugin
    expect(sh("vol -f m.raw certificates").out).toContain("invalid choice certificates");
  });

  it("keeps global options before the plugin, validates --pid, and explains a missing or wrong file", () => {
    expect(sh("vol windows.pslist -f m.raw").out).toContain("unrecognized arguments: -f m.raw");
    expect(sh("vol -f m.raw windows.pslist --pid x").out).toContain("argument --pid: invalid int value: 'x'");
    expect(sh("vol windows.info").out).toContain("Unsatisfied requirement plugins.Info.kernel.layer_name");
    const wrong = sh("vol -q -f note.txt windows.info");
    expect(wrong.code).toBe(1);
    expect(wrong.out).toContain("A translation layer requirement was not fulfilled");
    expect(wrong.out).toContain("\tYou have the correct symbol file for the requirement\n");
    expect(wrong.out).toContain("Unable to validate the plugin requirements: ['plugins.Info.kernel.layer_name', 'plugins.Info.kernel.symbol_table_name']");
    const missing = sh("vol -f nope.raw windows.info");
    expect(missing.code).toBe(2);
    expect(missing.out).toContain("vol: error: File does not exist: /c/nope.raw");
    expect(sh("vol -f m.raw windows.malfind --dump").code).toBe(1);
    expect(sh("vol -f m.raw -r xml windows.info").out).toContain("invalid choice: 'xml'");
  });

  it("--pid takes several PIDs", () => {
    expect(sh("vol -q -f m.raw windows.cmdline --pid 600 700").out.split("\n").slice(4)).toEqual([
      "600\tservices.exe\tC:\\WINDOWS\\system32\\services.exe", "700\tsvchost.exe\tC:\\WINDOWS\\system32\\svchost.exe -k netsvcs -p -s Schedule"]);
  });
});

describe("vol: renderers", () => {
  it("csv has a TreeDepth column, the quick renderer's times, N/A and - for absent cells, and a closing blank line", () => {
    expect(sh("vol -q -f m.raw -r csv windows.pslist --pid 700").out).toBe("Volatility 3 Framework 2.7.0\nTreeDepth,PID,PPID,ImageFileName,Offset(V),Threads,Handles,SessionId,Wow64,CreateTime,ExitTime,File output\n0,700,600,svchost.exe,0xa00020c0,9,-,0,False,2026-01-02 01:00:06.000000 UTC,N/A,Disabled\n");
  });

  it("structured renderers send the banner to stderr, so a pipe or a file gets only the table", () => {
    expect(sh("vol -q -f m.raw -r csv windows.pslist --pid 700 | head -1").out).toBe("Volatility 3 Framework 2.7.0\nTreeDepth,PID,PPID,ImageFileName,Offset(V),Threads,Handles,SessionId,Wow64,CreateTime,ExitTime,File output");
    // stdout starts with jsonl's blank line; the banner reaches the screen through stderr
    expect(sh("vol -q -f m.raw -r jsonl windows.pslist --pid 700 | head -1 | wc -c").out).toBe("Volatility 3 Framework 2.7.0\n1");
    expect(sh("vol -q -f m.raw -r jsonl windows.pslist --pid 700 | tail -1").out.split("\n")).toEqual(["Volatility 3 Framework 2.7.0", '{"CreateTime": "2026-01-02T01:00:06+00:00", "ExitTime": null, "File output": "Disabled", "Handles": null, "ImageFileName": "svchost.exe", "Offset(V)": 2684362944, "PID": 700, "PPID": 600, "SessionId": 0, "Threads": 9, "Wow64": false, "__children": []}']);
  });

  it("json nests pstree children under __children, with sorted keys and integer offsets", () => {
    const out = sh("vol -q -f m.raw -r json windows.pstree").out.split("\n").slice(1).join("\n");
    const tree = JSON.parse(out);
    expect(tree[0].PID).toBe(4);
    expect(tree[1].PID).toBe(600);
    expect(tree[1].__children[0].PID).toBe(700);
    expect(tree[1]["Offset(V)"]).toBe(0xa0001080);
    expect(Object.keys(tree[1])).toEqual([...Object.keys(tree[1])].sort());
  });

  it("quick pstree marks depth with stars", () => {
    expect(sh("vol -q -f m.raw windows.pstree | grep -c '^\\* 700'").out).toBe("1");
  });

  it("jsonl prints one line per top-level node, its children nested", () => {
    const lines = sh("vol -q -f m.raw -r jsonl windows.pstree").out.split("\n").slice(2).filter(Boolean);
    expect(lines.length).toBe(2);
    expect(JSON.parse(lines[1]).__children[0].PID).toBe(700);
  });

  it("pretty: Formatting... on stderr, a depth column starting at *, right-aligned cells", () => {
    const out = sh("vol -q -f m.raw -r pretty windows.cmdline --pid 600").out.split("\n");
    expect(out.slice(0, 4)).toEqual([
      "Volatility 3 Framework 2.7.0",
      "Formatting...",
      "  | PID |      Process |                             Args",
      "* | 600 | services.exe | C:\\WINDOWS\\system32\\services.exe",
    ]);
    expect(sh("vol -f m.raw -r pretty windows.cmdline --pid 600").out.split("\n")[1]).toBe("Formatting...0.00\t\tPDB scanning finished");
    expect(sh("vol -f m.raw -r pretty windows.cmdline --pid 600 | head -1").out).toBe("Progress:  100.00\t\tPDB scanning finished\nFormatting...\nVolatility 3 Framework 2.7.0");
  });
});

describe("vol: plugin shapes", () => {
  it("malfind prints the row, an 8-byte-wide hexdump and the disassembly", () => {
    const out = sh("vol -q -f m.raw windows.malfind").out;
    expect(out).toContain("700\tsvchost.exe\t0x10000\t0x10fff\tVadS\tPAGE_EXECUTE_READWRITE\t1\t1\tDisabled\tMZ header\t\n4d 5a 00 00 00 00 00 00\tMZ......\n00 00 00 00 00 00 00 00\t........\n");
    expect(out).toContain("\t\n0x10000:\tpop\tr10\n0x10002:\tadd\tbyte ptr [rax], al");
    expect(out.split("\n").filter(l => /^[0-9a-f]{2}( [0-9a-f]{2}){7}\t/.test(l)).length).toBe(8);
  });

  it("malfind's Notes, as 2.7.0 sets them: a prologue is noted, and a note is not reset for the process's later regions", () => {
    const m2: VolMemory = { ...mem, vads: [
      { ...mem.vads[0], start: 0x10000, bytes: "5548" + "90".repeat(62) },
      { ...mem.vads[0], start: 0x20000, bytes: "4d5a" + "00".repeat(62) },
      { ...mem.vads[0], start: 0x30000, bytes: "c3".repeat(64) },
    ] };
    const img: MachineImage = { ...image, files: { "/c/m.raw": { content: "\0\0", binary: true, records: m2 } } };
    const r = run("vol -q -f m.raw windows.malfind | grep '^700'", createShell(img)).output.split("\n").map(l => l.split("\t")[9]);
    expect(r).toEqual(["Function prologue", "MZ header", "MZ header"]);
  });

  it("netscan shows '-' for an endpoint with no owner", () => {
    expect(sh("vol -q -f m.raw windows.netscan | grep TIME_WAIT").out).toBe("0x1000\tTCPv4\t10.0.0.5\t49999\t203.0.113.9\t443\tTIME_WAIT\t-\t-\t-");
  });

  it("dlllist uses the PEB path for the image and lists extra modules", () => {
    const out = sh("vol -q -f m.raw windows.dlllist --pid 700").out;
    expect(out).toContain("700\tsvchost.exe\t0x7ff600000000\t0x1000\tx.exe\tC:\\WINDOWS\\system32\\svchost.exe\t");
    expect(out).toContain("\tschedsvc.dll\tc:\\windows\\system32\\schedsvc.dll\t");
  });

  it("cmdline, getsids, handles, svcscan, filescan, hivelist and printkey", () => {
    expect(sh("vol -q -f m.raw windows.getsids --pid 700").out).toContain("700\tsvchost.exe\tS-1-5-18\tLocal System");
    expect(sh("vol -q -f m.raw windows.handles --pid 600").out).toMatch(/600\tservices\.exe\t0x[0-9a-f]+\t0x4\tKey\t0x20019\tMACHINE\\SYSTEM/);
    expect(sh("vol -q -f m.raw windows.svcscan | grep Schedule").out).toBe("0x3000\t1\t700\tSERVICE_AUTO_START\tSERVICE_RUNNING\tSERVICE_WIN32_SHARE_PROCESS\tSchedule\tTask Scheduler\tC:\\WINDOWS\\system32\\svchost.exe -k netsvcs -p\t%SystemRoot%\\system32\\svchost.exe -k netsvcs -p\t%systemroot%\\system32\\schedsvc.dll");
    expect(sh("vol -q -f m.raw windows.filescan | tail -1").out).toBe("0x5000\t\\Windows\\System32\\ntdll.dll\t2000000");
    expect(sh("vol -q -f m.raw windows.registry.hivelist | tail -1").out).toBe("0xb000\t\\??\\C:\\Users\\u\\ntuser.dat\tDisabled");
    expect(sh("vol -q -f m.raw windows.registry.printkey --key 'software\\microsoft\\windows\\currentversion\\run' | tail -1").out)
      .toBe("2026-01-02 02:00:01.000000 UTC\t0xb000\tREG_SZ\t\\??\\C:\\Users\\u\\ntuser.dat\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\tThing\t\"C:\\thing.exe\"\tFalse");
    // a hive without the key: "?\<key>" and unreadable cells (absent registry data prints nothing)
    expect(sh("vol -q -f m.raw windows.registry.printkey --key 'Software\\Nope' | tail -1").out).toBe("-\t0xb000\tKey\t?\\Software\\Nope\t-\t\t-");
    expect(sh("vol -q -f m.raw windows.cmdline --pid 4").out).toContain("4\tSystem\tRequired memory at 0x20 is not valid (process exited?)");
  });
});
