// TSA-045 / TSA-046 (team-story audit 2026-12-11): rows that rendered with no native record.
//  - Sophos on a Linux server: process starts are Data Lake running_processes_linux_events rows, connections are
//    open_sockets rows (official Data Lake schema, xdr_schema_docs.json); a Linux file write still has no record.
//  - Defender for Endpoint: a read of a credential store is DeviceEvents ActionType SensitiveFileRead; a read of an
//    ordinary file has no Defender row (DeviceFileEvents holds create / modify / rename / delete only).
import { describe, it, expect } from "vitest";
import { source as sophos, kindOf as sophosKind } from "./sophos";
import { source as mde } from "./mde";
import { isCredentialStorePath } from "./_edr_mde_sophos_common";
import { validateNative } from "../validate";
import { makeCtx } from "../ctx";
import type { TelemetryEvent } from "@/lib/sim/types";

type Rec = Record<string, unknown>;
const HOST = "web-charts-01.globallogis.de";
const linuxRaw = { "host.os.type": "linux" };

function lnxProc(id: string, ts: string, name: string, path: string, cmdline: string, pid: number, parent: string, parentPid: number): TelemetryEvent {
  return {
    id, ts, source: "edr", vendor: "Sophos Intercept X", event_type: "process_create", severity: "low", description: "Process started",
    hostname: HOST, src_ip: "10.50.10.71",
    process: { name, path, cmdline, pid, parent_name: parent, parent_pid: parentPid, user: "svc-charts", hash: { sha256: "a".repeat(64) } },
    raw: linuxRaw,
  } as unknown as TelemetryEvent;
}

describe("Sophos Linux Data Lake rows (TSA-045)", () => {
  const ctx = () => makeCtx("globallogis");
  const shell = lnxProc("t45_sh", "2026-10-23T10:58:01.000Z", "dash", "/usr/bin/dash", "sh -c id", 30512, "node", 1880);
  const child = lnxProc("t45_id", "2026-10-23T10:58:02.000Z", "id", "/usr/bin/id", "id", 30515, "dash", 30512);

  it("a Linux process start is a running_processes_linux_events row with the schema's columns", () => {
    const log = sophos.fromTelemetry(child, ctx())!;
    expect(log.kind).toBe("running_processes_linux_events");
    expect(validateNative(log, sophos.schema)).toEqual([]);
    const r = log.record as Rec;
    expect(sophosKind(r)).toBe("running_processes_linux_events");
    expect(r).toMatchObject({ query_name: "running_processes_linux_events", name: "id", path: "/usr/bin/id", cmdline: "id", parent_name: "dash",
      username: "svc-charts", groupname: "svc-charts", category: "process_activity", subcategory: "process_create", meta_os_platform: "linux" });
    expect(r.pids).toBe(String(r.sophos_pid).split(":")[0]);
    expect(r.uid).toBe(r.euid);
    expect(Number(r.uid)).toBeGreaterThanOrEqual(1001);
    expect(String(r.timestamp_nano)).toMatch(/000000$/); // whole milliseconds: exact as a JSON number
    expect(JSON.stringify(r)).not.toMatch(/windows|NT AUTHORITY|Microsoft/i);
    // No Windows-only columns on a Linux row.
    for (const k of ["parent", "pid", "user_sid", "ml_score", "global_rep"]) expect(r[k], k).toBeUndefined();
  });

  it("a child's parent_sophos_pid is its parent's own sophos_pid", () => {
    const p = sophos.fromTelemetry(shell, ctx())!.record as Rec;
    const c = sophos.fromTelemetry(child, ctx())!.record as Rec;
    expect(c.parent_sophos_pid).toBe(p.sophos_pid);
  });

  it("root runs as uid 0", () => {
    const ev = { ...child, id: "t45_root", process: { ...child.process!, user: "root" } } as TelemetryEvent;
    expect((sophos.fromTelemetry(ev, ctx())!.record as Rec).uid).toBe(0);
  });

  it("a Linux connection is an open_sockets row naming the process that holds the socket", () => {
    const ev = {
      id: "t45_net", ts: "2026-10-23T10:58:20.000Z", source: "edr", vendor: "Sophos Intercept X", event_type: "net_connection", severity: "medium",
      description: "Outbound connection", hostname: HOST, src_ip: "10.50.10.71", dst_ip: "203.0.113.241", dst_port: 443,
      process: { name: ".n", path: "/tmp/.n", cmdline: "/tmp/.n", pid: 30650, parent_name: "dash", parent_pid: 30644, user: "svc-charts" },
      raw: linuxRaw,
    } as unknown as TelemetryEvent;
    const log = sophos.fromTelemetry(ev, ctx())!;
    expect(log.kind).toBe("open_sockets");
    expect(validateNative(log, sophos.schema)).toEqual([]);
    expect(log.record).toMatchObject({ query_name: "open_sockets", name: ".n", path: "/tmp/.n", cmdline: "/tmp/.n",
      remote_address: "203.0.113.241", remote_port: 443, local_address: "10.50.10.71", meta_os_platform: "linux" });
    expect(sophosKind(log.record as Rec)).toBe("open_sockets");
  });

  it("a Windows connection and a Linux file write still have no Sophos record", () => {
    const win = { id: "t45_wnet", ts: "2026-10-23T10:58:20.000Z", source: "edr", vendor: "Sophos Intercept X", event_type: "net_connection",
      hostname: "WS-0142", dst_ip: "203.0.113.9", dst_port: 443, process: { name: "powershell.exe", path: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" } } as unknown as TelemetryEvent;
    expect(sophos.fromTelemetry(win, makeCtx("globallogis"))).toBeNull();
    const file = { id: "t45_file", ts: "2026-10-23T10:58:20.000Z", source: "edr", vendor: "Sophos Intercept X", event_type: "file_create",
      hostname: HOST, file: { path: "/tmp/.n", size: 10 }, process: { name: "curl", path: "/usr/bin/curl" }, raw: linuxRaw } as unknown as TelemetryEvent;
    expect(sophos.fromTelemetry(file, makeCtx("globallogis"))).toBeNull();
  });
});

describe("Defender for Endpoint file reads (TSA-046)", () => {
  const read = (id: string, path: string): TelemetryEvent => ({
    id, ts: "2026-10-20T10:13:02.000Z", source: "edr", vendor: "Microsoft Defender for Endpoint", event_type: "file_access", severity: "high",
    description: "File opened", hostname: "WS-ENG-2093", src_ip: "10.10.20.93",
    file: { path, size: 48_220 },
    process: { name: "agent-runtime-svc.exe", path: "C:\\Users\\t.harris\\AppData\\Local\\Temp\\prereq\\agent-runtime-svc.exe", pid: 8120,
      parent_name: "cmd.exe", parent_pid: 8100, user: "t.harris" },
  } as unknown as TelemetryEvent);

  it("a credential-store read is DeviceEvents SensitiveFileRead: the file and the reading process", () => {
    const log = mde.fromTelemetry(read("t46_cache", "C:\\Users\\t.harris\\.azure\\msal_token_cache.bin"), makeCtx("nexacorp"))!;
    expect(log.kind).toBe("DeviceEvents");
    expect(validateNative(log, mde.schema)).toEqual([]);
    const p = (log.record as { properties: Rec }).properties;
    expect(p).toMatchObject({ ActionType: "SensitiveFileRead", FileName: "msal_token_cache.bin", FolderPath: "C:\\Users\\t.harris\\.azure\\msal_token_cache.bin",
      FileSize: 48_220, InitiatingProcessFileName: "agent-runtime-svc.exe", InitiatingProcessParentFileName: "cmd.exe", AccountName: "t.harris" });
  });

  it("a read of an ordinary file has no Defender row", () => {
    expect(mde.fromTelemetry(read("t46_js", "D:\\agent\\_work\\1\\s\\src\\telemetry\\init.js"), makeCtx("nexacorp"))).toBeNull();
    expect(mde.fromTelemetry(read("t46_cfg", "\\\\SRV-NXC-FS01\\it-tools\\ithelper\\appsettings.Production.json"), makeCtx("nexacorp"))).toBeNull();
  });

  it("isCredentialStorePath: credential stores and mail archives only", () => {
    for (const p of ["C:\\Users\\a\\.azure\\msal_token_cache.bin", "C:\\Users\\a\\.aws\\credentials", "/home/a/.ssh/id_ed25519", "/root/.kube/config",
      "C:\\Users\\a\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data", "C:\\Users\\a\\Documents\\Outlook Files\\a.pst", "/home/a/.git-credentials"])
      expect(isCredentialStorePath(p), p).toBe(true);
    for (const p of ["/home/a/.ssh/id_ed25519.pub", "/home/a/.ssh/known_hosts", "C:\\src\\app\\.env", "D:\\agent\\init.js", "C:\\Users\\a\\.aws\\config", undefined])
      expect(isCredentialStorePath(p), String(p)).toBe(false);
  });
});
