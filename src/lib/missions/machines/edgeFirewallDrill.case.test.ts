// The Edge Firewall field drill, checked end to end on the workstation itself:
//  - the log is FortiOS forward-traffic key=value lines, self-consistent (eventtime matches date/time
//    and tz, unique session ids, end-time order, denies carry no NAT and no bytes);
//  - the commands a learner would run produce exactly the answers the missions accept, and the
//    traps are what the usual slips produce;
//  - the image is fictional (documentation and private addresses) and has no em dashes.
import { describe, it, expect } from "vitest";
import { buildEdgeFirewallDrill, EDGE_FIREWALL_DRILL_INTERNAL as I } from "./edgeFirewallDrill";
import { getMachine, machineIds } from "./index";
import { createShell, run } from "@/lib/machine/shell";
import type { ShellState } from "@/lib/machine/types";
import { EDGE_FIREWALL_DRILL_M1, EDGE_FIREWALL_DRILL_M2, EDGE_FIREWALL_DRILL_M3, EDGE_FIREWALL_DRILL_M4, EDGE_FIREWALL_DRILL_M5 } from "../rooms/edgeFirewallDrill";
import type { MissionField, MissionTask } from "../types";
import { gradeMissionStep } from "../grade";

const image = buildEdgeFirewallDrill();
let state: ShellState = createShell(image);
const sh = (line: string) => { const r = run(line, state); state = r.state; return r.output; };
const field = (task: MissionTask, step: string, id: string): MissionField =>
  (task.steps.find(x => x.id === step) as { fields: MissionField[] }).fields.find(f => f.id === id)!;
const LOG = "fgt-gl-edge01/forward-traffic.log";
const lines = image.files[`${I.BASE}/${LOG}`].content.split("\n").filter(Boolean);
const kv = (l: string, k: string) => { const m = new RegExp(`(?:^| )${k}=("([^"]*)"|\\S+)`).exec(l); return m ? (m[2] ?? m[1]) : undefined; };

describe("edge-firewall-drill image: FortiOS format and consistency", () => {
  it("is registered and deterministic", () => {
    expect(machineIds()).toContain("edge-firewall-drill");
    expect(JSON.stringify(getMachine("edge-firewall-drill"))).toBe(JSON.stringify(buildEdgeFirewallDrill()));
  });

  it("every line has the FortiOS 7 header in order, then the forward-traffic body", () => {
    const HEAD = /^date=2026-11-2[34] time=\d\d:\d\d:\d\d devname="FGT-GL-EDGE01" devid="FG100FTK23011587" eventtime=\d{19} tz="\+0100" logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" srcip=\d+\.\d+\.\d+\.\d+ (srcname="[A-Z0-9-]+" )?srcport=\d+ srcintf="port[123]" srcintfrole="(wan|lan|dmz)" dstip=\S+ dstport=\d+ dstintf="port[123]" dstintfrole="(wan|lan|dmz)" srccountry="[A-Za-z ]+" dstcountry="[A-Za-z ]+" sessionid=\d+ proto=(6|17) action="(close|accept|deny|timeout|client-rst|server-rst)" policyid=\d+ policytype="policy" poluuid="[0-9a-f-]{36}" policyname="[A-Za-z-]+" service="[A-Za-z0-9/-]+" trandisp="(snat|noop)"/;
    const bad = lines.filter(l => !HEAD.test(l));
    expect(bad.slice(0, 3)).toEqual([]);
    expect(lines.length).toBeGreaterThan(1500);
  });

  it("eventtime is the true epoch-ns of date/time at +0100, and lines are in end-time order", () => {
    let last = 0n;
    const bad: string[] = [];
    for (const l of lines) {
      const ns = BigInt(kv(l, "eventtime")!);
      const ms = Number(ns / 1_000_000n);
      const local = new Date(ms + 3_600_000).toISOString();
      if (local.slice(0, 10) !== kv(l, "date") || local.slice(11, 19) !== kv(l, "time")) bad.push(l.slice(0, 120));
      if (ns < last) bad.push(`order: ${l.slice(0, 80)}`);
      last = ns;
    }
    expect(bad.slice(0, 3)).toEqual([]);
  });

  it("session ids are unique; denies have no NAT, no bytes and the reputation fields; interfaces match their roles", () => {
    const ids = lines.map(l => kv(l, "sessionid"));
    expect(new Set(ids).size).toBe(ids.length);
    const role: Record<string, string> = { port1: "wan", port2: "lan", port3: "dmz" };
    for (const l of lines) {
      expect(role[kv(l, "srcintf")!]).toBe(kv(l, "srcintfrole"));
      expect(role[kv(l, "dstintf")!]).toBe(kv(l, "dstintfrole"));
      if (kv(l, "action") === "deny") {
        expect(kv(l, "trandisp")).toBe("noop");
        expect(kv(l, "sentbyte")).toBe("0");
        expect(l.endsWith('crscore=30 craction=131072 crlevel="high"') || /crlevel="high"( osname="Windows")? mastersrcmac=/.test(l)).toBe(true);
      }
      if (kv(l, "srcintfrole") === "lan") expect(kv(l, "srccountry")).toBe("Reserved");
      if (kv(l, "trandisp") === "snat") expect(kv(l, "transip")).toBe("203.0.113.17");
    }
  });

  it("is fictional: documentation and private addresses only, no real domains, no em dashes", () => {
    const blob = JSON.stringify(image);
    const ips = [...new Set([...blob.matchAll(/(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])/g)].map(m => m[1]))];
    const ok = (ip: string) => /^(10\.|192\.168\.|203\.0\.113\.|198\.51\.100\.|192\.0\.2\.|127\.)/.test(ip) || /^5\.15\./.test(ip);
    expect(ips.filter(ip => !ok(ip))).toEqual([]);
    expect([...blob.matchAll(/\b([a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|net|org|io|co|uk|ru|cn|info|biz|xyz|top))\b/gi)].map(m => m[1])).toEqual([]);
    expect(blob.includes(String.fromCharCode(0x2014))).toBe(false);
  });

  it("no file is named after a finding", () => {
    expect(Object.keys(image.files).join("\n")).not.toMatch(/beacon|exfil|attacker|malicious|scan|c2/i);
  });
});

describe("edge-firewall-drill: the learner's commands give the missions' answers", () => {
  it("m1: deny count and the most denied source", () => {
    expect(sh(`grep -c 'action="deny"' ${LOG}`)).toBe(field(EDGE_FIREWALL_DRILL_M1, "deny-count", "n").accept[0]);
    expect(sh(`grep 'action="deny"' ${LOG} | grep -c 'srcintfrole="wan"'`)).toBe("206");
    const top = sh(`grep 'action="deny"' ${LOG} | grep -o 'srcip=[^ ]*' | sort | uniq -c | sort -nr | head -3`).split("\n").map(s => s.trim());
    expect(top).toEqual(["46 srcip=198.51.100.73", "34 srcip=10.50.2.37", "22 srcip=192.0.2.201"]);
    expect(field(EDGE_FIREWALL_DRILL_M1, "top-denied", "ip").accept).toEqual([I.SCANNER]);
  });

  it("m2: the sweep's distinct ports and the one that answered", () => {
    expect(sh(`grep 'srcip=198.51.100.73 ' ${LOG} | grep -o 'dstport=[0-9]*' | sort -u | wc -l`)).toBe(field(EDGE_FIREWALL_DRILL_M2, "sweep-ports", "n").accept[0]);
    expect(sh(`grep 'srcip=198.51.100.73 ' ${LOG} | wc -l`)).toBe("48");
    expect(sh(`grep 'srcip=198.51.100.73 ' ${LOG} | grep 'action="deny"' | grep -o 'dstport=[0-9]*' | sort -u | wc -l`)).toBe("39");
    const open = sh(`grep 'srcip=198.51.100.73 ' ${LOG} | grep -v 'action="deny"' | grep -o 'dstport=[0-9]*\\|action="[a-z-]*"'`);
    expect(open).toBe('dstport=443\naction="client-rst"\ndstport=443\naction="close"');
    expect(field(EDGE_FIREWALL_DRILL_M2, "open-port", "port").accept).toEqual(["443"]);
  });

  it("m3: the PC blocked on SMB outbound, and its distinct targets", () => {
    expect(sh(`grep 'dstport=445 ' ${LOG} | grep 'srcintfrole="lan"' | grep -o 'srcip=[^ ]*\\|srcname="[^"]*"' | sort | uniq -c`).split("\n").map(s => s.trim()))
      .toEqual(['34 srcip=10.50.2.37', '34 srcname="GL-WS-0137"']);
    expect(field(EDGE_FIREWALL_DRILL_M3, "smb-host", "host").accept).toEqual([I.SMB_HOST.ip, I.SMB_HOST.name.toLowerCase()]);
    expect(sh(`grep 'srcip=10.50.2.37 ' ${LOG} | grep 'dstport=445 ' | grep -o 'dstip=[^ ]*' | sort -u | wc -l`)).toBe(field(EDGE_FIREWALL_DRILL_M3, "smb-targets", "n").accept[0]);
    expect(sh(`grep 'dstport=445 ' ${LOG} | grep 'srcintfrole="lan"' | grep -v -c 'policyid=7 '`)).toBe("0");
  });

  it("m4: the steady caller's destination and the PC behind it", () => {
    const dst = sh(`grep 'dstport=8443 ' ${LOG} | grep 'srcintfrole="lan"' | grep -o 'dstip=[^ ]*' | sort | uniq -c`).split("\n").map(s => s.trim());
    expect(dst).toEqual(["3 dstip=192.0.2.60", "55 dstip=198.51.100.214"]);
    expect(field(EDGE_FIREWALL_DRILL_M4, "called", "ip").accept).toEqual([I.CALLED]);
    expect(sh(`grep 'dstip=198.51.100.214 ' ${LOG} | grep -o 'srcname="[^"]*"' | sort | uniq -c`).trim()).toBe('55 srcname="GL-WS-0217"');
    expect(field(EDGE_FIREWALL_DRILL_M4, "caller", "host").accept).toEqual([I.CALLER.name.toLowerCase(), I.CALLER.ip]);
    // A clock: every gap between calls is ten minutes (plus a little jitter).
    const times = sh(`grep 'dstip=198.51.100.214 ' ${LOG} | grep -o 'eventtime=[0-9]*'`).split("\n").map(s => Number(BigInt(s.slice(10)) / 1_000_000n));
    const gaps = times.slice(1).map((t, i) => (t - times[i]) / 1000);
    expect(Math.min(...gaps)).toBeGreaterThan(590);
    expect(Math.max(...gaps)).toBeLessThan(640);
  });

  it("m5: the largest send apart from the backup, and its size", () => {
    const cmd = `grep 'srcintfrole="lan"' ${LOG} | grep -v 'srcip=10.50.5.20 ' | sed -E 's/.* dstip=([^ ]+) .* sentbyte=([0-9]+) .*/\\2 \\1/' | sort -nr | head -1`;
    expect(sh(cmd)).toBe("1486231904 203.0.113.188");
    expect(field(EDGE_FIREWALL_DRILL_M5, "big-dest", "ip").accept).toEqual([I.UPLOAD_TO]);
    expect(sh(`grep 'srcintfrole="lan"' ${LOG} | sed -E 's/.* dstip=([^ ]+) .* sentbyte=([0-9]+) .*/\\2 \\1/' | sort -nr | head -1`)).toBe("3412960778 192.0.2.80");
    expect(sh(`grep 'dstip=203.0.113.188 ' ${LOG} | grep -o 'duration=[0-9]* sentbyte=[0-9]* rcvdbyte=[0-9]*' | tail -1`)).toBe("duration=1874 sentbyte=1486231904 rcvdbyte=2318455");
  });

  it("grading: units and thousands separators are accepted; the traps coach", () => {
    const ok = gradeMissionStep(EDGE_FIREWALL_DRILL_M5, 1, { values: { bytes: "1.49 GB" } }, 1, 0);
    expect(ok.ok && ok.correct).toBe(true);
    const ok2 = gradeMissionStep(EDGE_FIREWALL_DRILL_M5, 1, { values: { bytes: "1,486,231,904" } }, 1, 0);
    expect(ok2.ok && ok2.correct).toBe(true);
    const trap = gradeMissionStep(EDGE_FIREWALL_DRILL_M2, 0, { values: { n: "46" } }, 1, 0);
    expect(trap.ok ? (trap.reveal.fields as { say?: string }[])[0].say : "").toMatch(/tried twice/);
    const host = gradeMissionStep(EDGE_FIREWALL_DRILL_M4, 1, { values: { host: "GL-WS-0217" } }, 1, 0);
    expect(host.ok && host.correct).toBe(true);
  });
});
