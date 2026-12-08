// The Loud Neighbour case, checked end to end on the workstation itself:
//  - the evidence is realistic and self-consistent (Zeek TSV with its header, uids shared across logs,
//    the capture agrees with conn.log, the Windows events agree with the wire);
//  - the commands a learner would run produce exactly the answers the missions accept;
//  - the image is fictional (documentation and private IPs, .local/.example names) and has no em dashes.
import { describe, it, expect } from "vitest";
import { buildLoudNeighbour } from "./loudNeighbour";
import { getMachine, machineIds } from "./index";
import { createShell, run } from "@/lib/machine/shell";
import type { ShellState } from "@/lib/machine/types";
import type { PcapRecords } from "@/lib/machine/tools/pcap";
import { LOUD_NEIGHBOUR_M1, LOUD_NEIGHBOUR_M2, LOUD_NEIGHBOUR_M3, LOUD_NEIGHBOUR_M4 } from "../rooms/loudNeighbour";
import type { MissionField, MissionTask } from "../types";
import { gradeMissionStep } from "../grade";
import { techniqueById } from "@/lib/mitre/attack";

const image = buildLoudNeighbour();
const BASE = "/cases/loud-neighbour";
const CAP = "pcap/fra-wh-acc02_span_20261119T0700Z.pcap";
let state: ShellState = createShell(image);
const sh = (line: string) => { const r = run(line, state); state = r.state; return r.output; };
const field = (task: MissionTask, step: string, id: string): MissionField => {
  const s = task.steps.find(x => x.id === step)!;
  return (s as { fields: MissionField[] }).fields.find(f => f.id === id)!;
};
const log = (name: string) => image.files[`${BASE}/zeek/${name}.log`].content;
const rows = (name: string) => log(name).split("\n").filter(l => l && !l.startsWith("#")).map(l => l.split("\t"));
const cols = (name: string) => log(name).split("\n").find(l => l.startsWith("#fields"))!.split("\t").slice(1);

describe("loud-neighbour image: realism and consistency", () => {
  it("is registered and deterministic", () => {
    expect(machineIds()).toContain("loud-neighbour");
    expect(JSON.stringify(getMachine("loud-neighbour"))).toBe(JSON.stringify(buildLoudNeighbour()));
  });

  it("every Zeek log has the TSV header block and rows as wide as #fields", () => {
    for (const name of ["conn", "dns", "dhcp", "http", "ntlm", "smb_mapping", "smb_files", "known_hosts"]) {
      const lines = log(name).split("\n");
      expect(lines[0]).toBe("#separator \\x09");
      expect(lines[4]).toBe(`#path\t${name}`);
      const n = cols(name).length;
      const types = lines.find(l => l.startsWith("#types"))!.split("\t").length - 1;
      expect(types).toBe(n);
      const bad = rows(name).filter(r => r.length !== n);
      expect(bad.slice(0, 2)).toEqual([]);
    }
    expect(rows("conn").length).toBeGreaterThan(1000);
    expect(rows("dns").length).toBeGreaterThan(500);
  });

  it("every uid in the protocol logs is a connection in conn.log", () => {
    const uids = new Set(rows("conn").map(r => r[1]));
    for (const name of ["dns", "http", "ntlm", "smb_mapping", "smb_files"]) {
      const missing = rows(name).map(r => r[1]).filter(u => !uids.has(u));
      expect(missing).toEqual([]);
    }
    const dhcpUids = rows("dhcp").flatMap(r => r[1].split(","));
    expect(dhcpUids.filter(u => !uids.has(u))).toEqual([]);
  });

  it("the capture agrees with conn.log: same packets for every TCP connection inside the hour", () => {
    const rec = image.files[`${BASE}/${CAP}`].records as PcapRecords;
    const from = Date.UTC(2026, 10, 19, 7, 0, 0) / 1000, to = from + 3600;
    const c = cols("conn");
    const ix = (k: string) => c.indexOf(k);
    const tcpRows = rows("conn").filter(r => r[ix("proto")] === "tcp" && Number(r[0]) >= from + 1 && Number(r[0]) + Number(r[ix("duration")]) < to - 1);
    expect(tcpRows.length).toBeGreaterThan(100);
    const count = new Map<string, number>();
    for (const p of rec.packets) if (p.tcp && p.ip) {
      const k = [p.ip[0], p.tcp[0], p.ip[1], p.tcp[1]].join("|"), k2 = [p.ip[1], p.tcp[1], p.ip[0], p.tcp[0]].join("|");
      count.set(k, (count.get(k) ?? 0) + 1); count.set(k2, (count.get(k2) ?? 0) + 1);
    }
    const bad = tcpRows.filter(r => count.get([r[2], r[3], r[4], r[5]].join("|")) !== Number(r[ix("orig_pkts")]) + Number(r[ix("resp_pkts")]));
    expect(bad.slice(0, 3)).toEqual([]);
    expect(rec.packets.every((p, i) => i === 0 || p.us >= rec.packets[i - 1].us)).toBe(true);
  });

  it("the Security excerpts are wevtutil text and agree with the wire", () => {
    const wms = image.files[`${BASE}/winevt/SRV-GL-WMS01_Security_0700-0800.txt`].content;
    const dc = image.files[`${BASE}/winevt/DC-GL-FRA01_Security_0700-0800.txt`].content;
    expect(wms.startsWith("Event[0]:\n  Log Name: Security\n  Source: Microsoft-Windows-Security-Auditing\n")).toBe(true);
    // The relayed logon: the 4624 time equals the ntlm.log row to the second.
    const ntlm = rows("ntlm").find(r => r[2] === "10.50.20.77")!;
    const sec = new Date(Number(ntlm[0]) * 1000).toISOString().slice(0, 19);
    expect(wms).toContain(`Date: ${sec}`);
    expect(dc).toMatch(/Logon Account:\tj\.nowak\nSource Workstation:\tWS-GL-WH-022/);
    expect(dc).toMatch(/Service Name:\t\tcifs\/SRV-GL-SF01[\s\S]*?Failure Code:\t\t0x7/);
  });

  it("is fictional: documentation and private addresses only, no real domains, no em dashes", () => {
    const blob = JSON.stringify(image);
    const ips = [...new Set([...blob.matchAll(/(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])/g)].map(m => m[1]))];
    const ok = (ip: string) => /^(10\.|192\.168\.|203\.0\.113\.|198\.51\.100\.|192\.0\.2\.|127\.|224\.0\.0\.25[12]$|255\.255\.255\.255$|0\.0\.0\.0$)/.test(ip) || ip.split(".").some(o => Number(o) > 255) || ip.startsWith("5.15.") || ip === "130.0.0.0" || ip.startsWith("6.6.") || ip.startsWith("9.4.") || ip.startsWith("1.30.");
    expect(ips.filter(ip => !ok(ip))).toEqual([]);
    const domains = [...new Set([...blob.matchAll(/\b([a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|net|org|io|co|uk|de|ru|cn|info|biz|xyz|top))\b/gi)].map(m => m[1].toLowerCase()))];
    const allowed = (d: string) => /(^|\.)(microsoft|office|office365|windowsupdate)\.com$/.test(d);
    expect(domains.filter(d => !allowed(d))).toEqual([]);
    expect(blob.includes(String.fromCharCode(0x2014))).toBe(false);
  });

  it("no file or label names an answer", () => {
    const names = Object.keys(image.files).join("\n");
    expect(names).not.toMatch(/rogue|attacker|malicious|poison|relay|responder/i);
    expect(JSON.stringify(image)).not.toMatch(/rogue|attacker|malicious|responder|ntlmrelay/i);
  });
});

describe("loud-neighbour: the learner's commands give the missions' answers", () => {
  it("m1: the only non-printer host answering name lookups, its MAC, and what it answered", () => {
    const answers = sh(`tshark -r ${CAP} -Y '(llmnr || nbns || mdns) && (dns.flags.response == 1 || nbns.flags.response == 1)' -T fields -e ip.src -e eth.src | sort -u`).split("\n");
    expect(answers).toEqual(["10.50.20.60\t00:07:4d:83:1a:9e", "10.50.20.77\t3a:8c:51:2e:9d:04"]);
    expect(field(LOUD_NEIGHBOUR_M1, "rogue", "ip").accept).toEqual(["10.50.20.77"]);
    const names = sh(`tshark -r ${CAP} -Y 'ip.src == 10.50.20.77 && (llmnr || nbns || mdns)' -T fields -e dns.qry.name -e dns.resp.name -e nbns.name`).split(/[\n\t,]/).filter(Boolean).map(l => l.trim().replace(/<00>$/, "").replace(/\.local$/, "").toLowerCase());
    expect([...new Set(names)].sort()).toEqual([...field(LOUD_NEIGHBOUR_M1, "names", "names").accept].sort());
    const protos = sh(`tshark -r ${CAP} -Y 'ip.src == 10.50.20.77 && (llmnr || nbns || mdns)' -T fields -e _ws.col.Protocol | sort -u | wc -l`);
    expect(protos).toBe(field(LOUD_NEIGHBOUR_M1, "names", "protocols").accept[0]);
    const first = sh(`tshark -r ${CAP} -t ud -Y 'ip.src == 10.50.20.77 && (llmnr || nbns || mdns)' | head -1`);
    expect(first).toMatch(/2026-11-19 07:06:28\.\d{6} +10\.50\.20\.77 → 10\.50\.20\.34 +LLMNR \d+ Standard query response 0x[0-9a-f]{4} A wpad A 10\.50\.20\.77$/);
    expect(field(LOUD_NEIGHBOUR_M1, "names", "first").accept[0]).toBe("2026-11-19 07:06:28");
    // The DC answered NXDOMAIN for both names first.
    expect(sh("zeek-cut query rcode_name < zeek/dns.log | grep -E '^(wpad|srv-gl-sf01)\\.ad' | sort -u")).toBe("srv-gl-sf01.ad.globallogis.local\tNXDOMAIN\nwpad.ad.globallogis.local\tNXDOMAIN");
    // The traps exist: unanswered lookups before the device joined.
    expect(sh("zeek-cut -u ts id.orig_h query < zeek/dns.log | grep -E '06:21:13.*wpad$|06:41:03.*srv-gl-sf01$' | wc -l")).toBe("2");
  });

  it("m2: DHCP name and vendor class, the switch port, the exposed accounts", () => {
    expect(sh("zeek-cut mac host_name client_software < zeek/dhcp.log | grep 3a:8c")).toBe("3a:8c:51:2e:9d:04\tSCN-LT-0412\tdhcpcd-9.4.1:Linux-6.6.9-amd64:x86_64:GenuineIntel");
    expect(field(LOUD_NEIGHBOUR_M2, "device", "host").accept).toEqual(["SCN-LT-0412"]);
    expect(sh("grep 3a8c netops/FRA-WH-ACC02_mac-address-table.txt")).toMatch(/Gi1\/0\/23$/);
    expect(sh("grep -c 3a:8c inventory/wh-office-assets.csv")).toBe("0");
    const auth = sh(`tshark -r ${CAP} -Y 'ntlmssp.messagetype == 0x00000003 && ip.dst == 10.50.20.77' -T fields -e ntlmssp.auth.username`).split("\n");
    expect(String(auth.length)).toBe(field(LOUD_NEIGHBOUR_M2, "victims", "count").accept[0]);
    expect([...new Set(auth)].sort()).toEqual([...field(LOUD_NEIGHBOUR_M2, "victims", "users").accept].sort());
    // WPAD after MS16-077: the PAC is served without authentication, and the NTLM comes in the proxy's 407.
    expect(sh(`tshark -r ${CAP} -Y 'ip.dst == 10.50.20.77 && http.request.uri == "/wpad.dat" && http.proxy_authorization' -T fields -e ip.src | wc -l`)).toBe("0");
    expect(sh(`tshark -r ${CAP} -Y 'ip.src == 10.50.20.77 && http.response.code == 401' -T fields -e ip.dst | wc -l`)).toBe("0");
    expect(sh(`tshark -r ${CAP} -Y 'ntlmssp.messagetype == 0x00000003 && ip.dst == 10.50.20.77 && http' -T fields -e tcp.dstport | sort -u`)).toBe("3128");
    expect(sh("zeek-cut id.resp_h id.resp_p status_code < zeek/http.log | grep 10.50.20.77 | sort | uniq -c")).toBe("      2 10.50.20.77\t3128\t200\n      4 10.50.20.77\t3128\t407\n      2 10.50.20.77\t80\t200");
    // The trap "2": ntlm.log shows only the SMB captures, with success unset (the refusal carries no GSSAPI result).
    expect(sh("zeek-cut id.resp_h success < zeek/ntlm.log | grep 10.50.20.77")).toBe("10.50.20.77\t-\n10.50.20.77\t-");
  });

  it("m1/m3: Zeek logs the answers the way Zeek does (reply-only rows, NetBIOS encoding, NIMLOC)", () => {
    // NBT-NS questions are decoded, and type 32 is NIMLOC in Zeek's table.
    expect(sh("zeek-cut query qtype_name < zeek/dns.log | grep -c 'SRV-GL-SF01\tNIMLOC'")).toBe("3");
    // The device's NBT-NS answers have no question: the name stays encoded, qtype unset.
    expect(sh("zeek-cut id.orig_h query qtype_name answers < zeek/dns.log | grep '^10.50.20.77' | grep fdfcfg | sort -u")).toBe("10.50.20.77\tfdfcfgcnehemcnfdegdadbcacacacaaa\t-\t10.50.20.77");
    // Since MS16-077 WPAD does not use NetBIOS: no PC asks NBT-NS for wpad, and nobody answers it there.
    expect(sh("zeek-cut query qtype_name < zeek/dns.log | grep -c 'WPAD\tNIMLOC'")).toBe("0");
    expect(sh("zeek-cut query < zeek/dns.log | grep -c fhfaeb")).toBe("0");
    // LLMNR answers: flipped so the PC is the originator and the device answers from 5355.
    expect(sh("zeek-cut id.orig_h id.resp_h id.resp_p query < zeek/dns.log | grep -c '10.50.20.77\t5355'")).toBe("4");
    // A relay forwards the server's CHALLENGE to the victim unchanged.
    const ch = sh(`tshark -r ${CAP} -Y 'ntlmssp.messagetype == 0x00000002 && (ip.dst == 10.50.20.42 || (ip.src == 10.50.5.10 && ip.dst == 10.50.20.77))' -T fields -e ntlmssp.ntlmserverchallenge -e ntlmssp.challenge.target_name`).split("\n");
    expect(ch).toHaveLength(2);
    expect(ch[0]).toBe(ch[1]);
    expect(ch[0]).toMatch(/\tGLOBALLOGIS$/);
  });

  it("m3: the relay into SRV-GL-WMS01, and the 4624 that proves it", () => {
    expect(sh("zeek-cut -u ts id.orig_h id.resp_h username hostname success < zeek/ntlm.log | grep '10.50.20.77\t10.50.5.10'")).toBe("2026-11-19T07:41:25+0000\t10.50.20.77\t10.50.5.10\tj.nowak\tWS-GL-WH-022\tT");
    expect(field(LOUD_NEIGHBOUR_M3, "relay", "time").accept[0]).toBe("2026-11-19 07:41:25");
    expect(sh("zeek-cut id.orig_h path < zeek/smb_mapping.log | grep 10.50.20.77")).toBe("10.50.20.77\t\\\\SRV-GL-WMS01\\IPC$\n10.50.20.77\t\\\\SRV-GL-WMS01\\WMS-EXPORT");
    const ev = sh("grep -B 42 'Source Network Address:.10.50.20.77' winevt/SRV-GL-WMS01_Security_0700-0800.txt");
    expect(ev).toMatch(/Date: 2026-11-19T07:41:25\.\d{3}/);
    expect(ev).toMatch(/Event ID: 4624/);
    expect(ev).toMatch(/Account Name:\t\tj\.nowak/);
    expect(ev).toMatch(/Workstation Name:\tWS-GL-WH-022/);
    expect(sh("grep WS-GL-WH-022 inventory/wh-office-assets.csv | cut -d, -f2")).toBe(field(LOUD_NEIGHBOUR_M3, "proof", "real").accept[0]);
    const files = sh("zeek-cut id.orig_h path name < zeek/smb_files.log | grep 10.50.20.77 | grep WMS-EXPORT | grep -vc share_root");
    expect(files).toBe(field(LOUD_NEIGHBOUR_M3, "proof", "files").accept[0]);
    // Facts the traps and the worked answers quote.
    expect(sh("grep -A 9 'Date: 2026-11-19T07:41:02' winevt/DC-GL-FRA01_Security_0700-0800.txt | grep -c 'Event ID: 4768'")).toBe("1");
    expect(sh("zeek-cut -u ts host_name < zeek/dhcp.log | grep WS-GL-WH-022")).toBe("2026-11-19T07:40:22+0000\tWS-GL-WH-022");
    expect(sh("grep 'GigabitEthernet1/0/23, changed state to up' netops/FRA-WH-ACC02_show-logging.txt")).toMatch(/07:02:29\.\d{3} UTC/);
    expect(sh(`tshark -r ${CAP} -Y '(llmnr || nbns || mdns) && (dns.flags.response == 1 || nbns.flags.response == 1)' -T fields -e ip.src | sort | uniq -c`)).toBe("      3 10.50.20.60\n     10 10.50.20.77");
    // The signing checks: the device never authenticated to the DC or the file server.
    expect(sh(`tshark -r ${CAP} -Y 'ip.src == 10.50.20.77 && smb2.cmd == 1 && smb2.flags.response == 0' -T fields -e ip.dst | sort -u`)).toBe("10.50.5.10");
    expect(sh(`tshark -r ${CAP} -Y 'ip.dst == 10.50.20.77 && smb2.sec_mode.sign_required == 1' -T fields -e ip.src | sort -u`)).toBe("10.50.1.30\n10.50.1.5");
  });

  it("m4: every ATT&CK ID the mapping accepts or names in a trap is in the drawer library", () => {
    const step = LOUD_NEIGHBOUR_M4.steps.find(s => s.id === "attack") as { fields: MissionField[] };
    const ids = step.fields.flatMap(f => [...f.accept, ...(f.traps ?? []).map(t => t.value)]);
    expect(ids).toEqual(expect.arrayContaining(["T1557.001", "T1200", "T1021.002", "T1039"]));
    expect(ids.filter(id => !techniqueById(id))).toEqual([]);
  });

  it("grading: list items get their own coaching; MAC and port spellings are forgiving", () => {
    const g = gradeMissionStep(LOUD_NEIGHBOUR_M2, 1, { values: { users: "m.kaiser, t.vogel, j.nowak, svc-rf-scan", count: "4" } }, 1, 0);
    expect(g.ok && !g.correct).toBe(true);
    const say = g.ok ? (g.reveal.fields as { id: string; say?: string }[]).find(f => f.id === "users")!.say : "";
    expect(say).toMatch(/RF gateway/);
    const ok = gradeMissionStep(LOUD_NEIGHBOUR_M1, 0, { values: { ip: "10.50.20[.]77", mac: "3A-8C-51-2E-9D-04", why: field(LOUD_NEIGHBOUR_M1, "rogue", "why").accept[0] } }, 1, 0);
    expect(ok.ok && ok.correct).toBe(true);
    const port = gradeMissionStep(LOUD_NEIGHBOUR_M2, 0, { values: { host: "scn-lt-0412", os: "Linux, with the dhcpcd client", port: "GigabitEthernet1/0/23" } }, 1, 0);
    expect(port.ok && port.correct).toBe(true);
    const users = gradeMissionStep(LOUD_NEIGHBOUR_M2, 1, { values: { users: "GLOBALLOGIS\\j.nowak\nm.kaiser\nT.Vogel", count: "4" } }, 1, 0);
    expect(users.ok && users.correct).toBe(true);
  });
});
