// Wave 2 (variety): the closing missions added to the two workstation drills read their
// answers off the same images the earlier missions use. These checks tie every new
// accepted value to the image, so a change to the generator cannot silently break them.
import { describe, it, expect } from "vitest";
import { buildLogonTrailDrill, LOGON_TRAIL_DRILL_INTERNAL as L } from "../machines/logonTrailDrill";
import { buildEdgeFirewallDrill, EDGE_FIREWALL_DRILL_INTERNAL as E } from "../machines/edgeFirewallDrill";
import type { EvtxRecord } from "@/lib/machine/tools/evtx";
import type { MissionField, MissionTask } from "../types";
import { LOGON_TRAIL_DRILL_M6 } from "./logonTrailDrill";
import { EDGE_FIREWALL_DRILL_M6 } from "./edgeFirewallDrill";

const field = (task: MissionTask, step: string, id: string): MissionField =>
  (task.steps.find(x => x.id === step) as { fields: MissionField[] }).fields.find(f => f.id === id)!;

describe("logon-trail-drill m6: the two missing links are in the image", () => {
  const image = buildLogonTrailDrill();
  const recs = (host: string) => image.files[`${L.BASE}/${host}/Security.evtx`].records as EvtxRecord[];
  const v = (r: EvtxRecord, k: string) => r.data.find(([n]) => n === k)?.[1];

  it("the NLA network logon: type 3 NTLM from the guessing address, just before the desktop logon", () => {
    const id = field(LOGON_TRAIL_DRILL_M6, "nla", "id").accept[0];
    const rds = recs("MC-RDS-02");
    const i = rds.findIndex(r => r.id === 4624 && v(r, "TargetLogonId") === id);
    expect(i).toBeGreaterThan(-1);
    const r = rds[i];
    expect([v(r, "LogonType"), v(r, "TargetUserName"), v(r, "IpAddress"), v(r, "AuthenticationPackageName")]).toEqual(["3", L.VICTIM, L.GUESS.ip, field(LOGON_TRAIL_DRILL_M6, "nla", "pkg").accept[0]]);
    const desk = rds.slice(i + 1, i + 4).find(x => x.id === 4624 && v(x, "LogonType") === "10");
    expect(v(desk!, "TargetLogonId")).toBe(L.PLANTED.desktop);
  });

  it("the file-server logon: 5140 for the share and its Kerberos 4624 share one logon id", () => {
    const id = field(LOGON_TRAIL_DRILL_M6, "fs", "id").accept[0];
    const fs = recs("MC-FS-01");
    const share = fs.find(r => r.id === 5140 && v(r, "SubjectLogonId") === id);
    expect(share && /HR-Records\$/.test(v(share, "ShareName") ?? "")).toBe(true);
    const logon = fs.find(r => r.id === 4624 && v(r, "TargetLogonId") === id);
    expect([v(logon!, "AuthenticationPackageName"), v(logon!, "IpAddress")]).toEqual([field(LOGON_TRAIL_DRILL_M6, "fs", "pkg").accept[0], L.RDS.ip]);
  });
});

describe("edge-firewall-drill m6: every address is sorted by what the log shows", () => {
  const image = buildEdgeFirewallDrill();
  const lines = image.files[`${E.BASE}/fgt-gl-edge01/forward-traffic.log`].content.split("\n").filter(Boolean);
  const kv = (l: string, k: string) => { const m = new RegExp(`(?:^| )${k}=("([^"]*)"|\\S+)`).exec(l); return m ? (m[2] ?? m[1]) : undefined; };
  const sorted = Object.fromEntries((EDGE_FIREWALL_DRILL_M6.steps[0] as { fields: MissionField[] }).fields.map(f => [f.label, f.accept[0]]));

  it("labels are the image's own addresses", () => {
    expect(Object.keys(sorted).sort()).toEqual([E.LOUD, E.SCANNER, E.SMB_HOST.ip, E.CALLED, E.UPLOAD_TO, E.BACKUP_TO, E.VENDOR].sort());
  });

  it("the noise address is only ever denied; the scanner has at least one accepted session", () => {
    const loud = lines.filter(l => kv(l, "srcip") === E.LOUD);
    expect(loud.length).toBeGreaterThan(0);
    expect(loud.every(l => kv(l, "action") === "deny")).toBe(true);
    expect(lines.some(l => kv(l, "srcip") === E.SCANNER && kv(l, "action") !== "deny")).toBe(true);
  });

  it("the SMB host only tries tcp/445 out and is denied; the backup target only hears from the backup server", () => {
    const smb = lines.filter(l => kv(l, "srcip") === E.SMB_HOST.ip && kv(l, "dstport") === "445");
    expect(smb.length).toBeGreaterThan(0);
    expect(smb.every(l => kv(l, "action") === "deny")).toBe(true);
    expect(lines.filter(l => kv(l, "dstip") === E.BACKUP_TO).every(l => kv(l, "srcip") === "10.50.5.20")).toBe(true);
  });

  it("the beacon and the big send come from the same PC; the vendor portal gets little", () => {
    const from = (dst: string) => new Set(lines.filter(l => kv(l, "dstip") === dst).map(l => kv(l, "srcip")));
    expect([...from(E.CALLED)]).toEqual([E.CALLER.ip]);
    expect([...from(E.UPLOAD_TO)]).toEqual([E.CALLER.ip]);
    const vendorMax = Math.max(...lines.filter(l => kv(l, "dstip") === E.VENDOR).map(l => Number(kv(l, "sentbyte"))));
    expect(vendorMax).toBeLessThan(1_000_000);
  });
});
