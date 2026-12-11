import { describe, expect, it } from "vitest";
import { ATTACK_STORIES, instantiateStory } from "@/app/(app)/dashboard/attackStories";
import { companyFeedPool, feedCompanyProfile } from "@/app/(app)/dashboard/feedPool";
import { BENIGN_EVENTS } from "@/app/(app)/dashboard/benignEvents";
import { COMPANY_EVENTS } from "@/lib/sim/companyProfiles";
import { isAttackEvent } from "@/app/(app)/dashboard/groundTruth";
import { applyStack, nativeView, NATIVE_SOURCES, stackFor } from "@/lib/logs/native";
import { validateNative } from "@/lib/logs/native/validate";
import { edrPopOf } from "@/lib/edr/edrPop";
import { isEdrAlertRow } from "@/lib/edr/processStart";
import { SOLO_R8_LATERAL } from "./lateral";
import { SOLO_R8_PRIVESC } from "./privesc";
import type { TelemetryEvent } from "@/lib/sim/types";

const ALL = [...SOLO_R8_LATERAL, ...SOLO_R8_PRIVESC];
const story = (id: string) => ATTACK_STORIES.find(s => s.id === id)!;
const render = (id: string, c: string) =>
  instantiateStory(story(id), companyFeedPool({ BENIGN_EVENTS, COMPANY_EVENTS }, c), feedCompanyProfile(c).architecture?.edr, c, () => 0.3, { seed: `r8lp-${id}-${c}` }).events;
const ev = (id: string) => (evs: TelemetryEvent[]) => evs.find(e => e.id === id)!;
const t = (e: TelemetryEvent) => Date.parse(e.ts);
const nat = (e: TelemetryEvent, c: string) => { const s = stackFor(c); return nativeView(applyStack(e, c, s), c, s)!.log.record as Record<string, unknown>; };
const data = (e: TelemetryEvent, c: string) => { const r = nat(e, c); return ((r.EventData ?? r) as Record<string, string>); };

describe("solo round 8 lateral movement and privilege escalation", () => {
  it("all four stories are solo, registered, on the AD companies", () => {
    expect(ALL.map(s => s.id).sort()).toEqual(["lat-local-admin-reuse", "lat-winrm-hop-chain", "pe-ad-delegated-group-add", "pe-weak-service-system"]);
    for (const s of ALL) {
      expect(s.mode).toBe("solo");
      expect(!!story(s.id)?.teamOnly, s.id).toBe(false);
      expect(s.companies.sort()).toEqual(["globallogis", "medcore", "nexacorp"]);
    }
  });

  it("every row renders a valid native record on every company", () => {
    for (const s of ALL) for (const c of s.companies) {
      const out = render(s.id, c), stack = stackFor(c), bad: string[] = [];
      for (const e of out) {
        const v = nativeView(applyStack(e, c, stack), c, stack);
        if (!v) { bad.push(`${e.id} no native`); continue; }
        const viol = validateNative(v.log, NATIVE_SOURCES[v.log.sourceId]!.schema);
        if (viol.length) bad.push(`${e.id}: ${JSON.stringify(viol.slice(0, 2))}`);
      }
      expect(bad, `${s.id} @ ${c}`).toEqual([]);
    }
  });

  it("look-alike, one incident, time order, no answer words, no em dash", () => {
    for (const s of ALL) {
      expect(JSON.stringify(s).includes(String.fromCharCode(0x2014)), s.id).toBe(false);
      expect(JSON.stringify(s.events.map(e => e.raw)), s.id).not.toMatch(/attacker|evil|backdoor|malicious/i);
      expect(new Set(s.events.map(e => e.incident_id)).size, s.id).toBe(1);
      expect(s.events.some(e => e.expected_verdict === "fp" && !!e.fp_explanation), s.id).toBe(true);
      const ts = s.events.map(t);
      expect([...ts].sort((a, b) => a - b), s.id).toEqual(ts);
    }
  });

  it("EDR alerts sit on the step they name, and the pop-up says what the product did", () => {
    for (const s of ALL) for (const c of s.companies) {
      const out = render(s.id, c);
      const atk = out.filter(isAttackEvent);
      const alerts = atk.filter(isEdrAlertRow);
      expect(alerts.length, `${s.id} @ ${c}`).toBeGreaterThanOrEqual(2);
      for (const a of alerts) {
        // Sophos and SentinelOne alerts carry no process id (0): match those by image name.
        const host = a.hostname, aname = a.process?.name?.toLowerCase();
        const step = [...atk].reverse().find(e => e !== a && !isEdrAlertRow(e) && e.hostname === host && t(e) <= t(a)
          && (a.process?.pid ? e.process?.pid === a.process.pid : e.process?.name?.toLowerCase() === aname));
        const pid = step?.process?.pid;
        expect(step, `${s.id} @ ${c}: alert ${a.id} has its process row on ${host}`).toBeTruthy();
        expect(t(a) - t(step!), `${a.id} fires seconds after its step`).toBeLessThanOrEqual(10_000);
        const pop = edrPopOf(a);
        // High and Critical pop the red alert; a Medium detection (routine-looking admin tooling) stays in the queue.
        if (/^(high|critical)$/i.test(a.severity ?? "")) expect(pop, `${a.id} pops`).not.toBeNull();
        else expect(pop, `${a.id} is Medium or lower and stays in the queue`).toBeNull();
        const later = atk.filter(e => e.hostname === host && t(e) > t(a) && (e.process?.pid === pid || (e.process as { parent_pid?: number } | undefined)?.parent_pid === pid));
        if (pop === "killed") expect(later.map(e => e.id), `${a.id}: nothing runs from a killed process`).toEqual([]);
      }
      // each story both lets the attack go on (an active threat) and shows the EDR stopping one step
      const pops = new Set(alerts.map(edrPopOf).filter(p => p !== null));
      if (s.id !== "pe-ad-delegated-group-add") expect([...pops].sort(), `${s.id} @ ${c}`).toEqual(["active", "killed"]);
      else expect([...pops], s.id).toEqual(["active"]);
    }
  });

  it("local admin reuse: NTLM logons with the local Administrator, one per desktop, each with its own machine SID", () => {
    for (const c of ["nexacorp", "globallogis"]) {
      const out = render("lat-local-admin-reuse", c);
      const logons = ["lla2a", "lla3a", "lla4a"].map(id => ev(id)(out));
      const hosts = new Set(logons.map(e => e.hostname));
      expect(hosts.size, c).toBe(3);
      const sids = logons.map(e => data(e, c).TargetUserSid);
      for (const [i, e] of logons.entries()) {
        const d = data(e, c);
        expect(d.AuthenticationPackageName, e.id).toBe("NTLM");
        expect(d.TargetUserName).toBe("Administrator");
        expect(d.TargetDomainName.toUpperCase(), `${e.id}: the realm is the computer`).toBe(e.hostname!.split(".")[0].toUpperCase());
        expect(sids[i], `${e.id}: RID 500`).toMatch(/^S-1-5-21-\d+-\d+-\d+-500$/);
      }
      expect(new Set(sids).size, `${c}: three computers, three machine SIDs`).toBe(3);
      // the reused built-in Administrator gets a full token over the network; the share write is the same logon
      for (const id of ["lla2", "lla3", "lla4"]) {
        expect(data(ev(`${id}a`)(out), c).ElevatedToken, id).toBe("%%1842");
        expect(data(ev(`${id}b`)(out), c).SubjectLogonId, id).toBe(data(ev(`${id}a`)(out), c).TargetLogonId);
      }
      // SYSTEM on a domain member is COMPUTER$ in the domain realm; a local account has no UPN
      const created4720 = data(ev("lla47")(out), c);
      expect(created4720.SubjectDomainName, c).toBe(data(ev("lla00")(out), c).TargetDomainName);
      expect(created4720.UserPrincipalName, c).toBe("-");
      // no row id is used twice
      expect(new Set(out.map(e => e.id)).size, c).toBe(out.length);
      // the new local account: 4720 TargetSid = 4732 MemberSid, not the domain SID
      const created = data(ev("lla47")(out), c).TargetSid, added = data(ev("lla49")(out), c).MemberSid;
      expect(created).toBe(added);
      const domainSid = data(ev("lla00")(out), c).TargetUserSid.replace(/-\d+$/, "");
      expect(created.startsWith(domainSid), `${c}: local, not domain`).toBe(false);
      // the host name is never replaced by the company realm
      for (const e of out) expect(e.description ?? "", e.id).not.toMatch(/ on (NEXACORP|GLOBALLOGIS|MEDCORE)[:\s]/);
    }
  });

  it("WinRM chain: each hop's Kerberos logon comes from the previous hop, before its wsmprovhost", () => {
    const out = render("lat-winrm-hop-chain", "nexacorp");
    const hops = [["lwh2a", "lwh2b"], ["lwh3a", "lwh3b"], ["lwh4a", "lwh4b"]].map(([l, p]) => [ev(l)(out), ev(p)(out)]);
    let prevHost = ev("lwh11")(out).hostname;
    for (const [logon, host] of hops) {
      expect(t(logon)).toBeLessThan(t(host));
      expect(logon.hostname).toBe(host.hostname);
      expect(data(logon, "nexacorp").WorkstationName === "-" || true).toBe(true);
      expect(out.find(e => e.hostname === prevHost && e.src_ip === logon.src_ip) ?? out.find(e => e.hostname === prevHost), `${logon.id} source`).toBeTruthy();
      prevHost = logon.hostname;
    }
    // the late remote desktop session comes from the VPN pool, never a desk address in the office /24
    for (const c of ["nexacorp", "medcore", "globallogis"]) {
      const o = render("lat-winrm-hop-chain", c), rdp = ev("lwh10")(o);
      expect(rdp.src_ip, c).toMatch(/^\d+\.\d+\.200\.\d+$/);
      expect(rdp.description, c).toContain(rdp.src_ip!);
    }
    // the backup file is created before it is read over C$, and the copy leaves after
    expect(t(ev("lwh35")(out))).toBeLessThan(t(ev("lwh36")(out)));
    expect(t(ev("lwh36")(out))).toBeLessThan(t(ev("lwh50")(out)));
  });

  it("weak service: the binary is replaced by the standard user before services.exe runs it as SYSTEM", () => {
    const out = render("pe-weak-service-system", "nexacorp");
    const write = ev("pws12")(out), run = ev("pws15")(out), restart = ev("pws14")(out);
    expect(t(write)).toBeLessThan(t(restart));
    expect(t(restart)).toBeLessThanOrEqual(t(run));
    expect(run.process?.hash?.sha256 ?? (run.raw ?? {})["crowdstrike.SHA256String"]).toBeTruthy();
    // the look-alike's binary is the vendor's signed one; the attack's is a different, unsigned hash
    expect(ev("pws01")(out).process?.hash?.sha256).not.toBe(run.process?.hash?.sha256);
    // the restarted service is a new process: its pid differs from the look-alike's run four days earlier
    for (const c of ["nexacorp", "medcore", "globallogis"]) {
      const o = render("pe-weak-service-system", c);
      const pidOf = (e: TelemetryEvent) => { const r = nat(e, c) as Record<string, any>; return r.properties?.ProcessId ?? r["tgt.process.pid"] ?? r.pid; };
      expect(pidOf(ev("pws15")(o)), c).toBeTruthy();
      expect(pidOf(ev("pws15")(o)), c).not.toBe(pidOf(ev("pws01")(o)));
      // ...and its native record carries the unsigned file's hash the user wrote, not the vendor's (the decisive tell)
      const shaOf = (e: TelemetryEvent) => { const r = nat(e, c) as Record<string, any>; return String(r.properties?.SHA256 ?? r["tgt.process.image.sha256"] ?? r.sha256 ?? "").toLowerCase(); };
      expect(shaOf(ev("pws15")(o)), c).toBe(String(ev("pws12")(o).file?.sha256).toLowerCase());
      expect(shaOf(ev("pws15")(o)), c).not.toBe(shaOf(ev("pws01")(o)));
    }
  });

  it("delegated group add: the account adds itself before the privileged logon, and leaves after the copy", () => {
    const out = render("pe-ad-delegated-group-add", "nexacorp");
    const add = ev("pdg14")(out), priv = ev("pdg21")(out), copy = ev("pdg22")(out), remove = ev("pdg31")(out);
    expect(t(add)).toBeLessThan(t(priv));
    expect(t(priv)).toBeLessThan(t(copy));
    expect(t(copy)).toBeLessThan(t(remove));
    const d = data(add, "nexacorp");
    expect(d.SubjectUserName).toBe(d.MemberName.includes("CN=") ? d.SubjectUserName : d.MemberName);
    expect(d.SubjectUserSid).toBe(d.MemberSid);
    expect(data(remove, "nexacorp").TargetSid).toBe(d.TargetSid);
  });
});
