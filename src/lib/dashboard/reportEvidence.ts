/**
 * What counts as evidence in a dashboard incident report (wave 0 of the 2026-11-29 review: GRADE-003,
 * GRADE-005, GRADE-006, GRADE-010, PRO-002). Pure, so the grader's rules are tested directly.
 *
 *  - Values every server or tenant has (java, cat, powershell.exe, graph.microsoft.com) are never
 *    indicators of this incident, even when an attack row carries them.
 *  - Cloud and SaaS incidents are evidenced by principals and resources (role, instance, access key,
 *    secret, bucket, app id) and by the files the attack wrote, not only by addresses.
 *  - An account or address that appears only in the approved look-alike activity (a decoy) never counts
 *    as a cited indicator, and blaming it costs points.
 *  - A report that is mostly the alert text pasted back is not a finding.
 */
import type { TelemetryEvent } from "@/lib/sim/types";
import { extractIndicators, isAttackEvent } from "@/app/(app)/dashboard/groundTruth";

/** Everyday binaries and Windows tools that sit in many attack chains but say nothing about this one. */
const COMMON_BINARIES = new Set([
  // Unix
  "java", "javaw", "sh", "bash", "dash", "zsh", "ksh", "cat", "tar", "gzip", "curl", "wget", "python", "python2", "python3",
  "perl", "ruby", "node", "php", "chmod", "chown", "ls", "id", "whoami", "uname", "ps", "grep", "awk", "sed", "base64",
  "crontab", "cron", "sudo", "su", "env", "echo", "cp", "mv", "rm", "find", "ssh", "scp", "nohup", "kill",
  // Windows built-ins and LOLBins
  "powershell.exe", "pwsh.exe", "cmd.exe", "rundll32.exe", "regsvr32.exe", "mshta.exe", "wscript.exe", "cscript.exe",
  "net.exe", "net1.exe", "schtasks.exe", "certutil.exe", "bitsadmin.exe", "msiexec.exe", "wmic.exe", "reg.exe", "sc.exe",
  "whoami.exe", "python.exe", "pythonw.exe", "robocopy.exe", "xcopy.exe", "nltest.exe", "ipconfig.exe", "tasklist.exe",
  "taskkill.exe", "ping.exe", "nslookup.exe", "at.exe", "forfiles.exe", "hostname.exe", "systeminfo.exe", "netsh.exe",
  "curl.exe", "tar.exe", "notepad.exe", "mmc.exe", "wmiprvse.exe", "msbuild.exe", "installutil.exe", "regasm.exe",
  "explorer.exe", "svchost.exe", "lsass.exe", "conhost.exe", "chrome.exe", "msedge.exe", "firefox.exe", "outlook.exe",
  "winword.exe", "excel.exe", "powerpnt.exe", "teams.exe", "onedrive.exe", "services.exe", "winlogon.exe", "system",
]);

/** First-party service endpoints every tenant talks to: never this incident's indicator. */
const SERVICE_DOMAIN = /(^|\.)(microsoftonline\.com|microsoft\.com|office\.com|office365\.com|sharepoint\.com|windows\.net|azure\.com|live\.com|outlook\.com|msauth\.net|msftauth\.net|amazonaws\.com|aws\.amazon\.com|googleapis\.com|google\.com|gstatic\.com|okta\.com|oktacdn\.com|apple\.com|icloud\.com|github\.com|githubusercontent\.com)$/i;

/** True for a value that is on every server or tenant, so quoting it proves nothing about this incident. */
export function isCommonValue(v: string): boolean {
  const lv = v.trim().toLowerCase();
  if (COMMON_BINARIES.has(lv)) return true;
  if (/^[a-z0-9.-]+\.[a-z]{2,}$/.test(lv) && SERVICE_DOMAIN.test(lv)) return true;
  return false;
}

/** The story's indicators that can earn evidence points: common values removed, decoy values removed. */
export function scoringIndicators(real: string[], decoys: string[] = []): string[] {
  const d = new Set(decoys.map(x => x.toLowerCase()));
  return real.filter(r => !isCommonValue(r) && !d.has(r.toLowerCase()));
}

/** Raw-record keys that carry a principal, a resource or a written file (CloudTrail, Entra/M365, Okta, EDR file events). */
const RESOURCE_KEY = /(userIdentity\.(arn|userName|accessKeyId|principalId)|sessionIssuer\.userName|accessKeyDetails\.(userName|accessKeyId)|requestParameters\.(bucketName|secretId|roleName|userName|instanceId|functionName|parameterName|name|key|path)|instanceDetails\.instanceId|instance\.id|\bAppId$|\bappId$|app_id$|ApplicationId$|ServicePrincipalId$|ForwardTo$|ForwardingSmtpAddress$|RedirectTo$|target\.(id|alternateId)$|file\.name$|file\.path$|TargetFilename$|FileName$|TaskName$|task\.name$|service\.name$|ServiceName$)/;

const plausible = (v: string) => v.length >= 3 && v.length <= 300 && !/^\d+$/.test(v) && !/^(true|false|null|none|n\/a|-)$/i.test(v);

/** Principal and resource values of attack rows: role, instance, key, secret, bucket, app id, files written. */
export function resourceIndicators(attackEvents: TelemetryEvent[]): string[] {
  const out = new Set<string>();
  const add = (v: string) => { const t = v.trim(); if (plausible(t) && !isCommonValue(t)) out.add(t); };
  for (const e of attackEvents) {
    const file = e.file as { name?: string; path?: string } | undefined;
    if (file?.name && !file.name.includes("\\")) add(file.name);
    const raw = (e.raw ?? {}) as Record<string, unknown>;
    for (const [k, v] of Object.entries(raw)) {
      if (typeof v !== "string" || !RESOURCE_KEY.test(k)) continue;
      // a Windows path counts by its file name (the trainee quotes "core.dll", rarely the whole path)
      if (!v.includes("\\")) add(v);
      // arn:aws:sts::123:assumed-role/ROLE/SESSION and arn:aws:iam::123:user/NAME: the names inside the ARN
      if (/^arn:/i.test(v)) for (const seg of (v.split(":").pop() ?? "").split("/").slice(1)) add(seg);
      // a path also yields its file name
      if (/[\\/]/.test(v) && !/^arn:/i.test(v) && !/^https?:/i.test(v)) { const last = v.split(/[\\/]/).pop(); if (last) add(last); }
    }
  }
  return [...out];
}

/** Is this a look-alike row the trainee should clear (approved change, IT-confirmed, training false positive)? */
const isDecoy = (e: TelemetryEvent) => e.expected_verdict === "fp" || !!e.fp_explanation || e.it_verify_result === "confirmed";
const SERIOUS = new Set(["medium", "high", "critical"]);

/**
 * Values that belong to the approved look-alike activity and to no alert-level attack row: the change
 * owner's account, the office address. Naming one is fine when the report clears it; blaming it is not.
 */
export function decoyValues(events: TelemetryEvent[]): string[] {
  const decoy = extractIndicators(events.filter(isDecoy));
  const attackSerious = new Set(extractIndicators(events.filter(e => isAttackEvent(e) && SERIOUS.has(String(e.severity)))).map(x => x.toLowerCase()));
  return decoy.filter(v => !attackSerious.has(v.toLowerCase()) && !isCommonValue(v));
}

/** Words that clear a value in the trainee's own text ("l.clark's run matched CHG0062871, approved"). */
const CLEARING = /\b(approved|legitimate|legit|benign|false positive|expected|authori[sz]ed|sanctioned|change (ticket|request|window)|chg\d+|ticket|routine|ruled out|cleared|unrelated|normal|not (malicious|the attacker|involved|part of)|was not|is not|isn't|wasn't)\b/i;

/** Decoy values the report names without clearing them nearby (within about two lines). */
export function blamedDecoys(summary: string, decoys: string[]): string[] {
  const low = summary.toLowerCase();
  const out: string[] = [];
  for (const d of decoys) {
    const keys = [d.toLowerCase()];
    const at = d.indexOf("@");
    if (at >= 3) keys.push(d.slice(0, at).toLowerCase());
    let named = false, cleared = false;
    for (const k of keys) {
      const re = new RegExp(`(^|[^\\w.@-])${k.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?![\\w-])`, "g");
      for (const m of low.matchAll(re)) {
        named = true;
        const i = m.index ?? 0;
        if (CLEARING.test(summary.slice(Math.max(0, i - 140), i + k.length + 140))) cleared = true;
      }
    }
    if (named && !cleared) out.push(d);
  }
  return out;
}

/** The report with the hosts inside UNC and Windows paths spelled out ("\\SRV-NXC-FS01\HR" also gives SRV-NXC-FS01). */
export function withPathSegments(summary: string): string {
  const extra: string[] = [];
  for (const m of summary.matchAll(/\\\\([A-Za-z0-9][\w.-]*)(\\[^\s"'`,;()]*)?/g)) {
    extra.push(m[1]);
    for (const seg of (m[2] ?? "").split("\\")) if (seg) extra.push(seg);
  }
  // a trainee's possessive ("p.braun's") is the value itself
  const base = summary.replace(/(\w)'s\b/g, "$1");
  return extra.length ? `${base}\n${extra.join(" ")}` : base;
}

/** Indicator-shaped values the report claims: addresses, emails, hashes and host-shaped names (WS-NURS-033). */
export function claimedValues(summary: string): string[] {
  const out = new Set<string>();
  for (const m of summary.matchAll(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g)) out.add(m[0]);
  for (const m of summary.matchAll(/\b[\w.+-]+@[\w.-]+\.\w{2,}\b/g)) out.add(m[0]);
  for (const m of summary.matchAll(/\b[0-9a-f]{32,64}\b/gi)) out.add(m[0]);
  for (const m of summary.matchAll(/\b[A-Z][A-Z0-9]{1,}(?:-[A-Z0-9]+)+\b/g)) {
    if (/^CVE-/i.test(m[0]) || !/\d/.test(m[0])) continue;
    out.add(m[0]);
  }
  return [...out];
}

/** The "description" strings of a serialized feed (the alert text the trainee could paste). */
export function descriptionsOf(evidenceText: string): string[] {
  const out: string[] = [];
  for (const m of evidenceText.matchAll(/"description":"((?:[^"\\]|\\.)*)"/g)) {
    try { out.push(JSON.parse(`"${m[1]}"`) as string); } catch { out.push(m[1]); }
    if (out.length > 5000) break;
  }
  return out;
}

const words = (s: string) => s.toLowerCase().split(/[^a-z0-9.@_-]+/).map(w => w.replace(/^[.]+|[.]+$/g, "")).filter(Boolean);
const SHINGLE = 8;

/**
 * Share of the report's words that sit inside an 8-word run copied from the feed's alert text (0 to 1).
 * An analyst who quotes a field or a command line stays well below half; a pasted alert is near 1.
 */
export function verbatimShare(summary: string, sources: string[]): number {
  const w = words(summary);
  if (w.length < SHINGLE * 2) return 0;
  const set = new Set<string>();
  for (const s of sources) {
    const sw = words(s);
    for (let i = 0; i + SHINGLE <= sw.length; i++) set.add(sw.slice(i, i + SHINGLE).join(" "));
  }
  if (!set.size) return 0;
  const covered = new Array<boolean>(w.length).fill(false);
  for (let i = 0; i + SHINGLE <= w.length; i++) {
    if (set.has(w.slice(i, i + SHINGLE).join(" "))) for (let j = i; j < i + SHINGLE; j++) covered[j] = true;
  }
  return covered.filter(Boolean).length / w.length;
}

/** Above this share of copied alert text a report is a paste, not a finding. */
export const PASTE_SHARE = 0.5;
