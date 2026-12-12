/**
 * Real Microsoft Defender for Endpoint alert titles for a behavioural (EDR) detection, keyed by the behaviour
 * (ATT&CK technique, and the image or command line where Defender names the tool) (TSA-048, 2026-12-11).
 *
 * Defender titles describe the behaviour in plain words; they are never built from an ATT&CK technique or
 * tactic name ("Suspicious <technique> activity" is not a Defender title). Every title below is copied verbatim
 * from a Microsoft source that lists it as a Defender for Endpoint alert; the source sits on each entry. The
 * first entry that matches wins, so the more specific ones come first. A behaviour with no entry gets FALLBACK,
 * a real generic Defender title.
 *
 * Sources (Microsoft Threat Intelligence blogs, "Microsoft Defender for Endpoint" detection sections, and
 * Microsoft Learn):
 *  - LUMMA     https://www.microsoft.com/en-us/security/blog/2025/05/21/lumma-stealer-breaking-down-the-delivery-techniques-and-capabilities-of-a-prolific-infostealer/
 *  - CLICKFIX  https://www.microsoft.com/en-us/security/blog/2025/08/21/think-before-you-clickfix-analyzing-the-clickfix-social-engineering-technique/
 *  - QUICKASST https://www.microsoft.com/en-us/security/blog/2024/05/15/threat-actors-misusing-quick-assist-in-social-engineering-attacks-leading-to-ransomware/
 *  - SHAREPT   https://www.microsoft.com/en-us/security/blog/2025/07/22/disrupting-active-exploitation-of-on-premises-sharepoint-vulnerabilities/
 *  - CLFS      https://www.microsoft.com/en-us/security/blog/2025/04/08/exploitation-of-clfs-zero-day-leads-to-ransomware-activity/
 *  - DEADLOCK  https://www.microsoft.com/en-us/security/blog/2026/08/10/deadlock-ransomware-breaking-down-a-rust-based-encryptor-with-decentralized-recovery-infrastructure/
 *  - STORM0501 https://www.microsoft.com/en-us/security/blog/2024/09/26/storm-0501-ransomware-attacks-expanding-to-hybrid-cloud-environments/
 *  - PHPSHELL  https://www.microsoft.com/en-us/security/blog/2026/04/02/cookie-controlled-php-webshells-tradecraft-linux-hosting-environments/
 *  - ARTEX     https://www.microsoft.com/en-us/security/blog/2026/11/06/artex-abuse-expands-as-cybercriminals-target-financial-sector/
 *  - TAMPER    https://learn.microsoft.com/en-us/defender-endpoint/tamper-protection-overview (AlertInfo query on Title)
 *  - RESIL     https://learn.microsoft.com/en-us/defender-endpoint/tamper-resiliency (list of tampering alert titles)
 *  - FSIEM     https://help.fortinet.com/fsiem/Public_Resource_Access/7_2_2/rules/PH_RULE_MS_DefEndpoint_Alert_Persist_TaskSchedulerActivity.htm
 *              (third party: a FortiSIEM rule that matches this Defender for Endpoint alert title on T1053; no
 *              Microsoft page found that lists it, so the title is UNVERIFIED on Microsoft's side)
 *
 * Pure (no server imports).
 */

export interface MdeBehaviour {
  /** ATT&CK technique id of the detection ("T1059.001"). */
  technique?: string;
  /** Image file name of the process the alert is on ("powershell.exe"). */
  image?: string;
  cmdline?: string;
  /** The host is Linux or macOS (a path that starts with "/"). */
  unix?: boolean;
  /** Full image path of the process ("C:\\Users\\x\\AppData\\Local\\Temp\\tool.exe"). */
  path?: string;
  /** Image file name of the parent process ("svchost.exe"). */
  parent?: string;
}

interface Entry {
  tech?: RegExp;
  image?: RegExp;
  cmd?: RegExp;
  unix?: boolean;
  path?: RegExp;
  parent?: RegExp;
  title: string;
  /** Where Microsoft lists the title (a key of the source list above). */
  src: string;
}

const REMOTE_ADMIN = /anydesk|screenconnect|connectwise|teamviewer|splashtop|atera|netsupport|rustdesk|simplehelp|meshagent|zoho.?assist/i;
const PS_DOWNLOAD = /downloadstring|downloadfile|invoke-webrequest|\biwr\b|invoke-restmethod|\birm\b|net\.webclient|start-bitstransfer|-enc(odedcommand)?\s|frombase64string/i;
const UNIX_SHELL = /^(sh|dash|bash|zsh|ksh|busybox)$/i;
const DEFENDER_AV_OFF = /DisableAntiSpyware|DisableRealtimeMonitoring|DisableBehaviorMonitoring|DisableIOAVProtection|Policies\\+Microsoft\\+Windows Defender|Set-MpPreference\s+-Disable/i;
/** A folder any user can write to and run from: a dropped tool lives here (TSA-066). */
const USER_WRITABLE = /^[A-Za-z]:\\(Users\\[^\\]+\\(AppData|Downloads|Desktop)\\|Users\\Public\\|ProgramData\\|Windows\\Temp\\|PerfLogs\\)/i;

export const MDE_ALERT_TITLES: Entry[] = [
  // Remote-support tools installed or started by the attack.
  { image: REMOTE_ADMIN, title: "Suspicious usage of remote management software", src: "QUICKASST" },
  { tech: /^T1219/, title: "Suspicious usage of remote management software", src: "QUICKASST" },
  { cmd: REMOTE_ADMIN, tech: /^(T1218\.007|T1543|T1569|T1204)/, title: "Suspicious usage of remote management software", src: "QUICKASST" },
  // PowerShell.
  { image: /^(powershell|pwsh)\.exe$/i, cmd: PS_DOWNLOAD, title: "Suspicious PowerShell download or encoded command execution", src: "LUMMA" },
  { tech: /^T1059\.001/, title: "Suspicious PowerShell command line", src: "LUMMA, CLICKFIX" },
  // Tools Defender names in the title.
  { image: /^rundll32\.exe$/i, title: "Suspicious process launch by Rundll32.exe", src: "CLICKFIX" },
  { tech: /^T1218\.011/, title: "Suspicious Rundll32 command-line", src: "CLICKFIX" },
  { image: /^mshta\.exe$/i, title: "Suspicious mshta process launched", src: "LUMMA" },
  { tech: /^T1218\.005/, title: "Suspicious mshta process launched", src: "LUMMA" },
  { image: /^curl(\.exe)?$/i, title: "Suspicious curl behavior", src: "QUICKASST, ARTEX" },
  { image: /^bitsadmin\.exe$/i, title: "Suspicious bitsadmin activity", src: "QUICKASST" },
  { tech: /^T1197/, title: "Suspicious bitsadmin activity", src: "QUICKASST" },
  { tech: /^T1218/, title: "Use of living-off-the-land binary to run malicious code", src: "LUMMA, CLICKFIX" },
  // Ingress of a tool or file.
  { tech: /^T1105/, title: "Suspicious file or content ingress", src: "ARTEX" },
  // Credential access.
  { tech: /^T1555\.004/, title: "Suspicious DPAPI Activity", src: "LUMMA" },
  { tech: /^T1555/, title: "Possible theft of passwords and other sensitive web browser information", src: "LUMMA" },
  { tech: /^T1003\.001/, title: "Suspicious access to LSASS service", src: "CLFS" },
  { tech: /^T1003/, title: "Indication of local security authority secrets theft", src: "STORM0501" },
  // Impact.
  { tech: /^T1490/, title: "File backups were deleted", src: "CLFS, DEADLOCK" },
  { tech: /^T1486/, title: "Ransomware behavior detected in the file system", src: "CLFS, SHAREPT, DEADLOCK" },
  // Web shells.
  { tech: /^T1505/, unix: true, title: "Possible Web Server compromise activity", src: "PHPSHELL, ARTEX" },
  { tech: /^T1505/, title: "Possible web shell installation", src: "SHAREPT" },
  // Scheduled work (TSA-066). A process the Task Scheduler started (its parent is the Schedule service host or the
  // task host) is the "launched" title; creating or changing a task (schtasks.exe /create, Register-ScheduledTask)
  // is Task Scheduler activity, not a task's process: no Microsoft page found names a task-creation title, so it
  // carries the title FortiSIEM matches as a Defender for Endpoint alert on T1053 (UNVERIFIED on Microsoft's side).
  { tech: /^T1053\.003/, title: "Suspicious cron job creation", src: "ARTEX" },
  { tech: /^T1053/, parent: /^(svchost|taskhostw|taskeng)\.exe$/i, title: "Suspicious Scheduled Task Process Launched", src: "CLICKFIX" },
  { tech: /^T1053/, title: "Suspicious Task Scheduler activity", src: "FSIEM" },
  // Injection.
  { tech: /^T1055\.012/, title: "Process hollowing detected", src: "LUMMA" },
  { tech: /^T1055/, title: "Suspicious process injection observed", src: "CLFS" },
  // Defense impairment (ATT&CK v19 T1685 and the older T1562).
  { tech: /^(T1562|T1685)/, cmd: /exclusion/i, title: "Suspicious Microsoft Defender Antivirus exclusion", src: "STORM0501" },
  // TSA-065: turning off Defender Antivirus by policy (a .reg import with regedit / reg, a Defender policy value such
  // as DisableAntiSpyware or DisableRealtimeMonitoring, Set-MpPreference -Disable*) is an attempt on the antivirus,
  // not on the EDR sensor: Microsoft lists it under its own title (RESIL; also STORM0501).
  { tech: /^(T1562|T1685)/, image: /^(regedit|reg)\.exe$/i, title: "Attempt to turn off Microsoft Defender Antivirus protection", src: "RESIL, STORM0501" },
  { tech: /^(T1562|T1685)/, cmd: DEFENDER_AV_OFF, title: "Attempt to turn off Microsoft Defender Antivirus protection", src: "RESIL, STORM0501" },
  { tech: /^(T1562|T1685)/, title: "Tampering with the Microsoft Defender for Endpoint sensor", src: "TAMPER" },
  // Group Policy, WMI lateral execution.
  { tech: /^T1484/, title: "Suspicious Group Policy action detected", src: "STORM0501" },
  { tech: /^T1047/, cmd: /wmiexec|impacket/i, title: "Ongoing hands-on-keyboard attack via Impacket toolkit", src: "STORM0501, SHAREPT" },
  { tech: /^(T1047|T1021\.00[236]|T1570)/, title: "A remote resource was accessed suspiciously", src: "SHAREPT" },
  // Execution of a dropped file, services, shells and file permissions.
  { tech: /^T1204\.002/, title: "Suspicious file dropped and launched", src: "ARTEX" },
  { tech: /^(T1543|T1569)/, title: "Suspicious process launched by service", src: "ARTEX" },
  { tech: /^T1222/, title: "Suspicious file and directory permission modification", src: "PHPSHELL, ARTEX" },
  { tech: /^(T1027|T1140)/, title: "Obfuscation or deobfuscation activity", src: "ARTEX" },
  { tech: /^T1548/, unix: true, title: "Suspicious execution of elevated process", src: "PHPSHELL" },
  { tech: /^T1059\.004/, title: "Suspicious shell command execution", src: "PHPSHELL, ARTEX" },
  { image: UNIX_SHELL, unix: true, title: "Suspicious shell command execution", src: "PHPSHELL, ARTEX" },
  // TSA-066: a single start of a tool with no entry above, run from a folder a user can write to (a dropped,
  // renamed or downloaded binary), is a dropped file that was launched: a generic Defender execution title (ARTEX)
  // that says what the act is, instead of the incident-grade FALLBACK.
  { path: USER_WRITABLE, title: "Suspicious file dropped and launched", src: "ARTEX" },
];

/**
 * A real generic Defender for Endpoint title for a behaviour with no entry above (SHAREPT, DEADLOCK). It is kept
 * as the last resort (TSA-066): the Microsoft sources list no narrower generic title for one suspicious process
 * start from a system folder, and the blogs name this one without its trigger. A dropped binary in a
 * user-writable folder gets "Suspicious file dropped and launched" above instead.
 */
export const MDE_FALLBACK_TITLE = "Potential human-operated malicious activity";

/** The Defender for Endpoint title of a behavioural detection: the first matching entry, else FALLBACK. */
export function mdeBehaviourTitle(b: MdeBehaviour): string {
  const tech = (b.technique ?? "").split(",")[0].trim().toUpperCase();
  const image = (b.image ?? "").split(/[\\/]/).pop() ?? "";
  const cmd = b.cmdline ?? "";
  const path = b.path ?? "";
  const parent = (b.parent ?? "").split(/[\\/]/).pop() ?? "";
  for (const e of MDE_ALERT_TITLES) {
    if (e.tech && !e.tech.test(tech)) continue;
    if (e.image && !e.image.test(image)) continue;
    if (e.cmd && !e.cmd.test(cmd)) continue;
    if (e.unix && !b.unix) continue;
    if (e.path && !e.path.test(path)) continue;
    if (e.parent && !e.parent.test(parent)) continue;
    return e.title;
  }
  return MDE_FALLBACK_TITLE;
}
