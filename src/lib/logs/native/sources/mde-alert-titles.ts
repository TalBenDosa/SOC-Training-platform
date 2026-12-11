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
}

interface Entry {
  tech?: RegExp;
  image?: RegExp;
  cmd?: RegExp;
  unix?: boolean;
  title: string;
  /** Where Microsoft lists the title (a key of the source list above). */
  src: string;
}

const REMOTE_ADMIN = /anydesk|screenconnect|connectwise|teamviewer|splashtop|atera|netsupport|rustdesk|simplehelp|meshagent|zoho.?assist/i;
const PS_DOWNLOAD = /downloadstring|downloadfile|invoke-webrequest|\biwr\b|invoke-restmethod|\birm\b|net\.webclient|start-bitstransfer|-enc(odedcommand)?\s|frombase64string/i;
const UNIX_SHELL = /^(sh|dash|bash|zsh|ksh|busybox)$/i;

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
  // Scheduled work.
  { tech: /^T1053\.003/, title: "Suspicious cron job creation", src: "ARTEX" },
  { tech: /^T1053/, title: "Suspicious Scheduled Task Process Launched", src: "CLICKFIX" },
  // Injection.
  { tech: /^T1055\.012/, title: "Process hollowing detected", src: "LUMMA" },
  { tech: /^T1055/, title: "Suspicious process injection observed", src: "CLFS" },
  // Defense impairment (ATT&CK v19 T1685 and the older T1562).
  { tech: /^(T1562|T1685)/, cmd: /exclusion/i, title: "Suspicious Microsoft Defender Antivirus exclusion", src: "STORM0501" },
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
];

/** A real generic Defender for Endpoint title for a behaviour with no entry above (SHAREPT, DEADLOCK). */
export const MDE_FALLBACK_TITLE = "Potential human-operated malicious activity";

/** The Defender for Endpoint title of a behavioural detection: the first matching entry, else FALLBACK. */
export function mdeBehaviourTitle(b: MdeBehaviour): string {
  const tech = (b.technique ?? "").split(",")[0].trim().toUpperCase();
  const image = (b.image ?? "").split(/[\\/]/).pop() ?? "";
  const cmd = b.cmdline ?? "";
  for (const e of MDE_ALERT_TITLES) {
    if (e.tech && !e.tech.test(tech)) continue;
    if (e.image && !e.image.test(image)) continue;
    if (e.cmd && !e.cmd.test(cmd)) continue;
    if (e.unix && !b.unix) continue;
    return e.title;
  }
  return MDE_FALLBACK_TITLE;
}
