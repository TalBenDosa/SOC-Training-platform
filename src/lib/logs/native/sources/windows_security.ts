/**
 * Microsoft Windows Security event log (+ System-log 7045) - native module
 * (card: docs/log-schemas/windows-security.md).
 *
 * The wire form is the event's EVTX XML (`rawLine`, format "xml"), as Sysmon's module shows it
 * (Tal's QA, 2026-11-12: the Security log read as invented flat JSON next to Sysmon's XML). The
 * parsed `record` keeps the System values we key on (`EventID` int, `Computer` FQDN,
 * `TimeCreated` = the SystemTime attribute, `Channel`, `Provider` = the Provider Name attribute,
 * `EventRecordID` int, `Keywords` hex) followed by every `EventData/Data` element under its exact
 * Windows name, in the documented order, every value a STRING exactly as the XML holds it.
 * `%%NNNN` placeholders stay as-is (the Analysis view prints their meaning beside them).
 *
 * Coherence rules (the same QA): a local logon (types 2 / 7 / 11) is User32 / Negotiate from
 * 127.0.0.1 port 0 with the computer as Subject; a service / batch logon is Advapi / Negotiate with
 * no network address; a 4625's FailureReason and Status follow its SubStatus; a machine Subject is
 * S-1-5-18 with session 0x3E7, a user Subject carries that user's SID and session; a 4769 / 4770
 * ServiceName is the service ACCOUNT (SRV-FILE01$), never the SPN; a 4740 is written by the
 * domain controller with the caller computer in TargetDomainName; EventRecordID grows with time on
 * each computer.
 *
 * The EventData is rebuilt per event id into the card's real shape (never a copy of the
 * authored `winlog.event_data.*` map): a 4740 puts the caller in `TargetDomainName`
 * (there is no `CallerComputerName` field), a 4769 drops `kerberos.*` normalisation,
 * etc. Evidence (user, SIDs, logon ids, IPs, ports, service name, encryption type,
 * status codes, privileges, group, process) is carried verbatim from the authored
 * `winlog.event_data.*` keys and structured fields; the remaining native fields are
 * filled with deterministic, per-entity values from `ctx` (same user → same SID, same
 * host → same domain SID, same logon session → same LogonId) so a re-homed org reads
 * natively and the story correlates across rows.
 *
 * Category-wide: besides Windows-Security-authored events, any onprem_ad event (source
 * "ad" / "windows_security") renders here: it is always Windows. Share / file access
 * (5140, 5145, 4663), sensitive privilege use (4673), task registration (4698) and PnP device
 * (6416) follow Microsoft's per-event documentation (not in the card). An event whose id is
 * none of these (TerminalServices 1149/21/23, TaskScheduler 201, PowerShell 4104, 4798 …) or
 * that carries no resolvable EventID (an MDI alert filed under "ad") returns null and keeps
 * the legacy view.
 */
import { accountSid, logonLuid, domainSidOf, procPid } from "./_proc-identity";
import { COMPANY_ASSETS } from "@/lib/sim/companyProfilesMeta";
import type { NativeSource, NativeLog, KindSchema, UseCase, NativeCtx } from "../types";
import type { TelemetryEvent } from "@/lib/sim/types";

// ── schema (card §3.2, documented field order) ────────────────────────────────
const SYS = ["EventID", "Computer", "TimeCreated", "Channel", "Provider", "EventRecordID", "Keywords"];
const k = (...ed: string[]): KindSchema => ({ required: [...SYS, ...ed], optional: [] });
const kOpt = (req: string[], opt: string[]): KindSchema => ({ required: [...SYS, ...req], optional: opt });

const LOGON_4624 = ["SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId", "TargetUserSid", "TargetUserName", "TargetDomainName", "TargetLogonId", "LogonType", "LogonProcessName", "AuthenticationPackageName", "WorkstationName", "LogonGuid", "TransmittedServices", "LmPackageName", "KeyLength", "ProcessId", "ProcessName", "IpAddress", "IpPort", "ImpersonationLevel", "RestrictedAdminMode", "TargetOutboundUserName", "TargetOutboundDomainName", "VirtualAccount", "TargetLinkedLogonId", "ElevatedToken"];
const ACCT_MGMT = ["TargetUserName", "TargetDomainName", "TargetSid", "SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId", "PrivilegeList", "SamAccountName", "DisplayName", "UserPrincipalName", "HomeDirectory", "HomePath", "ScriptPath", "ProfilePath", "UserWorkstations", "PasswordLastSet", "AccountExpires", "PrimaryGroupId", "AllowedToDelegateTo", "OldUacValue", "NewUacValue", "UserAccountControl", "UserParameters", "SidHistory", "LogonHours"];
const ACCT_STATUS = ["TargetUserName", "TargetDomainName", "TargetSid", "SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId"];
const GROUP_MEMBER = ["MemberName", "MemberSid", "TargetUserName", "TargetDomainName", "TargetSid", "SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId", "PrivilegeList"];
const KERB_2025 = ["AccountSupportedEncryptionTypes", "AccountAvailableKeys", "ServiceSupportedEncryptionTypes", "ServiceAvailableKeys", "DCSupportedEncryptionTypes", "DCAvailableKeys", "ClientAdvertizedEncryptionTypes", "SessionKeyEncryptionType"];

const kinds: Record<string, KindSchema> = {
  "4624": k(...LOGON_4624),
  "4625": k("SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId", "TargetUserSid", "TargetUserName", "TargetDomainName", "Status", "FailureReason", "SubStatus", "LogonType", "LogonProcessName", "AuthenticationPackageName", "WorkstationName", "TransmittedServices", "LmPackageName", "KeyLength", "ProcessId", "ProcessName", "IpAddress", "IpPort"),
  "4634": k("TargetUserSid", "TargetUserName", "TargetDomainName", "TargetLogonId", "LogonType"),
  "4648": k("SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId", "LogonGuid", "TargetUserName", "TargetDomainName", "TargetLogonGuid", "TargetServerName", "TargetInfo", "ProcessId", "ProcessName", "IpAddress", "IpPort"),
  "4672": k("SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId", "PrivilegeList"),
  "4688": k("SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId", "NewProcessId", "NewProcessName", "TokenElevationType", "ProcessId", "CommandLine", "TargetUserSid", "TargetUserName", "TargetDomainName", "TargetLogonId", "ParentProcessName", "MandatoryLabel"),
  "4697": k("SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId", "ServiceName", "ServiceFileName", "ServiceType", "ServiceStartType", "ServiceAccount"),
  // Account management
  "4720": k(...ACCT_MGMT),
  "4738": k("Dummy", ...ACCT_MGMT),
  "4722": k(...ACCT_STATUS), "4723": k(...ACCT_STATUS, "PrivilegeList"), "4724": k(...ACCT_STATUS),
  "4725": k(...ACCT_STATUS), "4726": k(...ACCT_STATUS), "4767": k(...ACCT_STATUS),
  // Group membership (global 4728/4729, local 4732/4733, universal 4756/4757)
  "4728": k(...GROUP_MEMBER), "4729": k(...GROUP_MEMBER), "4732": k(...GROUP_MEMBER),
  "4733": k(...GROUP_MEMBER), "4756": k(...GROUP_MEMBER), "4757": k(...GROUP_MEMBER),
  // Lockout (caller computer sits in TargetDomainName - card §3.2 note)
  "4740": k("TargetUserName", "TargetDomainName", "TargetSid", "SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId"),
  // Kerberos / NTLM on the DC
  "4768": kOpt(["TargetUserName", "TargetDomainName", "TargetSid", "ServiceName", "ServiceSid", "TicketOptions", "Status", "TicketEncryptionType", "PreAuthType", "IpAddress", "IpPort", "CertIssuerName", "CertSerialNumber", "CertThumbprint"], ["ResponseTicket", ...KERB_2025, "PreAuthEncryptionType"]),
  "4769": kOpt(["TargetUserName", "TargetDomainName", "ServiceName", "ServiceSid", "TicketOptions", "TicketEncryptionType", "IpAddress", "IpPort", "Status", "LogonGuid", "TransmittedServices"], ["RequestTicketHash", "ResponseTicketHash", ...KERB_2025]),
  // A service ticket renewed (learn.microsoft.com ... auditing/event-4770): logged on the DC only.
  "4770": k("TargetUserName", "TargetDomainName", "ServiceName", "ServiceSid", "TicketOptions", "TicketEncryptionType", "IpAddress", "IpPort"),
  "4771": k("TargetUserName", "TargetSid", "ServiceName", "TicketOptions", "Status", "PreAuthType", "IpAddress", "IpPort", "CertIssuerName", "CertSerialNumber", "CertThumbprint"),
  "4776": k("PackageName", "TargetUserName", "Workstation", "Status"),
  // Directory service
  "4662": k("SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId", "ObjectServer", "ObjectType", "ObjectName", "OperationType", "HandleId", "AccessList", "AccessMask", "Properties", "AdditionalInfo", "AdditionalInfo2"),
  "5136": k("OpCorrelationID", "AppCorrelationID", "SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId", "DSName", "DSType", "ObjectDN", "ObjectGUID", "ObjectClass", "AttributeLDAPDisplayName", "AttributeSyntaxOID", "AttributeValue", "OperationType"),
  // Log cleared (System-log twin 1102 lives on the Security channel, provider Eventlog)
  "1102": k("SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId"),
  // Service installed (System log, Service Control Manager)
  "7045": k("ServiceName", "ImagePath", "ServiceType", "StartType", "AccountName"),
  // Object access / privilege use / PnP. Not in the card: the EventData names and order are Microsoft's
  // event documentation for each id (learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-<id>).
  "4673": k("SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId", "ObjectServer", "Service", "PrivilegeList", "ProcessId", "ProcessName"),
  "5140": k("SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId", "ObjectType", "IpAddress", "IpPort", "ShareName", "ShareLocalPath", "AccessMask", "AccessList"),
  "5145": k("SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId", "ObjectType", "IpAddress", "IpPort", "ShareName", "ShareLocalPath", "RelativeTargetName", "AccessMask", "AccessList", "AccessReason"),
  "4663": kOpt(["SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId", "ObjectServer", "ObjectType", "ObjectName", "HandleId", "AccessList", "AccessMask", "ProcessId", "ProcessName"], ["ResourceAttributes"]),
  "4698": kOpt(["SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId", "TaskName", "TaskContent"], ["ClientProcessStartKey", "ClientProcessId", "ParentProcessId", "RpcCallClientLocality", "FQDN"]),
  "6416": k("SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId", "DeviceId", "DeviceDescription", "ClassId", "ClassName", "VendorIds", "CompatibleIds", "LocationInformation"),
  // AD CS, on the issuing CA (subcategory Certification Services). Not in the card: the fields are the ones the
  // Windows event message prints (Request ID, Requester, Attributes; 4887 adds Disposition, SKI, Subject). The
  // EventData spelling follows detection content that reads these records (Splunk ESC1 analytics: RequestId, Attributes).
  "4886": k("RequestId", "Requester", "Attributes"),
  "4887": k("RequestId", "Requester", "Attributes", "Disposition", "SubjectKeyIdentifier", "Subject"),
  // Directory object created: Microsoft's event 5137 XML (an ADIDNS record is a new dnsNode object).
  "5137": k("OpCorrelationID", "AppCorrelationID", "SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId", "DSName", "DSType", "ObjectDN", "ObjectGUID", "ObjectClass"),
};

export function kindOf(record: Record<string, unknown>): string | null {
  const id = record.EventID;
  if (id === undefined || id === null) return null;
  const kk = String(id);
  return kinds[kk] ? kk : null;
}

// ── helpers ──────────────────────────────────────────────────────────────────
const str = (v: unknown): string | undefined =>
  v === undefined || v === null || v === "" ? undefined : Array.isArray(v) ? (v.length ? v.map(String).join(", ") : undefined) : String(v);
const short = (h: string) => h.split(".")[0];
/** WorkstationName / Workstation is the NetBIOS name the client sends: never a DNS FQDN (an IP stays as written). */
const netbiosName = (v?: string) => (v && /^[A-Za-z][A-Za-z0-9-]*\./.test(v) ? short(v) : v);
const isPrivate = (ip: string) => /^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|::ffff:(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)|127\.|::1\b|fe80:)/i.test(ip);

/** One stable S-1-5-21 domain identifier per company. */
function domainId(ctx: NativeCtx): string {
  return domainSidOf(ctx);
}
const SYSTEM_SIDS: Record<string, string> = { system: "S-1-5-18", "local service": "S-1-5-19", "network service": "S-1-5-20", "local system": "S-1-5-18" };
/** Stable domain SID for an account (well-known for SYSTEM / service identities). */
function userSid(ctx: NativeCtx, sam: string | undefined): string {
  if (!sam) return "S-1-0-0";
  const lc = sam.toLowerCase().replace(/\$$/, "");
  if (SYSTEM_SIDS[lc]) return SYSTEM_SIDS[lc];
  // The endpoint renderers' formula (one SID per user across EDR, Sysmon and the Security log).
  return accountSid(ctx, lc);
}
/**
 * An authored domain SID re-homed onto the organization's domain: the account keeps its RID, the
 * domain part becomes this organization's one (a row written with another, invented domain
 * identifier read as a second domain next to every other record of the same tenant).
 */
function homeSid(ctx: NativeCtx, sid: string | undefined): string | undefined {
  const m = sid ? /^S-1-5-21-(\d+-\d+-\d+)-(\d+)$/.exec(sid) : null;
  if (!m) return sid;
  const dom = domainId(ctx);
  return m[1] === dom ? sid : `S-1-5-21-${dom}-${m[2]}`;
}
/** A well-known privileged-group SID by name, else a stable domain group SID. */
function groupSid(ctx: NativeCtx, name: string | undefined): string {
  const g = (name ?? "").toLowerCase();
  const RID: Record<string, string> = { "domain admins": "512", "domain users": "513", "domain guests": "514", "domain computers": "515", "domain controllers": "516", "enterprise admins": "519", "schema admins": "518", "group policy creator owners": "520", "administrators": "S-1-5-32-544", "account operators": "S-1-5-32-548", "backup operators": "S-1-5-32-551", "remote desktop users": "S-1-5-32-555" };
  const r = RID[g];
  if (r) return r.startsWith("S-1-5-32") ? r : `S-1-5-21-${domainId(ctx)}-${r}`;
  return `S-1-5-21-${domainId(ctx)}-${ctx.int(`${ctx.companyId}:winsec:grid:${g}`, 1200, 4999)}`;
}
/** A logon session id (hex LUID) - one per (host, account) so a story's session correlates. */
function logonId(ctx: NativeCtx, host: string, sam: string): string {
  const lc = sam.toLowerCase();
  if (lc === "system" || lc.endsWith("$")) return "0x3e7";
  // The endpoint renderers' session (an EDR row's LogonId equals this 4624's TargetLogonId).
  return `0x${logonLuid(ctx, host, lc, 0).toString(16).toUpperCase()}`;
}
function logonGuid(ctx: NativeCtx, host: string, sam: string): string {
  return ctx.uuid(`${ctx.companyId}:${host.toLowerCase()}:${sam.toLowerCase()}:logonguid`).toUpperCase();
}
const curly = (g: string) => (g.startsWith("{") ? g : `{${g}}`);
/** A client ephemeral source port (Windows dynamic range). */
const ephemeral = (ctx: NativeCtx, seed: string) => String(ctx.int(`${seed}:winsecport`, 49152, 65535));
/** TimeCreated: ISO-8601 UTC with 7 fractional digits, as the card keeps the SystemTime attribute. */
function timeCreated(ms: number): string {
  return new Date(ms).toISOString().replace(/\.(\d{3})Z$/, (_, x) => `.${x}0000Z`);
}

/** The 4625 Failure Information a SubStatus implies (Microsoft's 4625 status table and message strings). */
const FAILURE_BY_SUBSTATUS: Record<string, { status: string; reason: string }> = {
  "0xc0000064": { status: "0xc000006d", reason: "%%2313" },   // user name does not exist
  "0xc000006a": { status: "0xc000006d", reason: "%%2313" },   // wrong password
  "0xc0000071": { status: "0xc000006e", reason: "%%2309" },   // password expired
  "0xc0000072": { status: "0xc000006e", reason: "%%2310" },   // account disabled
  "0xc000006f": { status: "0xc000006e", reason: "%%2311" },   // outside allowed logon hours
  "0xc0000070": { status: "0xc000006e", reason: "%%2312" },   // workstation restriction
  "0xc0000193": { status: "0xc000006e", reason: "%%2305" },   // account expired
  "0xc000015b": { status: "0xc000015b", reason: "%%2308" },   // logon type not granted
  "0xc0000224": { status: "0xc000006e", reason: "%%2309" },   // must change password at next logon
};
/** Logon types made on the machine itself (console, unlock, cached): no network address. */
const LOCAL_LOGON = new Set(["2", "7", "11"]);
/** SPN service classes that run as the computer account: the ticket's ServiceName is HOST$. */
const MACHINE_SPN = /^(cifs|host|ldap|gc|rpcss|dns|wsman|termsrv|restrictedkrbhost)\/([^/:.]+)/i;
/** Placeholder session ids authored by hand (0x1a2b3c ...): a real session id is derived instead. */
const PLACEHOLDER_LUID = /^0x(1a2b3c|abc123|123456|abcdef|deadbeef|12345678|1234)$/i;
/** A DC by name (SRV-NXC-DC01, DC02, ad-dc-1). */
export const isDcName = (h?: string) => !!h && /(^|[-_])DC\d*($|[-_.])/i.test(h);
/** Task (audit subcategory) and Version of each Security event id, as the EVTX System block carries them. */
const TASK: Record<string, number> = {
  "4624": 12544, "4625": 12544, "4648": 12544, "4634": 12545, "4672": 12548, "4688": 13312, "4697": 12289,
  "4720": 13824, "4722": 13824, "4723": 13824, "4724": 13824, "4725": 13824, "4726": 13824, "4738": 13824, "4740": 13824, "4767": 13824,
  "4728": 13826, "4729": 13826, "4732": 13826, "4733": 13826, "4756": 13826, "4757": 13826,
  "4768": 14339, "4771": 14339, "4769": 14337, "4770": 14337, "4776": 14336, "4662": 14080, "5136": 14081, "5137": 14081,
  "1102": 104, "4673": 13056, "5140": 12808, "5145": 12811, "4663": 12800, "4698": 12804, "6416": 13316, "4886": 12805, "4887": 12805,
};
const VERSION: Record<string, number> = { "4624": 2, "4688": 2, "4625": 0, "4648": 0, "4672": 0, "4768": 0, "4769": 0, "7045": 0, "5136": 0 };
const xmlEsc = (v: string) => v.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
/** EventRecordID: one counter per computer that only grows with time (QA: a DC's 79432703 then 1048341). */
function recordId(ctx: NativeCtx, host: string, timeMs: number, seed: string): number {
  const base = ctx.int(`${ctx.companyId}:${host.toLowerCase()}:winsec:recbase`, 1_200_000, 9_000_000);
  const sec = Math.max(0, Math.floor((timeMs - Date.UTC(2026, 0, 1)) / 1000));
  return base + sec * 12 + ctx.int(`${seed}:recjit`, 0, 11);
}

// ── conversion ────────────────────────────────────────────────────────────────
function fromTelemetry(ev: TelemetryEvent, ctx: NativeCtx): NativeLog | null {
  const raw = ev.raw ?? {};
  const r = (key: string) => str(raw[key]);
  // A *Sid field (never SidHistory: that one names another domain on purpose) is re-homed.
  const email0 = ev.user_email ?? ev.user?.email;
  // One account, one spelling: "tharris" in a record whose user is t.harris@ is that user (QA: tharris /
  // t.harris, jchen / j.chen read as two accounts with two SIDs).
  const canon = (v: string | undefined) => {
    const local = email0?.split("@")[0];
    return v && local && !v.includes(".") && local.includes(".") && local.replace(/\./g, "").toLowerCase() === v.toLowerCase() ? local : v;
  };
  // A machine-local account (WS-FIN-2847\Administrator) carries the computer's own SID, not the domain's: its
  // *DomainName is the computer, and a local member added to a Builtin group is written with MemberName "-".
  const writer = short(ev.hostname ?? r("winlog.computer_name") ?? "").toUpperCase();
  const isLocalSid = (name: string): boolean => {
    if (!writer) return false;
    const prefix = name.replace(/(User)?Sid$/, "");
    const realm = r(`winlog.event_data.${prefix}DomainName`);
    if (realm && realm.toUpperCase() === writer) return true;
    return name === "MemberSid" && r("winlog.event_data.MemberName") === "-" && /^builtin$/i.test(r("winlog.event_data.TargetDomainName") ?? "");
  };
  const ed = (name: string) => (/Sid$/.test(name) ? (isLocalSid(name) ? r(`winlog.event_data.${name}`) : homeSid(ctx, r(`winlog.event_data.${name}`)))
    : /UserName$/.test(name) ? canon(r(`winlog.event_data.${name}`)) : r(`winlog.event_data.${name}`));

  const id = r("winlog.event_id") ?? r("event.code");
  if (!id || !kinds[id]) return null;

  const timeMs = Date.parse(ev.ts);
  if (!Number.isFinite(timeMs)) return null;

  const netbios = ctx.netbios;
  const domain = ctx.domain;
  // The computer that wrote the record (FQDN).
  const hostName = ev.hostname ?? r("host.name") ?? r("winlog.computer_name");
  const hostShort = hostName ? short(hostName) : "DC01";
  const computer = r("winlog.computer_name") && r("winlog.computer_name")!.includes(".")
    ? r("winlog.computer_name")!
    : hostName && hostName.includes(".") ? hostName : `${hostShort}.${domain}`;

  const email = ev.user_email ?? ev.user?.email;
  // The account the event is ABOUT (target). Keep the authored form verbatim (evidence).
  const samOf = (v?: string) => canon(v && v.includes("\\") ? v.split("\\").pop() : v);
  const targetSam = ed("TargetUserName") ?? samOf(r("user.name")) ?? (email ? email.split("@")[0] : undefined);
  const targetDomain = ed("TargetDomainName") ?? r("user.domain") ?? netbios;

  const srcIp = ev.src_ip ?? r("source.ip") ?? ed("IpAddress");
  // On a DC Kerberos/directory event Windows logs the IPv4-mapped form; member servers log plain IPv4.
  const dcKerbIp = (): string | undefined => {
    const a = ed("IpAddress") ?? srcIp;
    if (!a) return undefined;
    return a.startsWith("::ffff:") || !/^\d{1,3}(\.\d{1,3}){3}$/.test(a) ? a : `::ffff:${a}`;
  };

  // The caller (Subject) - on a logon/session event the local computer account.
  const subjectSid = ed("SubjectUserSid") ?? "S-1-5-18";
  const subjectName = ed("SubjectUserName") ?? `${hostShort}$`;
  const subjectDomain = ed("SubjectDomainName") ?? netbios;
  const subjectLogonId = ed("SubjectLogonId") ?? "0x3e7";

  const keyw = (ok: boolean) => (ok ? "0x8020000000000000" : "0x8010000000000000");
  const eventRecordID = recordId(ctx, hostShort, timeMs, ev.id);

  let provider = r("winlog.provider_name") ?? "Microsoft-Windows-Security-Auditing";
  let channel = "Security";
  let keywords = keyw(true);
  let data: Record<string, string> = {};

  switch (id) {
    case "4624": {
      const lt = ed("LogonType") ?? str(raw["logon.type"]) ?? "3";
      const authPkg = ed("AuthenticationPackageName") ?? r("authentication.protocol") ?? (lt === "3" ? "NTLM" : "Negotiate");
      const network = lt === "3";
      const logonProc = ed("LogonProcessName") ?? (authPkg === "Kerberos" ? "Kerberos" : authPkg === "NTLM" ? "NtLmSsp " : network ? "Kerberos" : "User32 ");
      const interactive = lt === "2" || lt === "7" || lt === "10" || lt === "11";
      const winlogon = lt === "2" || lt === "10" || lt === "11";
      data = {
        SubjectUserSid: network ? (ed("SubjectUserSid") ?? "S-1-0-0") : subjectSid,
        SubjectUserName: network ? (ed("SubjectUserName") ?? "-") : subjectName,
        SubjectDomainName: network ? (ed("SubjectDomainName") ?? "-") : subjectDomain,
        SubjectLogonId: network ? (ed("SubjectLogonId") ?? "0x0") : subjectLogonId,
        TargetUserSid: ed("TargetUserSid") ?? userSid(ctx, targetSam),
        TargetUserName: targetSam ?? "-",
        TargetDomainName: targetDomain,
        TargetLogonId: ed("TargetLogonId") ?? logonId(ctx, hostShort, targetSam ?? "-"),
        LogonType: lt,
        LogonProcessName: logonProc,
        AuthenticationPackageName: authPkg,
        WorkstationName: netbiosName(ed("WorkstationName")) ?? (interactive ? hostShort : "-"),
        // A console / unlock / cached logon is a new session each time: its own LogonGuid (two logons are never one record).
        LogonGuid: ed("LogonGuid") ?? (authPkg === "NTLM" ? "{00000000-0000-0000-0000-000000000000}"
          : LOCAL_LOGON.has(lt) ? curly(ctx.uuid(`${ev.id}:logonguid`).toUpperCase()) : curly(logonGuid(ctx, hostShort, targetSam ?? "-"))),
        TransmittedServices: ed("TransmittedServices") ?? "-",
        LmPackageName: ed("LmPackageName") ?? (authPkg === "NTLM" ? "NTLM V2" : "-"),
        KeyLength: ed("KeyLength") ?? (authPkg === "NTLM" ? "128" : "0"),
        // A service logon (type 5) is made by the Service Control Manager: services.exe, the same pid the
        // host's EDR / Sysmon records give it.
        // A console / Remote Desktop / cached logon (2, 10, 11) is made by winlogon.exe.
        ProcessId: ed("ProcessId") ?? (winlogon ? `0x${(procPid(ctx, { host: hostShort, os: "Win", timeMs }, { name: "winlogon.exe" }) ?? 0x2a4).toString(16)}` : interactive ? "0x1f0" : lt === "5" ? `0x${(procPid(ctx, { host: hostShort, os: "Win", timeMs }, { name: "services.exe" }) ?? 720).toString(16)}` : "0x0"),
        ProcessName: ed("ProcessName") ?? (winlogon ? "C:\\Windows\\System32\\winlogon.exe" : interactive ? "C:\\Windows\\System32\\svchost.exe" : lt === "5" ? "C:\\Windows\\System32\\services.exe" : "-"),
        IpAddress: ed("IpAddress") ?? srcIp ?? "-",
        IpPort: ed("IpPort") ?? (srcIp ? ephemeral(ctx, `${ev.id}:ip`) : "0"),
        ImpersonationLevel: ed("ImpersonationLevel") ?? "%%1833",
        RestrictedAdminMode: ed("RestrictedAdminMode") ?? "-",
        TargetOutboundUserName: ed("TargetOutboundUserName") ?? "-",
        TargetOutboundDomainName: ed("TargetOutboundDomainName") ?? "-",
        VirtualAccount: ed("VirtualAccount") ?? "%%1843",
        TargetLinkedLogonId: ed("TargetLinkedLogonId") ?? "0x0",
        ElevatedToken: ed("ElevatedToken") ?? "%%1843",
      };
      break;
    }
    case "4625": {
      keywords = keyw(false);
      const lt = ed("LogonType") ?? str(raw["logon.type"]) ?? "3";
      const authPkg = ed("AuthenticationPackageName") ?? r("authentication.protocol") ?? "NTLM";
      data = {
        SubjectUserSid: ed("SubjectUserSid") ?? "S-1-0-0",
        SubjectUserName: ed("SubjectUserName") ?? "-",
        SubjectDomainName: ed("SubjectDomainName") ?? "-",
        // A local attempt (batch, service, interactive) is made by the computer's own SYSTEM session:
        // Subject HOST$ with Logon ID 0x3e7. Only a network attempt has the NULL subject and 0x0.
        SubjectLogonId: ed("SubjectLogonId") ?? (ed("SubjectUserSid") === "S-1-5-18" || /\$$/.test(ed("SubjectUserName") ?? "") ? "0x3e7" : "0x0"),
        TargetUserSid: "S-1-0-0",
        TargetUserName: targetSam ?? "-",
        TargetDomainName: targetDomain,
        Status: (ed("Status") ?? "0xC000006D").toLowerCase(),
        FailureReason: ed("FailureReason") ?? "%%2313",
        SubStatus: (ed("SubStatus") ?? "0xC000006A").toLowerCase(),
        LogonType: lt,
        LogonProcessName: ed("LogonProcessName") ?? "NtLmSsp ",
        AuthenticationPackageName: authPkg,
        WorkstationName: netbiosName(ed("WorkstationName")) ?? "-",
        TransmittedServices: ed("TransmittedServices") ?? "-",
        LmPackageName: ed("LmPackageName") ?? "-",
        KeyLength: ed("KeyLength") ?? "0",
        // The caller process: when the row names its image, the pid the host's own records give it.
        ProcessId: ed("ProcessId") ?? (ed("ProcessName") && ed("ProcessName") !== "-"
          ? `0x${(procPid(ctx, { host: hostShort, os: "Win", timeMs }, { name: ed("ProcessName")!.split("\\").pop()!, path: ed("ProcessName") }) ?? 1180).toString(16)}`
          : "0x0"),
        ProcessName: ed("ProcessName") ?? "-",
        IpAddress: ed("IpAddress") ?? srcIp ?? "-",
        IpPort: ed("IpPort") ?? (srcIp ? ephemeral(ctx, `${ev.id}:ip`) : "0"),
      };
      break;
    }
    case "4634": {
      data = {
        TargetUserSid: ed("TargetUserSid") ?? userSid(ctx, targetSam),
        TargetUserName: targetSam ?? "-",
        TargetDomainName: targetDomain,
        TargetLogonId: ed("TargetLogonId") ?? logonId(ctx, hostShort, targetSam ?? "-"),
        LogonType: ed("LogonType") ?? str(raw["logon.type"]) ?? "3",
      };
      break;
    }
    case "4648": {
      // The Subject is the account that used the explicit credentials (a person's session), not SYSTEM.
      const actor = ed("SubjectUserName") ?? (email0 ? email0.split("@")[0] : `${hostShort}$`);
      data = {
        SubjectUserSid: ed("SubjectUserSid") ?? userSid(ctx, actor),
        SubjectUserName: actor,
        SubjectDomainName: subjectDomain,
        SubjectLogonId: ed("SubjectLogonId") ?? logonId(ctx, hostShort, actor),
        LogonGuid: ed("LogonGuid") ?? "{00000000-0000-0000-0000-000000000000}",
        TargetUserName: targetSam ?? "-",
        TargetDomainName: targetDomain,
        TargetLogonGuid: ed("TargetLogonGuid") ?? "{00000000-0000-0000-0000-000000000000}",
        TargetServerName: ed("TargetServerName") ?? r("destination.hostname") ?? "-",
        TargetInfo: ed("TargetInfo") ?? "-",
        ProcessId: ed("ProcessId") ?? "0x0",
        ProcessName: ed("ProcessName") ?? "-",
        IpAddress: ed("IpAddress") ?? srcIp ?? "-",
        IpPort: ed("IpPort") ?? (srcIp ? ephemeral(ctx, `${ev.id}:ip`) : "0"),
      };
      break;
    }
    case "4672": {
      const subj = targetSam ?? samOf(ed("SubjectUserName")) ?? "-";
      data = {
        SubjectUserSid: ed("SubjectUserSid") ?? userSid(ctx, subj),
        SubjectUserName: ed("SubjectUserName") ?? subj,
        SubjectDomainName: ed("SubjectDomainName") ?? (r("logon.type") === "5" || ed("SubjectDomainName") === "IIS APPPOOL" ? "NT AUTHORITY" : netbios),
        SubjectLogonId: ed("SubjectLogonId") ?? logonId(ctx, hostShort, subj),
        PrivilegeList: ed("PrivilegeList") ?? str(raw["privilege.names"]) ?? "SeSecurityPrivilege\n\t\t\tSeBackupPrivilege\n\t\t\tSeRestorePrivilege\n\t\t\tSeDebugPrivilege",
      };
      break;
    }
    case "4688": {
      const np = ev.process?.name ?? (ed("NewProcessName") ? ed("NewProcessName")!.split(/[\\/]/).pop() : undefined);
      const npPath = ed("NewProcessName") ?? ev.process?.path ?? (np ? `C:\\Windows\\System32\\${np}` : "-");
      const subj = targetSam ?? samOf(ed("SubjectUserName")) ?? "-";
      data = {
        SubjectUserSid: ed("SubjectUserSid") ?? userSid(ctx, subj),
        SubjectUserName: ed("SubjectUserName") ?? subj,
        SubjectDomainName: ed("SubjectDomainName") ?? netbios,
        SubjectLogonId: ed("SubjectLogonId") ?? logonId(ctx, hostShort, subj),
        NewProcessId: ed("NewProcessId") ?? (ev.process?.pid !== undefined ? `0x${ev.process.pid.toString(16)}` : "0x0"),
        NewProcessName: npPath,
        TokenElevationType: ed("TokenElevationType") ?? "%%1936",
        ProcessId: ed("ProcessId") ?? (ev.process?.parent_pid !== undefined ? `0x${ev.process.parent_pid.toString(16)}` : "0x0"),
        CommandLine: ed("CommandLine") ?? ev.process?.cmdline ?? "",
        TargetUserSid: ed("TargetUserSid") ?? "S-1-0-0",
        TargetUserName: ed("TargetUserName") === targetSam ? "-" : (ed("TargetUserName") ?? "-"),
        TargetDomainName: ed("TargetDomainName") === targetDomain && ed("NewProcessName") ? "-" : (ed("TargetDomainName") ?? "-"),
        TargetLogonId: ed("TargetLogonId") ?? "0x0",
        ParentProcessName: ed("ParentProcessName") ?? ev.process?.parent_name ?? r("process.parent.name") ?? "-",
        MandatoryLabel: ed("MandatoryLabel") ?? "S-1-16-8192",
      };
      break;
    }
    case "4697": {
      const subj = targetSam ?? samOf(ed("SubjectUserName")) ?? "-";
      data = {
        SubjectUserSid: ed("SubjectUserSid") ?? userSid(ctx, subj),
        SubjectUserName: ed("SubjectUserName") ?? subj,
        SubjectDomainName: ed("SubjectDomainName") ?? netbios,
        SubjectLogonId: ed("SubjectLogonId") ?? logonId(ctx, hostShort, subj),
        ServiceName: ed("ServiceName") ?? "-",
        ServiceFileName: ed("ServiceFileName") ?? "-",
        ServiceType: ed("ServiceType") ?? "0x10",
        ServiceStartType: ed("ServiceStartType") ?? "3",
        ServiceAccount: ed("ServiceAccount") ?? "LocalSystem",
      };
      break;
    }
    case "4720": case "4738": {
      const tgt = targetSam ?? ed("SamAccountName") ?? "-";
      const subj = samOf(ed("SubjectUserName")) ?? "-";
      const body: Record<string, string> = {
        TargetUserName: tgt,
        TargetDomainName: ed("TargetDomainName") ?? netbios,
        TargetSid: ed("TargetSid") ?? userSid(ctx, tgt),
        SubjectUserSid: ed("SubjectUserSid") ?? userSid(ctx, subj),
        SubjectUserName: ed("SubjectUserName") ?? subj,
        SubjectDomainName: ed("SubjectDomainName") ?? netbios,
        SubjectLogonId: ed("SubjectLogonId") ?? logonId(ctx, hostShort, subj),
        PrivilegeList: ed("PrivilegeList") ?? "-",
        SamAccountName: ed("SamAccountName") ?? tgt,
        DisplayName: ed("DisplayName") ?? tgt,
        UserPrincipalName: ed("UserPrincipalName") ?? `${tgt}@${domain}`,
        HomeDirectory: ed("HomeDirectory") ?? "-",
        HomePath: ed("HomePath") ?? "-",
        ScriptPath: ed("ScriptPath") ?? "-",
        ProfilePath: ed("ProfilePath") ?? "-",
        UserWorkstations: ed("UserWorkstations") ?? "-",
        PasswordLastSet: ed("PasswordLastSet") ?? "%%1794",
        AccountExpires: ed("AccountExpires") ?? "%%1794",
        PrimaryGroupId: ed("PrimaryGroupId") ?? "513",
        AllowedToDelegateTo: ed("AllowedToDelegateTo") ?? "-",
        OldUacValue: ed("OldUacValue") ?? "0x0",
        NewUacValue: ed("NewUacValue") ?? "0x15",
        UserAccountControl: ed("UserAccountControl") ?? "\n\t\t%%2080\n\t\t%%2082\n\t\t%%2084",
        UserParameters: ed("UserParameters") ?? "%%1793",
        SidHistory: ed("SidHistory") ?? "-",
        LogonHours: ed("LogonHours") ?? "%%1797",
      };
      data = id === "4738" ? { Dummy: "-", ...body } : body;
      break;
    }
    case "4722": case "4723": case "4724": case "4725": case "4726": case "4767": {
      const tgt = targetSam ?? "-";
      const subj = samOf(ed("SubjectUserName")) ?? "-";
      data = {
        TargetUserName: tgt,
        TargetDomainName: ed("TargetDomainName") ?? netbios,
        TargetSid: ed("TargetSid") ?? userSid(ctx, tgt),
        SubjectUserSid: ed("SubjectUserSid") ?? userSid(ctx, subj),
        SubjectUserName: ed("SubjectUserName") ?? subj,
        SubjectDomainName: ed("SubjectDomainName") ?? netbios,
        SubjectLogonId: ed("SubjectLogonId") ?? logonId(ctx, hostShort, subj),
        // 4723 (a user changing their own password) carries PrivilegeList; the 4722-family events do not.
        ...(id === "4723" ? { PrivilegeList: ed("PrivilegeList") ?? "-" } : {}),
      };
      break;
    }
    case "4728": case "4729": case "4732": case "4733": case "4756": case "4757": {
      const local = id === "4732" || id === "4733";
      const groupName = ed("TargetUserName") ?? str(raw["group.name"]) ?? "-";
      const memberSam = samOf(ed("MemberName")) ?? "-";
      const memberSid = ed("MemberSid") ?? userSid(ctx, memberSam.startsWith("CN=") ? memberSam.slice(3).split(",")[0] : memberSam);
      data = {
        MemberName: ed("MemberName") ?? (local ? "-" : "-"),
        MemberSid: memberSid,
        TargetUserName: groupName,
        TargetDomainName: ed("TargetDomainName") ?? (local ? "Builtin" : netbios),
        TargetSid: ed("TargetSid") ?? groupSid(ctx, groupName),
        SubjectUserSid: ed("SubjectUserSid") ?? userSid(ctx, samOf(ed("SubjectUserName"))),
        SubjectUserName: ed("SubjectUserName") ?? samOf(r("user.name")) ?? "-",
        SubjectDomainName: ed("SubjectDomainName") ?? netbios,
        SubjectLogonId: ed("SubjectLogonId") ?? logonId(ctx, hostShort, samOf(ed("SubjectUserName")) ?? "-"),
        PrivilegeList: ed("PrivilegeList") ?? "-",
      };
      break;
    }
    case "4740": {
      // The caller COMPUTER name sits in TargetDomainName (card §3.2) - carry the authored
      // CallerComputerName / source there (there is NO CallerComputerName field).
      // An authored TargetDomainName that is not the domain itself already IS the caller.
      const tdn = ed("TargetDomainName");
      const tdnIsCaller = !!tdn && ![netbios, domain, "-"].some(d => d.toUpperCase() === tdn.toUpperCase());
      // The caller is a computer NAME (the workstation the bad passwords came from), never \\<ip>.
      const authoredCaller = ed("CallerComputerName") ?? (tdnIsCaller ? tdn : undefined);
      const caller = netbiosName(authoredCaller && !/^\\\\/.test(authoredCaller) ? authoredCaller : undefined)
        ?? (!isDcName(hostShort) ? hostShort : undefined) ?? "-";
      const tgt = targetSam ?? "-";
      data = {
        TargetUserName: tgt,
        TargetDomainName: caller,
        TargetSid: ed("TargetSid") ?? userSid(ctx, tgt),
        // The lockout is written by the DC's own machine account (DC$, SYSTEM's session), whoever authored it.
        SubjectUserSid: "S-1-5-18",
        SubjectUserName: `${(isDcName(hostShort) ? hostShort : dcOf(ctx)).toUpperCase()}$`,
        SubjectDomainName: netbios,
        SubjectLogonId: "0x3e7",
      };
      break;
    }
    case "4768": {
      const status = (ed("Status") ?? "0x0").toLowerCase();
      keywords = keyw(status === "0x0");
      const tgt = targetSam ?? "-";
      data = {
        TargetUserName: tgt,
        TargetDomainName: ed("TargetDomainName") ?? netbios,
        TargetSid: ed("TargetSid") ?? userSid(ctx, tgt),
        ServiceName: ed("ServiceName") ?? "krbtgt",
        ServiceSid: ed("ServiceSid") ?? `S-1-5-21-${domainId(ctx)}-502`,
        TicketOptions: ed("TicketOptions") ?? "0x40810010",
        Status: status,
        TicketEncryptionType: (ed("TicketEncryptionType") ?? (status === "0x0" ? "0x12" : "0xffffffff")).toLowerCase(),
        PreAuthType: ed("PreAuthType") ?? "2",
        IpAddress: dcKerbIp() ?? "-",
        IpPort: ed("IpPort") ?? (srcIp ? ephemeral(ctx, `${ev.id}:ip`) : "0"),
        CertIssuerName: ed("CertIssuerName") ?? "",
        CertSerialNumber: ed("CertSerialNumber") ?? "",
        CertThumbprint: ed("CertThumbprint") ?? "",
      };
      break;
    }
    case "4886": case "4887": {
      // Written by the CA itself; the requester's own logon is not on this record.
      data = {
        RequestId: ed("RequestId") ?? String(ctx.int(`${ev.id}:reqid`, 1000, 90000)),
        Requester: ed("Requester") ?? `${netbios}\${targetSam ?? "-"}`,
        Attributes: ed("Attributes") ?? "",
        ...(id === "4887" ? {
          Disposition: ed("Disposition") ?? "3",
          SubjectKeyIdentifier: ed("SubjectKeyIdentifier") ?? ctx.hex(`${ev.id}:ski`, 40),
          Subject: ed("Subject") ?? `CN=${targetSam ?? "-"}`,
        } : {}),
      };
      break;
    }
    case "4769": {
      const status = (ed("Status") ?? "0x0").toLowerCase();
      keywords = keyw(status === "0x0");
      // TargetUserName is the requesting user as user@REALM.
      const reqUser = ed("TargetUserName") ?? (email ? `${email.split("@")[0]}@${domain.toUpperCase()}` : targetSam ?? "-");
      const svc = ed("ServiceName") ?? "-";
      data = {
        TargetUserName: reqUser,
        TargetDomainName: ed("TargetDomainName") ?? domain.toUpperCase(),
        ServiceName: svc,
        ServiceSid: ed("ServiceSid") ?? userSid(ctx, svc.replace(/\/.*$/, "").replace(/\$$/, "")),
        TicketOptions: ed("TicketOptions") ?? "0x40810000",
        TicketEncryptionType: (ed("TicketEncryptionType") ?? "0x12").toLowerCase(),
        IpAddress: dcKerbIp() ?? "-",
        IpPort: ed("IpPort") ?? (srcIp ? ephemeral(ctx, `${ev.id}:ip`) : "0"),
        Status: status,
        LogonGuid: ed("LogonGuid") ?? curly(logonGuid(ctx, hostShort, reqUser)),
        TransmittedServices: ed("TransmittedServices") ?? "-",
      };
      break;
    }
    case "4770": {
      const reqUser = ed("TargetUserName") ?? (email0 ? `${email0.split("@")[0]}@${domain.toUpperCase()}` : targetSam ?? "-");
      const svc = ed("ServiceName") ?? "krbtgt";
      data = {
        TargetUserName: reqUser,
        TargetDomainName: ed("TargetDomainName") ?? domain.toUpperCase(),
        ServiceName: svc,
        ServiceSid: ed("ServiceSid") ?? (svc === "krbtgt" ? `S-1-5-21-${domainId(ctx)}-502` : userSid(ctx, svc.replace(/\$$/, ""))),
        TicketOptions: ed("TicketOptions") ?? "0x10002",
        TicketEncryptionType: (ed("TicketEncryptionType") ?? "0x12").toLowerCase(),
        IpAddress: dcKerbIp() ?? "-",
        IpPort: ed("IpPort") ?? (srcIp ? ephemeral(ctx, `${ev.id}:ip`) : "0"),
      };
      break;
    }
    case "4771": {
      keywords = keyw(false);
      const tgt = targetSam ?? "-";
      data = {
        TargetUserName: tgt,
        TargetSid: ed("TargetSid") ?? userSid(ctx, tgt),
        ServiceName: ed("ServiceName") ?? `krbtgt/${domain.toUpperCase()}`,
        TicketOptions: ed("TicketOptions") ?? "0x40810010",
        Status: (ed("Status") ?? "0x18").toLowerCase(),
        PreAuthType: ed("PreAuthType") ?? "2",
        IpAddress: dcKerbIp() ?? "-",
        IpPort: ed("IpPort") ?? (srcIp ? ephemeral(ctx, `${ev.id}:ip`) : "0"),
        CertIssuerName: ed("CertIssuerName") ?? "",
        CertSerialNumber: ed("CertSerialNumber") ?? "",
        CertThumbprint: ed("CertThumbprint") ?? "",
      };
      break;
    }
    case "4776": {
      const status = (ed("Status") ?? "0x0").toLowerCase();
      keywords = keyw(status === "0x0");
      data = {
        PackageName: ed("PackageName") ?? "MICROSOFT_AUTHENTICATION_PACKAGE_V1_0",
        TargetUserName: targetSam ?? "-",
        Workstation: netbiosName(ed("Workstation") ?? r("destination.hostname")) ?? hostShort,
        Status: status,
      };
      break;
    }
    case "4662": {
      const subj = samOf(ed("SubjectUserName")) ?? samOf(r("user.name")) ?? "-";
      const ldap = str(raw["ldap.filter"]);
      data = {
        SubjectUserSid: ed("SubjectUserSid") ?? userSid(ctx, subj),
        SubjectUserName: ed("SubjectUserName") ?? subj,
        SubjectDomainName: ed("SubjectDomainName") ?? netbios,
        SubjectLogonId: ed("SubjectLogonId") ?? logonId(ctx, hostShort, subj),
        ObjectServer: ed("ObjectServer") ?? "DS",
        ObjectType: ed("ObjectType") ?? "%{19195a5b-6da0-11d0-afd3-00c04fd930c9}",
        ObjectName: ed("ObjectName") ?? `DC=${domain.split(".").join(",DC=")}`,
        OperationType: ed("OperationType") ?? "Object Access",
        HandleId: ed("HandleId") ?? "0x0",
        AccessList: ed("AccessList") ?? "%%7688\r\n\t\t\t\t",
        AccessMask: ed("AccessMask") ?? "0x100",
        Properties: ed("Properties") ?? "%%7688",
        AdditionalInfo: ed("AdditionalInfo") ?? (ldap ? `LDAP filter: ${ldap}` : "-"),
        AdditionalInfo2: ed("AdditionalInfo2") ?? "",
      };
      break;
    }
    case "5137": {
      const subj = samOf(ed("SubjectUserName")) ?? samOf(r("user.name")) ?? "-";
      data = {
        OpCorrelationID: ed("OpCorrelationID") ?? curly(ctx.uuid(`${ev.id}:opcorr`)),
        AppCorrelationID: ed("AppCorrelationID") ?? "-",
        SubjectUserSid: ed("SubjectUserSid") ?? userSid(ctx, subj),
        SubjectUserName: ed("SubjectUserName") ?? subj,
        SubjectDomainName: ed("SubjectDomainName") ?? netbios,
        SubjectLogonId: ed("SubjectLogonId") ?? logonId(ctx, hostShort, subj),
        DSName: ed("DSName") ?? domain,
        DSType: ed("DSType") ?? "%%14676",
        ObjectDN: ed("ObjectDN") ?? "-",
        ObjectGUID: ed("ObjectGUID") ?? curly(ctx.uuid(`${ev.id}:objguid`)),
        ObjectClass: ed("ObjectClass") ?? "-",
      };
      break;
    }
    case "5136": {
      const subj = samOf(ed("SubjectUserName")) ?? samOf(r("user.name")) ?? "-";
      data = {
        OpCorrelationID: ed("OpCorrelationID") ?? curly(ctx.uuid(`${ev.id}:opcorr`)),
        AppCorrelationID: ed("AppCorrelationID") ?? "-",
        SubjectUserSid: ed("SubjectUserSid") ?? userSid(ctx, subj),
        SubjectUserName: ed("SubjectUserName") ?? subj,
        SubjectDomainName: ed("SubjectDomainName") ?? netbios,
        SubjectLogonId: ed("SubjectLogonId") ?? logonId(ctx, hostShort, subj),
        DSName: ed("DSName") ?? domain,
        DSType: ed("DSType") ?? "%%14676",
        ObjectDN: ed("ObjectDN") ?? str(raw["ad.object_dn"]) ?? `DC=${domain.split(".").join(",DC=")}`,
        ObjectGUID: ed("ObjectGUID") ?? curly(ctx.uuid(`${ev.id}:objguid`)),
        ObjectClass: ed("ObjectClass") ?? "domainDNS",
        AttributeLDAPDisplayName: ed("AttributeLDAPDisplayName") ?? "gPLink",
        AttributeSyntaxOID: ed("AttributeSyntaxOID") ?? "2.5.5.12",
        AttributeValue: ed("AttributeValue") ?? str(raw["ad.new_value"]) ?? "-",
        OperationType: ed("OperationType") ?? "%%14674",
      };
      break;
    }
    case "1102": {
      provider = r("winlog.provider_name") ?? "Microsoft-Windows-Eventlog";
      const subj = samOf(ed("SubjectUserName")) ?? samOf(r("user.name")) ?? "-";
      data = {
        SubjectUserSid: ed("SubjectUserSid") ?? userSid(ctx, subj),
        SubjectUserName: ed("SubjectUserName") ?? subj,
        SubjectDomainName: ed("SubjectDomainName") ?? netbios,
        SubjectLogonId: ed("SubjectLogonId") ?? logonId(ctx, hostShort, subj),
      };
      break;
    }
    case "7045": {
      provider = "Service Control Manager";
      channel = "System";
      keywords = "0x8080000000000000";
      data = {
        ServiceName: ed("ServiceName") ?? r("task.name") ?? "-",
        ImagePath: ed("ImagePath") ?? "-",
        ServiceType: ed("ServiceType") ?? "user mode service",
        StartType: ed("StartType") ?? "demand start",
        AccountName: ed("AccountName") ?? "LocalSystem",
      };
      break;
    }
    case "4673": {
      const subj = samOf(ed("SubjectUserName")) ?? targetSam ?? "-";
      keywords = keyw((r("event.outcome") ?? "success") !== "failure");
      const pid = ed("ProcessId") ?? (ev.process?.pid !== undefined ? `0x${ev.process.pid.toString(16)}` : "0x0");
      data = {
        SubjectUserSid: ed("SubjectUserSid") ?? userSid(ctx, subj),
        SubjectUserName: ed("SubjectUserName") ?? subj,
        SubjectDomainName: ed("SubjectDomainName") ?? netbios,
        SubjectLogonId: ed("SubjectLogonId") ?? logonId(ctx, hostShort, subj),
        ObjectServer: ed("ObjectServer") ?? "NT Local Security Authority / Authentication Service",
        Service: ed("Service") ?? "LsaRegisterLogonProcess()",
        PrivilegeList: ed("PrivilegeList") ?? str(raw["privilege.names"]) ?? "SeTcbPrivilege",
        ProcessId: pid,
        ProcessName: ed("ProcessName") ?? ev.process?.path ?? "-",
      };
      break;
    }
    case "5140": case "5145": {
      const subj = samOf(ed("SubjectUserName")) ?? targetSam ?? "-";
      const ip = ed("IpAddress") ?? srcIp ?? "-";
      const share = ed("ShareName") ?? "\\\\*\\IPC$";
      data = {
        SubjectUserSid: ed("SubjectUserSid") ?? userSid(ctx, subj),
        SubjectUserName: ed("SubjectUserName") ?? subj,
        SubjectDomainName: ed("SubjectDomainName") ?? netbios,
        SubjectLogonId: ed("SubjectLogonId") ?? logonId(ctx, hostShort, subj),
        ObjectType: ed("ObjectType") ?? "File",
        IpAddress: ip,
        IpPort: ed("IpPort") ?? (ip !== "-" ? ephemeral(ctx, `${ev.id}:ip`) : "0"),
        ShareName: share,
        ShareLocalPath: ed("ShareLocalPath") ?? (/IPC\$$/i.test(share) ? "" : /ADMIN\$$/i.test(share) ? "\\??\\C:\\Windows" : /C\$$/i.test(share) ? "\\??\\C:\\" : "-"),
        ...(id === "5145" ? { RelativeTargetName: ed("RelativeTargetName") ?? (ev.file?.path ? ev.file.path.replace(/^[A-Za-z]:\\/, "") : "-") } : {}),
        AccessMask: ed("AccessMask") ?? "0x1",
        AccessList: ed("AccessList") ?? "%%4416\r\n\t\t\t\t",
        ...(id === "5145" ? { AccessReason: ed("AccessReason") ?? "-" } : {}),
      };
      break;
    }
    case "4663": {
      const subj = samOf(ed("SubjectUserName")) ?? targetSam ?? "-";
      data = {
        SubjectUserSid: ed("SubjectUserSid") ?? userSid(ctx, subj),
        SubjectUserName: ed("SubjectUserName") ?? subj,
        SubjectDomainName: ed("SubjectDomainName") ?? netbios,
        SubjectLogonId: ed("SubjectLogonId") ?? logonId(ctx, hostShort, subj),
        ObjectServer: ed("ObjectServer") ?? "Security",
        ObjectType: ed("ObjectType") ?? "File",
        ObjectName: ed("ObjectName") ?? ev.file?.path ?? "-",
        HandleId: ed("HandleId") ?? `0x${ctx.hex(`${ev.id}:handle`, 3)}`,
        AccessList: ed("AccessList") ?? "%%4416\r\n\t\t\t\t",
        AccessMask: ed("AccessMask") ?? "0x1",
        ProcessId: ed("ProcessId") ?? (ev.process?.pid !== undefined ? `0x${ev.process.pid.toString(16)}` : "0x4"),
        ProcessName: ed("ProcessName") ?? ev.process?.path ?? "-",
        ResourceAttributes: ed("ResourceAttributes") ?? "S:AI",
      };
      break;
    }
    case "4698": {
      const subj = samOf(ed("SubjectUserName")) ?? targetSam ?? "-";
      data = {
        SubjectUserSid: ed("SubjectUserSid") ?? userSid(ctx, subj),
        SubjectUserName: ed("SubjectUserName") ?? subj,
        SubjectDomainName: ed("SubjectDomainName") ?? netbios,
        SubjectLogonId: ed("SubjectLogonId") ?? logonId(ctx, hostShort, subj),
        TaskName: ed("TaskName") ?? r("task.name") ?? "-",
        TaskContent: ed("TaskContent") ?? "-",
        ...(ed("ClientProcessId") ? { ClientProcessId: ed("ClientProcessId")! } : {}),
        ...(ed("ParentProcessId") ? { ParentProcessId: ed("ParentProcessId")! } : {}),
        ...(ed("ClientProcessStartKey") ? { ClientProcessStartKey: ed("ClientProcessStartKey")! } : {}),
        ...(ed("RpcCallClientLocality") ? { RpcCallClientLocality: ed("RpcCallClientLocality")! } : {}),
        ...(ed("FQDN") ? { FQDN: ed("FQDN")! } : {}),
      };
      break;
    }
    case "6416": {
      data = {
        SubjectUserSid: ed("SubjectUserSid") ?? "S-1-5-18",
        SubjectUserName: ed("SubjectUserName") ?? `${hostShort}$`,
        SubjectDomainName: ed("SubjectDomainName") ?? netbios,
        SubjectLogonId: ed("SubjectLogonId") ?? "0x3e7",
        DeviceId: ed("DeviceId") ?? "-",
        DeviceDescription: ed("DeviceDescription") ?? "-",
        ClassId: ed("ClassId") ?? "-",
        ClassName: ed("ClassName") ?? "-",
        VendorIds: ed("VendorIds") ?? "-",
        CompatibleIds: ed("CompatibleIds") ?? "-",
        LocationInformation: ed("LocationInformation") ?? "-",
      };
      break;
    }
    default:
      return null;
  }

  coherence(id, data, { ctx, hostShort, netbios, email: email0 });
  // A record only the DC writes (Kerberos, lockout, directory changes) authored on another machine is
  // the DC's record: that machine is the client.
  let computerOut = computer;
  if (DC_ONLY.has(id) && !isDcName(hostShort)) {
    const dc = dcOf(ctx);
    computerOut = `${dc}.${domain}`;
    if (id === "4740") { data.SubjectUserName = `${dc}$`; }
  }

  // Coherence guard (Tal's diagnostic, 2026-10-03): a Windows event whose id requires fields the
  // authored event doesn't carry (a 4688 with no process, a 4625 with no target / logon type) is
  // not rendered natively - it would read as a broken record. It stays in the legacy view instead.
  const missing = (REQUIRED_FIELDS[id] ?? []).filter(k => { const v = data[k]; return v === undefined || v === "" || v === "-"; });
  if (missing.length) return null;

  const record: Record<string, unknown> = {
    EventID: Number(id),
    Computer: computerOut,
    TimeCreated: timeCreated(timeMs),
    Channel: channel,
    Provider: provider,
    EventRecordID: eventRecordID,
    Keywords: keywords,
    ...data,
  };
  return { sourceId: "windows_security", kind: id, format: "xml", record, rawLine: evtxXml(id, record, data, ctx, hostShort, timeMs), timeMs };
}

/** Records only a domain controller writes. */
const DC_ONLY = new Set(["4768", "4769", "4770", "4771", "4740", "4662", "5136", "5137"]);
/** The organization's DC (its short name). */
function dcOf(ctx: NativeCtx): string {
  return COMPANY_ASSETS[ctx.companyId]?.dc ?? "DC01";
}

/** The rule-level fixes every authored row gets (see the header). Mutates `data`. */
function coherence(id: string, data: Record<string, string>, o: { ctx: NativeCtx; hostShort: string; netbios: string; email?: string }): void {
  const { ctx, hostShort, netbios } = o;
  // Subject: a machine account is SYSTEM's session; a person carries their own SID and session.
  if (data.SubjectUserName !== undefined) {
    const name = data.SubjectUserName;
    if (/\$$/.test(name)) {
      if (name.toUpperCase() === `${netbios.toUpperCase()}$`) data.SubjectUserName = `${hostShort.toUpperCase()}$`;
      if (data.SubjectUserSid !== undefined) data.SubjectUserSid = "S-1-5-18";
      if (data.SubjectLogonId !== undefined) data.SubjectLogonId = "0x3e7";
    } else if (name !== "-" && !/^(system|local service|network service|anonymous logon)$/i.test(name)) {
      if (data.SubjectUserSid === undefined || ["S-1-5-18", "S-1-0-0", ""].includes(data.SubjectUserSid)) data.SubjectUserSid = userSid(ctx, name);
      if (data.SubjectLogonId !== undefined && (["0x0", "0x3e7"].includes(data.SubjectLogonId.toLowerCase()) || PLACEHOLDER_LUID.test(data.SubjectLogonId))) data.SubjectLogonId = logonId(ctx, hostShort, name);
    }
  }
  if (id === "4624" || id === "4625") {
    const lt = data.LogonType;
    const machine = { SubjectUserSid: "S-1-5-18", SubjectUserName: `${hostShort.toUpperCase()}$`, SubjectDomainName: netbios, SubjectLogonId: "0x3e7" };
    if (LOCAL_LOGON.has(lt)) {
      Object.assign(data, machine, { LogonProcessName: "User32 ", AuthenticationPackageName: "Negotiate", WorkstationName: hostShort.toUpperCase(), IpAddress: "127.0.0.1", IpPort: "0" });
      if (id === "4625") Object.assign(data, { ProcessName: "C:\\Windows\\System32\\svchost.exe", ProcessId: `0x${(procPid(ctx, { host: hostShort, os: "Win", timeMs: 0 }, { name: "svchost.exe" }) ?? 0x3cc).toString(16)}` });
    } else if (lt === "10") {
      Object.assign(data, { LogonProcessName: "User32 ", AuthenticationPackageName: "Negotiate" });
    } else if (lt === "5" || lt === "4") {
      Object.assign(data, machine, { LogonProcessName: "Advapi  ", AuthenticationPackageName: "Negotiate", WorkstationName: hostShort.toUpperCase(), IpAddress: "-", IpPort: "-",
        ProcessName: lt === "5" ? "C:\\Windows\\System32\\services.exe" : "C:\\Windows\\System32\\svchost.exe",
        ProcessId: `0x${(procPid(ctx, { host: hostShort, os: "Win", timeMs: 0 }, { name: lt === "5" ? "services.exe" : "svchost.exe" }) ?? 0x2d0).toString(16)}` });
      if (data.LmPackageName !== undefined) data.LmPackageName = "-";
      if (data.KeyLength !== undefined) data.KeyLength = "0";
    }
  }
  if (id === "4625") {
    const sub = (data.SubStatus ?? "").toLowerCase();
    const f = FAILURE_BY_SUBSTATUS[sub];
    if (f) { data.Status = f.status; data.FailureReason = f.reason; }
    else if (!/^%%\d+$/.test(data.FailureReason ?? "")) data.FailureReason = "%%2313";
  }
  if (id === "4769" || id === "4770") {
    const m = MACHINE_SPN.exec(data.ServiceName ?? "");
    if (m) { data.ServiceName = `${m[2].toUpperCase()}$`; data.ServiceSid = userSid(ctx, m[2]); }
  }
  // One account, one SID (QA: m.torres / j.chen / t.harris each with two domain SIDs across the feed): a named
  // domain account's SID is the organization's SID for that account, whatever a row authored. Groups keep theirs.
  const GROUP_EVENT = /^(4728|4729|4732|4733|4756|4757)$/.test(id);
  // A machine-local account (its realm is this computer) carries the computer's own SID: S-1-5-21-<machine id>-<RID>,
  // one machine id per computer, the RID as authored (500 for the built-in Administrator). A local member added to a
  // Builtin group is written with MemberName "-" and the same machine SID.
  const host = hostShort.toUpperCase();
  const machineHex = ctx.uuid(`${ctx.companyId}:${host}:machine-sid`).replace(/-/g, "");
  const machine = (rid: string) => `S-1-5-21-${[0, 1, 2].map(i => String(parseInt(machineHex.slice(i * 8, i * 8 + 8), 16) % 4_000_000_000)).join("-")}-${rid}`;
  const ridOf = (sid: string | undefined) => /^S-1-5-21-\d+-\d+-\d+-(\d+)$/.exec(sid ?? "")?.[1];
  const localKeys = new Set<string>();
  for (const [sidK, realmK] of [["SubjectUserSid", "SubjectDomainName"], ["TargetUserSid", "TargetDomainName"], ["TargetSid", "TargetDomainName"]] as const) {
    if (sidK === "TargetSid" && GROUP_EVENT) continue;
    const rid = ridOf(data[sidK]);
    if (rid && (data[realmK] ?? "").toUpperCase() === host) { data[sidK] = machine(rid); localKeys.add(sidK); }
  }
  if (GROUP_EVENT && data.MemberName === "-" && /^builtin$/i.test(data.TargetDomainName ?? "")) {
    const rid = ridOf(data.MemberSid);
    if (rid) { data.MemberSid = machine(rid); localKeys.add("MemberSid"); }
  }
  for (const [sidK, nameK] of [["SubjectUserSid", "SubjectUserName"], ["TargetUserSid", "TargetUserName"], ["TargetSid", "TargetUserName"], ["MemberSid", "MemberName"]] as const) {
    if (localKeys.has(sidK)) continue;
    const sid = data[sidK], name = data[nameK];
    if (sid === undefined || !/^S-1-5-21-/.test(sid) || !name || name === "-" || /[$@\\]|^CN=/i.test(name)) continue;
    if (sidK === "TargetSid" && GROUP_EVENT) continue;
    data[sidK] = userSid(ctx, name);
  }
}

/** The EVTX XML of the record (Security channel, or the System channel for 7045). */
function evtxXml(id: string, record: Record<string, unknown>, data: Record<string, string>, ctx: NativeCtx, hostShort: string, timeMs: number): string {
  const system = String(record.Channel) === "System";
  const provider = system
    ? `<Provider Name="Service Control Manager" Guid="{555908d1-a6d7-4695-8e1e-26931d2012f4}" EventSourceName="Service Control Manager"/>`
    : record.Provider === "Microsoft-Windows-Eventlog"
      ? `<Provider Name="Microsoft-Windows-Eventlog" Guid="{fc65ddd8-d6ef-4962-83d5-6e5cfe9ce148}"/>`
      : `<Provider Name="${xmlEsc(String(record.Provider))}" Guid="{54849625-5478-4994-a5ba-3e3b0328c30d}"/>`;
  const lsass = procPid(ctx, { host: hostShort, os: "Win", timeMs }, { name: system ? "services.exe" : "lsass.exe" }) ?? 0x2e4;
  const thread = ctx.int(`${ctx.companyId}:${hostShort}:${String(record.EventRecordID)}:tid`, 100, 3000) * 4;
  const sys = `<System>${provider}<EventID${system ? ` Qualifiers="16384"` : ""}>${id}</EventID><Version>${VERSION[id] ?? 0}</Version><Level>${system ? 4 : 0}</Level><Task>${system ? 0 : TASK[id] ?? 0}</Task><Opcode>0</Opcode><Keywords>${record.Keywords}</Keywords><TimeCreated SystemTime="${record.TimeCreated}"/><EventRecordID>${record.EventRecordID}</EventRecordID><Correlation/><Execution ProcessID="${lsass}" ThreadID="${thread}"/><Channel>${record.Channel}</Channel><Computer>${xmlEsc(String(record.Computer))}</Computer><Security/></System>`;
  const body = Object.entries(data).map(([k, v]) => `<Data Name="${k}">${xmlEsc(v)}</Data>`).join("");
  return `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">${sys}<EventData>${body}</EventData></Event>`;
}

/** Fields a given Event ID must carry to render as a coherent record. */
const REQUIRED_FIELDS: Record<string, string[]> = {
  "4624": ["TargetUserName", "LogonType"],
  "4625": ["TargetUserName", "LogonType", "Status"],
  "4634": ["TargetUserName"],
  "4648": ["TargetUserName"],
  "4672": ["SubjectUserName"],
  "4688": ["NewProcessName"],
  "4697": ["ServiceName"],
  "7045": ["ServiceName"],
  "4768": ["TargetUserName"],
  "4769": ["TargetUserName", "ServiceName"],
  "4770": ["TargetUserName", "ServiceName"],
  "4771": ["TargetUserName"],
  "4776": ["TargetUserName"],
  "4740": ["TargetUserName"],
  "4662": ["ObjectName"],
  "5136": ["ObjectDN"],
  "5137": ["ObjectDN"],
  "4720": ["TargetUserName"],
  "4722": ["TargetUserName"], "4723": ["TargetUserName"], "4724": ["TargetUserName"],
  "4725": ["TargetUserName"], "4726": ["TargetUserName"], "4738": ["TargetUserName"], "4767": ["TargetUserName"],
  "4728": ["TargetUserName"], "4729": ["TargetUserName"],
  "4732": ["TargetUserName"], "4733": ["TargetUserName"],
  "4756": ["TargetUserName"], "4757": ["TargetUserName"],
  "4673": ["SubjectUserName", "PrivilegeList"],
  "5140": ["SubjectUserName", "ShareName"], "5145": ["SubjectUserName", "ShareName", "RelativeTargetName"],
  "4663": ["SubjectUserName", "ObjectName"], "4698": ["TaskName"], "6416": ["DeviceId"],
};

// ── use cases (detections over the native Windows fields - no crypto) ─────────
const useCases: UseCase[] = [
  {
    id: "windows_security.password_spray", title: "Password spray - many accounts failing from one source",
    sourceId: "windows_security", kinds: ["4625", "4771"], severity: "high", mitre: ["T1110.003"],
    description: "One source produces authentication failures against multiple distinct accounts in a short window - the signature of a password spray, which stays under each account's lockout threshold. NTLM sprays leave 4625 on the member server; Kerberos sprays leave only 4771 (Status 0x18) on the DC.",
    logic: "SPL: (EventID=4625 Status=0xC000006D) OR (EventID=4771 Status=0x18) | stats dc(TargetUserName) as users by IpAddress bin=10m | where users>=2",
    match: { any: [
      { all: [{ field: "EventID", op: "eq", value: 4625 }, { field: "Status", op: "icontains", value: "0xc000006d" }] },
      { all: [{ field: "EventID", op: "eq", value: 4771 }, { field: "Status", op: "eq", value: "0x18" }] },
    ] },
    threshold: { groupBy: ["IpAddress"], distinct: "TargetUserName", count: 2, windowSec: 600 },
    falsePositives: ["A misconfigured service or scheduled task holding one stale credential (one account, not many).", "A shared kiosk after a company-wide password reset."],
  },
  {
    id: "windows_security.account_lockout_burst", title: "Multiple account lockouts from one caller (4740)",
    sourceId: "windows_security", kinds: ["4740"], severity: "medium", mitre: ["T1110"],
    description: "Several accounts lock out (4740) naming the same caller computer in a short window - brute force / spray reaching the lockout threshold.",
    logic: "SPL: EventID=4740 | stats dc(TargetUserName) as users by TargetDomainName bin=15m | where users>=2",
    match: { field: "EventID", op: "eq", value: 4740 },
    threshold: { groupBy: ["TargetDomainName"], distinct: "TargetUserName", count: 2, windowSec: 900 },
    falsePositives: ["A terminal server or app pool caching an expired service password locks several related accounts."],
  },
  {
    id: "windows_security.kerberoasting_rc4", title: "Kerberoasting - RC4 service tickets for many SPNs (4769)",
    sourceId: "windows_security", kinds: ["4769"], severity: "high", mitre: ["T1558.003"],
    description: "One source requests RC4-encrypted (0x17) service tickets for many distinct service accounts (SPN not ending in $, not krbtgt) in seconds - Kerberoasting to crack service-account passwords offline.",
    logic: "SPL: EventID=4769 TicketEncryptionType=0x17 Status=0x0 ServiceName!=\"*$\" ServiceName!=krbtgt | stats dc(ServiceName) as spns by IpAddress bin=5m | where spns>=3",
    match: { all: [
      { field: "EventID", op: "eq", value: 4769 },
      { field: "TicketEncryptionType", op: "eq", value: "0x17" },
      { field: "Status", op: "eq", value: "0x0" },
      { not: { field: "ServiceName", op: "endsWith", value: "$" } },
      { not: { field: "ServiceName", op: "startsWith", value: "krbtgt" } },
    ] },
    threshold: { groupBy: ["IpAddress"], distinct: "ServiceName", count: 3, windowSec: 300 },
    falsePositives: ["A legacy application that genuinely negotiates RC4 for one service account (single SPN, repeated)."],
  },
  {
    id: "windows_security.asrep_roasting", title: "AS-REP roasting - TGT issued without pre-authentication (4768)",
    sourceId: "windows_security", kinds: ["4768"], severity: "high", mitre: ["T1558.004"],
    description: "A TGT (4768) issued with PreAuthType 0 and Status 0x0 - the KDC handed out a ticket encrypted with the account's key with no proof of password, because the account has 'Do not require Kerberos preauthentication'. The attacker cracks it offline.",
    logic: "SPL: EventID=4768 PreAuthType=0 Status=0x0",
    match: { all: [{ field: "EventID", op: "eq", value: 4768 }, { field: "PreAuthType", op: "eq", value: "0" }, { field: "Status", op: "eq", value: "0x0" }] },
    falsePositives: ["A legacy account legitimately configured without pre-auth (inventory these and treat each as suspicious)."],
  },
  {
    id: "windows_security.dcsync", title: "DCSync - directory replication by a non-DC account (4662)",
    sourceId: "windows_security", kinds: ["4662"], severity: "critical", mitre: ["T1003.006"],
    description: "A 4662 with AccessMask 0x100 whose Properties include the DS-Replication-Get-Changes-All control-access right (1131f6ad-…) - pulling password hashes from the directory. Only domain controllers and the directory-sync account do this legitimately; any other subject is DCSync.",
    logic: "SPL: EventID=4662 AccessMask=0x100 Properties=\"*1131f6ad*\" NOT (SubjectUserName=\"*$\" OR SubjectUserName=\"MSOL_*\")",
    match: { all: [
      { field: "EventID", op: "eq", value: 4662 },
      { field: "AccessMask", op: "eq", value: "0x100" },
      { any: [
        { field: "Properties", op: "icontains", value: "1131f6ad" },
        { field: "Properties", op: "icontains", value: "1131f6aa" },
        { field: "Properties", op: "icontains", value: "89e95b76" },
      ] },
      { not: { field: "SubjectUserName", op: "endsWith", value: "$" } },
      { not: { field: "SubjectUserName", op: "startsWith", value: "MSOL_" } },
    ] },
    falsePositives: ["Entra Connect's MSOL_* sync account and the Entra Cloud Sync account (exclude by name)."],
  },
  {
    id: "windows_security.privileged_group_add", title: "Member added to a privileged domain group (4728/4756)",
    sourceId: "windows_security", kinds: ["4728", "4756", "4732"], severity: "high", mitre: ["T1098", "T1078.002"],
    description: "An account added to Domain Admins / Enterprise Admins / Schema Admins / Administrators / Group Policy Creator Owners. Verify against a change ticket - unplanned additions are privilege escalation or persistence.",
    logic: "SPL: EventID IN (4728,4756,4732) TargetSid IN (*-512,*-519,*-518,*-520,S-1-5-32-544)",
    match: { any: [
      { field: "TargetSid", op: "endsWith", value: "-512" },
      { field: "TargetSid", op: "endsWith", value: "-519" },
      { field: "TargetSid", op: "endsWith", value: "-518" },
      { field: "TargetSid", op: "endsWith", value: "-520" },
    ] },
    falsePositives: ["A planned administrator onboarding under an approved change ticket."],
  },
  {
    id: "windows_security.audit_log_cleared", title: "Security audit log cleared (1102)",
    sourceId: "windows_security", kinds: ["1102"], severity: "high", mitre: ["T1685.005"],
    description: "The Security event log was cleared (1102). Rare in normal operations and a classic anti-forensics step after hands-on-keyboard activity - correlate with what happened just before on the same host.",
    logic: "SPL: EventID=1102",
    match: { field: "EventID", op: "eq", value: 1102 },
    falsePositives: ["A sanctioned log-rotation or re-imaging task clearing logs (should run as a service / scheduled task, not an interactive admin)."],
  },
  {
    id: "windows_security.service_install_suspicious", title: "Suspicious service installed (7045/4697)",
    sourceId: "windows_security", kinds: ["7045", "4697"], severity: "high", mitre: ["T1543.003", "T1569.002"],
    description: "A new service whose binary runs from a temp / user-writable path, via cmd/powershell, or over an admin share - the PsExec / Impacket / Cobalt-Strike remote-execution and persistence pattern.",
    logic: "SPL: (EventID=7045 OR EventID=4697) (ImagePath=\"*\\\\Temp\\\\*\" OR ImagePath=\"*powershell*\" OR ImagePath=\"*%COMSPEC%*\" OR ImagePath=\"*ADMIN$*\" OR ServiceFileName=\"*\\\\Temp\\\\*\")",
    match: { any: [
      { field: "ImagePath", op: "regex", value: "\\\\(Temp|Users\\\\Public|ProgramData)\\\\|powershell|%COMSPEC%|cmd\\.exe|ADMIN\\$|\\\\\\\\127\\.0\\.0\\.1" },
      { field: "ServiceFileName", op: "regex", value: "\\\\(Temp|Users\\\\Public|ProgramData)\\\\|powershell|%COMSPEC%|cmd\\.exe|ADMIN\\$" },
    ] },
    falsePositives: ["Some legitimate software installs a helper service from ProgramData - confirm the publisher and signature."],
  },
  {
    id: "windows_security.account_created", title: "New domain account created (4720)",
    sourceId: "windows_security", kinds: ["4720"], severity: "medium", mitre: ["T1136.002"],
    description: "A new user account was created (4720). Benign under an onboarding ticket; suspicious when the creator is itself a freshly-created or compromised admin, or when the account is added to a privileged group moments later.",
    logic: "SPL: EventID=4720 | lookup onboarding_tickets SamAccountName OUTPUT ticket | where isnull(ticket)",
    match: { field: "EventID", op: "eq", value: 4720 },
    falsePositives: ["Routine HR onboarding performed by the service desk under an approved request."],
  },
  {
    id: "windows_security.external_rdp_logon", title: "Interactive/RDP logon from a non-corporate address (4624 type 10/2)",
    sourceId: "windows_security", kinds: ["4624"], severity: "high", mitre: ["T1021.001", "T1133"],
    description: "A RemoteInteractive (RDP, type 10) or Interactive (type 2) logon whose IpAddress is outside the corporate ranges - direct RDP exposure or a stolen credential used from the internet.",
    logic: "SPL: EventID=4624 LogonType IN (2,10) NOT (IpAddress=10.0.0.0/8 OR IpAddress=172.16.0.0/12 OR IpAddress=192.168.0.0/16 OR IpAddress=\"-\" OR IpAddress=\"0.0.0.0\")",
    match: { all: [
      { field: "EventID", op: "eq", value: 4624 },
      { any: [{ field: "LogonType", op: "eq", value: "10" }, { field: "LogonType", op: "eq", value: "2" }] },
      { field: "IpAddress", op: "notCidr", value: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"] },
      { not: { field: "IpAddress", op: "in", value: ["-", "0.0.0.0", "::1"] } },
    ] },
    falsePositives: ["An administrator connecting over a VPN that hands out public-looking addresses, or a jump host with a routable address."],
  },
  {
    id: "windows_security.sedebug_privilege_assigned", title: "SeDebugPrivilege assigned to a logon (4672)",
    sourceId: "windows_security", kinds: ["4672"], severity: "low", mitre: ["T1134", "T1003.001"],
    description: "A logon session was granted SeDebugPrivilege - needed to read another process's memory (e.g. LSASS). Expected for tier-0 admins and some agents; worth a glance for an account that should not have it.",
    logic: "SPL: EventID=4672 PrivilegeList=\"*SeDebugPrivilege*\"",
    match: { all: [{ field: "EventID", op: "eq", value: 4672 }, { field: "PrivilegeList", op: "icontains", value: "SeDebugPrivilege" }] },
    falsePositives: ["Domain admins, backup agents and EDR sensors legitimately hold SeDebugPrivilege."],
  },
];

// ── companions: the authentication burst a story row closes ──────────────────

/**
 * A burst of failed logons a story attaches to the one row the feed shows of it (`_burst` on the event:
 * a password spray's 4740 lockout). The feed re-times each row onto its own slot, so the attempts ride
 * on that row, timed relative to it (`at`, seconds, negative = before), and the investigation tables
 * hold the whole burst at its real pace. Each attempt is the 4625 the member server `host` logged
 * (network logon, NTLM, the client's WorkstationName and address) and, with `dc`, the 4776 credential
 * validation the row's own host (the domain controller) logged for it. `user` is the account
 * (sAMAccountName or UPN: the UPN keeps a re-homed organization's people the same as everywhere else).
 * `status` defaults to a bad password (0xC000006D / 0xC000006A); 0xC0000234 is a locked account and
 * 0x0 the guess that worked (a 4624 network logon instead of the 4625).
 * The burst names no domain or DC by name: the row's host and the rendering identity give them, so a
 * story moved to another organization keeps one DC and one domain.
 */
export interface AuthBurst {
  host?: string; dc?: boolean; ip: string; workstation?: string;
  attempts: { at: number; user: string; status?: string; subStatus?: string }[];
}
const burstOf = (ev: TelemetryEvent): AuthBurst | undefined => (ev as TelemetryEvent & { _burst?: AuthBurst })._burst;

/** EventRecordID, as fromTelemetry derives it for a row with none authored. */
const recordIdOf = (ctx: NativeCtx, host: string, id: string) => ctx.int(`${ctx.companyId}:${short(host).toLowerCase()}:winsec:rec:${id}`, 1_000_000, 90_000_000);

function companions(ev: TelemetryEvent, ctx: NativeCtx): NativeLog[] {
  const b = burstOf(ev);
  const t0 = Date.parse(ev.ts);
  if (!b?.attempts?.length || !Number.isFinite(t0)) return [];
  const attempts = [...b.attempts].sort((x, y) => x.at - y.at);
  // Record ids climb on each host (other events in between): the DC's run ends below the row's own id
  // when the row was written there, the member server's run starts at its own stable base.
  const step = (seed: string) => ctx.int(seed, 3, 41);
  const span = attempts.length * 41;
  const dc = b.dc ? ev.hostname : undefined;
  let dcRec = dc ? Math.max(1_000, recordIdOf(ctx, dc, ev.id) - 1 - span) : 0;
  // The member server's run starts low in the id range, so a later row of the same story on that
  // server (its own id drawn from the full range) almost always reads as written after the burst.
  let hostRec = b.host ? ctx.int(`${ctx.companyId}:${short(b.host).toLowerCase()}:winsec:burst`, 1_000_000, 1_400_000) : 0;
  const out: NativeLog[] = [];
  attempts.forEach((a, i) => {
    const sam = a.user.split("@")[0].split("\\").pop()!;
    const ms = t0 + Math.round(a.at * 1000);
    const status = (a.status ?? "0xC000006D").toUpperCase().replace(/^0X/, "0x");
    const ok = status === "0x0";
    const locked = status.toLowerCase() === "0xc0000234";
    const sub = locked ? "0x0" : (a.subStatus ?? "0xC000006A");
    const base = { source: "ad" as const, vendor: "Windows Security", event_type: ok ? "auth_success" as const : "auth_failure" as const, src_ip: b.ip };
    if (dc) {
      dcRec += step(`${ev.id}:burst:${i}:dcstep`);
      const v = fromTelemetry({ ...base, id: `${ev.id}:burst:${i}:4776`, ts: new Date(ms - 40).toISOString(), hostname: dc,
        raw: { "event.code": "4776", "winlog.record_id": String(dcRec), "winlog.event_data.TargetUserName": sam,
          "winlog.event_data.Workstation": b.workstation ?? "-", "winlog.event_data.Status": ok || locked ? status : sub } } as TelemetryEvent, ctx);
      if (v) out.push(v);
    }
    if (b.host && ok) {
      // The guess that worked: the NLA network logon (type 3) the RDP session is then built on.
      hostRec += step(`${ev.id}:burst:${i}:hoststep`);
      const v = fromTelemetry({ ...base, id: `${ev.id}:burst:${i}:4624`, ts: new Date(ms).toISOString(), hostname: b.host,
        raw: { "event.code": "4624", "winlog.record_id": String(hostRec),
          "winlog.event_data.TargetUserName": sam, "winlog.event_data.TargetDomainName": ctx.netbios,
          "winlog.event_data.TargetLogonId": `0x${ctx.hex(`${ev.id}:burst:${i}:luid`, 6).toUpperCase()}`,
          "winlog.event_data.LogonType": "3", "winlog.event_data.LogonProcessName": "NtLmSsp ", "winlog.event_data.AuthenticationPackageName": "NTLM",
          "winlog.event_data.WorkstationName": b.workstation ?? "-", "winlog.event_data.IpAddress": b.ip, "winlog.event_data.IpPort": "0" } } as TelemetryEvent, ctx);
      if (v) out.push(v);
    } else if (b.host) {
      hostRec += step(`${ev.id}:burst:${i}:hoststep`);
      const v = fromTelemetry({ ...base, id: `${ev.id}:burst:${i}:4625`, ts: new Date(ms).toISOString(), hostname: b.host,
        raw: { "event.code": "4625", "winlog.record_id": String(hostRec),
          "winlog.event_data.TargetUserName": sam, "winlog.event_data.TargetDomainName": ctx.netbios,
          "winlog.event_data.Status": status, "winlog.event_data.SubStatus": sub, "winlog.event_data.FailureReason": locked ? "%%2307" : "%%2313",
          "winlog.event_data.LogonType": "3", "winlog.event_data.LogonProcessName": "NtLmSsp ", "winlog.event_data.AuthenticationPackageName": "NTLM",
          "winlog.event_data.WorkstationName": b.workstation ?? "-", "winlog.event_data.IpAddress": b.ip, "winlog.event_data.IpPort": "0" } } as TelemetryEvent, ctx);
      if (v) out.push(v);
    }
  });
  return out;
}

export const source: NativeSource = {
  companions,
  schema: {
    sourceId: "windows_security", category: "onprem_ad", card: "windows-security.md", product: "Windows Security",
    format: "xml", vendorMatch: ["windows security", "windows terminalservices", "microsoft-windows-security", "active directory"], telemetrySources: ["ad", "windows_security"], kinds,
  },
  fromTelemetry,
  useCases,
};
