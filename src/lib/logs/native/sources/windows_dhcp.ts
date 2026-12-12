/**
 * Windows Server DHCP audit log (card: docs/log-schemas/net-windows-dhcp.md).
 *
 * The DHCP Server role writes one comma-separated line per event to %windir%\System32\dhcp\DhcpSrvLog-<Day>.log. The
 * IPv4 header of Windows Server 2012 and later (https://docs.nxlog.com/integrate/windows-dhcp-server.html; field
 * meaning and event ids: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/dd759178(v=ws.11)):
 *   ID,Date,Time,Description,IP Address,Host Name,MAC Address,User Name, TransactionID, QResult,Probationtime,
 *   CorrelationID,Dhcid,VendorClass(Hex),VendorClass(ASCII),UserClass(Hex),UserClass(ASCII),RelayAgentInformation,DnsRegError.
 * Date is MM/DD/YY and Time HH:MM:SS in the server's local time; the MAC address is 12 hex digits with no separators.
 * Event ids used here: 10 (a new IP address was leased to a client), 11 (a lease was renewed by a client),
 * 12 (a lease was released by a client), 15 (a lease was denied).
 *
 * Text-native: `record` is the flat line keyed by the header's own names; `rawLine` is the CSV line.
 */
import type { TelemetryEvent } from "@/lib/sim/types";
import type { KindSchema, NativeCtx, NativeLog, NativeSource, UseCase } from "../types";

type Rec = Record<string, unknown>;

export const DHCP_HEADER = ["ID", "Date", "Time", "Description", "IP Address", "Host Name", "MAC Address", "User Name", "TransactionID", "QResult", "Probationtime",
  "CorrelationID", "Dhcid", "VendorClass(Hex)", "VendorClass(ASCII)", "UserClass(Hex)", "UserClass(ASCII)", "RelayAgentInformation", "DnsRegError"];
const DESCRIPTION: Record<string, string> = { "10": "Assign", "11": "Renew", "12": "Release", "15": "NACK" };
const TYPE_TO_ID: Record<string, string> = { new_lease: "10", assign: "10", renew: "11", release: "12", nack: "15", deny: "15" };
const KIND: KindSchema = { required: DHCP_HEADER.slice(0, 7), optional: DHCP_HEADER.slice(7) };

export function kindOf(r: Rec): string | null { return typeof r.ID === "string" && DESCRIPTION[r.ID] && "MAC Address" in r ? "audit" : null; }
export function isWindowsDhcp(ev: TelemetryEvent): boolean { return (ev.source as string) === "dhcp" && /windows dhcp/i.test(ev.vendor ?? ""); }

const s = (v: unknown) => (v === undefined || v === null ? "" : String(v));

/** Local wall-clock parts of `ms` in the server's zone. */
function localParts(ms: number, tz: string): { date: string; time: string } {
  const f = new Intl.DateTimeFormat("en-US", { timeZone: tz, year: "2-digit", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23" });
  const p = Object.fromEntries(f.formatToParts(new Date(ms)).map(x => [x.type, x.value]));
  return { date: `${p.month}/${p.day}/${p.year}`, time: `${p.hour}:${p.minute}:${p.second}` };
}

function fromTelemetry(ev: TelemetryEvent, ctx: NativeCtx): NativeLog | null {
  if (!isWindowsDhcp(ev)) return null;
  const r = (ev.raw ?? {}) as Rec;
  const timeMs = Date.parse(ev.ts);
  const id = s(r["event.code"]) || TYPE_TO_ID[s(r["dhcp.event_type"]).toLowerCase()] || "";
  const ip = s(r["dhcp.client_ip"]) || ev.src_ip || "";
  const mac = s(r["dhcp.mac"]).replace(/[^0-9a-f]/gi, "").toUpperCase();
  if (!Number.isFinite(timeMs) || !DESCRIPTION[id] || !ip || mac.length !== 12) return null;
  const host = s(r["dhcp.client_hostname"]) || ev.hostname || "";
  // A domain member registers its full name.
  const fqdn = host && !host.includes(".") ? `${host}.${ctx.domain}` : host;
  const { date, time } = localParts(timeMs, ctx.timeZone);
  const record: Rec = {
    ID: id, Date: date, Time: time, Description: DESCRIPTION[id], "IP Address": ip, "Host Name": fqdn, "MAC Address": mac,
    "User Name": "", TransactionID: String(ctx.int(`${ev.id}:dhcpxid`, 100_000_000, 4_294_967_295)), QResult: "0", Probationtime: "", CorrelationID: "", Dhcid: "",
    "VendorClass(Hex)": "0x4D53465420352E30", "VendorClass(ASCII)": "MSFT 5.0", "UserClass(Hex)": "", "UserClass(ASCII)": "", RelayAgentInformation: "", DnsRegError: "0",
  };
  const rawLine = DHCP_HEADER.map(k => s(record[k])).join(",");
  return { sourceId: "windows_dhcp", kind: "audit", format: "csv", record, rawLine, timeMs };
}

const useCases: UseCase[] = [
  {
    id: "windows_dhcp.new-device-lease", title: "New lease to a device that names itself like a default install",
    sourceId: "windows_dhcp", severity: "low", mitre: ["T1200"],
    description: "Event 10 (Assign) for a host name that follows Windows' default pattern (DESKTOP-xxxxxxx, WIN-xxxxxxxxxxx): a machine that was never joined or renamed by IT, on a network where every managed PC follows the naming standard.",
    logic: "SPL: sourcetype=\"MSAD:NT6:DHCP\" ID=10 | regex \"Host Name\"=\"^(DESKTOP|WIN)-[A-Z0-9]{7,}\"",
    match: { all: [{ field: "ID", op: "eq", value: "10" }, { field: "Host Name", op: "regex", value: "^(DESKTOP|WIN)-[A-Z0-9]{7,}" }] },
    falsePositives: ["A new laptop being imaged by IT before it is renamed"],
  },
  {
    id: "windows_dhcp.mac-many-names", title: "One MAC address leasing under several host names",
    sourceId: "windows_dhcp", severity: "medium", mitre: ["T1036"],
    description: "The same MAC Address asking for leases under different Host Name values within a day. A device that changes its name is either being reinstalled or trying to look like something else.",
    logic: "SPL: sourcetype=\"MSAD:NT6:DHCP\" ID IN (10,11) | stats dc(\"Host Name\") as names by \"MAC Address\" | where names > 1",
    match: { field: "ID", op: "in", value: ["10", "11"] },
    threshold: { groupBy: ["MAC Address"], count: 2, windowSec: 86_400, distinct: "Host Name" },
    falsePositives: ["A reinstalled PC keeping its network card"],
  },
];

export const source: NativeSource = {
  schema: { sourceId: "windows_dhcp", category: "dhcp", card: "net-windows-dhcp.md", product: "Windows DHCP Server", format: "csv",
    vendorMatch: ["windows dhcp"], telemetrySources: ["dhcp"], kinds: { audit: KIND } },
  fromTelemetry,
  useCases,
};
