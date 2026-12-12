/**
 * One place and one network per address (engine wave B, intel geo slice): the registry every documentation
 * address (RFC 5737: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, the ranges every attacker, partner and
 * staff-home address of the platform comes from) is looked up in, per company, and the pass that writes that
 * place on every row that carries the address.
 *
 * Before it, each consumer answered "where is this address" on its own: a row's authored geo, the shared map
 * (knownGeoForIp), the firewall's GeoIP fallback (an octet-based country), the identity modules' fallback (the
 * company's head office and its home ISP), so one address read "United Kingdom" on a FortiGate record and
 * "Israel, HOT-NET" on the GuardDuty finding beside it, and an address drawn by the variation layer for two
 * stories read Germany in one training and the Netherlands in the next. Now the place is decided once:
 *
 *   1. the company's own office egress: the office (and the head office's carrier);
 *   2. an address that stands for a known network (docAddresses.ts: a Tor exit, a commercial VPN);
 *   3. what the company's own noise states for it (a person's home ISP, a partner), majority of rows; an
 *      address the noise uses without a place is a local party: the head office's country and carrier;
 *   4. what the story catalog states for it (majority over every story row that names it); an address only
 *      benign rows use without a place is local too;
 *   5. else a place derived from the address alone (the platform map's 203.0.113.0/24 hubs, and a list of the
 *      countries the stories' attackers come from for the other two ranges), with that country's network.
 *
 * placeRows() then gives every row that carries such an address that place: the typed geo (country, city,
 * coordinates, ASN, AS org, ISP) and every raw key that states the country, city or network of that side of
 * the row, so the native records, the feed enrichment and the threat-intel lookup (which reads the rows)
 * agree. The variation layer draws a new attacker address only where the registry puts it in the country the
 * story says (variation.ts).
 */
import type { TelemetryEvent } from "./types";
import { DOC_ADDRESS_PLACES, docOwnerOfIp } from "./docAddresses";
import { COMPANY_ASSETS } from "./companyProfilesMeta";
import { KNOWN_GEO, knownGeoForIp } from "@/lib/geo/resolveGeo";
import { PLACES } from "@/lib/geo/docGeo";
import { COMPANY_HQ, COUNTRIES, HOME_CARRIERS, countryInfo, type CountryInfo } from "@/lib/logs/native/sources/_identity-common";
import { asnInfo } from "@/lib/edr/ipOwners";

export interface AddressPlace {
  country: string; iso: string; city: string; lat: number; lon: number;
  asn: number; asOrg: string; isp: string;
}

const DOC = /^(?:192\.0\.2|198\.51\.100|203\.0\.113)\.\d{1,3}$/;
/** A documentation address (the only addresses this registry places). */
export const isDocAddress = (ip?: string | null): ip is string => !!ip && DOC.test(ip);

/**
 * Where an unplaced 192.0.2.x / 198.51.100.x address is (by its last octet): hosting and access networks the stories'
 * attackers use, so the variation layer finds a fresh address in the country a story says. (203.0.113.x keeps the
 * platform map's four hosting hubs, knownGeoForIp, which the rows without an address field still read.)
 */
const HUBS = ["US", "NL", "DE", "GB", "FR", "SG", "RU", "RO", "UA", "NG", "BG", "MD", "PL", "SE", "IN", "BR", "HK", "TR", "CN", "IR"];

const lc = (s?: string) => (s ?? "").toLowerCase();
const fromCountry = (c: CountryInfo, city?: string, lat?: number, lon?: number): AddressPlace => ({
  country: c.name, iso: c.iso, city: city ?? c.city, lat: lat ?? c.lat, lon: lon ?? c.lon, asn: c.asn, asOrg: c.asOrg, isp: c.isp,
});

// ── What rows state about an address ───────────────────────────────────────────

/** Raw keys of the row's source (client) side, by what they state. */
const SRC_COUNTRY = ["source.geo.country_name", "source.geo.country_iso_code", "GeoLocation.country_name", "data.srccountry",
  "okta.client.geographicalContext.country", "azure.signinlogs.properties.location.countryOrRegion", "azure.signinlogs.location.country_or_region",
  "aws.guardduty.service.action.awsApiCallAction.remoteIpDetails.country.countryName", "github.geo.country_code", "httpRequest.country",
  "azure.location.country", "ExtendedProperties.Source Country", "properties.clientCountry", "finding.access.callerIpGeo.regionCode",
  "additional_data.src_data.geo_info.country"];
const SRC_CITY = ["source.geo.city_name", "GeoLocation.city_name", "okta.client.geographicalContext.city", "azure.signinlogs.properties.location.city",
  "azure.signinlogs.location.city", "aws.guardduty.service.action.awsApiCallAction.remoteIpDetails.city.cityName", "github.geo.city", "azure.location.city"];
const SRC_LAT = ["source.geo.location.lat", "GeoLocation.latitude", "GeoLocation.location.lat", "azure.signinlogs.properties.location.geoCoordinates.latitude",
  "aws.guardduty.service.action.awsApiCallAction.remoteIpDetails.geoLocation.lat"];
const SRC_LON = ["source.geo.location.lon", "GeoLocation.longitude", "GeoLocation.location.lon", "azure.signinlogs.properties.location.geoCoordinates.longitude",
  "aws.guardduty.service.action.awsApiCallAction.remoteIpDetails.geoLocation.lon"];
const SRC_ASN = ["okta.securityContext.asNumber", "azure.signinlogs.properties.autonomousSystemNumber", "aws.guardduty.service.action.awsApiCallAction.remoteIpDetails.organization.asn",
  "source.as.number"];
const SRC_ORG = ["okta.securityContext.asOrg", "aws.guardduty.service.action.awsApiCallAction.remoteIpDetails.organization.asnOrg", "source.as.organization.name",
  "ExtendedProperties.SourceASOrg", "additional_data.src_data.geo_info.org"];
const SRC_ISP = ["okta.securityContext.isp", "aws.guardduty.service.action.awsApiCallAction.remoteIpDetails.organization.isp"];
/** Region / state of the source side (Entra location.state, Okta geographicalContext.state). */
const SRC_STATE = ["azure.signinlogs.properties.location.state", "GeoLocation.region_name", "okta.client.geographicalContext.state"];
const DST_COUNTRY = ["destination.geo.country_name", "destination.geo.country_iso_code", "data.dstcountry"];
const DST_CITY = ["destination.geo.city_name"];

const OFFICE_IPS = new Set(Object.values(COMPANY_ASSETS).map(a => a.office?.ip).filter((x): x is string => !!x));
const PRIVATE = /^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|127\.)/;
/**
 * The address a row's typed geo describes (the far end, as the feed and the threat-intel lookup read it): the
 * source when it is a public address other than a company's office egress, else a public destination, else the
 * source. One rule for the pass below and for every reader (ipOwners statedNetFacts).
 */
export function geoAddressOf(e: Pick<TelemetryEvent, "src_ip" | "dst_ip">): string | undefined {
  const pub = (ip?: string) => !!ip && /^\d{1,3}(\.\d{1,3}){3}$/.test(ip) && !PRIVATE.test(ip);
  if (pub(e.src_ip) && !OFFICE_IPS.has(e.src_ip!)) return e.src_ip;
  if (pub(e.dst_ip)) return e.dst_ip;
  return pub(e.src_ip) ? e.src_ip : undefined;
}
/** The side of the row whose documentation address its typed geo describes. */
function geoSide(e: TelemetryEvent): "src" | "dst" | null {
  const ip = geoAddressOf(e);
  if (!isDocAddress(ip)) return null;
  return ip === e.src_ip ? "src" : "dst";
}

interface Stated { country?: CountryInfo; city?: string; lat?: number; lon?: number; asn?: number; asOrg?: string; isp?: string }
const num = (v: unknown) => (typeof v === "number" ? v : typeof v === "string" && v.trim() !== "" && Number.isFinite(Number(v.replace(/^AS/i, ""))) ? Number(v.replace(/^AS/i, "")) : undefined);
const str = (v: unknown) => (typeof v === "string" && v.trim() ? v.trim() : undefined);
function first(raw: Record<string, unknown>, keys: string[]): unknown {
  for (const k of keys) if (raw[k] !== undefined && raw[k] !== null && raw[k] !== "") return raw[k];
  return undefined;
}

/** What one row states about `ip` (its typed geo when that describes `ip`, then the raw keys of `ip`'s side). */
function statedBy(e: TelemetryEvent, ip: string): Stated {
  const raw = (e.raw ?? {}) as Record<string, unknown>;
  const side = e.src_ip === ip ? "src" : e.dst_ip === ip ? "dst" : null;
  if (!side) return {};
  const typed = geoSide(e) === side ? e.geo : undefined;
  const country = countryInfo(str(typed?.country) ?? str(first(raw, side === "src" ? SRC_COUNTRY : DST_COUNTRY)));
  if (side === "dst") {
    // A session to a cloud provider's own service endpoint (sts.us-east-1.amazonaws.com): the destination is that
    // provider's network, whatever carrier the row's source sits on.
    const cloud = CLOUD_DOMAINS.find(c => c.re.test(str(e.network?.domain) ?? str(raw["url.domain"]) ?? ""));
    if (cloud && !country) return { asOrg: cloud.asOrg };
    return { country, city: str(typed?.city) ?? str(first(raw, DST_CITY)) };
  }
  return {
    country, city: str(typed?.city) ?? str(first(raw, SRC_CITY)),
    lat: num(typed?.latitude) ?? num(first(raw, SRC_LAT)), lon: num(typed?.longitude) ?? num(first(raw, SRC_LON)),
    asn: num(typed?.asn) ?? num(first(raw, SRC_ASN)),
    asOrg: str(typed?.as_org) ?? str(first(raw, SRC_ORG)), isp: str(typed?.isp) ?? str(first(raw, SRC_ISP)),
  };
}

/** Service domains that are a cloud provider's own endpoints. */
const CLOUD_DOMAINS: { re: RegExp; asOrg: string }[] = [
  { re: /(^|\.)amazonaws\.com$/i, asOrg: "AMAZON-02" },
  { re: /(^|\.)googleapis\.com$/i, asOrg: "GOOGLE" },
];
const GENERIC_NET = /^(hosting provider|unknown|n\/a|-)$/i;
/** The place most rows state for `ip` (country by majority; city, coordinates and network from rows of that country). */
function consensus(rows: TelemetryEvent[], ip: string): Stated | null {
  const any = rows.map(e => statedBy(e, ip));
  const all = any.filter(s => s.country);
  if (!all.length) {
    // A network and no place (an Okta row's AS number, "AMAZON-02" on a finding): the network alone.
    const net = any.find(s => s.asn !== undefined || (s.asOrg && !GENERIC_NET.test(s.asOrg)) || (s.isp && !GENERIC_NET.test(s.isp)));
    return net ? { asn: net.asn, asOrg: net.asOrg, isp: net.isp } : null;
  }
  const votes = new Map<string, number>();
  for (const s of all) votes.set(s.country!.iso, (votes.get(s.country!.iso) ?? 0) + 1);
  const iso = [...votes].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))[0][0];
  const mine = all.filter(s => s.country!.iso === iso);
  const top = <T>(xs: (T | undefined)[]) => {
    const n = new Map<T, number>();
    for (const x of xs) if (x !== undefined) n.set(x, (n.get(x) ?? 0) + 1);
    return [...n].sort((a, b) => b[1] - a[1])[0]?.[0];
  };
  const city = top(mine.map(s => s.city));
  const withCity = mine.find(s => s.city === city && s.lat !== undefined);
  const net = mine.find(s => s.asn !== undefined || (s.asOrg && !GENERIC_NET.test(s.asOrg)) || (s.isp && !GENERIC_NET.test(s.isp)));
  return {
    country: mine[0].country, city, lat: withCity?.lat, lon: withCity?.lon,
    asn: net?.asn, asOrg: net?.asOrg && !GENERIC_NET.test(net.asOrg) ? net.asOrg : undefined, isp: net?.isp && !GENERIC_NET.test(net.isp) ? net.isp : undefined,
  };
}

/** The country (ISO code) and AS number most of `rows` state for `ip`, where they state them. */
export function statedPlaceOf(rows: TelemetryEvent[], ip: string): { iso?: string; asn?: number } {
  const s = consensus(rows, ip);
  return { iso: s?.country?.iso, asn: s?.asn };
}

/** Every documentation address a set of rows carries as a source or destination. */
function addressesOf(rows: TelemetryEvent[]): Map<string, TelemetryEvent[]> {
  const m = new Map<string, TelemetryEvent[]>();
  for (const e of rows) for (const ip of [e.src_ip, e.dst_ip]) if (isDocAddress(ip)) m.set(ip, [...(m.get(ip) ?? []), e]);
  return m;
}

// ── The registry ──────────────────────────────────────────────────────────────

interface Entry { stated: Stated | null; local: boolean }
/**
 * Where the rows come from: the company's own noise pool, and the whole story catalog with its attack-row test.
 * Set by the module that owns them (attackStories.ts), so this module stays light; read lazily, once per
 * company, so the registry never depends on which training a process built first.
 */
let companyRows: (companyId: string) => TelemetryEvent[] = () => [];
let catalogRows: () => { rows: TelemetryEvent[]; attack: (e: TelemetryEvent) => boolean } = () => ({ rows: [], attack: () => true });
export function setAddressSources(src: { company: (companyId: string) => TelemetryEvent[]; catalog: () => { rows: TelemetryEvent[]; attack: (e: TelemetryEvent) => boolean } }): void {
  companyRows = src.company;
  catalogRows = src.catalog;
  WORLD.clear(); CATALOG = null; MEMO.clear();
}
const WORLD = new Map<string, Map<string, Entry>>();
let CATALOG: Map<string, Entry> | null = null;
const MEMO = new Map<string, AddressPlace | null>();

/** What the company's own noise states (an address it uses without a place is a local party). */
function worldOf(companyId: string): Map<string, Entry> {
  let m = WORLD.get(companyId);
  if (m) return m;
  m = new Map<string, Entry>();
  for (const [ip, rows] of addressesOf(companyRows(companyId))) m.set(ip, { stated: consensus(rows, ip), local: true });
  WORLD.set(companyId, m);
  return m;
}
/** What the story catalog states (an address only benign rows use without a place is a local party). */
function catalogOf(): Map<string, Entry> {
  if (CATALOG) return CATALOG;
  const { rows, attack } = catalogRows();
  const m = new Map<string, Entry>();
  for (const [ip, rs] of addressesOf(rows)) m.set(ip, { stated: consensus(rs, ip), local: !rs.some(attack) });
  return (CATALOG = m);
}

/** The head office's place and carrier (a local party: a person's home ISP, a partner in the same country). */
function homeOf(companyId: string | undefined): AddressPlace {
  const c = countryInfo(companyId ? COMPANY_HQ[companyId] : undefined) ?? countryInfo("IL")!;
  // An office line or a home connection is on the country's own carrier, never on the hosting network the
  // attacker rows of that country use (a benign row must not share the attacker's network by accident).
  const home = c.hosting ? HOME_CARRIERS[c.iso] : undefined;
  return home ? { ...fromCountry(c), asn: home.asn, asOrg: home.asOrg, isp: home.isp } : fromCountry(c);
}

/** A place derived from the address alone. */
function hubOf(ip: string): AddressPlace {
  const known = knownGeoForIp(ip);
  const c = known ? countryInfo(known.country) : countryInfo(HUBS[(Number(ip.split(".")[3]) || 0) % HUBS.length]);
  const cityOk = known && !/unknown|\(/i.test(known.city);
  return fromCountry(c!, cityOk ? known!.city : undefined, cityOk ? known!.lat : undefined, cityOk ? known!.lon : undefined);
}

/** Coordinates of a city the platform knows (its place tables and every country's main city). */
let CITY_XY: Map<string, [number, number]> | null = null;
function cityXY(city?: string): [number, number] | undefined {
  if (!city) return undefined;
  if (!CITY_XY) {
    CITY_XY = new Map();
    for (const c of COUNTRIES) CITY_XY.set(lc(c.city), [c.lat, c.lon]);
    for (const g of Object.values(KNOWN_GEO)) if (!/\(|unknown/i.test(g.city)) CITY_XY.set(lc(g.city), [g.lat, g.lon]);
    for (const p of Object.values(PLACES)) if (p.city) CITY_XY.set(lc(p.city), [p.latitude, p.longitude]);
  }
  return CITY_XY.get(lc(city));
}

/** Cloud providers a row names by AS organisation alone. */
const CLOUD_NETS: { re: RegExp; asn: number; iso: string; city: string }[] = [
  { re: /^amazon/i, asn: 16509, iso: "US", city: "Ashburn" },
  { re: /^google/i, asn: 15169, iso: "US", city: "Council Bluffs" },
  { re: /^microsoft/i, asn: 8075, iso: "US", city: "Boydton" },
];

function fromEntry(e: Entry, companyId: string | undefined, ip: string): AddressPlace {
  const where = e.local ? homeOf(companyId) : hubOf(ip);
  if (!e.stated) return where;
  const s = e.stated;
  // Rows that name the network and no place (an Okta row's AS number, a finding's "AMAZON-02"): that network, at the
  // address's own place.
  if (!s.country) {
    // A network that lives in one country (OVH in France, Hetzner in Germany): there, not at a hub it never runs in.
    // A cloud provider's address (an AWS NAT gateway or instance, "AMAZON-02"): the provider's AS number, in its
    // home region (us-east-1, Ashburn), not a carrier's number at a hub.
    const cloud = CLOUD_NETS.find(c => c.re.test(s.asOrg ?? s.isp ?? ""));
    if (cloud) {
      const xy = cityXY(cloud.city);
      const c = countryInfo(cloud.iso)!;
      return { ...fromCountry(c, cloud.city, xy?.[0], xy?.[1]), asn: s.asn ?? cloud.asn, asOrg: lc(s.asOrg ?? s.isp), isp: lc(s.isp ?? s.asOrg) };
    }
    const home = e.local ? undefined : countryInfo(asnInfo(s.asn !== undefined ? String(s.asn) : undefined)?.country);
    const at = home && home.iso !== where.iso ? fromCountry(home) : where;
    return { ...at, asn: s.asn ?? at.asn, asOrg: lc(s.asOrg ?? s.isp ?? at.asOrg), isp: lc(s.isp ?? s.asOrg ?? at.isp) };
  }
  const c = s.country;
  return {
    country: c.name, iso: c.iso, city: s.city ?? c.city, lat: s.lat ?? cityXY(s.city)?.[0] ?? c.lat, lon: s.lon ?? cityXY(s.city)?.[1] ?? c.lon,
    asn: s.asn ?? c.asn, asOrg: lc(s.asOrg ?? s.isp ?? c.asOrg), isp: lc(s.isp ?? s.asOrg ?? c.isp),
  };
}

/** An address the registry puts in a cloud provider's own network (an AWS instance or NAT gateway). */
export function isCloudProviderAddress(ip: string | undefined | null, companyId?: string): boolean {
  const p = addressPlace(ip, companyId);
  return !!p && CLOUD_NETS.some(c => c.re.test(p.asOrg ?? "") || c.asn === p.asn);
}

/** The one place and network of a documentation address for a company; null for any other address. */
export function addressPlace(ip: string | undefined | null, companyId?: string): AddressPlace | null {
  if (!isDocAddress(ip)) return null;
  const key = `${companyId ?? ""}|${ip}`;
  if (MEMO.has(key)) return MEMO.get(key)!;
  let out: AddressPlace;
  const office = companyId ? COMPANY_ASSETS[companyId]?.office : undefined;
  const owner = docOwnerOfIp(ip);
  const fixed = DOC_ADDRESS_PLACES[ip];
  const world = companyId ? worldOf(companyId).get(ip) : undefined;
  const cat = catalogOf().get(ip);
  if (office && office.ip === ip) {
    const c = countryInfo(office.country) ?? countryInfo(COMPANY_HQ[companyId!])!;
    out = fromCountry(c, office.city);
    const hq = homeOf(companyId);
    const line = hq.iso === c.iso ? hq : c.hosting ? HOME_CARRIERS[c.iso] : undefined;
    if (line) out = { ...out, asn: line.asn, asOrg: line.asOrg, isp: line.isp };
  } else if (fixed || owner) {
    // A known network with no fixed place (docAddresses names the owner, not the city): where the rows put it (the
    // company's noise, else the catalog), so a story that says "M247, Amsterdam" is not moved to the owner's hub.
    const placed = world?.stated?.country ? world : cat?.stated?.country ? cat : undefined;
    const base = fixed ? fromCountry(countryInfo(fixed.country)!, fixed.city.replace(/\s*\(.*\)$/, ""), fixed.lat, fixed.lon)
      : placed ? fromEntry(placed, companyId, ip) : hubOf(ip);
    out = owner ? { ...base, asn: owner.asn, asOrg: owner.asOrg, isp: owner.isp } : base;
  } else if (world || cat) {
    // What rows state wins (the company's own first); an address nobody places is a local party when the noise uses it.
    const e = (world?.stated ? world : cat?.stated ? cat : world ?? cat)!;
    out = fromEntry(e, companyId, ip);
  } else {
    out = hubOf(ip);
  }
  MEMO.set(key, out);
  return out;
}

// ── Writing the place on the rows ─────────────────────────────────────────────

/** A raw value in the shape the key already holds (an ISO code stays a code). */
const countryAs = (old: unknown, p: AddressPlace) => (typeof old === "string" && /^[A-Z]{2}$/.test(old.trim()) ? p.iso : p.country);
function setPresent(raw: Record<string, unknown>, keys: string[], value: (old: unknown) => unknown): boolean {
  let changed = false;
  for (const k of keys) {
    if (raw[k] === undefined || raw[k] === null || raw[k] === "") continue;
    const v = value(raw[k]);
    if (v !== raw[k]) { raw[k] = v; changed = true; }
  }
  return changed;
}

/**
 * `rows` with every documentation address in its registry place: the typed geo of the address the row's geo
 * describes, and the raw country / city / coordinates / network keys of each side that carries one. A row's own
 * city is kept when it names the place's country (two rows of one story agree on the city: the most stated).
 */
export function placeRows<T extends TelemetryEvent>(rows: T[], companyId?: string): T[] {
  const cities = new Map<string, string>();
  for (const [ip, rs] of addressesOf(rows)) {
    const p = addressPlace(ip, companyId);
    const s = p ? consensus(rs, ip) : null;
    if (p && s?.country?.iso === p.iso && s.city) cities.set(ip, s.city);
  }
  return rows.map(e => {
    const side = geoSide(e);
    const src = isDocAddress(e.src_ip) ? addressPlace(e.src_ip, companyId) : null;
    const dst = isDocAddress(e.dst_ip) ? addressPlace(e.dst_ip, companyId) : null;
    if (!src && !dst) return e;
    let out: T = e;
    const raw = { ...((e.raw ?? {}) as Record<string, unknown>) };
    let rawChanged = false;
    if (src) {
      const city = cities.get(e.src_ip!) ?? src.city;
      // The row's own coordinates stay when it already names the place's country and the story's city.
      const own = statedBy(e, e.src_ip!);
      const keepXY = cities.has(e.src_ip!) && own.country?.iso === src.iso && own.city === city;
      rawChanged = setPresent(raw, SRC_COUNTRY, old => countryAs(old, src)) || rawChanged;
      rawChanged = setPresent(raw, SRC_CITY, () => city) || rawChanged;
      // A region written for another place ("Moscow" under a Bucharest city): the place's own region, as the
      // identity modules derive it (the main city's region, else the city's name).
      if (own.country?.iso !== src.iso || (own.city !== undefined && own.city !== city)) {
        const ci = countryInfo(src.iso);
        rawChanged = setPresent(raw, SRC_STATE, () => (ci && city === ci.city ? ci.state : city)) || rawChanged;
      }
      const [lat, lon] = city === src.city ? [src.lat, src.lon] : cityXY(city) ?? [src.lat, src.lon];
      rawChanged = setPresent(raw, SRC_LAT, old => (keepXY ? old : typeof old === "string" ? String(lat) : lat)) || rawChanged;
      rawChanged = setPresent(raw, SRC_LON, old => (keepXY ? old : typeof old === "string" ? String(lon) : lon)) || rawChanged;
      rawChanged = setPresent(raw, SRC_ASN, old => (typeof old === "string" ? (/^AS/i.test(old) ? `AS${src.asn}` : String(src.asn)) : src.asn)) || rawChanged;
      rawChanged = setPresent(raw, SRC_ORG, () => src.asOrg) || rawChanged;
      rawChanged = setPresent(raw, SRC_ISP, () => src.isp) || rawChanged;
    }
    if (dst) {
      const city = cities.get(e.dst_ip!) ?? dst.city;
      rawChanged = setPresent(raw, DST_COUNTRY, old => countryAs(old, dst)) || rawChanged;
      rawChanged = setPresent(raw, DST_CITY, () => city) || rawChanged;
    }
    if (rawChanged) out = { ...out, raw };
    const p = side === "src" ? src : side === "dst" ? dst : null;
    if (p) {
      const ip = side === "src" ? e.src_ip! : e.dst_ip!;
      const keepCity = cities.get(ip);
      const keepXY = !!keepCity && e.geo?.latitude !== undefined && countryInfo(e.geo?.country)?.iso === p.iso && e.geo?.city === keepCity;
      const geo: NonNullable<TelemetryEvent["geo"]> = {
        ...(e.geo ?? {}), country: p.country, city: keepCity ?? p.city,
        ...(keepXY ? {} : (() => { const [lat, lon] = !keepCity || keepCity === p.city ? [p.lat, p.lon] : cityXY(keepCity) ?? [p.lat, p.lon]; return { latitude: lat, longitude: lon }; })()),
        asn: p.asn, as_org: p.asOrg, isp: p.isp,
      };
      if (JSON.stringify(geo) !== JSON.stringify(e.geo ?? {})) out = { ...out, geo };
    }
    return out;
  });
}
