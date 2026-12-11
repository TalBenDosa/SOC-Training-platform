/**
 * Company metadata - the LIGHT half of the old companyProfiles.ts.
 *
 * This file holds only the small, render-time data: the two interfaces and the
 * company profile records (name, industry, architecture - a few KB total). The
 * heavy per-company EVENT POOLS (COMPANY_EVENTS / COMPANY_ATTACKS and their
 * thousands of TelemetryEvents) stay in companyProfiles.ts, which the dashboard
 * now loads LAZILY (only when a training shift starts) - see dashboard/simData.ts.
 *
 * Why split: the dashboard is a client component, so anything it imports
 * statically ships in its first-load JS. It needs these profiles to render the
 * Topbar, company selector and source filters immediately, but does NOT need the
 * ~700KB of event data until the analyst presses "Start Training". A module is
 * the unit of code-splitting, so the light and heavy halves must live in
 * separate files for the bundler to keep the heavy one out of first load.
 */
import type { TelemetryEvent } from "@/lib/sim/types";

// ─── Company metadata ─────────────────────────────────────────────────────────

export interface CompanyArchitecture {
  edr:      string;   // e.g. "Microsoft Defender for Endpoint"
  cloud:    string;   // e.g. "Azure"
  idp:      string;   // e.g. "Azure Active Directory"
  email:    string;   // e.g. "Microsoft 365"
  firewall: string;   // e.g. "Palo Alto NGFW"
  vpn:      string;   // e.g. "GlobalProtect"
  sources:  string[]; // SIEM source keys active in this environment
}

export interface CompanyProfile {
  id:           string;
  name:         string;
  tagline:      string;
  industry:     string;
  size:         number;
  hq:           string;
  description:  string;
  gradient:     string;   // Tailwind gradient classes for card accent
  architecture: CompanyArchitecture;
  events:       TelemetryEvent[];  // benign background event pool
}

// ─────────────────────────────────────────────────────────────────────────────
// Company 1 - NexaCorp Financial Ltd.
// Microsoft-centric: MDE + Azure AD + O365 + Palo Alto
// (events populated by page.tsx from benignEvents.ts)
// ─────────────────────────────────────────────────────────────────────────────

export const NEXACORP_PROFILE: Omit<CompanyProfile, "events"> = {
  id:          "nexacorp",
  name:        "NexaCorp Financial Ltd.",
  tagline:     "Investment Management & Trading",
  industry:    "Financial Services",
  size:        1200,
  hq:          "London, UK",
  description: "Mid-size investment management firm. Heavily regulated (FCA/MiFID II). Full Microsoft stack with Palo Alto perimeter. On-prem AD synced to Azure AD.",
  gradient:    "from-blue-600 to-cyan-500",
  architecture: {
    edr:      "Microsoft Defender for Endpoint",
    cloud:    "Azure",
    idp:      "Azure Active Directory (Entra ID)",
    email:    "Microsoft 365 Exchange Online",
    firewall: "Palo Alto NGFW + GlobalProtect VPN",
    vpn:      "GlobalProtect",
    sources:  ["edr", "ad", "windows_security", "o365", "cloud_azure", "firewall", "vpn", "sysmon", "dns"]
  }
};

// ─────────────────────────────────────────────────────────────────────────────
// Company registry - profile metadata only (event pools live in companyProfiles.ts)
// ─────────────────────────────────────────────────────────────────────────────

export const COMPANY_PROFILES: Omit<CompanyProfile, "events">[] = [
  {
    ...NEXACORP_PROFILE
  },
  {
    id:          "rocketstack",
    name:        "RocketStack Technologies",
    tagline:     "Cloud-native SaaS Platform",
    industry:    "Technology / SaaS",
    size:        185,
    hq:          "Tel Aviv, Israel",
    description: "Fast-growing SaaS startup. Cloud-native on AWS, with its data platform (Cloud Storage datalake, Secret Manager) on Google Cloud. Mostly macOS endpoints. Okta for zero-trust identity. CrowdStrike Falcon protecting a mixed Mac/Linux fleet.",
    gradient:    "from-orange-500 to-pink-500",
    architecture: {
      edr:      "CrowdStrike Falcon",
      cloud:    "AWS + Google Cloud",
      idp:      "Okta",
      email:    "Google Workspace",
      firewall: "Fortinet FortiGate 100F",
      vpn:      "Cloudflare Access (Zero Trust)",
      sources:  ["edr", "okta", "cloudtrail", "cloud_gcp", "firewall", "dns", "gws"]
    }
  },
  {
    id:          "medcore",
    name:        "MedCore Regional Hospital",
    tagline:     "Healthcare Network - 6 Facilities",
    industry:    "Healthcare",
    size:        3800,
    hq:          "Amsterdam, Netherlands",
    description: "Regional hospital network with strict HIPAA/NEN7510 compliance. Hybrid Azure + on-prem AD. SentinelOne on clinical workstations. Critical medical devices on separate VLAN.",
    gradient:    "from-emerald-500 to-teal-500",
    architecture: {
      edr:      "SentinelOne Singularity",
      cloud:    "Azure (hybrid)",
      idp:      "Active Directory + Azure AD Hybrid Join",
      email:    "Microsoft 365 Exchange Online",
      firewall: "Check Point NGFW R81.20",
      vpn:      "Cisco AnyConnect",
      sources:  ["edr", "ad", "o365", "cloud_azure", "firewall", "vpn", "dns"]
    }
  },
  {
    id:          "globallogis",
    name:        "GlobalLogis Distribution SA",
    tagline:     "European Logistics & Supply Chain",
    industry:    "Logistics / Manufacturing",
    size:        7500,
    hq:          "Frankfurt, Germany",
    description: "Large logistics operator with warehouses across Europe. Mixed IT/OT environment. Sophos protecting Windows fleet + warehouse terminals. AWS EU for ERP/WMS workloads. Cisco perimeter.",
    gradient:    "from-yellow-500 to-amber-600",
    architecture: {
      edr:      "Sophos Intercept X",
      cloud:    "AWS (EU)",
      idp:      "Active Directory (multi-domain forest)",
      email:    "Microsoft 365",
      firewall: "Cisco ASA + Firepower IPS",
      vpn:      "Cisco AnyConnect",
      sources:  ["edr", "ad", "o365", "cloudtrail", "firewall", "vpn", "sysmon", "dns"]
    }
  },
  {
    id:          "quantumbank",
    name:        "QuantumBank Corp.",
    tagline:     "Private Banking & Asset Management",
    industry:    "Banking / Finance",
    size:        520,
    hq:          "Zurich, Switzerland",
    description: "Private bank with PCI-DSS Level 1 compliance. Security-first architecture: CrowdStrike Falcon Elite, Okta MFA with FIDO2 security keys for admins and traders and Okta Verify push for other staff while the FIDO2 rollout finishes, CyberArk PAM for privileged access, Zscaler ZIA for all egress. AWS in the Zurich region (eu-central-2).",
    gradient:    "from-violet-600 to-purple-700",
    architecture: {
      edr:      "CrowdStrike Falcon Elite",
      cloud:    "AWS (eu-central-2, Zurich)",
      idp:      "Okta + CyberArk PAM",
      email:    "Microsoft 365 (DMARC enforced)",
      firewall: "Palo Alto NGFW (HA pair)",
      vpn:      "Zscaler Private Access",
      sources:  ["edr", "okta", "cloudtrail", "firewall", "proxy", "dns"]
    }
  },
];

// ─── Per-company asset registry (R-01) ────────────────────────────────────────
// The hostname convention, primary internal subnet, DNS domain and NetBIOS realm
// each company actually uses in its SIEM feed (companyProfiles.ts COMPANY_EVENTS).
// instantiateStory() remaps a shared attack story onto THESE, so the EDR console
// shows the same host and IP the analyst just saw in the feed - correlation holds -
// instead of a generic NexaCorp workstation for every company. Kept here (the light
// module) so the adaptation layer needn't pull in the heavy event pools. Values are
// aligned with the real conventions in COMPANY_EVENTS; a regression gate asserts it.
export interface RosterUser {
  name:  string;   // login-style dotted name, e.g. "r.avraham"
  title: string;   // job title, so a scenario can pick a plausible victim by role
}

/** A person and the machine they work on, for a story that needs a job, not just an employee. */
export interface Seat { user: string; host: string }
/** The jobs a story can ask for: a coding agent needs a developer, a payment change needs finance, a tenant owner needs IT. */
export type SeatRole = "developer" | "finance" | "it";

export interface CompanyAssets {
  hosts:      string[];      // distinct endpoint names this company owns
  subnet:     string;        // dominant internal /24 (first three octets), e.g. "10.100.1"
  domain:     string;        // DNS / email domain, e.g. "quantumbank.ch"
  netbios:    string;        // NetBIOS realm, e.g. "QUANTUMBANK"
  roster:     RosterUser[];  // real users, so an attack victim is a native identity
  serviceAccounts: string[]; // svc-* principals used for lateral movement / abuse
  dc:         string;        // the domain controller hostname
  fileServer: string;        // the primary file server hostname
  /** Who holds each job here. A company with no seat for a role must not list a story that needs it. */
  seats?:     Partial<Record<SeatRole, Seat[]>>;
  /** Name prefix of this company's servers, for a story that brings its own server (see AttackStory.ownServers). */
  serverPrefix?: string;
  /** The office network as the outside sees it: the address its firewalls NAT to (firewall-shared egressIp), and where it is. */
  office?:    { ip: string; country: string; city: string };
  /**
   * Machines the company runs that are not endpoints: hypervisors, vCenter, the internet-facing
   * VPN appliance, Kubernetes worker nodes, the AD FS farm. A story that brings this infrastructure
   * names them (instantiateStory keeps or maps onto these names), and they count as the company's
   * own assets in the adaptation gate. Endpoint pickers (fabric, Team noise, workstation swaps)
   * never draw from this list, so a phishing victim never lands on an ESXi host.
   */
  infra?:     string[];
  /**
   * The operating system of each host that is not Windows. A host left out is Windows unless its name
   * says Linux (LINUX_HOST_NAME). A story whose machine runs one OS is only dealt where a host of that
   * OS exists, and maps onto it (instantiateStory): a Windows story never lands on a MacBook.
   */
  hostOs?:    Record<string, HostOs>;
  /**
   * The people at a desk of an OS other than the company's usual one, for a story whose victim works on
   * that OS (a Windows phishing story at a Mac shop runs on the one Windows engineering desk).
   */
  osSeats?:   Partial<Record<HostOs, Seat[]>>;
}

export type HostOs = "windows" | "mac" | "linux";
/** A host name that says it runs Linux. */
export const LINUX_HOST_NAME = /(^|[-_])(lnx|linux|nix|k8s|k8snode|kube|ubuntu|rhel|centos|debian)([-_\d]|$)/i;
/** The OS a company's host runs: its registry entry, else Linux by name, else Windows. */
export function companyHostOs(companyId: string | undefined, host: string): HostOs {
  const os = companyId ? COMPANY_ASSETS[companyId]?.hostOs?.[host] : undefined;
  return os ?? (LINUX_HOST_NAME.test(host) || /^ip-\d+-\d+-\d+-\d+\./.test(host) ? "linux" : "windows");
}

/**
 * An endpoint row that says nothing about its OS (a network or logon row, a process row with only a
 * command line) runs on what the company's host runs: it gets that host's ECS host.os.type, so the
 * EDR renders a MacBook's rows as macOS instead of guessing from a process name. Rows that already
 * name a platform or carry an image path keep what they say.
 */
export function withHostOs<E extends { source?: string; hostname?: string; raw?: unknown; process?: { path?: string }; file?: { path?: string } }>(ev: E, companyId: string | undefined): E {
  const os = ev.source === "edr" && ev.hostname && companyId ? COMPANY_ASSETS[companyId]?.hostOs?.[ev.hostname] : undefined;
  if (!os) return ev;
  const r = (ev.raw ?? {}) as Record<string, unknown>;
  if (["crowdstrike.event_platform", "host.os.type", "host.os.family", "host.os.name", "host.os.platform"].some(k => r[k] !== undefined)) return ev;
  if ([ev.process?.path, ev.file?.path].some(p => p && /^([a-z]:\\|\\Device\\|\\\\|\/)/i.test(p))) return ev;
  return { ...ev, raw: { ...r, "host.os.type": os === "mac" ? "macos" : os } };
}

// The per-company asset fabric (R-01 + emitter layer). One source of truth for the
// hostnames, internal subnet, domain, NetBIOS realm, human roster, service accounts,
// DC and file server each company uses - aligned with COMPANY_EVENTS. instantiateStory
// draws host/IP/domain swaps from it, and the vendor emitters (src/lib/sim/emitters/*)
// draw a plausible native identity + asset for every generated log line. Kept in this
// LIGHT module so both the adaptation layer and the emitters can use it without pulling
// in the heavy event pools. A regression gate asserts it stays aligned with the feed.
export const COMPANY_ASSETS: Record<string, CompanyAssets> = {
  // vantageindustrial appears only in scenario packs (e.g. destructiveWiper), not in
  // the live feed, but it is registered here so the emitters resolve its netbios/domain
  // deterministically - the same single-source-of-truth every other company uses.
  vantageindustrial: {
    hosts: ["VNT-WKS-27", "VNT-WKS-19", "VNT-WKS-11", "VNT-SRV-FS01", "VNT-SRV-DC01"],
    subnet: "10.60.8", domain: "vantageindustrial.com", netbios: "VANTAGE",
    roster: [
      { name: "a.novak", title: "Systems Administrator" }, { name: "m.reyes", title: "Operations Manager" },
      { name: "it.deploy", title: "IT Deployment" }, { name: "s.kowalski", title: "Plant Engineer" },
    ],
    serviceAccounts: ["svc-deploy", "svc-backup"],
    dc: "VNT-SRV-DC01", fileServer: "VNT-SRV-FS01",
    office: { ip: "192.0.2.250", country: "United States", city: "Pittsburgh" },
  },
  nexacorp: {
    hosts: ["WS-HR-1182", "WS-OPS-2214", "WS-MKT-3301", "WS-ACC-4477", "WS-ENG-2093",
            "WS-SALES-1876", "WS-FIN-1193", "WS-FIN-2847", "SRV-NXC-FS01", "SRV-NXC-DC01"],
    subnet: "10.10.20", domain: "nexacorp.com", netbios: "NEXACORP",
    roster: [
      { name: "r.avraham", title: "Financial Analyst" }, { name: "m.levi", title: "Operations" },
      { name: "d.cohen", title: "HR Manager" }, { name: "s.patel", title: "Risk Analyst" },
      { name: "j.chen", title: "Financial Analyst" }, { name: "a.kaplan", title: "Sales" },
      { name: "l.ferreira", title: "IT Support" }, { name: "t.harris", title: "DevOps Lead" },
    ],
    serviceAccounts: ["svc-backup", "svc-sql", "svc-scan"],
    dc: "SRV-NXC-DC01", fileServer: "SRV-NXC-FS01",
    seats: {
      developer: [{ user: "t.harris", host: "WS-ENG-2093" }],
      finance: [{ user: "j.chen", host: "WS-FIN-2847" }, { user: "r.avraham", host: "WS-FIN-1193" }],
      it: [{ user: "l.ferreira", host: "WS-OPS-2214" }],
    },
    serverPrefix: "SRV-NXC",
    office: { ip: "192.0.2.150", country: "United Kingdom", city: "London" },
    infra: ["vcsa-01.nexacorp.local", "esx-prod-03.nexacorp.local", "esx-prod-04.nexacorp.local", "esx-prod-05.nexacorp.local",
            "FGT-VPN-01.nexacorp.com"],
  },
  rocketstack: {
    hosts: ["LAP-007", "LAP-012", "LAP-003", "SRV-PROD-001", "macbook-ops-03",
            "LAP-DEV-12", "LAP-DEV-07", "WS-ENG-3301", "WS-ENG-3302", "WS-ENG-3303", "prod-srv-01"],
    subnet: "172.16.10", domain: "rocketstack.io", netbios: "ROCKETSTACK",
    roster: [
      { name: "t.levy", title: "Backend Engineer" }, { name: "s.amir", title: "Engineer" },
      { name: "r.cohen", title: "Frontend Engineer" }, { name: "d.shapira", title: "Product" },
      { name: "j.lee", title: "DevOps" }, { name: "n.shapiro", title: "SRE" },
      { name: "m.ben-david", title: "Engineer" },
    ],
    serviceAccounts: ["ci-pipeline", "svc-dataops", "svc-deploy"],
    dc: "prod-srv-01", fileServer: "SRV-PROD-001",
    seats: {
      developer: [{ user: "t.levy", host: "WS-ENG-3301" }, { user: "m.nguyen", host: "LAP-DEV-12" }, { user: "t.niv", host: "LAP-DEV-07" }],
      // j.lee's own MacBook. LAP-003 is s.amir's in the company's own endpoint rows (QA 2026-11-30: a story at the
      // IT seat put j.lee on it while the EDR rows of the same shift showed s.amir there).
      it: [{ user: "j.lee", host: "LAP-015" }],
    },
    serverPrefix: "SRV-PROD",
    office: { ip: "198.51.100.220", country: "Israel", city: "Tel Aviv" },
    // The production EKS worker node (VPC 10.0.0.0/16, eu-west-1): its private DNS name carries its address.
    infra: ["ip-10-0-14-73.eu-west-1.compute.internal"],
    // A Mac and Linux shop: MacBooks for most staff, Ubuntu laptops for two developers, Linux in
    // production. The Windows desks are the three engineering workstations that build and test the
    // Windows desktop client.
    hostOs: {
      "LAP-007": "mac", "LAP-012": "mac", "LAP-003": "mac", "LAP-015": "mac", "macbook-ops-03": "mac",
      "LAP-DEV-12": "linux", "LAP-DEV-07": "linux",
      "WS-ENG-3301": "windows", "WS-ENG-3302": "windows", "WS-ENG-3303": "windows",
      "SRV-PROD-001": "linux", "prod-srv-01": "linux",
    },
    osSeats: { windows: [{ user: "t.levy", host: "WS-ENG-3301" }, { user: "m.ben-david", host: "WS-ENG-3302" }, { user: "s.amir", host: "WS-ENG-3303" }] },
  },
  medcore: {
    hosts: ["WS-MED-022", "WS-MED-045", "WS-MED-067", "WS-NURS-033", "WS-NURS-044",
            "SRV-MEDCORE-EMR01", "SRV-MEDCORE-FILE01", "SRV-MEDCORE-DC01", "DC-MED-NL01", "NRS-TERM-088"],
    subnet: "192.168.10", domain: "medcorehealth.org", netbios: "MEDCORE",
    roster: [
      { name: "dr.vandijk", title: "Cardiologist" }, { name: "n.smits", title: "Clinical Nurse" },
      { name: "k.devries", title: "Radiologist" }, { name: "p.hoekstra", title: "Physician" },
      { name: "r.bakker", title: "Nurse" }, { name: "l.jansen", title: "Cardiologist" },
      { name: "dr.dejong", title: "Cardiologist" },
    ],
    serviceAccounts: ["svc-backup", "svc-emr", "svc-mssql"],
    dc: "SRV-MEDCORE-DC01", fileServer: "SRV-MEDCORE-FILE01",
    // No developer seat: a hospital's clinical desks do not run coding agents, so those stories stay off MedCore.
    seats: {
      finance: [{ user: "j.vandijk", host: "WS-MED-FIN-03" }],
      it: [{ user: "admin.vandenberg", host: "WS-MED-IT-02" }],
    },
    serverPrefix: "SRV-MEDCORE",
    office: { ip: "192.0.2.220", country: "Netherlands", city: "Amsterdam" },
    // vSphere cluster (internal AD DNS zone medcore.local), the internet-facing SSL-VPN gateway, and the AD FS farm for M365 sign-in.
    infra: ["vcsa-01.medcore.local", "esx-prod-03.medcore.local", "esx-prod-04.medcore.local", "esx-prod-05.medcore.local",
            "FGT-VPN-01.medcorehealth.org", "SRV-MEDCORE-ADFS01"],
  },
  globallogis: {
    hosts: ["SRV-GL-ERP01", "SRV-GL-WMS01", "WS-LOG-045", "WS-LOG-088", "WH-TERM-012",
            "WH-TERM-005", "DC-GL-FRA01", "SRV-GL-LINUX01", "SRV-GL-APP02", "SRV-GL-SAP01"],
    subnet: "10.50.10", domain: "globallogis.de", netbios: "GLOBALLOGIS",
    roster: [
      { name: "a.weber", title: "Logistics" }, { name: "k.bauer", title: "Logistics Coordinator" },
      { name: "h.muller", title: "Warehouse" }, { name: "k.schmidt", title: "Operations" },
      { name: "t.braun", title: "Finance" }, { name: "c.becker", title: "IT" },
    ],
    serviceAccounts: ["svc-sap", "svc-wms", "svc-backup"],
    dc: "DC-GL-FRA01", fileServer: "SRV-GL-APP02",
    seats: {
      developer: [{ user: "c.becker", host: "WS-GL-DEV-03" }, { user: "l.kowalski", host: "WS-GL-DEV-05" }],
      finance: [{ user: "p.brandt", host: "WS-GL-ACC-07" }],
      it: [{ user: "c.becker", host: "WS-GL-DEV-03" }],
    },
    serverPrefix: "SRV-GL",
    office: { ip: "192.0.2.240", country: "Germany", city: "Frankfurt am Main" },
    // vSphere cluster (internal AD DNS zone globallogis.local), the internet-facing SSL-VPN gateway, and the AD FS farm for M365 sign-in.
    infra: ["vcsa-01.globallogis.local", "esx-prod-03.globallogis.local", "esx-prod-04.globallogis.local", "esx-prod-05.globallogis.local",
            "FGT-VPN-01.globallogis.de", "SRV-GL-ADFS01"],
  },
  quantumbank: {
    hosts: ["WKS-QB-012", "WKS-QB-020", "WKS-QB-033", "WKS-QB-055", "WKS-QB-077",
            "SRV-QB-ADMIN01", "SRV-QB-BACKUP01", "LAP-QB-4471", "LAP-QB-2290"],
    subnet: "10.100.1", domain: "quantumbank.ch", netbios: "QUANTUMBANK",
    roster: [
      { name: "f.zimmermann", title: "Equity Trader" }, { name: "e.steiner", title: "Risk Analyst" },
      { name: "a.keller", title: "Quantitative Analyst" }, { name: "l.brunner", title: "IT Security" },
      { name: "m.huber", title: "Compliance Officer" }, { name: "p.meier", title: "Operations Manager" },
    ],
    serviceAccounts: ["cyberark.svc", "svc-sql", "svc-backup"],
    dc: "SRV-QB-ADMIN01", fileServer: "SRV-QB-BACKUP01",
    seats: {
      developer: [{ user: "a.keller", host: "LAP-QB-2290" }],
      finance: [{ user: "p.meier", host: "WKS-QB-012" }],
      it: [{ user: "l.brunner", host: "WKS-QB-020" }],
    },
    serverPrefix: "SRV-QB",
    office: { ip: "198.51.100.240", country: "Switzerland", city: "Zurich" },
  },
};
