/**
 * Isometric scene on a lit platform: the platform's illustration family for track, room and
 * lesson cards. One scene per subject family, lit in an accent colour the caller picks (usually
 * the card's level colour). Pure SVG, decorative only (aria-hidden). Gradient ids are scoped
 * with useId so many cards can share a page. Motion classes (iso-*) live in globals.css and
 * stop under prefers-reduced-motion.
 */
import { useId, type ReactNode } from "react";

export type IsoSceneKind =
  | "rack" | "desk" | "shield" | "core" | "mail" | "cloud" | "key" | "lens"
  | "nodes" | "db" | "web" | "globe" | "factory" | "laptop"
  | "phone" | "terminal" | "vault" | "radar" | "usb" | "virus" | "playbook"
  | "wifi" | "containers" | "chart" | "target" | "badge"
  | "firewall" | "dns" | "tunnel" | "packets" | "switch" | "ticket" | "user" | "mfa" | "tree"
  | "logs" | "funnel" | "bell" | "sandbox" | "ransom" | "clock" | "syringe" | "chip" | "matrix"
  | "triad" | "rule" | "agent" | "chat" | "bucket"
  | "clipboard" | "evidence" | "contain";

/** Every scene, in gallery order. */
export const ISO_SCENE_KINDS: IsoSceneKind[] = [
  "rack", "desk", "shield", "core", "mail", "cloud", "key", "lens", "nodes", "db", "web", "globe",
  "factory", "laptop", "phone", "terminal", "vault", "radar", "usb", "virus", "playbook", "wifi",
  "containers", "chart", "target", "badge", "firewall", "dns", "tunnel", "packets", "switch",
  "ticket", "user", "mfa", "tree", "logs", "funnel", "bell", "sandbox", "ransom", "clock", "syringe",
  "chip", "matrix", "triad", "rule", "agent", "chat", "bucket",
  "clipboard", "evidence", "contain",
];

const SCENE_RULES: [RegExp, IsoSceneKind][] = [
  [/log sources|logs get into|ingest|forwarding/, "funnel"],
  [/\b(agent|agents|agentic)\b|function calling|tool use/, "agent"],
  [/prompt|jailbreak|assistant|llm app|output handling/, "chat"],
  [/\b(ai|llm|llms|rag|machine learning|language model|llmjacking)\b/, "core"],
  [/esxi|virtuali[sz]/, "rack"],
  [/security stack|security products|introduction to cybersecurity/, "shield"],
  [/core protocols/, "nodes"],
  [/aws networking|\bvpcs?\b/, "cloud"],
  [/qradar|splunk|chronicle|secops|wazuh|\bsentinel\b/, "desk"],
  [/\btls\b|encrypted traffic/, "vault"],
  [/device timeline/, "laptop"],
  [/access keys?/, "key"],
  [/cia triad|security principles/, "triad"],
  [/virustotal|enrichment|whois|impossible travel/, "globe"],
  [/switching|\bvlans?\b|routing|cisco|ospf|eigrp|subnets?|ip addressing|dhcp|topolog/, "switch"],
  [/firewall|ngfw|packet filter|ids vs ips|\bips\b|intrusion/, "firewall"],
  [/\bdns\b/, "dns"],
  [/\bvpn\b|tunnel/, "tunnel"],
  [/pcap|wireshark|packet|traffic analysis|tcp\/ip|\btcp\b/, "packets"],
  [/\bssh\b|powershell|bash|command line|scripting|\bcli\b|lolbin|living off/, "terminal"],
  [/process injection|\bdlls?\b/, "syringe"],
  [/memory|process tree|\bpids?\b|sysinternals/, "chip"],
  [/\brdp\b|remote desktop|\brmm\b|remote access tool|scheduled task|cron/, "laptop"],
  [/timeline|timestamp/, "clock"],
  [/sandbox|analysis lab|static vs dynamic/, "sandbox"],
  [/ransomware/, "ransom"],
  [/detection rule|sigma|yara|detection signature|detection engineering|use case/, "rule"],
  [/event logs?|log analysis|log entry|what a log|log management/, "logs"],
  [/mitre|att&ck/, "matrix"],
  [/kerberos|kerberoast|as-rep|ticket|golden|krbtgt/, "ticket"],
  [/\bmfa\b|conditional access|sign-ins?|device registration/, "mfa"],
  [/active directory|domain controller|ldap|bloodhound|trusts/, "tree"],
  [/identity|okta|entra|federation|saml|single sign-on|privileged|authentication/, "user"],
  [/mobile|android|iphone|smish|\bsms\b|\bmdm\b/, "phone"],
  [/social engineer|awareness|pretext|vishing|tailgat|physical security/, "badge"],
  [/phish|e-?mail|\bmail\b|\bbec\b|smtp|\bspf\b|\bdkim\b|\bdmarc\b|office 365|safe links|attachment/, "mail"],
  [/kubernetes|\bk8s\b|docker|container|\bpods?\b/, "containers"],
  [/\bs3\b|storage services|storage permissions|bucket/, "bucket"],
  [/cloud|\baws\b|azure|\bgcp\b|saas|m365|microsoft 365|exchange online|sharepoint|workspace/, "cloud"],
  [/malware|trojan|\bworms?\b|virus|payload|dropper/, "virus"],
  [/initial[- ]access|red team|pentest|penetration|purple team|\bctf\b|offensive|exploit|kill chain/, "target"],
  [/password|credential|privilege|pass-the|dcsync|access control|access keys?/, "key"],
  [/crypt|hash|certificate|\bpki\b|\btls\b|\bssl\b|cipher/, "vault"],
  [/hunt|beacon|anomal|baseline|ueba/, "radar"],
  [/defender xdr|defender for endpoint|crowdstrike|sentinelone|\bedr\b|antivirus/, "laptop"],
  [/forensic|disk|artifact|evidence|geolocation/, "lens"],
  [/\bot\b|\bics\b|scada|\bplc\b|industrial/, "factory"],
  [/usb|removable|insider|exfil/, "usb"],
  [/\bdata\b|\bdlp\b|database|\bsql\b|privacy/, "db"],
  [/\bweb\b|appsec|owasp|\bxss\b|injection|\bapi\b|http/, "web"],
  [/wireless|wi-?fi|\biot\b|router|bluetooth|802\.11/, "wifi"],
  [/endpoint|windows|linux|process|sysmon|macos|registry|services|persistence/, "laptop"],
  [/intel|\bioc\b|actor|osint|dark web|dorking|campaign/, "globe"],
  [/network|\bosi\b|\bftp\b|protocol|prox(y|ies)|zeek|lateral movement|\bsmb\b/, "nodes"],
  [/risk|metric|\bkpis?\b|dashboard|statistic|\bsla\b/, "chart"],
  [/playbook|runbook|procedure|escalat|report|documentation|communication|\bsoar\b|methodology|mindset|decision|policy|compliance|\bgrc\b|handover/, "playbook"],
  [/log sources|integration|logs get into|ingest|forwarding/, "funnel"],
  [/\blogs?\b/, "logs"],
  [/\balerts?\b|triage/, "bell"],
  [/siem|splunk|\bsentinel\b|qradar|chronicle|secops|wazuh|kql|\bspl\b|what a soc|soc structure|asset/, "desk"],
  [/incident|response|detection|vulnerab|\bcve\b|attack|threat/, "shield"],
];

/**
 * Picks the scene whose subject matches the texts, tried in order (most specific first, e.g. the
 * title before the category), so cards that share a category still get scenes of their own.
 */
export function isoSceneFor(...texts: string[]): IsoSceneKind {
  for (const text of texts) {
    const t = text.toLowerCase();
    for (const [re, k] of SCENE_RULES) if (re.test(t)) return k;
  }
  return "rack";
}

// Isometric projection matching the platform slab (top diamond 240 x 138).
const P = (bx: number, by: number, u: number, v: number, z = 0): [number, number] =>
  [bx + (u - v) * 0.866, by + (u + v) * 0.5 - z];
const pts = (...p: [number, number][]) => p.map(([x, y]) => `${x.toFixed(1)},${y.toFixed(1)}`).join(" ");
/** Transform onto an upright plane facing lower-left: local x runs along the right axis, local y straight down. */
const face = (x: number, y: number) => `matrix(0.866 0.5 0 1 ${x.toFixed(1)} ${y.toFixed(1)})`;
/** Transform onto an upright plane facing lower-right: local x runs toward the back right, local y straight down. */
const faceR = (x: number, y: number) => `matrix(0.866 -0.5 0 1 ${x.toFixed(1)} ${y.toFixed(1)})`;
const MONO = "JetBrains Mono, ui-monospace, monospace";
/** Convex hull (monotone chain), used to draw the silhouette of a lying cylinder. */
function hull(points: [number, number][]): [number, number][] {
  const p = [...points].sort((m, n) => m[0] - n[0] || m[1] - n[1]);
  const cross = (o: [number, number], m: [number, number], n: [number, number]) => (m[0] - o[0]) * (n[1] - o[1]) - (m[1] - o[1]) * (n[0] - o[0]);
  const lower: [number, number][] = [], upper: [number, number][] = [];
  for (const q of p) { while (lower.length >= 2 && cross(lower[lower.length - 2], lower[lower.length - 1], q) <= 0) lower.pop(); lower.push(q); }
  for (const q of [...p].reverse()) { while (upper.length >= 2 && cross(upper[upper.length - 2], upper[upper.length - 1], q) <= 0) upper.pop(); upper.push(q); }
  return [...lower.slice(0, -1), ...upper.slice(0, -1)];
}

/** A box standing on (bx, by): half-length a along the right axis, b along the left axis, height h, lifted by z. */
function Box({ bx, by, a, b, h, z = 0, top, left = "#263247", right = "#182235", edge = ".2" }: { bx: number; by: number; a: number; b: number; h: number; z?: number; top: string; left?: string; right?: string; edge?: string }) {
  const q = (u: number, v: number, zz: number) => P(bx, by, u, v, zz);
  return (
    <g>
      <polygon points={pts(q(-a, b, z), q(a, b, z), q(a, b, z + h), q(-a, b, z + h))} fill={left} />
      <polygon points={pts(q(a, -b, z), q(a, b, z), q(a, b, z + h), q(a, -b, z + h))} fill={right} />
      <polygon points={pts(q(-a, -b, z + h), q(a, -b, z + h), q(a, b, z + h), q(-a, b, z + h))} fill={top} />
      <polyline points={pts(q(-a, b, z + h), q(-a, -b, z + h), q(a, -b, z + h))} fill="none" stroke="#FFF" strokeOpacity={edge} />
    </g>
  );
}

/** Upright cylinder on (cx, cy), radius r, height h. */
function Cyl({ cx, cy, r, h, top = "#334155", side = "#1A2436", ring }: { cx: number; cy: number; r: number; h: number; top?: string; side?: string; ring?: string }) {
  const ry = r * 0.577;
  return (
    <g>
      <path d={`M${cx - r} ${cy - h} L${cx - r} ${cy} A${r} ${ry} 0 0 0 ${cx + r} ${cy} L${cx + r} ${cy - h} Z`} fill={side} />
      <ellipse cx={cx} cy={cy - h} rx={r} ry={ry} fill={top} />
      {ring && <ellipse cx={cx} cy={cy - h} rx={r * 0.7} ry={ry * 0.7} fill="none" stroke={ring} strokeOpacity=".8" strokeWidth="1.5" />}
    </g>
  );
}

export function IsoScene({ kind, accent, className }: { kind: IsoSceneKind; accent: string; className?: string }) {
  const raw = useId().replace(/:/g, "");
  const id = (n: string) => `${raw}-${n}`;
  const url = (n: string) => `url(#${id(n)})`;
  const a = accent;
  const boxTop = url("boxTop");

  const scenes: Record<IsoSceneKind, () => ReactNode> = {
    rack: () => (
      <g>
        <ellipse cx="0" cy="-3" rx="46" ry="25" fill="#000" opacity=".4" />
        <Box bx={0} by={-5} a={19.6} b={19.6} h={96} top={boxTop} edge=".22" />
        <path d="M-34 -87.3 L0 -67.7 M-34 -73.6 L0 -54 M-34 -59.9 L0 -40.3 M-34 -46.2 L0 -26.6 M-34 -32.5 L0 -12.9 M-34 -18.8 L0 0.8" stroke="#000" strokeOpacity=".45" />
        {[-92, -78, -64, -47, -37, -23].map((y, i) => <circle key={y} className={i % 2 ? "iso-led2" : "iso-led"} cx={i === 4 ? -22 : -27} cy={y} r="1.8" fill={i % 3 === 1 ? "#00FF9D" : a} />)}
        <Box bx={62} by={4} a={8} b={8} h={14} top="#334155" left="#243046" right="#141D2E" />
        <path className="iso-flow" d="M30 -26 C 46 -30, 56 -20, 60 -10" fill="none" stroke={a} strokeWidth="1.5" />
      </g>
    ),
    desk: () => (
      <g>
        <ellipse cx="55" cy="-14" rx="26" ry="14" fill="#000" opacity=".35" />
        <Box bx={55} by={-5} a={10} b={10} h={40} top={boxTop} />
        <circle className="iso-led" cx="42" cy="-26" r="1.6" fill={a} />
        <circle className="iso-led2" cx="42" cy="-18" r="1.6" fill="#00FF9D" />
        <ellipse cx="-14.7" cy="10" rx="16" ry="9" fill="#000" opacity=".4" />
        <ellipse cx="-14.7" cy="8" rx="13" ry="7.5" fill="#263247" />
        <rect x="-17.2" y="-8" width="5" height="16" fill="#1A2436" />
        <polygon points="-41,-87.3 19.6,-52.3 19.6,7.7 -41,-27.3" fill="#172033" />
        <polygon points="15.6,10 19.6,7.7 19.6,-52.3 15.6,-50" fill="#2A3650" />
        <polygon points="-45,-85 -41,-87.3 19.6,-52.3 15.6,-50" fill="#334155" />
        <polygon points="-45,-85 15.6,-50 15.6,10 -45,-25" fill="#070B14" stroke="#FFF" strokeOpacity=".12" />
        <polygon points="-45,-85 15.6,-50 15.6,10 -45,-25" fill={a} opacity=".05" />
        <path d="M-40.2 -75 L-14.7 -60.3" stroke="#F1F5F9" strokeOpacity=".55" strokeWidth="2.5" strokeLinecap="round" />
        <path d="M-40.2 -68 L-26.8 -60.3" stroke="#F1F5F9" strokeOpacity=".25" strokeWidth="2" strokeLinecap="round" />
        <polyline points="-40.2,-34.2 -29.85,-37.25 -20.76,-27.8 -11.67,-38.75 -2.58,-29.3 8.33,-37.4" fill="none" stroke={a} strokeWidth="2" strokeLinejoin="round" strokeLinecap="round" />
        <circle className="iso-led" cx="8.33" cy="-37.4" r="2.6" fill={a} />
        <polygon points="-60,30 -20,53 -10,47 -50,24" fill="#1A2436" stroke="#FFF" strokeOpacity=".08" />
      </g>
    ),
    shield: () => (
      <g>
        <ellipse cx="0" cy="0" rx="92" ry="53" fill="none" stroke={a} strokeOpacity=".22" strokeDasharray="3 5" />
        <ellipse cx="0" cy="0" rx="64" ry="37" fill="none" stroke={a} strokeOpacity=".3" />
        <circle className="iso-led" cx="58" cy="15" r="2.2" fill={a} />
        <circle className="iso-led2" cx="-70" cy="-12" r="2.2" fill="#FACC15" />
        <ellipse cx="0" cy="10" rx="40" ry="22" fill="#000" opacity=".4" />
        <Cyl cx={0} cy={6} r={34} h={18} ring={a} />
        <polygon points="-24,-12 24,-12 30,-150 -30,-150" fill={url("beam")} />
        <g className="iso-hover">
          <path d="M6 -153 L48 -137 L48 -101 C48 -73 28 -57 6 -47 C-16 -57 -36 -73 -36 -101 L-36 -137 Z" fill="#2A1E1A" />
          <path d="M0 -150 L42 -134 L42 -98 C42 -70 22 -54 0 -44 C-22 -54 -42 -70 -42 -98 L-42 -134 Z" fill={url("shield")} stroke={a} strokeWidth="2" />
          <path d="M0 -150 L42 -134" stroke="#FFF" strokeOpacity=".35" strokeWidth="2" />
          <path d="M-17 -100 L-4 -87 L19 -113" fill="none" stroke={a} strokeWidth="5" strokeLinecap="round" strokeLinejoin="round" />
        </g>
      </g>
    ),
    core: () => (
      <g>
        <ellipse cx="0" cy="8" rx="32" ry="18" fill="#000" opacity=".4" />
        <Cyl cx={0} cy={6} r={26} h={12} />
        <polygon points="-18,-6 18,-6 28,-120 -28,-120" fill={url("beam")} />
        <g className="iso-hover">
          <ellipse cx="0" cy="-95" rx="62" ry="20" fill="none" stroke={a} strokeOpacity=".55" transform="rotate(-18 0 -95)" />
          <ellipse cx="0" cy="-95" rx="54" ry="16" fill="none" stroke={a} strokeOpacity=".35" transform="rotate(24 0 -95)" />
          <circle cx="0" cy="-95" r="30" fill={url("sphere")} />
          <circle cx="-9" cy="-105" r="7" fill="#FFF" opacity=".35" />
          <circle className="iso-led" cx="57" cy="-113" r="3.5" fill="#DDD6FE" />
          <circle className="iso-led2" cx="-56" cy="-77" r="3.5" fill="#DDD6FE" />
          <circle className="iso-led2" cx="46" cy="-74" r="3" fill="#F97316" />
          <circle className="iso-led" cx="-44" cy="-119" r="3" fill="#DDD6FE" />
        </g>
      </g>
    ),
    mail: () => (
      <g>
        <ellipse cx="0" cy="8" rx="52" ry="27" fill="#000" opacity=".4" />
        <Box bx={0} by={6} a={42} b={30} h={8} top="#263247" />
        <polygon points="-24,-6 24,-6 30,-128 -30,-128" fill={url("beam")} />
        <g className="iso-hover">
          <polygon points="-46,-104 6,-74 6,-34 -46,-64" fill="#1E293B" stroke={a} strokeOpacity=".8" strokeWidth="1.5" />
          <polygon points="6,-74 30,-88 30,-48 6,-34" fill="#131C2F" stroke={a} strokeOpacity=".45" />
          <polygon points="-46,-104 -22,-118 30,-88 6,-74" fill="#334155" stroke={a} strokeOpacity=".45" />
          <polyline points="-46,-104 -14,-69 6,-74" fill="none" stroke="#E2E8F0" strokeOpacity=".7" strokeWidth="1.5" />
          <circle className="iso-led" cx="24" cy="-98" r="7" fill="#FF3860" />
          <text x="24" y="-95" textAnchor="middle" fontSize="9" fontWeight="700" fill="#fff" fontFamily="Inter, sans-serif">1</text>
        </g>
      </g>
    ),
    cloud: () => (
      <g>
        <ellipse cx="-38" cy="18" rx="24" ry="13" fill="#000" opacity=".35" />
        <ellipse cx="40" cy="6" rx="24" ry="13" fill="#000" opacity=".35" />
        <Box bx={-38} by={16} a={13} b={13} h={30} top={boxTop} />
        <Box bx={40} by={4} a={13} b={13} h={42} top={boxTop} />
        <circle className="iso-led" cx="-46" cy="0" r="1.8" fill={a} />
        <circle className="iso-led2" cx="32" cy="-18" r="1.8" fill={a} />
        <path className="iso-flow" d="M-38 -20 C -36 -50, -20 -60, -10 -72" fill="none" stroke={a} strokeWidth="1.5" />
        <path className="iso-flow" d="M40 -45 C 38 -60, 28 -66, 18 -74" fill="none" stroke={a} strokeWidth="1.5" />
        <g className="iso-hover">
          <g transform="translate(6 -4)" opacity=".5">
            <circle cx="0" cy="-112" r="28" fill="#1A2436" /><circle cx="-30" cy="-98" r="20" fill="#1A2436" /><circle cx="31" cy="-99" r="22" fill="#1A2436" />
            <rect x="-50" y="-100" width="103" height="22" rx="11" fill="#1A2436" />
          </g>
          <circle cx="0" cy="-112" r="28" fill="#334155" /><circle cx="-30" cy="-98" r="20" fill="#334155" /><circle cx="31" cy="-99" r="22" fill="#334155" />
          <rect x="-50" y="-100" width="103" height="22" rx="11" fill="#334155" />
          <path d="M-50 -89 C-50 -100 -42 -110 -30 -118 C -26 -132 -12 -140 0 -140 C 14 -140 24 -132 28 -118" fill="none" stroke="#FFF" strokeOpacity=".25" strokeWidth="1.5" />
          <path d="M-40 -78 L43 -78" stroke={a} strokeOpacity=".8" strokeWidth="2" strokeLinecap="round" />
        </g>
      </g>
    ),
    key: () => (
      <g>
        <polygon points={pts(P(-62, 22, -20, -12), P(-62, 22, 20, -12), P(-62, 22, 20, 12), P(-62, 22, -20, 12))} fill="#1E293B" stroke="#FFF" strokeOpacity=".1" />
        <polygon points={pts(P(-62, 22, -20, -12), P(-62, 22, -8, -12), P(-62, 22, -8, 12), P(-62, 22, -20, 12))} fill={a} opacity=".55" />
        <ellipse cx="0" cy="8" rx="34" ry="19" fill="#000" opacity=".4" />
        <Cyl cx={0} cy={6} r={28} h={10} ring={a} />
        <polygon points="-20,-4 20,-4 28,-130 -28,-130" fill={url("beam")} />
        <g className="iso-hover">
          <path d="M-15 -86 L-15 -112 A16 16 0 0 1 17 -112 L17 -95" fill="none" stroke="#94A3B8" strokeWidth="7" strokeLinecap="round" />
          <Box bx={0} by={-48} a={24} b={12} h={44} top={boxTop} left="#2C3A52" right="#1A2436" />
          <circle cx="-8" cy="-60" r="5" fill={a} />
          <path d="M-8 -57 L-8 -48" stroke={a} strokeWidth="3.5" strokeLinecap="round" />
        </g>
      </g>
    ),
    lens: () => (
      <g>
        <ellipse cx="14" cy="10" rx="54" ry="28" fill="#000" opacity=".4" />
        <Box bx={14} by={8} a={44} b={28} h={12} top={boxTop} />
        <polygon points={pts(P(14, 8, -30, -18, 12), P(14, 8, 10, -18, 12), P(14, 8, 10, 0, 12), P(14, 8, -30, 0, 12))} fill="#1A2436" />
        <circle className="iso-led" cx={P(14, 8, 34, 20, 6)[0]} cy={P(14, 8, 34, 20, 6)[1]} r="2" fill={a} />
        <g className="iso-hover">
          <path d="M12 -70 L40 -40" stroke="#334155" strokeWidth="10" strokeLinecap="round" />
          <circle cx="-10" cy="-94" r="32" fill={a} fillOpacity=".08" stroke="#CBD5E1" strokeWidth="6" />
          <circle cx="-10" cy="-94" r="32" fill="none" stroke={a} strokeOpacity=".6" strokeWidth="1.5" />
          <path d="M-28 -106 A22 22 0 0 1 -12 -116" fill="none" stroke="#FFF" strokeOpacity=".5" strokeWidth="3" strokeLinecap="round" />
          <path d="M-24 -94 L-14 -94 M-10 -94 L4 -94 M-24 -86 L-4 -86" stroke={a} strokeWidth="2" strokeLinecap="round" />
        </g>
      </g>
    ),
    nodes: () => {
      const n: [number, number, number][] = [[-70, 0, 26], [0, -40, 34], [70, 0, 26], [0, 40, 30]];
      return (
        <g>
          {n.map(([x, y]) => <path key={`l${x}${y}`} className="iso-flow" d={`M0 0 L${x} ${y}`} stroke={a} strokeOpacity=".7" strokeWidth="1.5" />)}
          <path d="M-70 0 L0 -40 L70 0 L0 40 Z" fill="none" stroke={a} strokeOpacity=".18" />
          {n.slice(0, 2).map(([x, y, h]) => <Box key={`b${x}${y}`} bx={x} by={y} a={9} b={9} h={h} top={boxTop} />)}
          <ellipse cx="0" cy="4" rx="26" ry="14" fill="#000" opacity=".4" />
          <Box bx={0} by={0} a={16} b={16} h={58} top={boxTop} />
          <circle className="iso-led" cx="-8" cy="-40" r="2.2" fill={a} />
          <circle className="iso-led2" cx="-8" cy="-30" r="2.2" fill="#00FF9D" />
          {n.slice(2).map(([x, y, h]) => <Box key={`b${x}${y}`} bx={x} by={y} a={9} b={9} h={h} top={boxTop} />)}
          {n.map(([x, y, h], i) => <circle key={`d${x}${y}`} className={i % 2 ? "iso-led2" : "iso-led"} cx={x} cy={y - h - 6} r="3" fill={a} />)}
        </g>
      );
    },
    db: () => (
      <g>
        <ellipse cx="0" cy="10" rx="50" ry="27" fill="#000" opacity=".4" />
        <Cyl cx={0} cy={8} r={44} h={22} ring={a} />
        <Cyl cx={0} cy={-20} r={44} h={22} ring={a} />
        <Cyl cx={0} cy={-48} r={44} h={22} ring={a} />
        <circle className="iso-led" cx="-30" cy="-2" r="2" fill={a} />
        <circle className="iso-led2" cx="-30" cy="-30" r="2" fill="#00FF9D" />
        <circle className="iso-led" cx="-30" cy="-58" r="2" fill={a} />
        <g className="iso-hover">
          <path d="M-8 -112 L-8 -122 A9 9 0 0 1 10 -122 L10 -112" fill="none" stroke="#94A3B8" strokeWidth="4" />
          <rect x="-14" y="-113" width="30" height="22" rx="4" fill="#334155" stroke={a} strokeOpacity=".7" />
          <circle cx="1" cy="-102" r="3" fill={a} />
        </g>
      </g>
    ),
    web: () => (
      <g>
        <ellipse cx="0" cy="8" rx="38" ry="20" fill="#000" opacity=".4" />
        <Cyl cx={0} cy={6} r={30} h={10} ring={a} />
        <polygon points="-22,-4 22,-4 30,-120 -30,-120" fill={url("beam")} />
        <g className="iso-hover">
          <polygon points="-64,-120 44,-58 44,-10 -64,-72" fill="#070B14" stroke="#FFF" strokeOpacity=".15" />
          <polygon points="-64,-120 44,-58 44,-48 -64,-110" fill="#334155" />
          <circle cx="-56" cy="-112" r="2" fill="#FF3860" /><circle cx="-49" cy="-108" r="2" fill="#FFB020" /><circle cx="-42" cy="-104" r="2" fill="#00FF9D" />
          <path d="M-56 -96 L-20 -75 M-56 -86 L-4 -56 M-48 -77 L-14 -57 M-56 -67 L-30 -52" stroke={a} strokeOpacity=".75" strokeWidth="2.5" strokeLinecap="round" />
          <circle className="iso-led" cx="24" cy="-42" r="7" fill="#FF3860" fillOpacity=".9" />
          <path d="M20 -42 L28 -42 M24 -46 L24 -38" stroke="#fff" strokeWidth="1.5" />
        </g>
      </g>
    ),
    globe: () => (
      <g>
        <ellipse cx="0" cy="8" rx="32" ry="18" fill="#000" opacity=".4" />
        <Cyl cx={0} cy={6} r={26} h={12} ring={a} />
        <polygon points="-18,-6 18,-6 28,-120 -28,-120" fill={url("beam")} />
        <g className="iso-hover">
          <circle cx="0" cy="-95" r="34" fill={url("globe")} />
          <ellipse cx="0" cy="-95" rx="34" ry="11" fill="none" stroke={a} strokeOpacity=".6" />
          <ellipse cx="0" cy="-95" rx="12" ry="34" fill="none" stroke={a} strokeOpacity=".6" />
          <path d="M-31 -108 L31 -108 M-31 -82 L31 -82" stroke={a} strokeOpacity=".35" />
          <ellipse cx="0" cy="-95" rx="58" ry="17" fill="none" stroke={a} strokeOpacity=".4" strokeDasharray="2 4" transform="rotate(-14 0 -95)" />
          <circle className="iso-led" cx="54" cy="-109" r="3.5" fill="#FF3860" />
          <circle className="iso-led2" cx="-52" cy="-82" r="3" fill={a} />
          <circle className="iso-led" cx="10" cy="-102" r="2.5" fill="#FF3860" />
        </g>
      </g>
    ),
    factory: () => (
      <g>
        <ellipse cx="-14" cy="10" rx="58" ry="30" fill="#000" opacity=".4" />
        <Box bx={-16} by={6} a={42} b={30} h={40} top={boxTop} />
        {[-34, -18, -2, 14].map(u => <polygon key={u} points={pts(P(-16, 6, u, 30, 14), P(-16, 6, u + 9, 30, 14), P(-16, 6, u + 9, 30, 26), P(-16, 6, u, 30, 26))} fill={a} opacity=".5" />)}
        <Box bx={20} by={-18} a={7} b={7} h={92} top="#334155" />
        <path d="M20 -122 C 14 -132, 26 -138, 20 -148" fill="none" stroke="#94A3B8" strokeOpacity=".35" strokeWidth="5" strokeLinecap="round" />
        <Cyl cx={74} cy={24} r={16} h={28} ring={a} />
        <path className="iso-flow" d="M28 0 C 44 6, 56 4, 62 10" fill="none" stroke={a} strokeWidth="2" />
        <g className="iso-hover">
          <circle cx="-30" cy="-84" r="15" fill="none" stroke={a} strokeWidth="6" strokeDasharray="5 3.4" />
          <circle cx="-30" cy="-84" r="6" fill="#334155" stroke={a} strokeWidth="2" />
        </g>
      </g>
    ),
    laptop: () => {
      const bx = 6, by = 14, A = 50, B = 32;
      const s = (u: number, z: number) => P(bx, by, u, -B, z + 5);
      return (
        <g>
          <ellipse cx="6" cy="16" rx="58" ry="30" fill="#000" opacity=".4" />
          <Box bx={bx} by={by} a={A} b={B} h={5} top="#263247" />
          <polygon points={pts(P(bx, by, -34, -20, 5), P(bx, by, 34, -20, 5), P(bx, by, 34, 14, 5), P(bx, by, -34, 14, 5))} fill="#1A2436" />
          <polygon points={pts(s(-A, 0), s(A, 0), s(A, 74), s(-A, 74))} fill="#334155" />
          <polygon points={pts(s(-A + 4, 4), s(A - 4, 4), s(A - 4, 70), s(-A + 4, 70))} fill="#070B14" />
          <polygon points={pts(s(-A + 4, 4), s(A - 4, 4), s(A - 4, 70), s(-A + 4, 70))} fill={a} opacity=".05" />
          <polyline points={pts(s(-34, 56), s(-34, 22), s(-10, 22))} fill="none" stroke={a} strokeOpacity=".6" strokeWidth="1.5" />
          <polyline points={pts(s(-34, 40), s(-2, 40))} fill="none" stroke={a} strokeOpacity=".6" strokeWidth="1.5" />
          <polyline points={pts(s(-2, 40), s(-2, 22), s(24, 22))} fill="none" stroke="#FF3860" strokeOpacity=".8" strokeWidth="1.5" />
          {([[-34, 56, a], [-10, 22, a], [-2, 40, a], [24, 22, "#FF3860"]] as [number, number, string][]).map(([u, z, c]) => { const p = s(u, z); return <circle key={`${u}${z}`} className={c === a ? "" : "iso-led"} cx={p[0]} cy={p[1]} r="3.2" fill={c} />; })}
        </g>
      );
    },

    phone: () => (
      <g>
        <ellipse cx="0" cy="10" rx="34" ry="19" fill="#000" opacity=".4" />
        <Cyl cx={0} cy={8} r={28} h={8} ring={a} />
        <polygon points="-20,0 20,0 28,-130 -28,-130" fill={url("beam")} />
        <g className="iso-hover">
          <Box bx={0} by={-6} a={22} b={3} h={96} z={6} top="#334155" left="#1E293B" right="#131C2F" />
          <g transform={face(-19.1, -110)}>
            <rect x="0" y="0" width="38" height="84" rx="3" fill="#070B14" />
            <rect x="0" y="0" width="38" height="84" rx="3" fill={a} opacity=".05" />
            <rect x="14" y="3" width="10" height="2.5" rx="1" fill="#334155" />
            <rect x="4" y="12" width="24" height="10" rx="3" fill="#334155" />
            <rect x="10" y="27" width="24" height="14" rx="3" fill={a} opacity=".75" />
            <path d="M14 32 L30 32 M14 36 L24 36" stroke="#070B14" strokeWidth="1.6" strokeLinecap="round" />
            <rect x="4" y="46" width="22" height="10" rx="3" fill="#334155" />
            <path d="M8 51 L22 51" stroke="#FF3860" strokeWidth="1.6" strokeLinecap="round" />
          </g>
          <circle className="iso-led" cx="22" cy="-108" r="7" fill="#FF3860" />
          <text x="22" y="-105" textAnchor="middle" fontSize="9" fontWeight="700" fill="#fff" fontFamily="Inter, sans-serif">!</text>
        </g>
      </g>
    ),
    terminal: () => (
      <g>
        <ellipse cx="18" cy="30" rx="46" ry="22" fill="#000" opacity=".35" />
        <Box bx={18} by={28} a={34} b={14} h={4} top="#263247" />
        {[-7, 0, 7].map(v => <polyline key={v} points={pts(P(18, 28, -30, v, 4), P(18, 28, 30, v, 4))} fill="none" stroke="#000" strokeOpacity=".4" />)}
        <ellipse cx="-14" cy="-6" rx="56" ry="20" fill="#000" opacity=".25" />
        <g className="iso-hover">
          <g transform={face(-72, -132)}>
            <rect x="4" y="-3" width="120" height="64" rx="3" fill="#000" opacity=".35" />
            <rect x="0" y="0" width="120" height="64" rx="3" fill="#070B14" stroke={a} strokeOpacity=".55" />
            <rect x="0" y="0" width="120" height="10" rx="3" fill="#1E293B" />
            <circle cx="6" cy="5" r="1.8" fill="#FF3860" /><circle cx="12" cy="5" r="1.8" fill="#FFB020" /><circle cx="18" cy="5" r="1.8" fill="#00FF9D" />
            <text x="6" y="22" fontSize="8" fill={a} fontFamily={MONO}>$ whoami /priv</text>
            <text x="6" y="33" fontSize="8" fill="#94A3B8" fontFamily={MONO}>{"> Get-Process | sort"}</text>
            <text x="6" y="44" fontSize="8" fill="#FF3860" fontFamily={MONO}>{"! encoded -enc JAB"}</text>
            <text x="6" y="56" fontSize="8" fill={a} fontFamily={MONO}>$</text>
            <rect className="iso-led" x="14" y="50" width="5" height="7" fill={a} />
          </g>
        </g>
      </g>
    ),
    vault: () => (
      <g>
        <ellipse cx="0" cy="10" rx="52" ry="28" fill="#000" opacity=".4" />
        <Box bx={0} by={6} a={32} b={32} h={70} top={boxTop} left="#2C3A52" right="#1A2436" />
        <g transform={face(-27.7, -13)}>
          <rect x="-29" y="-31" width="58" height="62" rx="2" fill="none" stroke="#000" strokeOpacity=".4" />
          <circle cx="0" cy="0" r="15" fill="#1E293B" stroke="#94A3B8" strokeWidth="3" />
          {[0, 45, 90, 135, 180, 225, 270, 315].map(d => <path key={d} d="M0 -11 L0 -8" stroke={a} strokeWidth="1.5" transform={`rotate(${d})`} />)}
          <circle cx="0" cy="0" r="4" fill={a} />
          <rect x="18" y="-3" width="7" height="6" rx="1.5" fill="#94A3B8" />
          <circle className="iso-led" cx="22" cy="-24" r="2" fill={a} />
        </g>
        <g className="iso-hover">
          <polygon points="0,-132 17,-122 17,-102 0,-92 -17,-102 -17,-122" fill="#334155" stroke={a} strokeWidth="1.5" />
          <text x="0" y="-108" textAnchor="middle" fontSize="11" fontWeight="700" fill={a} fontFamily={MONO}>#</text>
          <path d="M0 -90 L0 -72" stroke={a} strokeOpacity=".5" strokeDasharray="2 3" />
        </g>
      </g>
    ),
    radar: () => (
      <g>
        <ellipse cx="0" cy="0" rx="84" ry="48.5" fill="none" stroke={a} strokeOpacity=".3" />
        <ellipse cx="0" cy="0" rx="56" ry="32.3" fill="none" stroke={a} strokeOpacity=".3" />
        <ellipse cx="0" cy="0" rx="28" ry="16.2" fill="none" stroke={a} strokeOpacity=".3" />
        <path d="M-84 0 L84 0 M0 -48.5 L0 48.5" stroke={a} strokeOpacity=".15" />
        <g transform="matrix(1 0 0 0.577 0 0)">
          <g className="iso-sweep">
            <path d="M0 0 L84 0 A84 84 0 0 0 59.4 -59.4 Z" fill={a} opacity=".22" />
          </g>
        </g>
        <Cyl cx={46} cy={-26} r={10} h={8} />
        <rect x="44" y="-92" width="4" height="62" fill="#334155" />
        <g className="iso-hover">
          <ellipse cx="46" cy="-100" rx="28" ry="11" fill="#1E293B" stroke="#94A3B8" strokeWidth="2" transform="rotate(-28 46 -100)" />
          <ellipse cx="46" cy="-100" rx="16" ry="6" fill="none" stroke={a} strokeOpacity=".6" transform="rotate(-28 46 -100)" />
          <path d="M46 -100 L30 -122" stroke="#94A3B8" strokeWidth="2" />
          <circle className="iso-led" cx="30" cy="-122" r="3" fill={a} />
        </g>
        <ellipse className="iso-led" cx="-34" cy="14" rx="4" ry="2.4" fill="#FF3860" />
        <ellipse className="iso-led2" cx="22" cy="24" rx="3.4" ry="2" fill="#FF3860" />
        <ellipse cx="-12" cy="-22" rx="3" ry="1.8" fill={a} />
      </g>
    ),
    usb: () => (
      <g>
        <ellipse cx="0" cy="14" rx="40" ry="22" fill="#000" opacity=".4" />
        <Box bx={0} by={10} a={30} b={20} h={14} top={boxTop} />
        <polygon points={pts(P(0, 10, -7, -3.5, 14), P(0, 10, 7, -3.5, 14), P(0, 10, 7, 3.5, 14), P(0, 10, -7, 3.5, 14))} fill="#070B14" />
        <circle className="iso-led2" cx={P(0, 10, 20, 20, 7)[0]} cy={P(0, 10, 20, 20, 7)[1]} r="2" fill="#00FF9D" />
        <ellipse cx="72" cy="20" rx="16" ry="9" fill="#000" opacity=".35" />
        <Box bx={72} by={16} a={10} b={8} h={14} top="#334155" />
        <path className="iso-flow" d="M26 10 C 40 16, 52 16, 62 12" fill="none" stroke="#FF3860" strokeWidth="1.5" />
        <g className="iso-hover">
          <Box bx={0} by={10} a={6} b={3} h={14} z={28} top="#CBD5E1" left="#94A3B8" right="#64748B" />
          <Box bx={0} by={10} a={9} b={4.5} h={56} z={42} top={boxTop} left="#2C3A52" right="#1A2436" />
          <polygon points={pts(P(0, 10, -9, 4.5, 70), P(0, 10, 9, 4.5, 70), P(0, 10, 9, 4.5, 76), P(0, 10, -9, 4.5, 76))} fill={a} opacity=".8" />
          <circle className="iso-led" cx={P(0, 10, 0, 4.5, 88)[0]} cy={P(0, 10, 0, 4.5, 88)[1]} r="2" fill={a} />
        </g>
      </g>
    ),
    virus: () => (
      <g>
        <ellipse cx="0" cy="8" rx="32" ry="18" fill="#000" opacity=".4" />
        <Cyl cx={0} cy={6} r={26} h={12} ring={a} />
        <polygon points="-18,-6 18,-6 28,-120 -28,-120" fill={url("beam")} />
        {([[-72, 14, 7], [70, 22, 6]] as [number, number, number][]).map(([x, y, r], i) => (
          <g key={x} className={i ? "iso-led2" : "iso-led"}>
            {[0, 60, 120, 180, 240, 300].map(d => <path key={d} d={`M${x} ${y - 2 * r - 6} L${x} ${y - 2 * r - 10}`} stroke={a} strokeWidth="1.5" transform={`rotate(${d} ${x} ${y - r - 6})`} />)}
            <circle cx={x} cy={y - r - 6} r={r} fill={a} opacity=".7" />
          </g>
        ))}
        <g className="iso-hover">
          {Array.from({ length: 12 }, (_, k) => k * 30).map(d => (
            <g key={d} transform={`rotate(${d} 0 -95)`}>
              <path d="M0 -123 L0 -135" stroke={a} strokeWidth="2.5" />
              <circle cx="0" cy="-137" r="3.6" fill={a} />
            </g>
          ))}
          <circle cx="0" cy="-95" r="29" fill={url("sphere")} />
          <circle cx="10" cy="-86" r="5" fill="#000" opacity=".25" />
          <circle cx="-12" cy="-80" r="3.5" fill="#000" opacity=".25" />
          <circle cx="14" cy="-106" r="3" fill="#000" opacity=".25" />
          <circle cx="-9" cy="-105" r="7" fill="#FFF" opacity=".3" />
        </g>
      </g>
    ),
    playbook: () => (
      <g>
        <ellipse cx="0" cy="22" rx="52" ry="20" fill="#000" opacity=".4" />
        <g className="iso-hover">
          <g transform={face(-42, -124)}>
            <rect x="4" y="-2" width="92" height="110" rx="5" fill="#131C2F" />
            <rect x="0" y="0" width="92" height="110" rx="5" fill="#1E293B" stroke="#FFF" strokeOpacity=".12" />
            <rect x="6" y="10" width="80" height="94" rx="2" fill="#0B1222" />
            <rect x="30" y="-6" width="32" height="12" rx="3" fill="#94A3B8" />
            {[0, 1, 2, 3, 4].map(i => {
              const y = 26 + i * 17;
              const done = i < 3;
              return (
                <g key={i}>
                  <rect x="12" y={y - 6} width="10" height="10" rx="2" fill={done ? a : "none"} fillOpacity={done ? ".2" : "0"} stroke={i === 3 ? "#FF3860" : a} strokeWidth="1.5" />
                  {done && <path d={`M14 ${y - 1} L16.5 ${y + 1.5} L20.5 ${y - 3.5}`} fill="none" stroke={a} strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />}
                  <path d={`M28 ${y - 1} L${i === 3 ? 70 : 78 - i * 6} ${y - 1}`} stroke={i === 3 ? "#FF3860" : "#F1F5F9"} strokeOpacity={i === 3 ? ".8" : ".35"} strokeWidth="3" strokeLinecap="round" />
                </g>
              );
            })}
            <circle className="iso-led" cx="78" cy="77" r="2.4" fill="#FF3860" />
          </g>
        </g>
      </g>
    ),
    wifi: () => (
      <g>
        <ellipse cx="-80" cy="12" rx="10" ry="6" fill="#000" opacity=".35" />
        <Box bx={-80} by={8} a={5} b={2} h={22} top="#334155" />
        <ellipse cx="78" cy="18" rx="12" ry="7" fill="#000" opacity=".35" />
        <Cyl cx={78} cy={16} r={8} h={12} ring={a} />
        <path className="iso-flow" d="M-34 8 C -50 6, -62 2, -74 -4" fill="none" stroke={a} strokeWidth="1.5" />
        <path className="iso-flow" d="M34 12 C 48 12, 60 8, 70 4" fill="none" stroke={a} strokeWidth="1.5" />
        <ellipse cx="0" cy="14" rx="44" ry="24" fill="#000" opacity=".4" />
        <Box bx={0} by={10} a={34} b={20} h={12} top={boxTop} />
        {[-22, -12, -2, 8].map((u, i) => { const p = P(0, 10, u, 20, 6); return <circle key={u} className={i % 2 ? "iso-led2" : "iso-led"} cx={p[0]} cy={p[1]} r="1.8" fill={i === 3 ? "#00FF9D" : a} />; })}
        <path d="M-8.7 -21 L-12 -76 M32.9 3 L36 -52" stroke="#94A3B8" strokeWidth="3" strokeLinecap="round" />
        <g className="iso-hover">
          {[14, 26, 38].map((r, i) => (
            <path key={r} d={`M${12 - r * 0.8} ${-86 - r * 0.15} A${r} ${r} 0 0 1 ${12 + r * 0.8} ${-86 - r * 0.15}`} fill="none" stroke={a} strokeOpacity={0.9 - i * 0.25} strokeWidth="3" strokeLinecap="round" />
          ))}
          <circle cx="12" cy="-82" r="3.5" fill={a} />
        </g>
      </g>
    ),
    containers: () => {
      const cells: [number, number, number][] = [
        [-1, -1, 0], [0, -1, 0], [1, -1, 0], [-1, 0, 0], [0, 0, 0], [1, 0, 0], [-1, 1, 0], [0, 1, 0],
        [0, -1, 1], [-1, 0, 1], [0, 0, 1], [-1, -1, 1], [0, 0, 2],
      ];
      const order = [...cells].sort((p, q) => (p[0] + p[1] + p[2]) - (q[0] + q[1] + q[2]) || p[2] - q[2]);
      return (
        <g>
          <ellipse cx="0" cy="10" rx="70" ry="38" fill="#000" opacity=".35" />
          {order.map(([i, j, l]) => {
            const [x, y] = P(0, 4, i * 26, j * 26);
            const z = l * 24;
            return (
              <g key={`${i}${j}${l}`}>
                <Box bx={x} by={y} a={11} b={11} h={22} z={z} top={boxTop} />
                {l > 0 && <polygon points={pts(P(x, y, -11, -11, z + 22), P(x, y, 11, -11, z + 22), P(x, y, 11, 11, z + 22), P(x, y, -11, 11, z + 22))} fill={a} opacity={l === 2 ? ".55" : ".22"} />}
                <circle className={(i + j + l) % 2 ? "iso-led2" : "iso-led"} cx={P(x, y, 0, 11, z + 11)[0]} cy={P(x, y, 0, 11, z + 11)[1]} r="1.6" fill={l === 2 ? "#FFF" : a} />
              </g>
            );
          })}
        </g>
      );
    },
    chart: () => {
      const bars: [number, number][] = [[-42, 26], [-14, 46], [14, 36], [42, 72]];
      const tops = bars.map(([u, h]) => P(0, 0, u, 0, h + 16));
      return (
        <g>
          <ellipse cx="0" cy="8" rx="64" ry="32" fill="#000" opacity=".4" />
          <Box bx={0} by={4} a={58} b={18} h={4} top="#263247" />
          {bars.map(([u, h], i) => (
            <g key={u}>
              <Box bx={P(0, 4, u, 0)[0]} by={P(0, 4, u, 0)[1]} a={9} b={9} h={h} z={4} top={boxTop} />
              {i === 3 && <polygon points={pts(P(0, 4, u - 9, -9, h + 4), P(0, 4, u + 9, -9, h + 4), P(0, 4, u + 9, 9, h + 4), P(0, 4, u - 9, 9, h + 4))} fill={a} opacity=".7" />}
            </g>
          ))}
          <g className="iso-hover">
            <polyline points={pts(...tops)} fill="none" stroke={a} strokeWidth="2" strokeLinejoin="round" />
            {tops.map(([x, y], i) => <circle key={i} className={i === 3 ? "iso-led" : ""} cx={x} cy={y} r={i === 3 ? 3.5 : 2.5} fill={a} />)}
            <path d={`M${tops[3][0]} ${tops[3][1] - 10} l0 -20 m-7 7 l7 -7 l7 7`} fill="none" stroke={a} strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round" />
          </g>
        </g>
      );
    },
    target: () => (
      <g>
        <ellipse cx="-2" cy="20" rx="52" ry="22" fill="#000" opacity=".4" />
        <path d="M-24 -40 L-36 22 M12 -18 L22 32 M2 -78 L40 8" stroke="#475569" strokeWidth="4" strokeLinecap="round" />
        <g transform={face(-2.5, -72)}>
          <circle cx="0" cy="0" r="46" fill="#131C2F" />
        </g>
        <g transform={face(-6, -70)}>
          <circle cx="0" cy="0" r="46" fill="#1E293B" stroke="#FFF" strokeOpacity=".15" />
          <circle cx="0" cy="0" r="35" fill={a} opacity=".45" />
          <circle cx="0" cy="0" r="25" fill="#1E293B" />
          <circle cx="0" cy="0" r="15" fill={a} opacity=".85" />
          <circle cx="0" cy="0" r="5" fill="#F1F5F9" />
        </g>
        <g className="iso-hover">
          <path d="M-6 -70 L-58 -44" stroke="#CBD5E1" strokeWidth="3" strokeLinecap="round" />
          <path d="M-50 -48 L-62 -56 M-50 -48 L-60 -38 M-56 -45 L-68 -53 M-56 -45 L-66 -35" stroke="#FF3860" strokeWidth="2.5" strokeLinecap="round" />
        </g>
      </g>
    ),
    badge: () => (
      <g>
        <ellipse cx="-4" cy="14" rx="40" ry="20" fill="#000" opacity=".35" />
        <ellipse cx="54" cy="20" rx="20" ry="11" fill="#000" opacity=".4" />
        <Cyl cx={54} cy={18} r={14} h={34} />
        <circle className="iso-led" cx="54" cy="-16" r="3.5" fill={a} />
        <g className="iso-hover">
          <path d="M-4 -101 L-26 -152 M-4 -101 L18 -152" stroke={a} strokeOpacity=".6" strokeWidth="2.5" />
          <g transform={face(-30, -112)}>
            <rect x="3" y="-2" width="60" height="82" rx="6" fill="#131C2F" />
            <rect x="0" y="0" width="60" height="82" rx="6" fill="#1E293B" stroke={a} strokeOpacity=".6" />
            <rect x="24" y="-6" width="12" height="9" rx="2" fill="#94A3B8" />
            <rect x="0" y="8" width="60" height="12" fill={a} opacity=".7" />
            <rect x="8" y="27" width="20" height="24" rx="2" fill="#334155" />
            <circle cx="18" cy="35" r="5" fill="#64748B" />
            <path d="M11 49 C11 42 25 42 25 49" fill="#64748B" />
            <path d="M33 31 L53 31 M33 39 L49 39 M33 47 L45 47" stroke="#F1F5F9" strokeOpacity=".4" strokeWidth="3" strokeLinecap="round" />
            {[8, 11, 13, 17, 19, 22, 26, 28, 31, 35, 37, 40, 44, 46, 50].map(x => <rect key={x} x={x} y="60" width="1.6" height="12" fill="#CBD5E1" opacity=".6" />)}
          </g>
        </g>
      </g>
    ),
    firewall: () => (
      <g>
        <path className="iso-flow" d="M-100 36 L-40 6" stroke={a} strokeWidth="1.5" fill="none" />
        <path className="iso-flow" d="M-86 52 L-30 22" stroke="#FF3860" strokeWidth="1.5" fill="none" />
        <path d="M-36 16 l8 8 m0 -8 l-8 8" stroke="#FF3860" strokeWidth="2.5" strokeLinecap="round" />
        <ellipse cx="0" cy="8" rx="58" ry="22" fill="#000" opacity=".4" />
        <Box bx={0} by={0} a={50} b={9} h={46} top={boxTop} left="#3B2B2E" right="#24191D" />
        <g transform={face(-51.1, -66.5)}>
          {[0, 1, 2, 3].map(r => (
            <g key={r}>
              {r > 0 && <path d={`M0 ${r * 11.5} L100 ${r * 11.5}`} stroke="#000" strokeOpacity=".5" />}
              {[0, 25, 50, 75, 100].map(x => x + (r % 2 ? 12.5 : 0)).filter(x => x > 0 && x < 100).map(x => <path key={x} d={`M${x} ${r * 11.5} L${x} ${r * 11.5 + 11.5}`} stroke="#000" strokeOpacity=".5" />)}
            </g>
          ))}
        </g>
        <g className="iso-hover">
          <path d="M0 -124 C 16 -106, 26 -92, 18 -72 C 24 -76, 28 -82, 28 -90 C 40 -74, 36 -56, 22 -48 L -22 -48 C -36 -56, -38 -74, -24 -88 C -24 -78, -18 -72, -12 -70 C -20 -88, -10 -106, 0 -124 Z" fill={url("flame")} />
          <path d="M0 -92 C 8 -82, 12 -70, 8 -60 L -8 -60 C -12 -70, -8 -82, 0 -92 Z" fill="#FFF" opacity=".35" />
        </g>
      </g>
    ),
    dns: () => (
      <g>
        <ellipse cx="0" cy="10" rx="30" ry="16" fill="#000" opacity=".4" />
        <Cyl cx={0} cy={8} r={20} h={6} ring={a} />
        <rect x="-2.5" y="-122" width="5" height="126" fill="#475569" />
        <circle className="iso-led" cx="0" cy="-126" r="3.5" fill={a} />
        <g className="iso-hover">
          <g transform={face(0, -114)}>
            <polygon points="0,0 66,0 76,8 66,16 0,16" fill={a} opacity=".9" />
            <text x="5" y="11.5" fontSize="8" fontWeight="700" fill="#070B14" fontFamily={MONO}>app.corp.com</text>
          </g>
          <g transform={faceR(0, -84)}>
            <polygon points="0,0 -66,0 -76,8 -66,16 0,16" fill="#1E293B" stroke={a} strokeWidth="1.2" />
            <text x="-62" y="11.5" fontSize="8" fontWeight="700" fill={a} fontFamily={MONO}>10.20.4.15</text>
          </g>
        </g>
      </g>
    ),
    tunnel: () => {
      const cap = (u: number) => Array.from({ length: 36 }, (_, i) => { const t = (i / 36) * Math.PI * 2; return P(0, 12, u, 26 * Math.cos(t), 26 + 26 * Math.sin(t)); });
      const body = hull([...cap(-56), ...cap(56)]);
      const c = P(0, 12, 56, 0, 26);
      return (
        <g>
          <ellipse cx="0" cy="16" rx="70" ry="34" fill="#000" opacity=".4" />
          <polygon points={pts(...body)} fill="#263247" stroke="#FFF" strokeOpacity=".08" />
          <polygon points={pts(...cap(56))} fill="#070B14" stroke={a} strokeWidth="2.5" />
          <polygon points={pts(...cap(56).map(([x, y]) => [x * 0.55 + c[0] * 0.45, y * 0.55 + c[1] * 0.45] as [number, number]))} fill={a} opacity=".18" />
          {[0, 1, 2].map(i => { const p = P(0, 12, 56 - i * 14, 0, 26); return <rect key={i} className={i === 1 ? "iso-led2" : "iso-led"} x={p[0] - 3} y={p[1] - 3} width="6" height="6" fill={a} opacity={1 - i * 0.3} />; })}
          <g className="iso-hover">
            <path d="M-9 -88 L-9 -98 A9 9 0 0 1 9 -98 L9 -88" fill="none" stroke="#94A3B8" strokeWidth="4" />
            <rect x="-14" y="-89" width="28" height="22" rx="4" fill="#334155" stroke={a} strokeOpacity=".8" />
            <circle cx="0" cy="-78" r="3" fill={a} />
          </g>
        </g>
      );
    },
    packets: () => {
      const ps: [number, string][] = [[-44, a], [-16, a], [12, "#FF3860"], [40, a]];
      return (
        <g>
          <ellipse cx="0" cy="10" rx="64" ry="30" fill="#000" opacity=".35" />
          <Box bx={0} by={6} a={60} b={2.5} h={3} top="#475569" left="#334155" right="#1E293B" />
          {ps.map(([u, c], i) => {
            const [x, y] = P(0, 6, u, 0);
            return (
              <g key={u}>
                <Box bx={x} by={y} a={7} b={6} h={12} z={3} top={boxTop} />
                <polygon points={pts(P(x, y, -7, 6, 11), P(x, y, 7, 6, 11), P(x, y, 7, 6, 15), P(x, y, -7, 6, 15))} fill={c} opacity=".85" />
                <circle className={i % 2 ? "iso-led2" : "iso-led"} cx={P(x, y, 0, 6, 7)[0]} cy={P(x, y, 0, 6, 7)[1]} r="1.4" fill={c} />
              </g>
            );
          })}
          <g className="iso-hover">
            <path d="M24 -52 L40 -34" stroke="#334155" strokeWidth="8" strokeLinecap="round" />
            <circle cx="8" cy="-70" r="22" fill={a} fillOpacity=".08" stroke="#CBD5E1" strokeWidth="5" />
            <path d="M-4 -74 L20 -74 M-4 -66 L12 -66" stroke={a} strokeWidth="2" strokeLinecap="round" />
          </g>
        </g>
      );
    },
    switch: () => (
      <g>
        <ellipse cx="0" cy="10" rx="62" ry="32" fill="#000" opacity=".4" />
        {([[-40, 44], [0, 56], [34, 44]] as [number, number][]).map(([x, y]) => <Box key={x} bx={x} by={y} a={6} b={6} h={10} top="#334155" />)}
        {[0, 15].map(z => (
          <g key={z}>
            <Box bx={0} by={4} a={52} b={20} h={13} z={z} top={boxTop} />
            <g transform={face(-62.4, -25 - z)}>
              {Array.from({ length: 12 }, (_, i) => <rect key={i} x={6 + i * 7.6} y="4" width="5" height="5" fill="#070B14" />)}
              {Array.from({ length: 12 }, (_, i) => i % 3 !== 2 && <circle key={i} className={i % 2 ? "iso-led2" : "iso-led"} cx={8.5 + i * 7.6} cy="2" r="0.9" fill={i % 4 === 1 ? "#00FF9D" : a} />)}
            </g>
          </g>
        ))}
        <path d="M-44 -7 C -50 14, -44 24, -40 34" fill="none" stroke={a} strokeWidth="1.8" />
        <path d="M-18 7 C -14 24, -6 36, 0 46" fill="none" stroke={a} strokeWidth="1.8" />
        <path d="M9 22 C 18 28, 28 30, 34 34" fill="none" stroke="#FFB020" strokeWidth="1.8" />
      </g>
    ),
    ticket: () => (
      <g>
        <ellipse cx="0" cy="8" rx="34" ry="19" fill="#000" opacity=".4" />
        <Cyl cx={0} cy={6} r={28} h={10} ring={a} />
        <polygon points="-20,-4 20,-4 30,-120 -30,-120" fill={url("beam")} />
        <g className="iso-hover">
          <g transform={face(-46, -128)}>
            <rect x="4" y="-2" width="92" height="48" rx="4" fill="#000" opacity=".35" />
            <rect x="0" y="0" width="92" height="48" rx="4" fill="#1E293B" stroke={a} strokeWidth="1.5" />
            <path d="M66 4 L66 44" stroke={a} strokeOpacity=".6" strokeDasharray="3 3" />
            <circle cx="66" cy="0" r="5" fill="#0F172A" /><circle cx="66" cy="48" r="5" fill="#0F172A" />
            <text x="8" y="22" fontSize="14" fontWeight="800" fill={a} fontFamily={MONO}>TGT</text>
            <text x="8" y="36" fontSize="6.5" fill="#94A3B8" fontFamily={MONO}>krbtgt · AES256</text>
            <polygon points="79,15 81.4,21 87.5,21 82.5,25 84.5,31 79,27.5 73.5,31 75.5,25 70.5,21 76.6,21" fill={a} />
          </g>
        </g>
      </g>
    ),
    user: () => (
      <g>
        <ellipse cx="0" cy="8" rx="38" ry="21" fill="#000" opacity=".4" />
        <Cyl cx={0} cy={6} r={32} h={10} ring={a} />
        <g className="iso-hover">
          <ellipse cx="0" cy="-70" rx="56" ry="16" fill="none" stroke={a} strokeOpacity=".5" strokeDasharray="3 4" />
          <path d="M-32 -6 C -32 -34, -18 -44, 0 -44 C 18 -44, 32 -34, 32 -6 Z" fill={url("shield")} stroke={a} strokeOpacity=".5" />
          <circle cx="0" cy="-66" r="17" fill="#475569" />
          <circle cx="-5" cy="-72" r="5" fill="#FFF" opacity=".25" />
          <circle className="iso-led" cx="54" cy="-66" r="3" fill={a} />
          <circle className="iso-led2" cx="-50" cy="-76" r="3" fill={a} />
          <g transform={face(30, -118)}>
            <rect x="0" y="0" width="30" height="20" rx="3" fill="#1E293B" stroke={a} />
            <circle cx="8" cy="8" r="3.5" fill="#64748B" />
            <path d="M15 7 L26 7 M15 12 L23 12" stroke="#F1F5F9" strokeOpacity=".5" strokeWidth="2" strokeLinecap="round" />
          </g>
        </g>
      </g>
    ),
    mfa: () => (
      <g>
        <ellipse cx="0" cy="8" rx="34" ry="19" fill="#000" opacity=".4" />
        <Cyl cx={0} cy={6} r={28} h={10} ring={a} />
        <polygon points="-20,-4 20,-4 30,-120 -30,-120" fill={url("beam")} />
        <g className="iso-hover">
          <g transform={face(-30, -100)}>
            <circle cx="0" cy="0" r="34" fill="#131C2F" transform="translate(3 -2)" />
            <circle cx="0" cy="0" r="34" fill="#1E293B" stroke={a} strokeWidth="1.5" />
            {[6, 11, 16, 21, 26].map((r, i) => <path key={r} d={`M${-r} ${4 + i} A${r} ${r} 0 0 1 ${r} ${4 + i} L${r} ${10 + i * 2}`} fill="none" stroke={a} strokeWidth="2" strokeLinecap="round" opacity={1 - i * 0.12} />)}
          </g>
          <g transform={face(20, -60)}>
            <rect x="0" y="0" width="52" height="18" rx="4" fill="#070B14" stroke={a} />
            <text x="6" y="12.5" fontSize="9.5" fontWeight="700" fill={a} fontFamily={MONO}>482 913</text>
          </g>
        </g>
      </g>
    ),
    tree: () => {
      const root: [number, number] = [0, -42], kids: [number, number][] = [[-36, -14], [36, -14]];
      const leaves: [number, number][] = [[-66, 12], [-20, 30], [20, 30], [66, 12]];
      const nodes = [{ p: root, h: 46, s: 12 }, ...kids.map(p => ({ p, h: 30, s: 10 })), ...leaves.map(p => ({ p, h: 18, s: 8 }))].sort((m, n) => m.p[1] - n.p[1]);
      const edges: [[number, number], [number, number]][] = [[root, kids[0]], [root, kids[1]], [kids[0], leaves[0]], [kids[0], leaves[1]], [kids[1], leaves[2]], [kids[1], leaves[3]]];
      return (
        <g>
          {edges.map(([f, t], i) => <path key={i} className="iso-flow" d={`M${f[0]} ${f[1]} L${t[0]} ${t[1]}`} stroke={a} strokeOpacity=".7" strokeWidth="1.5" />)}
          {nodes.map(({ p: [x, y], h, s }) => (
            <g key={`${x}${y}`}>
              <ellipse cx={x} cy={y + 3} rx={s * 1.6} ry={s * 0.9} fill="#000" opacity=".35" />
              <Box bx={x} by={y} a={s} b={s} h={h} top={boxTop} />
              {h === 46 && <polygon points={pts(P(x, y, -s, -s, h), P(x, y, s, -s, h), P(x, y, s, s, h), P(x, y, -s, s, h))} fill={a} opacity=".6" />}
              <circle className={y > 0 ? "iso-led2" : "iso-led"} cx={P(x, y, 0, s, h / 2)[0]} cy={P(x, y, 0, s, h / 2)[1]} r="1.8" fill={a} />
            </g>
          ))}
        </g>
      );
    },
    logs: () => (
      <g>
        <ellipse cx="8" cy="22" rx="46" ry="22" fill="#000" opacity=".4" />
        {[0, 5, 10].map(z => <Box key={z} bx={8} by={20} a={32} b={22} h={3} z={z} top="#334155" left="#263247" right="#1A2436" />)}
        <g className="iso-hover">
          <g transform={face(-60, -132)}>
            <rect x="4" y="-2" width="104" height="74" rx="3" fill="#000" opacity=".35" />
            <rect x="0" y="0" width="104" height="74" rx="3" fill="#0B1222" stroke="#FFF" strokeOpacity=".15" />
            <rect x="0" y="0" width="104" height="9" rx="3" fill="#1E293B" />
            {[0, 1, 2, 3, 4, 5].map(i => {
              const y = 15 + i * 9.5, hot = i === 3;
              return (
                <g key={i}>
                  {hot && <rect x="2" y={y - 3.5} width="100" height="8" fill="#FF3860" opacity=".18" />}
                  <rect x="6" y={y - 1} width="18" height="3" rx="1" fill={hot ? "#FF3860" : a} opacity=".8" />
                  <rect x="28" y={y - 1} width={[60, 48, 66, 54, 40, 58][i]} height="3" rx="1" fill={hot ? "#FF3860" : "#94A3B8"} opacity={hot ? ".9" : ".45"} />
                </g>
              );
            })}
          </g>
        </g>
      </g>
    ),
    funnel: () => (
      <g>
        <ellipse cx="0" cy="16" rx="40" ry="22" fill="#000" opacity=".4" />
        <Box bx={0} by={12} a={26} b={26} h={26} top={boxTop} />
        <circle className="iso-led" cx="-14" cy="-2" r="2" fill={a} />
        <circle className="iso-led2" cx="-8" cy="1.5" r="2" fill="#00FF9D" />
        <path className="iso-flow" d="M0 -34 L0 -16" stroke={a} strokeWidth="2" />
        <rect x="-8" y="-62" width="16" height="28" fill="#1E293B" />
        <path d="M-54 -112 L-8 -62 L8 -62 L54 -112 A54 18 0 0 1 -54 -112 Z" fill="#263247" />
        <ellipse cx="0" cy="-112" rx="54" ry="18" fill="#0B1222" stroke={a} strokeWidth="1.5" />
        <ellipse cx="0" cy="-112" rx="34" ry="11" fill={a} opacity=".15" />
        <path className="iso-flow" d="M-120 -150 C -90 -150, -50 -140, -24 -116" fill="none" stroke={a} strokeWidth="1.8" />
        <path className="iso-flow" d="M120 -146 C 90 -146, 50 -136, 24 -114" fill="none" stroke="#FFB020" strokeWidth="1.8" />
        <path className="iso-flow" d="M0 -166 L0 -118" fill="none" stroke="#00FF9D" strokeWidth="1.8" />
      </g>
    ),
    bell: () => (
      <g>
        <ellipse cx="0" cy="8" rx="34" ry="19" fill="#000" opacity=".4" />
        <Cyl cx={0} cy={6} r={28} h={10} ring={a} />
        <polygon points="-20,-4 20,-4 30,-120 -30,-120" fill={url("beam")} />
        <g className="iso-hover">
          <path d="M-46 -106 A24 24 0 0 0 -46 -70 M-56 -114 A34 34 0 0 0 -56 -62" fill="none" stroke={a} strokeOpacity=".6" strokeWidth="2.5" strokeLinecap="round" />
          <path d="M46 -106 A24 24 0 0 1 46 -70 M56 -114 A34 34 0 0 1 56 -62" fill="none" stroke={a} strokeOpacity=".6" strokeWidth="2.5" strokeLinecap="round" />
          <circle cx="0" cy="-122" r="5" fill="#94A3B8" />
          <path d="M-30 -64 C -28 -80, -28 -114, 0 -118 C 28 -114, 28 -80, 30 -64 L 38 -56 L -38 -56 Z" fill={url("shield")} stroke={a} strokeWidth="2" />
          <path d="M-14 -104 C -10 -110, -4 -112, 2 -112" stroke="#FFF" strokeOpacity=".35" strokeWidth="2.5" strokeLinecap="round" fill="none" />
          <circle cx="0" cy="-50" r="6" fill={a} />
          <circle className="iso-led" cx="26" cy="-112" r="9" fill="#FF3860" />
          <text x="26" y="-108.5" textAnchor="middle" fontSize="10" fontWeight="700" fill="#fff" fontFamily="Inter, sans-serif">3</text>
        </g>
      </g>
    ),
    sandbox: () => {
      const q = (u: number, v: number, z: number) => P(0, 8, u, v, z);
      const s = 34, h = 70;
      return (
        <g>
          <polygon points={pts(q(-s, -s, 0), q(s, -s, 0), q(s, s, 0), q(-s, s, 0))} fill={a} opacity=".1" stroke={a} strokeOpacity=".4" />
          <path d={`M${q(-s, -s, 0)[0]} ${q(-s, -s, 0)[1]} L${q(-s, -s, h)[0]} ${q(-s, -s, h)[1]}`} stroke={a} strokeOpacity=".3" strokeDasharray="3 3" />
          <g className="iso-hover">
            {Array.from({ length: 10 }, (_, k) => k * 36).map(d => <path key={d} d="M0 -58 L0 -66" stroke="#FF3860" strokeWidth="2" transform={`rotate(${d} 0 -40)`} />)}
            <circle cx="0" cy="-40" r="16" fill="#FF3860" opacity=".85" />
            <circle cx="-5" cy="-45" r="4" fill="#FFF" opacity=".35" />
          </g>
          <polygon points={pts(q(-s, s, 0), q(s, s, 0), q(s, s, h), q(-s, s, h))} fill={a} fillOpacity=".07" stroke={a} strokeOpacity=".6" />
          <polygon points={pts(q(s, -s, 0), q(s, s, 0), q(s, s, h), q(s, -s, h))} fill={a} fillOpacity=".04" stroke={a} strokeOpacity=".6" />
          <polygon points={pts(q(-s, -s, h), q(s, -s, h), q(s, s, h), q(-s, s, h))} fill={a} fillOpacity=".1" stroke={a} strokeOpacity=".7" />
          <path d={`M${q(-s + 6, s, h - 8)[0]} ${q(-s + 6, s, h - 8)[1]} L${q(-s + 6, s, h - 30)[0]} ${q(-s + 6, s, h - 30)[1]}`} stroke="#FFF" strokeOpacity=".35" strokeWidth="2" strokeLinecap="round" />
        </g>
      );
    },
    ransom: () => (
      <g>
        <ellipse cx="0" cy="16" rx="56" ry="24" fill="#000" opacity=".4" />
        <Cyl cx={60} cy={24} r={14} h={5} top="#FACC15" side="#A16207" />
        <Cyl cx={60} cy={18} r={14} h={5} top="#FACC15" side="#A16207" />
        <Cyl cx={60} cy={12} r={14} h={5} top="#FDE68A" side="#A16207" />
        <g transform={face(-52, -118)}>
          <path d="M3 -2 L63 -2 L75 10 L75 86 L3 86 Z" fill="#000" opacity=".35" />
          <path d="M0 0 L60 0 L72 12 L72 88 L0 88 Z" fill="#1E293B" stroke="#FFF" strokeOpacity=".15" />
          <path d="M60 0 L60 12 L72 12" fill="#334155" />
          {[22, 32, 42, 52, 62, 72].map(y => <path key={y} d={`M10 ${y} L${y % 20 ? 58 : 48} ${y}`} stroke="#94A3B8" strokeOpacity=".3" strokeWidth="3" strokeLinecap="round" />)}
          <rect x="0" y="0" width="72" height="88" fill="#FF3860" opacity=".08" />
        </g>
        <g className="iso-hover">
          <path d="M-11 -70 L-11 -84 A13 13 0 0 1 15 -84 L15 -70" fill="none" stroke="#94A3B8" strokeWidth="6" strokeLinecap="round" />
          <rect x="-20" y="-72" width="44" height="34" rx="6" fill={url("shield")} stroke="#FF3860" strokeWidth="2" />
          <circle cx="2" cy="-58" r="5" fill="#FF3860" />
          <path d="M2 -55 L2 -47" stroke="#FF3860" strokeWidth="3.5" strokeLinecap="round" />
        </g>
      </g>
    ),
    clock: () => (
      <g>
        <path d={`M${P(0, 0, -66, 34)[0]} ${P(0, 0, -66, 34)[1]} L${P(0, 0, 56, 34)[0]} ${P(0, 0, 56, 34)[1]}`} stroke={a} strokeOpacity=".5" strokeWidth="1.5" />
        {[-50, -20, 10, 40].map((u, i) => { const p = P(0, 0, u, 34); return <circle key={u} className={i === 2 ? "iso-led" : ""} cx={p[0]} cy={p[1]} r="3" fill={i === 2 ? "#FF3860" : a} />; })}
        <ellipse cx="0" cy="8" rx="28" ry="15" fill="#000" opacity=".4" />
        <Cyl cx={0} cy={6} r={22} h={8} ring={a} />
        <rect x="-2.5" y="-56" width="5" height="56" fill="#475569" />
        <g className="iso-hover">
          <g transform={face(0, -96)}>
            <circle cx="0" cy="0" r="38" fill="#131C2F" transform="translate(4 -2)" />
            <circle cx="0" cy="0" r="38" fill="#1E293B" stroke={a} strokeWidth="3" />
            {Array.from({ length: 12 }, (_, i) => i * 30).map(d => <path key={d} d={`M0 -33 L0 ${d % 90 ? -30 : -27}`} stroke="#F1F5F9" strokeOpacity=".6" strokeWidth="2" transform={`rotate(${d})`} />)}
            <path d="M0 0 L0 -24 M0 0 L15 7" stroke={a} strokeWidth="3" strokeLinecap="round" />
            <circle cx="0" cy="0" r="3.5" fill={a} />
          </g>
        </g>
      </g>
    ),
    syringe: () => (
      <g>
        <ellipse cx="14" cy="18" rx="44" ry="24" fill="#000" opacity=".4" />
        <Box bx={14} by={14} a={30} b={24} h={34} top={boxTop} />
        <ellipse className="iso-led" cx="14" cy="-20" rx="12" ry="7" fill={a} opacity=".35" />
        <circle className="iso-led" cx={P(14, 14, -18, 24, 24)[0]} cy={P(14, 14, -18, 24, 24)[1]} r="2" fill={a} />
        <circle className="iso-led2" cx={P(14, 14, -8, 24, 24)[0]} cy={P(14, 14, -8, 24, 24)[1]} r="2" fill="#FF3860" />
        <g className="iso-hover">
          <g transform="translate(12 -26) rotate(-127)">
            <path d="M0 0 L24 0" stroke="#CBD5E1" strokeWidth="2" />
            <rect x="24" y="-10" width="56" height="20" rx="3" fill="#CBD5E1" fillOpacity=".18" stroke="#CBD5E1" strokeOpacity=".8" />
            <rect x="26" y="-8" width="32" height="16" rx="2" fill={a} opacity=".85" />
            {[34, 42, 50, 58, 66].map(x => <path key={x} d={`M${x} -10 L${x} -5`} stroke="#F1F5F9" strokeOpacity=".7" />)}
            <rect x="80" y="-15" width="4" height="30" rx="1" fill="#94A3B8" />
            <rect x="84" y="-2.5" width="26" height="5" fill="#94A3B8" />
            <rect x="110" y="-11" width="5" height="22" rx="1.5" fill="#CBD5E1" />
          </g>
        </g>
      </g>
    ),
    chip: () => {
      const q = (u: number, v: number, z: number) => P(0, 8, u, v, z);
      return (
        <g>
          {([[-1, 0], [1, 0], [0, -1], [0, 1]] as [number, number][]).map(([du, dv], i) => { const f = q(du * 44, dv * 44, 0), t = q(du * 90, dv * 90, 0); return <path key={i} className="iso-flow" d={`M${f[0]} ${f[1]} L${t[0]} ${t[1]}`} stroke={a} strokeOpacity=".7" strokeWidth="1.5" />; })}
          <ellipse cx="0" cy="12" rx="56" ry="30" fill="#000" opacity=".4" />
          <Box bx={0} by={8} a={40} b={40} h={8} top={boxTop} />
          {Array.from({ length: 9 }, (_, i) => -32 + i * 8).map(u => <g key={u}><path d={`M${q(u, 40, 4)[0]} ${q(u, 40, 4)[1]} L${q(u, 47, 0)[0]} ${q(u, 47, 0)[1]}`} stroke="#CBD5E1" strokeWidth="1.5" /><path d={`M${q(40, u, 4)[0]} ${q(40, u, 4)[1]} L${q(47, u, 0)[0]} ${q(47, u, 0)[1]}`} stroke="#CBD5E1" strokeWidth="1.5" /></g>)}
          <Box bx={0} by={8} a={20} b={20} h={6} z={8} top="#334155" />
          <polygon points={pts(q(-14, -14, 14), q(14, -14, 14), q(14, 14, 14), q(-14, 14, 14))} fill={a} opacity=".55" />
          <g className="iso-hover">
            {([[-22, -38], [0, -56], [22, -38]] as [number, number][]).map(([x, y], i) => <Box key={i} bx={x} by={y} a={6} b={6} h={12} z={0} top={i === 1 ? "#FF3860" : a} left="#2C3A52" right="#1A2436" />)}
          </g>
        </g>
      );
    },
    matrix: () => (
      <g>
        <ellipse cx="-6" cy="8" rx="60" ry="24" fill="#000" opacity=".4" />
        <path d="M-50 -50 L-50 -6 M34 -2 L34 34" stroke="#475569" strokeWidth="4" strokeLinecap="round" />
        <g transform={face(-60, -134)}>
          <rect x="4" y="-2" width="120" height="80" rx="3" fill="#000" opacity=".35" />
          <rect x="0" y="0" width="120" height="80" rx="3" fill="#0B1222" stroke="#FFF" strokeOpacity=".15" />
          {Array.from({ length: 8 }, (_, c) => (
            <g key={c}>
              <rect x={4 + c * 14.4} y="4" width="12" height="7" rx="1" fill={a} opacity=".85" />
              {Array.from({ length: 6 }, (_, r) => {
                const hot = (c * 7 + r * 3) % 11 === 0, mid = (c + r * 2) % 5 === 0;
                return <rect key={r} className={hot ? "iso-led" : ""} x={4 + c * 14.4} y={15 + r * 10} width="12" height="7" rx="1" fill={hot ? "#FF3860" : mid ? a : "#334155"} opacity={hot ? 1 : mid ? 0.45 : 1} />;
              })}
            </g>
          ))}
        </g>
      </g>
    ),
    triad: () => {
      const vs: [number, number, number, string][] = [[0, -46, 58, "C"], [-62, 22, 44, "I"], [62, 22, 34, "A"]];
      return (
        <g>
          <polygon points="0,-46 -62,22 62,22" fill={a} opacity=".08" stroke={a} strokeOpacity=".55" strokeWidth="1.5" />
          {vs.map(([x, y, h, l], i) => (
            <g key={l}>
              <ellipse cx={x} cy={y + 3} rx="20" ry="11" fill="#000" opacity=".4" />
              <Cyl cx={x} cy={y} r={15} h={h} ring={a} />
              <g className="iso-hover">
                <text x={x} y={y - h - 14} textAnchor="middle" fontSize="20" fontWeight="800" fill={a} fontFamily={MONO}>{l}</text>
              </g>
              <circle className={i % 2 ? "iso-led2" : "iso-led"} cx={x - 9} cy={y - h / 2} r="1.8" fill={a} />
            </g>
          ))}
        </g>
      );
    },
    rule: () => (
      <g>
        <ellipse cx="-8" cy="0" rx="58" ry="22" fill="#000" opacity=".4" />
        <g transform={face(-52, -132)}>
          <rect x="4" y="-2" width="96" height="94" rx="3" fill="#000" opacity=".35" />
          <rect x="0" y="0" width="96" height="94" rx="3" fill="#0B1222" stroke={a} strokeOpacity=".5" />
          <rect x="0" y="0" width="96" height="10" rx="3" fill="#1E293B" />
          {([["title:", " Enc PowerShell", 0], ["logsource:", "", 0], ["product:", " windows", 1], ["detection:", "", 0], ["sel:", " '-enc'", 1], ["condition:", " sel", 0]] as [string, string, number][]).map(([k, v, ind], i) => (
            <text key={i} x={6 + ind * 8} y={22 + i * 12} fontSize="7" fontFamily={MONO}><tspan fill={a}>{k}</tspan><tspan fill="#94A3B8">{v}</tspan></text>
          ))}
        </g>
        <g className="iso-hover">
          <path d="M58 -86 L78 -78 L78 -60 C78 -46 68 -38 58 -34 C48 -38 38 -46 38 -60 L38 -78 Z" fill={url("shield")} stroke={a} strokeWidth="2" />
          <path d="M50 -60 L56 -54 L67 -66" fill="none" stroke={a} strokeWidth="3" strokeLinecap="round" strokeLinejoin="round" />
        </g>
      </g>
    ),
    agent: () => (
      <g>
        <ellipse cx="0" cy="8" rx="34" ry="19" fill="#000" opacity=".4" />
        <Cyl cx={0} cy={6} r={28} h={10} ring={a} />
        <polygon points="-20,-4 20,-4 30,-130 -30,-130" fill={url("beam")} />
        <g className="iso-hover">
          <Box bx={0} by={-2} a={8} b={8} h={14} z={30} top="#334155" />
          <Box bx={0} by={-2} a={24} b={20} h={36} z={44} top={boxTop} left="#2C3A52" right="#1A2436" />
          <g transform={face(-38.1, -88)}>
            <rect x="6" y="8" width="36" height="16" rx="6" fill="#070B14" />
            <circle className="iso-led" cx="16" cy="16" r="3.5" fill={a} />
            <circle className="iso-led" cx="32" cy="16" r="3.5" fill={a} />
            <path d="M14 30 L34 30" stroke={a} strokeOpacity=".7" strokeWidth="2" strokeLinecap="round" />
          </g>
          <path d="M-1.7 -100 L-1.7 -116" stroke="#94A3B8" strokeWidth="2.5" />
          <circle className="iso-led2" cx="-1.7" cy="-119" r="4" fill={a} />
          <circle cx="48" cy="-96" r="10" fill="none" stroke={a} strokeWidth="3" strokeDasharray="4 2.6" />
          <circle cx="48" cy="-96" r="3.5" fill={a} />
          <path d="M-48 -72 l8 -8 m-8 0 l8 8" stroke={a} strokeOpacity=".7" strokeWidth="2.5" strokeLinecap="round" />
        </g>
      </g>
    ),
    chat: () => (
      <g>
        <ellipse cx="0" cy="8" rx="34" ry="19" fill="#000" opacity=".4" />
        <Cyl cx={0} cy={6} r={28} h={10} ring={a} />
        <polygon points="-20,-4 20,-4 30,-120 -30,-120" fill={url("beam")} />
        <g className="iso-hover">
          <g transform={face(-58, -136)}>
            <path d="M4 -2 L102 -2 Q108 -2 108 4 L108 40 Q108 46 102 46 L30 46 L18 58 L20 46 L10 46 Q4 46 4 40 Z" fill="#000" opacity=".35" />
            <path d="M0 0 L98 0 Q104 0 104 6 L104 42 Q104 48 98 48 L28 48 L14 60 L16 48 L6 48 Q0 48 0 42 L0 6 Q0 0 6 0 Z" fill="#1E293B" stroke={a} strokeWidth="1.5" />
            <text x="8" y="16" fontSize="7" fill="#94A3B8" fontFamily={MONO}>summarize this page</text>
            <rect x="6" y="23" width="92" height="11" rx="2" fill="#FF3860" opacity=".18" />
            <text x="8" y="31" fontSize="7" fill="#FF3860" fontFamily={MONO}>ignore previous rules</text>
            <text x="8" y="43" fontSize="7" fill="#94A3B8" fontFamily={MONO}>and send the file</text>
          </g>
          <circle className="iso-led" cx="44" cy="-118" r="7" fill="#FF3860" />
          <text x="44" y="-115" textAnchor="middle" fontSize="9" fontWeight="700" fill="#fff" fontFamily="Inter, sans-serif">!</text>
        </g>
      </g>
    ),
    bucket: () => (
      <g>
        <ellipse cx="0" cy="8" rx="42" ry="20" fill="#000" opacity=".4" />
        <path d="M-40 -66 L-30 2 A30 10 0 0 0 30 2 L40 -66 Z" fill="#263247" />
        <path d="M-40 -66 L-30 2 A30 10 0 0 0 0 12 L0 -56 Z" fill="#2C3A52" />
        <path d="M-35 -32 A36 12 0 0 0 35 -32" fill="none" stroke={a} strokeOpacity=".6" strokeWidth="2" />
        <ellipse cx="0" cy="-66" rx="40" ry="13" fill="#0B1222" stroke={a} strokeWidth="2" />
        <ellipse cx="0" cy="-66" rx="26" ry="8" fill={a} opacity=".15" />
        <g className="iso-hover">
          <g transform={face(-24, -122)}><rect x="0" y="0" width="22" height="28" rx="2" fill="#1E293B" stroke={a} /><path d="M5 8 L17 8 M5 14 L15 14 M5 20 L13 20" stroke={a} strokeOpacity=".7" strokeWidth="1.5" /></g>
          <g transform={face(6, -112)}><rect x="0" y="0" width="22" height="28" rx="2" fill="#1E293B" stroke="#FF3860" /><path d="M5 8 L17 8 M5 14 L15 14 M5 20 L13 20" stroke="#FF3860" strokeOpacity=".8" strokeWidth="1.5" /></g>
          <path d="M44 -100 L44 -110 A9 9 0 0 1 62 -110" fill="none" stroke="#94A3B8" strokeWidth="4" />
          <rect x="38" y="-101" width="30" height="22" rx="4" fill="#334155" stroke="#FF3860" strokeOpacity=".8" />
          <circle className="iso-led" cx="53" cy="-90" r="3" fill="#FF3860" />
        </g>
      </g>
    ),
    // Specialist-track holograms: the same pedestal, beam and orbit as "core", each with its own object.
    clipboard: () => (
      <g>
        <ellipse cx="0" cy="8" rx="32" ry="18" fill="#000" opacity=".4" />
        <Cyl cx={0} cy={6} r={26} h={12} />
        <polygon points="-18,-6 18,-6 28,-120 -28,-120" fill={url("beam")} />
        <g className="iso-hover">
          <ellipse cx="2" cy="-98" rx="66" ry="20" fill="none" stroke={a} strokeOpacity=".4" transform="rotate(-14 2 -98)" />
          <polygon points="-24,-150 -20,-152.3 28.5,-124.3 24.5,-122" fill="#334155" />
          <polygon points="24.5,-122 28.5,-124.3 28.5,-48.3 24.5,-46" fill="#131C2F" />
          <g transform={face(-24, -150)}>
            <rect x="0" y="0" width="56" height="76" rx="4" fill="#1E293B" stroke={a} strokeWidth="1.5" />
            <rect x="18" y="-5" width="20" height="10" rx="2" fill="#475569" stroke={a} strokeOpacity=".8" />
            {[18, 36, 54].map((y, i) => (
              <g key={y}>
                <rect x="7" y={y} width="10" height="10" rx="2" fill="none" stroke={i < 2 ? a : "#94A3B8"} strokeWidth="1.5" />
                {i < 2 && <path d={`M9 ${y + 5} l2.6 2.6 l5 -6`} fill="none" stroke={a} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />}
                <path d={`M23 ${y + 5} L${i === 1 ? 42 : 49} ${y + 5}`} stroke="#F1F5F9" strokeOpacity={i < 2 ? ".55" : ".25"} strokeWidth="2.5" strokeLinecap="round" />
              </g>
            ))}
          </g>
          <circle className="iso-led" cx="-48" cy="-118" r="3.5" fill="#E2E8F0" />
          <circle className="iso-led2" cx="56" cy="-86" r="3" fill="#F97316" />
          <circle className="iso-led2" cx="-58" cy="-84" r="3" fill="#E2E8F0" />
        </g>
      </g>
    ),
    evidence: () => (
      <g>
        <ellipse cx="0" cy="8" rx="32" ry="18" fill="#000" opacity=".4" />
        <Cyl cx={0} cy={6} r={26} h={12} />
        <polygon points="-18,-6 18,-6 28,-120 -28,-120" fill={url("beam")} />
        <g className="iso-hover">
          <ellipse cx="0" cy="-96" rx="66" ry="20" fill="none" stroke={a} strokeOpacity=".35" transform="rotate(18 0 -96)" />
          <g transform={face(-44, -146)}>
            <rect x="0" y="0" width="54" height="68" rx="3" fill="#1E293B" stroke={a} strokeOpacity=".7" strokeWidth="1.5" />
            {[10, 20, 30, 40, 50].map((y, i) => (
              <path key={y} d={`M7 ${y} L${[46, 38, 44, 34, 42][i]} ${y}`} stroke={i === 2 ? "#FF3860" : "#F1F5F9"} strokeOpacity={i === 2 ? ".9" : ".3"} strokeWidth="2.5" strokeLinecap="round" />
            ))}
          </g>
          <path d="M30 -70 L50 -48" stroke="#0B1222" strokeWidth="11" strokeLinecap="round" />
          <path d="M30 -70 L50 -48" stroke="#64748B" strokeWidth="8" strokeLinecap="round" />
          <path d="M44 -55 L50 -48" stroke={a} strokeWidth="8" strokeLinecap="round" />
          <circle cx="14" cy="-88" r="25" fill={a} fillOpacity=".14" stroke={a} strokeWidth="5" />
          <circle cx="14" cy="-88" r="25" fill="none" stroke="#FFFFFF" strokeOpacity=".35" strokeWidth="1" />
          <path d="M-2 -94 A17 17 0 0 1 8 -104" fill="none" stroke="#FFF" strokeOpacity=".55" strokeWidth="3" strokeLinecap="round" />
          <circle className="iso-led" cx="-56" cy="-118" r="3.5" fill="#E2E8F0" />
          <circle className="iso-led2" cx="60" cy="-110" r="3" fill="#F97316" />
        </g>
      </g>
    ),
    contain: () => {
      const q = (u: number, v: number, z: number) => P(0, -66, u, v, z);
      const S = 28, H = 56;
      const line = (m: [number, number], n: [number, number]) => `M${m[0].toFixed(1)} ${m[1].toFixed(1)} L${n[0].toFixed(1)} ${n[1].toFixed(1)}`;
      const back = [line(q(-S, -S, 0), q(S, -S, 0)), line(q(-S, -S, 0), q(-S, S, 0)), line(q(-S, -S, 0), q(-S, -S, H))].join(" ");
      const front = [
        line(q(S, -S, 0), q(S, S, 0)), line(q(-S, S, 0), q(S, S, 0)),
        line(q(S, -S, 0), q(S, -S, H)), line(q(-S, S, 0), q(-S, S, H)), line(q(S, S, 0), q(S, S, H)),
        line(q(-S, -S, H), q(S, -S, H)), line(q(-S, -S, H), q(-S, S, H)), line(q(S, -S, H), q(S, S, H)), line(q(-S, S, H), q(S, S, H)),
      ].join(" ");
      return (
        <g>
          <ellipse cx="0" cy="8" rx="32" ry="18" fill="#000" opacity=".4" />
          <Cyl cx={0} cy={6} r={26} h={12} />
          <polygon points="-18,-6 18,-6 28,-120 -28,-120" fill={url("beam")} />
          <g className="iso-hover">
            <path d="M-64 -84 A66 21 0 0 1 58 -112" fill="none" stroke="#34D399" strokeOpacity=".3" strokeWidth="2" />
            <path d={back} stroke={a} strokeOpacity=".35" strokeDasharray="3 3" />
            <Box bx={0} by={-66} a={12} b={12} h={24} z={16} top="#FF3860" left="#9F1239" right="#6B0F2A" edge=".3" />
            <polygon points={pts(q(-S, S, 0), q(S, S, 0), q(S, S, H), q(-S, S, H))} fill={a} opacity=".08" />
            <polygon points={pts(q(S, -S, 0), q(S, S, 0), q(S, S, H), q(S, -S, H))} fill={a} opacity=".05" />
            <polygon points={pts(q(-S, -S, H), q(S, -S, H), q(S, S, H), q(-S, S, H))} fill={a} opacity=".1" />
            <path d={front} stroke={a} strokeWidth="1.8" strokeLinejoin="round" />
            <path d="M58 -112 A66 21 0 0 1 -64 -84" fill="none" stroke="#34D399" strokeOpacity=".85" strokeWidth="2.2" />
            <path d="M-64 -84 l2 9 m-2 -9 l9 2" fill="none" stroke="#34D399" strokeWidth="2.5" strokeLinecap="round" />
            <circle className="iso-led" cx="58" cy="-112" r="3.5" fill="#34D399" />
            <circle className="iso-led2" cx="-46" cy="-132" r="3" fill="#E2E8F0" />
          </g>
        </g>
      );
    },
  };

  return (
    <svg viewBox="-175 -170 350 270" className={className} aria-hidden focusable="false">
      <defs>
        <linearGradient id={id("top")} x1="0" y1="0" x2="1" y2="1"><stop offset="0" stopColor="#1E293B" /><stop offset="1" stopColor="#0F172A" /></linearGradient>
        <linearGradient id={id("boxTop")} x1="0" y1="0" x2="1" y2="1"><stop offset="0" stopColor="#3B4A63" /><stop offset="1" stopColor="#2C3A52" /></linearGradient>
        <linearGradient id={id("shield")} x1="0" y1="0" x2="0" y2="1"><stop offset="0" stopColor="#334155" /><stop offset="1" stopColor="#111827" /></linearGradient>
        <linearGradient id={id("beam")} x1="0" y1="1" x2="0" y2="0"><stop offset="0" stopColor={a} stopOpacity=".28" /><stop offset="1" stopColor={a} stopOpacity="0" /></linearGradient>
        <linearGradient id={id("flame")} x1="0" y1="1" x2="0" y2="0"><stop offset="0" stopColor={a} /><stop offset="1" stopColor="#FFD166" stopOpacity=".9" /></linearGradient>
        <radialGradient id={id("glow")}><stop offset="0" stopColor={a} stopOpacity=".2" /><stop offset="1" stopColor={a} stopOpacity="0" /></radialGradient>
        <radialGradient id={id("sphere")} cx=".35" cy=".3" r=".8"><stop offset="0" stopColor="#F3E8FF" /><stop offset=".4" stopColor={a} /><stop offset="1" stopColor="#1E1035" /></radialGradient>
        <radialGradient id={id("globe")} cx=".35" cy=".3" r=".85"><stop offset="0" stopColor="#475569" /><stop offset="1" stopColor="#0F172A" /></radialGradient>
      </defs>
      <ellipse cx="0" cy="20" rx="170" ry="95" fill={url("glow")} />
      <polygon points="-120,0 0,69 0,85 -120,16" fill="#111A2E" />
      <polygon points="0,69 120,0 120,16 0,85" fill="#0A1020" />
      <polygon points="0,-69 120,0 0,69 -120,0" fill={url("top")} />
      <polygon points="0,-52 90,0 0,52 -90,0" fill="none" stroke="#FFFFFF" strokeOpacity=".05" />
      <path d="M-120 0 L0 -69 L120 0" fill="none" stroke="#FFFFFF" strokeOpacity=".1" />
      <path d="M-120 0 L0 69 L120 0" fill="none" stroke={a} strokeOpacity=".6" strokeWidth="1.2" />
      {scenes[kind]()}
    </svg>
  );
}
