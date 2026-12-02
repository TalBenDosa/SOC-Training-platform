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
  | "nodes" | "db" | "web" | "globe" | "factory" | "laptop";

/** Picks the scene whose subject matches the text (category, topic, title). First match wins. */
export function isoSceneFor(text: string): IsoSceneKind {
  const t = text.toLowerCase();
  const rules: [RegExp, IsoSceneKind][] = [
    [/\b(ai|llm|prompt|agent|agentic|model|rag|machine learning)\b/, "core"],
    [/phish|e-?mail|\bmail|\bbec\b|smtp|spf|dkim|dmarc/, "mail"],
    [/cloud|aws|azure|gcp|\bs3\b|kubernetes|container|saas|m365|microsoft 365/, "cloud"],
    [/identity|active directory|kerberos|ldap|ntlm|\biam\b|entra|okta|password|\bmfa\b|access|credential|privilege/, "key"],
    [/forensic|memory|disk|artifact|timeline|evidence/, "lens"],
    [/\bot\b|\bics\b|scada|\bplc\b|industrial/, "factory"],
    [/\bdata\b|dlp|insider|exfil|database|\bsql\b|privacy/, "db"],
    [/\bweb\b|application|appsec|owasp|\bxss\b|injection|\bapi\b|http/, "web"],
    [/endpoint|windows|linux|\bedr\b|malware|process|sysmon|ransomware|macos|registry/, "laptop"],
    [/intel|\bioc\b|mitre|att&ck|actor|hunt|osint|dark web/, "globe"],
    [/network|firewall|\bdns\b|\btcp|packet|protocol|\bosi\b|vpn|proxy|zeek|\bids\b|traffic/, "nodes"],
    [/siem|\blog|splunk|sentinel|kql|\bspl\b|alert|triage|soc operations|queue/, "desk"],
    [/incident|response|detection|vulnerab|\bcve\b|attack|threat/, "shield"],
  ];
  for (const [re, k] of rules) if (re.test(t)) return k;
  return "rack";
}

// Isometric projection matching the platform slab (top diamond 240 x 138).
const P = (bx: number, by: number, u: number, v: number, z = 0): [number, number] =>
  [bx + (u - v) * 0.866, by + (u + v) * 0.5 - z];
const pts = (...p: [number, number][]) => p.map(([x, y]) => `${x.toFixed(1)},${y.toFixed(1)}`).join(" ");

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
  };

  return (
    <svg viewBox="-175 -170 350 270" className={className} aria-hidden focusable="false">
      <defs>
        <linearGradient id={id("top")} x1="0" y1="0" x2="1" y2="1"><stop offset="0" stopColor="#1E293B" /><stop offset="1" stopColor="#0F172A" /></linearGradient>
        <linearGradient id={id("boxTop")} x1="0" y1="0" x2="1" y2="1"><stop offset="0" stopColor="#3B4A63" /><stop offset="1" stopColor="#2C3A52" /></linearGradient>
        <linearGradient id={id("shield")} x1="0" y1="0" x2="0" y2="1"><stop offset="0" stopColor="#334155" /><stop offset="1" stopColor="#111827" /></linearGradient>
        <linearGradient id={id("beam")} x1="0" y1="1" x2="0" y2="0"><stop offset="0" stopColor={a} stopOpacity=".28" /><stop offset="1" stopColor={a} stopOpacity="0" /></linearGradient>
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
