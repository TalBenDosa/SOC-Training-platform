/**
 * Isometric illustration for a Recommended Track card: one platform per level,
 * lit in the level's own chip colour (sky / yellow / orange, violet for specialist tracks).
 * Pure SVG, decorative only. Gradient ids are scoped with useId so several cards can share a page.
 */
import { useId } from "react";
import type { TrackLevel } from "@/data/recommendedTracks";

type Scene = "rack" | "desk" | "shield" | "core";

const ACCENT: Record<Scene, string> = {
  rack: "#38BDF8",   // sky-400, Beginner
  desk: "#FACC15",   // yellow-400, Intermediate
  shield: "#F97316", // orange-500, Advanced
  core: "#A78BFA",   // violet-400, Specialist
};

function sceneFor(level: TrackLevel, specialty?: string): Scene {
  if (specialty) return "core";
  return level === "beginner" ? "rack" : level === "intermediate" ? "desk" : "shield";
}

export function TrackIllustration({ level, specialty, className }: { level: TrackLevel; specialty?: string; className?: string }) {
  const raw = useId().replace(/:/g, "");
  const id = (n: string) => `${raw}-${n}`;
  const url = (n: string) => `url(#${id(n)})`;
  const scene = sceneFor(level, specialty);
  const a = ACCENT[scene];

  return (
    <svg viewBox="-175 -170 350 270" className={className} aria-hidden focusable="false">
      <style>{`
        .ti-hover{animation:ti-hover 5s ease-in-out infinite}
        .ti-led{animation:ti-blink 2s ease-in-out infinite}
        .ti-led2{animation:ti-blink 2.6s ease-in-out infinite .7s}
        .ti-flow{stroke-dasharray:4 4;animation:ti-dash 1.6s linear infinite}
        @keyframes ti-hover{0%,100%{transform:translateY(0)}50%{transform:translateY(-7px)}}
        @keyframes ti-blink{0%,100%{opacity:1}50%{opacity:.3}}
        @keyframes ti-dash{to{stroke-dashoffset:-24}}
        @media (prefers-reduced-motion: reduce){.ti-hover,.ti-led,.ti-led2,.ti-flow{animation:none}}
      `}</style>
      <defs>
        <linearGradient id={id("top")} x1="0" y1="0" x2="1" y2="1"><stop offset="0" stopColor="#1E293B" /><stop offset="1" stopColor="#0F172A" /></linearGradient>
        <linearGradient id={id("rackTop")} x1="0" y1="0" x2="1" y2="1"><stop offset="0" stopColor="#3B4A63" /><stop offset="1" stopColor="#2C3A52" /></linearGradient>
        <linearGradient id={id("shield")} x1="0" y1="0" x2="0" y2="1"><stop offset="0" stopColor="#4A2A1E" /><stop offset="1" stopColor="#1C130F" /></linearGradient>
        <linearGradient id={id("beam")} x1="0" y1="1" x2="0" y2="0"><stop offset="0" stopColor={a} stopOpacity=".28" /><stop offset="1" stopColor={a} stopOpacity="0" /></linearGradient>
        <radialGradient id={id("glow")}><stop offset="0" stopColor={a} stopOpacity=".2" /><stop offset="1" stopColor={a} stopOpacity="0" /></radialGradient>
        <radialGradient id={id("sphere")} cx=".35" cy=".3" r=".8"><stop offset="0" stopColor="#F3E8FF" /><stop offset=".4" stopColor="#8B5CF6" /><stop offset="1" stopColor="#2A1250" /></radialGradient>
      </defs>

      {/* Platform */}
      <ellipse cx="0" cy="20" rx="170" ry="95" fill={url("glow")} />
      <polygon points="-120,0 0,69 0,85 -120,16" fill="#111A2E" />
      <polygon points="0,69 120,0 120,16 0,85" fill="#0A1020" />
      <polygon points="0,-69 120,0 0,69 -120,0" fill={url("top")} />
      <polygon points="0,-52 90,0 0,52 -90,0" fill="none" stroke="#FFFFFF" strokeOpacity=".05" />
      <path d="M-120 0 L0 -69 L120 0" fill="none" stroke="#FFFFFF" strokeOpacity=".1" />
      <path d="M-120 0 L0 69 L120 0" fill="none" stroke={a} strokeOpacity=".6" strokeWidth="1.2" />

      {scene === "rack" && (
        <g>
          <ellipse cx="0" cy="-3" rx="46" ry="25" fill="#000" opacity=".4" />
          <polygon points="-34,-101 0,-81.4 0,14.6 -34,-5" fill="#263247" />
          <polygon points="0,-81.4 34,-101 34,-5 0,14.6" fill="#182235" />
          <polygon points="0,-120.6 34,-101 0,-81.4 -34,-101" fill={url("rackTop")} />
          <path d="M-34 -101 L0 -120.6 L34 -101" fill="none" stroke="#FFF" strokeOpacity=".22" />
          <path d="M-34 -101 L0 -81.4 L34 -101 M0 -81.4 L0 14.6" fill="none" stroke="#FFF" strokeOpacity=".08" />
          <path d="M-34 -87.3 L0 -67.7 M-34 -73.6 L0 -54 M-34 -59.9 L0 -40.3 M-34 -46.2 L0 -26.6 M-34 -32.5 L0 -12.9 M-34 -18.8 L0 0.8" stroke="#000" strokeOpacity=".45" />
          <path d="M5 -80 L29 -94 M5 -66 L29 -80 M5 -52 L29 -66 M5 -38 L29 -52 M5 -24 L29 -38 M5 -10 L29 -24" stroke="#000" strokeOpacity=".35" />
          <circle className="ti-led" cx="-27" cy="-92" r="1.8" fill={a} />
          <circle className="ti-led2" cx="-22" cy="-89" r="1.8" fill="#00FF9D" />
          <circle className="ti-led2" cx="-27" cy="-78" r="1.8" fill={a} />
          <circle className="ti-led" cx="-27" cy="-64" r="1.8" fill="#00FF9D" />
          <circle className="ti-led" cx="-22" cy="-47" r="1.8" fill={a} />
          <circle className="ti-led2" cx="-27" cy="-37" r="1.8" fill={a} />
          <circle className="ti-led" cx="-27" cy="-23" r="1.8" fill="#00FF9D" />
          <polygon points="48,-4 62,4 62,20 48,12" fill="#243046" />
          <polygon points="62,4 76,-4 76,12 62,20" fill="#141D2E" />
          <polygon points="62,-12 76,-4 62,4 48,-4" fill="#334155" />
          <path className="ti-flow" d="M30 -26 C 46 -30, 56 -20, 60 -10" fill="none" stroke={a} strokeWidth="1.5" />
        </g>
      )}

      {scene === "desk" && (
        <g>
          <ellipse cx="55" cy="-14" rx="26" ry="14" fill="#000" opacity=".35" />
          <polygon points="37,-55 55,-44.6 55,-4.6 37,-15" fill="#263247" />
          <polygon points="55,-44.6 73,-55 73,-15 55,-4.6" fill="#182235" />
          <polygon points="55,-65.4 73,-55 55,-44.6 37,-55" fill={url("rackTop")} />
          <circle className="ti-led" cx="42" cy="-46" r="1.6" fill={a} />
          <circle className="ti-led2" cx="42" cy="-38" r="1.6" fill="#00FF9D" />
          <ellipse cx="-14.7" cy="10" rx="16" ry="9" fill="#000" opacity=".4" />
          <ellipse cx="-14.7" cy="8" rx="13" ry="7.5" fill="#263247" />
          <rect x="-17.2" y="-8" width="5" height="16" fill="#1A2436" />
          <polygon points="-41,-87.3 19.6,-52.3 19.6,7.7 -41,-27.3" fill="#172033" />
          <polygon points="15.6,10 19.6,7.7 19.6,-52.3 15.6,-50" fill="#2A3650" />
          <polygon points="-45,-85 -41,-87.3 19.6,-52.3 15.6,-50" fill="#334155" />
          <polygon points="-45,-85 15.6,-50 15.6,10 -45,-25" fill="#070B14" stroke="#FFF" strokeOpacity=".12" />
          <polygon points="-45,-85 15.6,-50 15.6,10 -45,-25" fill={a} opacity=".04" />
          <path d="M-40.2 -75 L-14.7 -60.3" stroke="#F1F5F9" strokeOpacity=".55" strokeWidth="2.5" strokeLinecap="round" />
          <path d="M-40.2 -68 L-26.8 -60.3" stroke="#F1F5F9" strokeOpacity=".25" strokeWidth="2" strokeLinecap="round" />
          <polyline points="-40.2,-34.2 -29.85,-37.25 -20.76,-27.8 -11.67,-38.75 -2.58,-29.3 8.33,-37.4" fill="none" stroke={a} strokeWidth="2" strokeLinejoin="round" strokeLinecap="round" />
          <circle className="ti-led" cx="8.33" cy="-37.4" r="2.6" fill={a} />
          <polygon points="-60,30 -20,53 -10,47 -50,24" fill="#1A2436" stroke="#FFF" strokeOpacity=".08" />
        </g>
      )}

      {scene === "shield" && (
        <g>
          <ellipse cx="0" cy="0" rx="92" ry="53" fill="none" stroke={a} strokeOpacity=".22" strokeDasharray="3 5" />
          <ellipse cx="0" cy="0" rx="64" ry="37" fill="none" stroke={a} strokeOpacity=".3" />
          <circle className="ti-led" cx="58" cy="15" r="2.2" fill={a} />
          <circle className="ti-led2" cx="-70" cy="-12" r="2.2" fill="#FACC15" />
          <ellipse cx="0" cy="10" rx="40" ry="22" fill="#000" opacity=".4" />
          <path d="M-34 -12 L-34 6 A34 19.6 0 0 0 34 6 L34 -12 Z" fill="#1A2436" />
          <ellipse cx="0" cy="-12" rx="34" ry="19.6" fill="#334155" />
          <ellipse cx="0" cy="-12" rx="24" ry="13.8" fill="none" stroke={a} strokeOpacity=".8" strokeWidth="1.5" />
          <polygon points="-24,-12 24,-12 30,-150 -30,-150" fill={url("beam")} />
          <g className="ti-hover">
            <path d="M6 -153 L48 -137 L48 -101 C48 -73 28 -57 6 -47 C-16 -57 -36 -73 -36 -101 L-36 -137 Z" fill="#3A2418" />
            <path d="M0 -150 L42 -134 L42 -98 C42 -70 22 -54 0 -44 C-22 -54 -42 -70 -42 -98 L-42 -134 Z" fill={url("shield")} stroke={a} strokeWidth="2" />
            <path d="M0 -150 L42 -134" stroke="#FFF" strokeOpacity=".35" strokeWidth="2" />
            <path d="M-17 -100 L-4 -87 L19 -113" fill="none" stroke={a} strokeWidth="5" strokeLinecap="round" strokeLinejoin="round" />
          </g>
        </g>
      )}

      {scene === "core" && (
        <g>
          <ellipse cx="0" cy="8" rx="32" ry="18" fill="#000" opacity=".4" />
          <path d="M-26 -6 L-26 6 A26 15 0 0 0 26 6 L26 -6 Z" fill="#1A2436" />
          <ellipse cx="0" cy="-6" rx="26" ry="15" fill="#334155" />
          <polygon points="-18,-6 18,-6 28,-120 -28,-120" fill={url("beam")} />
          <g className="ti-hover">
            <ellipse cx="0" cy="-95" rx="62" ry="20" fill="none" stroke={a} strokeOpacity=".55" transform="rotate(-18 0 -95)" />
            <ellipse cx="0" cy="-95" rx="54" ry="16" fill="none" stroke={a} strokeOpacity=".35" transform="rotate(24 0 -95)" />
            <circle cx="0" cy="-95" r="30" fill={url("sphere")} />
            <circle cx="-9" cy="-105" r="7" fill="#FFF" opacity=".35" />
            <circle className="ti-led" cx="57" cy="-113" r="3.5" fill="#DDD6FE" />
            <circle className="ti-led2" cx="-56" cy="-77" r="3.5" fill="#DDD6FE" />
            <circle className="ti-led2" cx="46" cy="-74" r="3" fill="#F97316" />
            <circle className="ti-led" cx="-44" cy="-119" r="3" fill="#DDD6FE" />
          </g>
        </g>
      )}
    </svg>
  );
}
