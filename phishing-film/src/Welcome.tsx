/**
 * "Welcome to Phishing Investigation": the first of the two films every learner watches before
 * the first case (Tal 2026-12-12). Narrated, designed in the app's own palette (deep navy, cyan
 * accent), one scene per narration line (welcomeTimeline.ts). Interface only: nothing here names
 * an indicator of any listed case or hints at a verdict.
 */
import { AbsoluteFill, Audio, Easing, Img, interpolate, Sequence, spring, staticFile, useCurrentFrame, useVideoConfig } from "remotion";
import { FLOW_STEPS } from "../../src/lib/phishing/tour";
import { VERDICT_DEFS } from "../../src/lib/phishing/guidance";
import { rectOf } from "./timeline";
import { FPS, WELCOME, WELCOME_TOTAL, type WelcomeId } from "./welcomeTimeline";

const W = 1280, H = 720;
const C = "34, 211, 238";
const INK = "#070a10", PANEL = "#0d1422", LINE = "rgba(148,163,184,0.16)";
const FONT = "'Segoe UI', Inter, system-ui, sans-serif";
const MONO = "'Cascadia Mono', Consolas, ui-monospace, monospace";
const ease = Easing.bezier(0.33, 0, 0.2, 1);

const clamp = { extrapolateLeft: "clamp", extrapolateRight: "clamp" } as const;
const fade = (f: number, a: number, len = 12) => interpolate(f, [a, a + len], [0, 1], clamp);
const rise = (f: number, a: number, len = 16, px = 24) => (1 - ease(interpolate(f, [a, a + len], [0, 1], clamp))) * px;

function useSpring(at: number, damping = 16) {
  const f = useCurrentFrame();
  const { fps } = useVideoConfig();
  return spring({ frame: f - at, fps, config: { damping, mass: 0.7 } });
}

// ── Icons (inline SVG, stroke style like the app's lucide set) ──
const Ico = ({ d, size = 22, color = "#a5f3fc", sw = 1.8 }: { d: string; size?: number; color?: string; sw?: number }) => (
  <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth={sw} strokeLinecap="round" strokeLinejoin="round"><path d={d} /></svg>
);
const I = {
  mail: "M4 6h16v12H4z M4 7l8 6 8-6",
  sms: "M5 5h14v10H9l-4 4z",
  web: "M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18 M3 12h18 M12 3c3 3.5 3 14.5 0 18 M12 3c-3 3.5-3 14.5 0 18",
  shield: "M12 3l7 3v5c0 4.5-3 8-7 10c-4-2-7-5.5-7-10V6z M9 12l2 2 4-4",
  book: "M4 5h6a2 2 0 0 1 2 2v12a2 2 0 0 0-2-2H4z M20 5h-6a2 2 0 0 0-2 2v12a2 2 0 0 1 2-2h6z",
  pointer: "M5 3l6 16 2.5-6.5L20 10z",
  search: "M11 4a7 7 0 1 0 0 14a7 7 0 1 0 0-14 M20 20l-4-4",
  gavel: "M14 5l5 5 M11 8l5 5 M9 14l-5 5 M12.5 6.5l5 5-3 3-5-5z",
  alert: "M12 3l9 16H3z M12 10v4 M12 17h.01",
  inbox: "M4 13l2-8h12l2 8v6H4z M4 13h5l1 2h4l1-2h5",
  check: "M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18 M8 12l3 3 5-6",
  play: "M8 5l11 7-11 7z",
  chart: "M4 19h16 M7 16V9 M12 16V5 M17 16v-4",
};
const STEP_ICONS = [I.book, I.pointer, I.search, I.gavel];

// ── Backdrop: deep navy, a slow-panning dot grid, two soft glows ──
function Backdrop() {
  const f = useCurrentFrame();
  const pan = (f * 0.25) % 32;
  const g = 0.55 + 0.15 * Math.sin(f / 90);
  return (
    <AbsoluteFill style={{ background: INK, overflow: "hidden" }}>
      <AbsoluteFill style={{ backgroundImage: "radial-gradient(rgba(148,163,184,0.14) 1px, transparent 1.2px)", backgroundSize: "32px 32px", backgroundPosition: `${pan}px ${pan}px`, opacity: 0.55 }} />
      <div style={{ position: "absolute", left: -200, top: -260, width: 900, height: 700, borderRadius: "50%", background: `radial-gradient(closest-side, rgba(${C},${0.13 * g}), transparent)` }} />
      <div style={{ position: "absolute", right: -260, bottom: -300, width: 900, height: 700, borderRadius: "50%", background: `radial-gradient(closest-side, rgba(99,102,241,${0.1 * g}), transparent)` }} />
      <AbsoluteFill style={{ background: "radial-gradient(120% 90% at 50% 45%, transparent 55%, rgba(0,0,0,0.55))" }} />
    </AbsoluteFill>
  );
}

const Eyebrow = ({ children, at = 0 }: { children: React.ReactNode; at?: number }) => {
  const f = useCurrentFrame();
  return <div style={{ opacity: fade(f, at), transform: `translateY(${rise(f, at, 14, 10)}px)`, fontFamily: FONT, fontSize: 15, letterSpacing: 5, fontWeight: 600, color: "#67e8f9", textTransform: "uppercase" }}>{children}</div>;
};
const Heading = ({ children, at = 4, size = 46 }: { children: React.ReactNode; at?: number; size?: number }) => {
  const f = useCurrentFrame();
  return <div style={{ opacity: fade(f, at), transform: `translateY(${rise(f, at)}px)`, fontFamily: FONT, fontSize: size, fontWeight: 700, color: "#fff", letterSpacing: -0.5, lineHeight: 1.12 }}>{children}</div>;
};
const Bars = ({ widths, color = "rgba(148,163,184,0.28)", h = 8, gap = 8 }: { widths: number[]; color?: string; h?: number; gap?: number }) => (
  <div style={{ display: "flex", flexDirection: "column", gap }}>{widths.map((w, i) => <div key={i} style={{ width: `${w}%`, height: h, borderRadius: h, background: color }} />)}</div>
);

// ── 1. Hook: a stream of messages; one gets reported ──
function Hook({ dur }: { dur: number }) {
  const f = useCurrentFrame();
  const kinds = [I.mail, I.sms, I.web];
  const reportAt = Math.round(dur * 0.58);
  const dim = interpolate(f, [reportAt - 10, reportAt + 10], [1, 0.35], clamp);
  const pop = useSpring(reportAt, 13);
  const cols = [180, 500, 820];
  return (
    <AbsoluteFill>
      {cols.map((x, c) => Array.from({ length: 7 }, (_, r) => {
        const y = ((r * 132 + c * 60 - f * (1.1 + c * 0.25)) % 924 + 924) % 924 - 140;
        const caught = (r + c) % 3 !== 0;
        return (
          <div key={`${c}-${r}`} style={{ position: "absolute", left: x, top: y, width: 280, height: 86, borderRadius: 14, background: PANEL, border: `1px solid ${LINE}`, opacity: 0.85 * dim, display: "flex", alignItems: "center", gap: 14, padding: "0 16px" }}>
            <div style={{ width: 40, height: 40, borderRadius: 10, background: "rgba(148,163,184,0.08)", display: "flex", alignItems: "center", justifyContent: "center" }}><Ico d={kinds[(r + c) % 3]} color="#94a3b8" /></div>
            <div style={{ flex: 1 }}><Bars widths={[85, 60]} h={7} /></div>
            {caught && <div style={{ fontFamily: FONT, fontSize: 11, color: "#64748b", border: `1px solid ${LINE}`, borderRadius: 999, padding: "2px 8px" }}>Filtered</div>}
          </div>
        );
      }))}
      <div style={{ position: "absolute", left: W / 2 - 230, top: H / 2 - 70, width: 460, height: 140, borderRadius: 18, background: "#0f1a2b", border: `2px solid rgba(${C},0.9)`, boxShadow: `0 0 0 6px rgba(${C},0.12), 0 30px 80px rgba(0,0,0,0.6), 0 0 60px rgba(${C},0.25)`, transform: `scale(${0.6 + 0.4 * pop})`, opacity: pop, display: "flex", alignItems: "center", gap: 18, padding: "0 24px" }}>
        <div style={{ width: 62, height: 62, borderRadius: 14, background: `rgba(${C},0.12)`, display: "flex", alignItems: "center", justifyContent: "center" }}><Ico d={I.mail} size={32} /></div>
        <div style={{ flex: 1 }}><Bars widths={[90, 70, 45]} h={9} color="rgba(203,213,225,0.35)" /></div>
        <div style={{ position: "absolute", top: -16, right: 18, fontFamily: FONT, fontSize: 15, fontWeight: 700, color: "#04121a", background: "rgb(34,211,238)", borderRadius: 999, padding: "5px 14px", boxShadow: "0 6px 18px rgba(0,0,0,0.4)" }}>Reported</div>
      </div>
    </AbsoluteFill>
  );
}

// ── 2. Title ──
function Title() {
  const f = useCurrentFrame();
  const s = useSpring(0, 12);
  const ring = (f % 60) / 60;
  return (
    <AbsoluteFill style={{ alignItems: "center", justifyContent: "center", textAlign: "center" }}>
      <div style={{ position: "relative", width: 120, height: 120, marginBottom: 28, transform: `scale(${s})` }}>
        <div style={{ position: "absolute", inset: -24 * ring, borderRadius: "50%", border: `2px solid rgba(${C},${0.5 * (1 - ring)})` }} />
        <div style={{ position: "absolute", inset: 0, borderRadius: 30, background: `linear-gradient(145deg, rgba(${C},0.22), rgba(${C},0.04))`, border: `1.5px solid rgba(${C},0.6)`, display: "flex", alignItems: "center", justifyContent: "center", boxShadow: `0 0 50px rgba(${C},0.25)` }}><Ico d={I.shield} size={58} sw={1.6} /></div>
      </div>
      <Eyebrow at={8}>HACK THE SOC</Eyebrow>
      <div style={{ height: 12 }} />
      <Heading at={14} size={70}>Phishing Investigation</Heading>
      <div style={{ opacity: fade(f, 34), transform: `translateY(${rise(f, 34, 16, 12)}px)`, marginTop: 18, fontFamily: FONT, fontSize: 25, color: "#cbd5e1" }}>Work reported messages the way a SOC analyst does.</div>
    </AbsoluteFill>
  );
}

// ── 3. Channels: email, text message, web page, each with its ticket ──
function ChannelCard({ i, kind, title, children }: { i: number; kind: string; title: string; children: React.ReactNode }) {
  const f = useCurrentFrame();
  const at = 10 + i * 14;
  const s = useSpring(at, 15);
  return (
    <div style={{ width: 340, opacity: fade(f, at, 10), transform: `translateY(${(1 - s) * 50}px)` }}>
      <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 12, fontFamily: FONT, fontSize: 20, fontWeight: 600, color: "#fff" }}><Ico d={kind} size={22} />{title}</div>
      <div style={{ height: 270, borderRadius: 16, background: PANEL, border: `1px solid ${LINE}`, overflow: "hidden", boxShadow: "0 24px 60px rgba(0,0,0,0.45)" }}>{children}</div>
      <div style={{ opacity: fade(f, at + 26), transform: `translateX(${rise(f, at + 26, 14, -16)}px)`, marginTop: 12, borderRadius: 10, background: `rgba(${C},0.07)`, border: `1px dashed rgba(${C},0.4)`, padding: "9px 12px", fontFamily: FONT, fontSize: 14, color: "#a5f3fc" }}>
        <span style={{ fontWeight: 700, letterSpacing: 2, fontSize: 11, marginRight: 8 }}>TICKET</span>reported by the user
      </div>
    </div>
  );
}
function Channels() {
  return (
    <AbsoluteFill style={{ flexDirection: "row", alignItems: "center", justifyContent: "center", gap: 34 }}>
      <ChannelCard i={0} kind={I.mail} title="Email">
        <div style={{ padding: 18, borderBottom: `1px solid ${LINE}`, fontFamily: MONO, fontSize: 12.5, color: "#94a3b8", lineHeight: 1.8 }}>
          <div><span style={{ color: "#64748b" }}>From</span>&nbsp; Service Desk</div>
          <div><span style={{ color: "#64748b" }}>To</span>&nbsp;&nbsp;&nbsp; you</div>
          <div><span style={{ color: "#64748b" }}>Subj</span>&nbsp; Action required</div>
        </div>
        <div style={{ padding: 18 }}><Bars widths={[92, 80, 86, 55]} /><div style={{ marginTop: 18, width: 130, height: 34, borderRadius: 8, background: "rgba(59,130,246,0.55)" }} /></div>
      </ChannelCard>
      <ChannelCard i={1} kind={I.sms} title="Text message">
        <div style={{ padding: 18, display: "flex", flexDirection: "column", gap: 12 }}>
          <div style={{ alignSelf: "center", fontFamily: FONT, fontSize: 12, color: "#64748b" }}>Today 09:14</div>
          <div style={{ maxWidth: "82%", borderRadius: 16, borderBottomLeftRadius: 4, background: "rgba(148,163,184,0.12)", padding: 14 }}><Bars widths={[95, 88, 60]} h={7} /></div>
          <div style={{ maxWidth: "70%", borderRadius: 16, borderBottomLeftRadius: 4, background: "rgba(148,163,184,0.12)", padding: 14 }}><Bars widths={[90, 50]} h={7} color={`rgba(${C},0.45)`} /></div>
        </div>
      </ChannelCard>
      <ChannelCard i={2} kind={I.web} title="Web page">
        <div style={{ height: 40, background: "rgba(148,163,184,0.07)", borderBottom: `1px solid ${LINE}`, display: "flex", alignItems: "center", gap: 7, padding: "0 12px" }}>
          {[0, 1, 2].map(k => <div key={k} style={{ width: 9, height: 9, borderRadius: 9, background: "rgba(148,163,184,0.35)" }} />)}
          <div style={{ marginLeft: 8, flex: 1, height: 22, borderRadius: 6, background: "rgba(148,163,184,0.1)", fontFamily: MONO, fontSize: 11, color: "#64748b", display: "flex", alignItems: "center", paddingLeft: 8 }}>https://</div>
        </div>
        <div style={{ padding: "26px 40px", display: "flex", flexDirection: "column", gap: 12 }}>
          <div style={{ alignSelf: "center", width: 44, height: 44, borderRadius: 12, background: "rgba(148,163,184,0.14)" }} />
          <div style={{ height: 30, borderRadius: 7, border: `1px solid ${LINE}` }} />
          <div style={{ height: 30, borderRadius: 7, border: `1px solid ${LINE}` }} />
          <div style={{ height: 32, borderRadius: 7, background: "rgba(59,130,246,0.55)" }} />
        </div>
      </ChannelCard>
    </AbsoluteFill>
  );
}

// ── 4. The four steps, lit in turn as they are spoken ──
function Steps({ voiceAt, voiceDur }: { voiceAt: number; voiceDur: number }) {
  const f = useCurrentFrame();
  // The line names the four steps in order; each lights at its share of the spoken line.
  const marks = [0.0, 0.18, 0.44, 0.72].map(p => voiceAt + Math.round(p * voiceDur));
  const draw = interpolate(f, [marks[0], marks[3] + 10], [0, 1], clamp);
  const x0 = 175, x1 = 1105;
  return (
    <AbsoluteFill>
      <div style={{ position: "absolute", top: 120, width: "100%", textAlign: "center" }}><Eyebrow>Every case, four steps</Eyebrow></div>
      <div style={{ position: "absolute", left: x0, top: 300, width: x1 - x0, height: 3, background: LINE, borderRadius: 3 }} />
      <div style={{ position: "absolute", left: x0, top: 300, width: (x1 - x0) * ease(draw), height: 3, background: `rgb(${C})`, borderRadius: 3, boxShadow: `0 0 14px rgba(${C},0.8)` }} />
      {FLOW_STEPS.map((st, i) => {
        const on = f >= marks[i];
        const s = spring({ frame: f - marks[i], fps: FPS, config: { damping: 13, mass: 0.6 } });
        const x = x0 + ((x1 - x0) * i) / 3;
        return (
          <div key={st.n} style={{ position: "absolute", left: x - 120, top: 262, width: 240, display: "flex", flexDirection: "column", alignItems: "center", textAlign: "center" }}>
            <div style={{ width: 76, height: 76, borderRadius: "50%", background: on ? `rgba(${C},0.16)` : PANEL, border: `2px solid ${on ? `rgba(${C},0.95)` : LINE}`, display: "flex", alignItems: "center", justifyContent: "center", transform: `scale(${on ? 0.85 + 0.15 * s : 0.85})`, boxShadow: on ? `0 0 30px rgba(${C},0.35)` : "none" }}>
              <Ico d={STEP_ICONS[i]} size={32} color={on ? "#a5f3fc" : "#475569"} />
            </div>
            <div style={{ marginTop: 22, fontFamily: FONT, fontSize: 14, fontWeight: 700, letterSpacing: 3, color: on ? "#67e8f9" : "#475569" }}>STEP {st.n}</div>
            <div style={{ marginTop: 6, fontFamily: FONT, fontSize: 25, fontWeight: 700, color: on ? "#fff" : "#475569" }}>{st.name}</div>
            <div style={{ marginTop: 8, fontFamily: FONT, fontSize: 16, lineHeight: 1.4, color: "#94a3b8", opacity: on ? fade(f, marks[i] + 4) : 0 }}>{st.line}</div>
          </div>
        );
      })}
    </AbsoluteFill>
  );
}

// ── 5. Tools: the chips an analyst opens, beside the real Headers tool ──
function Tools({ dur }: { dur: number }) {
  const f = useCurrentFrame();
  const chips = ["Headers", "URLs + sandbox", "Domain lookup", "DNS query", "IP lookup", "Attachments", "Mail search", "Sign-ins", "Proxy logs"];
  const s = useSpring(6, 18);
  const z = 1 + 0.06 * ease(Math.min(1, f / dur));
  return (
    <AbsoluteFill>
      <div style={{ position: "absolute", left: 80, top: 150, width: 470 }}>
        <Eyebrow>Analyst tools</Eyebrow>
        <div style={{ height: 14 }} />
        <Heading size={40}>The evidence a real analyst opens</Heading>
        <div style={{ marginTop: 30, display: "flex", flexWrap: "wrap", gap: 10 }}>
          {chips.map((c, i) => {
            const at = 22 + i * 9;
            return (
              <div key={c} style={{ opacity: fade(f, at, 8), transform: `translateY(${rise(f, at, 10, 12)}px)`, padding: "9px 15px", borderRadius: 999, background: PANEL, border: `1px solid rgba(${C},0.35)`, fontFamily: FONT, fontSize: 16, color: "#e2e8f0" }}>{c}</div>
            );
          })}
        </div>
      </div>
      <div style={{ position: "absolute", left: 610, top: 150, width: 620, height: 349, perspective: 1400 }}>
        <div style={{ width: "100%", height: "100%", borderRadius: 14, overflow: "hidden", border: `1px solid rgba(${C},0.4)`, boxShadow: `0 40px 90px rgba(0,0,0,0.6), 0 0 40px rgba(${C},0.12)`, transform: `rotateY(${-14 * (1 - s) - 7}deg) scale(${0.92 + 0.08 * s})`, transformOrigin: "left center", opacity: s }}>
          <Img src={staticFile("screens/headers.png")} style={{ width: "100%", height: "100%", objectFit: "cover", objectPosition: "right top", transform: `scale(${z})`, transformOrigin: "75% 30%" }} />
        </div>
      </div>
    </AbsoluteFill>
  );
}

// ── 6. Three verdicts, then the rule: prove it ──
function Verdicts({ voiceAt, voiceDur }: { voiceAt: number; voiceDur: number }) {
  const f = useCurrentFrame();
  const V = [
    { k: "malicious" as const, color: "248,113,113", icon: I.alert, at: 0.08 },
    { k: "spam" as const, color: "251,191,36", icon: I.inbox, at: 0.28 },
    { k: "legitimate" as const, color: "52,211,153", icon: I.check, at: 0.5 },
  ];
  const proveAt = voiceAt + Math.round(0.7 * voiceDur);
  const p = spring({ frame: f - proveAt, fps: FPS, config: { damping: 12, mass: 0.6 } });
  return (
    <AbsoluteFill style={{ alignItems: "center" }}>
      <div style={{ display: "flex", gap: 30, marginTop: 120 }}>
        {V.map(v => {
          const at = voiceAt + Math.round(v.at * voiceDur);
          const s = spring({ frame: f - at, fps: FPS, config: { damping: 14, mass: 0.7 } });
          return (
            <div key={v.k} style={{ width: 330, height: 300, borderRadius: 18, background: PANEL, border: `1px solid rgba(${v.color},0.45)`, overflow: "hidden", opacity: Math.min(1, s * 1.4), transform: `translateY(${(1 - s) * 60}px)`, boxShadow: `0 30px 70px rgba(0,0,0,0.5), 0 0 40px rgba(${v.color},0.08)` }}>
              <div style={{ height: 5, background: `rgb(${v.color})` }} />
              <div style={{ padding: 26 }}>
                <div style={{ width: 56, height: 56, borderRadius: 14, background: `rgba(${v.color},0.13)`, display: "flex", alignItems: "center", justifyContent: "center" }}><Ico d={v.icon} size={30} color={`rgb(${v.color})`} /></div>
                <div style={{ marginTop: 20, fontFamily: FONT, fontSize: 32, fontWeight: 700, color: "#fff" }}>{VERDICT_DEFS[v.k].label}</div>
                <div style={{ marginTop: 10, fontFamily: FONT, fontSize: 17, lineHeight: 1.45, color: "#94a3b8" }}>{VERDICT_DEFS[v.k].def}</div>
              </div>
            </div>
          );
        })}
      </div>
      <div style={{ marginTop: 44, opacity: p, transform: `scale(${0.85 + 0.15 * p})`, display: "flex", alignItems: "center", gap: 14, padding: "14px 28px", borderRadius: 999, background: `rgba(${C},0.1)`, border: `1.5px solid rgba(${C},0.7)`, fontFamily: FONT, fontSize: 26, fontWeight: 700, color: "#fff" }}>
        <Ico d={I.search} size={26} />Prove which, with evidence
      </div>
    </AbsoluteFill>
  );
}

// ── 7. Levels: a staircase; the help bar shrinks as you climb ──
function Levels({ voiceAt, voiceDur }: { voiceAt: number; voiceDur: number }) {
  const f = useCurrentFrame();
  const L = ["Beginner", "Intermediate", "Advanced", "Expert"];
  const help = [100, 66, 33, 8];
  const scopeAt = voiceAt + Math.round(0.6 * voiceDur);
  return (
    <AbsoluteFill>
      <div style={{ position: "absolute", left: 90, right: 90, bottom: 89, height: 1, background: `rgba(${C},0.35)` }} />
      <div style={{ position: "absolute", left: 90, top: 110 }}><Eyebrow>Four levels</Eyebrow><div style={{ height: 12 }} /><Heading size={40}>From beginner to expert</Heading></div>
      {L.map((name, i) => {
        const at = voiceAt + 6 + i * 16;
        const s = spring({ frame: f - at, fps: FPS, config: { damping: 15, mass: 0.7 } });
        const h = 110 + i * 70, x = 110 + i * 270, w = 240;
        const deep = i >= 2;
        return (
          <div key={name} style={{ position: "absolute", left: x, bottom: 90, width: w }}>
            {deep && (
              <div style={{ position: "absolute", left: -20, right: -20, top: -46, display: "flex", justifyContent: "center", opacity: fade(f, scopeAt + (i - 2) * 8), transform: `translateY(${rise(f, scopeAt + (i - 2) * 8, 12, 10)}px)` }}>
                <div style={{ padding: "6px 13px", borderRadius: 999, background: "rgba(251,191,36,0.12)", border: "1px solid rgba(251,191,36,0.55)", fontFamily: FONT, fontSize: 14, fontWeight: 600, color: "#fde68a" }}>+ What happened after the click</div>
              </div>
            )}
            <div style={{ height: h * s, borderRadius: "14px 14px 4px 4px", background: `linear-gradient(180deg, rgba(${C},${0.1 + i * 0.05}), rgba(${C},0.02))`, border: `1px solid rgba(${C},0.4)`, borderBottom: "none", position: "relative", overflow: "hidden" }}>
              <div style={{ position: "absolute", left: 18, top: 16, fontFamily: FONT, fontSize: 22, fontWeight: 700, color: "#fff", opacity: s }}>{name}</div>
              <div style={{ position: "absolute", left: 18, right: 18, bottom: 18, opacity: s }}>
                <div style={{ fontFamily: FONT, fontSize: 12, letterSpacing: 2, color: "#94a3b8", marginBottom: 6 }}>HELP</div>
                <div style={{ height: 7, borderRadius: 7, background: "rgba(148,163,184,0.15)" }}><div style={{ width: `${help[i]}%`, height: 7, borderRadius: 7, background: `rgb(${C})` }} /></div>
              </div>
            </div>
          </div>
        );
      })}
    </AbsoluteFill>
  );
}

// ── 8. The debrief, on the real result screen ──
function Debrief({ dur }: { dur: number }) {
  const f = useCurrentFrame();
  const s = useSpring(4, 18);
  const r = rectOf("result", "banner");
  const z = 1 + 0.08 * ease(Math.min(1, f / dur));
  const fw = 900, k = fw / W;
  return (
    <AbsoluteFill style={{ alignItems: "center" }}>
      <div style={{ marginTop: 70, textAlign: "center" }}><Eyebrow>After every case</Eyebrow><div style={{ height: 10 }} /><Heading size={40}>A full debrief</Heading></div>
      <div style={{ marginTop: 28, width: fw, height: fw * (H / W), borderRadius: 16, overflow: "hidden", position: "relative", border: `1px solid rgba(${C},0.4)`, boxShadow: `0 40px 90px rgba(0,0,0,0.6)`, opacity: s, transform: `translateY(${(1 - s) * 40}px)` }}>
        <div style={{ position: "absolute", inset: 0, transform: `scale(${z})`, transformOrigin: r ? `${(r[0] + r[2] / 2) * k}px ${(r[1] + r[3] / 2) * k}px` : "50% 30%" }}>
          <Img src={staticFile("screens/result.png")} style={{ width: "100%", height: "100%" }} />
          {r && <div style={{ position: "absolute", left: r[0] * k - 6, top: r[1] * k - 6, width: r[2] * k + 12, height: r[3] * k + 12, borderRadius: 10, border: `2.5px solid rgba(${C},0.95)`, boxShadow: `0 0 24px rgba(${C},0.4)`, opacity: fade(f, 30) }} />}
        </div>
      </div>
    </AbsoluteFill>
  );
}

// ── 9. Up next: the demo ──
function Next() {
  const f = useCurrentFrame();
  const s = useSpring(4, 12);
  const ring = interpolate(f, [10, 70], [0, 1], clamp);
  return (
    <AbsoluteFill style={{ alignItems: "center", justifyContent: "center", textAlign: "center" }}>
      <Eyebrow>Up next</Eyebrow>
      <div style={{ height: 14 }} />
      <Heading size={62}>How to investigate</Heading>
      <div style={{ marginTop: 40, position: "relative", width: 120, height: 120, transform: `scale(${s})` }}>
        <svg width="120" height="120" style={{ position: "absolute", inset: 0, transform: "rotate(-90deg)" }}>
          <circle cx="60" cy="60" r="54" stroke="rgba(148,163,184,0.18)" strokeWidth="4" fill="none" />
          <circle cx="60" cy="60" r="54" stroke={`rgb(${C})`} strokeWidth="4" fill="none" strokeDasharray={2 * Math.PI * 54} strokeDashoffset={2 * Math.PI * 54 * (1 - ring)} strokeLinecap="round" />
        </svg>
        <div style={{ position: "absolute", inset: 14, borderRadius: "50%", background: `rgba(${C},0.14)`, display: "flex", alignItems: "center", justifyContent: "center" }}><Ico d={I.play} size={40} color="#a5f3fc" /></div>
      </div>
      <div style={{ marginTop: 30, fontFamily: FONT, fontSize: 18, color: "#94a3b8", opacity: fade(f, 24) }}>A full investigation, step by step</div>
    </AbsoluteFill>
  );
}

function SceneBody({ id, dur, voiceAt, voiceDur }: { id: WelcomeId; dur: number; voiceAt: number; voiceDur: number }) {
  switch (id) {
    case "hook": return <Hook dur={dur} />;
    case "title": return <Title />;
    case "channels": return <Channels />;
    case "steps": return <Steps voiceAt={voiceAt} voiceDur={voiceDur} />;
    case "tools": return <Tools dur={dur} />;
    case "verdicts": return <Verdicts voiceAt={voiceAt} voiceDur={voiceDur} />;
    case "levels": return <Levels voiceAt={voiceAt} voiceDur={voiceDur} />;
    case "debrief": return <Debrief dur={dur} />;
    case "next": return <Next />;
  }
}

const XF = 10; // cross-fade frames between scenes
function SceneFrame({ children, dur, last }: { children: React.ReactNode; dur: number; last: boolean }) {
  const f = useCurrentFrame();
  const o = interpolate(f, [0, XF, dur, dur + XF], [0, 1, 1, last ? 1 : 0], clamp);
  const drift = interpolate(f, [0, dur + XF], [1.0, 1.025], clamp);
  return <AbsoluteFill style={{ opacity: o, transform: `scale(${drift})` }}>{children}</AbsoluteFill>;
}

/** A thin progress line and the module tag, after the title scene. */
function Chrome() {
  const f = useCurrentFrame();
  const after = WELCOME[1].from + WELCOME[1].dur;
  return (
    <>
      <div style={{ position: "absolute", left: 0, bottom: 0, height: 3, width: `${(f / WELCOME_TOTAL) * 100}%`, background: `rgba(${C},0.7)` }} />
      <div style={{ position: "absolute", left: 28, top: 22, opacity: fade(f, after) * 0.9, display: "flex", alignItems: "center", gap: 9, fontFamily: FONT, fontSize: 14, color: "#cbd5e1" }}>
        <Ico d={I.shield} size={18} /> <span style={{ letterSpacing: 3, fontWeight: 700, color: "#67e8f9" }}>HACK THE SOC</span><span style={{ color: "#475569" }}>·</span>Phishing Investigation
      </div>
    </>
  );
}

export const Welcome: React.FC = () => {
  const f = useCurrentFrame();
  const music = (fr: number) => interpolate(fr, [0, 30, WELCOME_TOTAL - 50, WELCOME_TOTAL], [0, 0.11, 0.11, 0], clamp);
  void f;
  return (
    <AbsoluteFill style={{ background: INK }}>
      <Backdrop />
      <Audio src={staticFile("music/pad.wav")} volume={music} />
      {WELCOME.map((s, i) => (
        <Sequence key={s.id} from={Math.max(0, s.from - (i ? XF : 0))} durationInFrames={s.dur + XF * 2}>
          <SceneFrame dur={s.dur + (i ? XF : 0)} last={i === WELCOME.length - 1}>
            <Sequence from={i ? XF : 0} layout="none">
              <SceneBody id={s.id} dur={s.dur} voiceAt={s.voiceAt} voiceDur={s.voiceDur} />
            </Sequence>
          </SceneFrame>
        </Sequence>
      ))}
      {WELCOME.map(s => (
        <Sequence key={`v-${s.id}`} from={s.from + s.voiceAt} durationInFrames={s.voiceDur + 6}>
          <Audio src={staticFile(`voice/welcome-${s.id}.mp3`)} />
        </Sequence>
      ))}
      <Chrome />
    </AbsoluteFill>
  );
};
