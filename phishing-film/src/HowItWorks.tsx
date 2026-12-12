import { AbsoluteFill, Audio, Easing, Img, interpolate, Sequence, staticFile, useCurrentFrame } from "remotion";
import { CAPTIONS, END_FROM, FADE, rectOf, SCENES, stepName, TOTAL, VOICE, type Scene } from "./timeline";

const W = 1280, H = 720;
const CYAN = "34, 211, 238";
const FONT = "'Segoe UI', Inter, system-ui, sans-serif";
const ease = Easing.bezier(0.33, 0, 0.2, 1);

const center = (r: [number, number, number, number]) => [r[0] + r[2] / 2, r[1] + r[3] / 2] as const;

function Highlight({ r, from, to }: { r: [number, number, number, number]; from: number; to: number }) {
  const f = useCurrentFrame();
  const o = interpolate(f, [from, from + 8, to - 8, to], [0, 1, 1, 0], { extrapolateLeft: "clamp", extrapolateRight: "clamp" });
  if (o <= 0) return null;
  const pad = 6;
  return (
    <div style={{
      position: "absolute", left: r[0] - pad, top: r[1] - pad, width: r[2] + pad * 2, height: r[3] + pad * 2, borderRadius: 10, opacity: o,
      border: `2.5px solid rgba(${CYAN}, 0.95)`, boxShadow: `0 0 0 4px rgba(${CYAN}, 0.18), 0 0 24px rgba(${CYAN}, 0.35)`,
    }} />
  );
}

function Cursor({ scene }: { scene: Scene }) {
  const f = useCurrentFrame();
  const beats = scene.cursor ?? [];
  if (!beats.length) return null;
  let x = 980, y = 640;
  let prev: readonly [number, number] = [x, y];
  let ripple: { x: number; y: number; t: number } | null = null;
  for (const b of beats) {
    const r = rectOf(scene.img, b.target);
    if (!r) continue;
    const [tx, ty] = center(r);
    const start = b.at - 18;
    if (f < start) break;
    const k = ease(Math.min(1, Math.max(0, (f - start) / 18)));
    x = prev[0] + (tx - prev[0]) * k; y = prev[1] + (ty - prev[1]) * k;
    prev = [tx, ty];
    if (b.click && f >= b.at && f < b.at + 16) ripple = { x: tx, y: ty, t: (f - b.at) / 16 };
  }
  const press = ripple && ripple.t < 0.35 ? 0.88 : 1;
  return (
    <>
      {ripple && (
        <div style={{
          position: "absolute", left: ripple.x - 26 * ripple.t - 4, top: ripple.y - 26 * ripple.t - 4, width: 52 * ripple.t + 8, height: 52 * ripple.t + 8,
          borderRadius: "50%", border: `2px solid rgba(${CYAN}, ${1 - ripple.t})`, background: `rgba(${CYAN}, ${0.25 * (1 - ripple.t)})`,
        }} />
      )}
      <svg width="26" height="26" viewBox="0 0 24 24" style={{ position: "absolute", left: x - 3, top: y - 2, transform: `scale(${press})`, transformOrigin: "3px 2px", filter: "drop-shadow(0 2px 4px rgba(0,0,0,0.55))" }}>
        <path d="M3 2 L3 19 L8 14.5 L11.5 22 L14.5 20.6 L11 13.4 L18 13.4 Z" fill="#fff" stroke="#0b1220" strokeWidth="1.4" strokeLinejoin="round" />
      </svg>
    </>
  );
}

function Shot({ scene, first }: { scene: Scene; first: boolean }) {
  const f = useCurrentFrame();
  const local = first ? f : f - FADE;
  const len = scene.to - scene.from;
  const opacity = first ? 1 : interpolate(f, [0, FADE], [0, 1], { extrapolateRight: "clamp" });
  const fr = scene.focus ? rectOf(scene.img, scene.focus) : null;
  const [cx, cy] = fr ? center(fr) : [W / 2, H / 2];
  const k = 1 + ((scene.zoom ?? 1) - 1) * ease(Math.min(1, Math.max(0, local / len)));
  return (
    <AbsoluteFill style={{ opacity, backgroundColor: "#070a10", overflow: "hidden" }}>
      <AbsoluteFill style={{ transform: `scale(${k})`, transformOrigin: `${cx}px ${cy}px` }}>
        <Img src={staticFile(`screens/${scene.img}.png`)} style={{ width: W, height: H }} />
        <Sequence from={first ? 0 : FADE} layout="none">
          {(scene.highlights ?? []).map(([name, a, b]) => { const r = rectOf(scene.img, name); return r ? <Highlight key={name + a} r={r} from={a} to={b} /> : null; })}
          <Cursor scene={scene} />
        </Sequence>
      </AbsoluteFill>
    </AbsoluteFill>
  );
}

function StepBadge() {
  const f = useCurrentFrame();
  const sc = SCENES.find(x => f >= x.from && f < x.to);
  if (!sc?.step) return null;
  const firstOfStep = SCENES.find(x => x.step === sc.step)!;
  const o = interpolate(f, [firstOfStep.from, firstOfStep.from + 10], [0, 1], { extrapolateRight: "clamp" });
  return (
    <div style={{ position: "absolute", left: 22, top: 18, opacity: o, display: "flex", alignItems: "center", gap: 10, padding: "8px 14px 8px 9px", borderRadius: 999, background: "rgba(7,10,16,0.86)", border: `1px solid rgba(${CYAN},0.45)`, fontFamily: FONT }}>
      <span style={{ width: 26, height: 26, borderRadius: "50%", display: "flex", alignItems: "center", justifyContent: "center", fontSize: 14, fontWeight: 700, color: "#a5f3fc", background: `rgba(${CYAN},0.15)`, boxShadow: `inset 0 0 0 1.5px rgba(${CYAN},0.9)` }}>{sc.step}</span>
      <span style={{ fontSize: 16, fontWeight: 600, color: "#fff" }}>{stepName(sc.step)}</span>
      <span style={{ fontSize: 14, color: "#94a3b8" }}>{sc.step} of 4</span>
    </div>
  );
}

function CaptionPill() {
  const f = useCurrentFrame();
  const c = CAPTIONS.find(x => f >= x.from && f < x.to);
  if (!c) return null;
  const o = interpolate(f, [c.from, c.from + 8, c.to - 6, c.to], [0, 1, 1, c.to === TOTAL ? 1 : 0], { extrapolateLeft: "clamp", extrapolateRight: "clamp" });
  return (
    <div style={{ position: "absolute", left: 0, right: 0, bottom: 34, display: "flex", justifyContent: "center", opacity: o }}>
      <div style={{ maxWidth: 820, textAlign: "center", padding: "12px 26px", borderRadius: 16, background: "rgba(7,10,16,0.82)", fontFamily: FONT, boxShadow: "0 10px 30px rgba(0,0,0,0.45)" }}>
        <div style={{ fontSize: 26, fontWeight: 700, color: "#fff", lineHeight: 1.25 }}>{c.lines[0]}</div>
        {c.lines[1] && <div style={{ fontSize: 21, color: "#cbd5e1", lineHeight: 1.35, marginTop: 2 }}>{c.lines[1]}</div>}
      </div>
    </div>
  );
}

function EndCard() {
  const f = useCurrentFrame();
  const o = interpolate(f, [0, FADE], [0, 1], { extrapolateRight: "clamp" });
  return (
    <AbsoluteFill style={{ opacity: o, background: "radial-gradient(900px 500px at 50% 35%, rgba(34,211,238,0.12), transparent), #070a10", alignItems: "center", justifyContent: "center", fontFamily: FONT }}>
      <div style={{ fontSize: 15, letterSpacing: 6, color: "#67e8f9", fontWeight: 600 }}>HACK THE SOC</div>
      <div style={{ fontSize: 52, fontWeight: 700, color: "#fff", marginTop: 10 }}>Phishing Investigation</div>
      <div style={{ marginTop: 30, padding: "14px 26px", borderRadius: 12, background: "rgb(6,182,212)", color: "#04121a", fontSize: 20, fontWeight: 700 }}>Open the practice case</div>
    </AbsoluteFill>
  );
}

export const HowItWorks: React.FC = () => (
  <AbsoluteFill style={{ backgroundColor: "#070a10" }}>
    {SCENES.map((sc, i) => (
      <Sequence key={sc.img} from={i === 0 ? 0 : sc.from - FADE} durationInFrames={sc.to - sc.from + (i === 0 ? 0 : FADE) + (i === SCENES.length - 1 ? FADE : 0)}>
        <Shot scene={sc} first={i === 0} />
      </Sequence>
    ))}
    <Sequence from={END_FROM - FADE}><EndCard /></Sequence>
    <StepBadge />
    <CaptionPill />
    <Audio src={staticFile("music/pad.wav")} volume={(fr: number) => interpolate(fr, [0, 30, TOTAL - 45, TOTAL], [0, 0.09, 0.09, 0], { extrapolateLeft: "clamp", extrapolateRight: "clamp" })} />
    {VOICE.map(v => (
      <Sequence key={v.id} from={v.at} durationInFrames={v.dur + 6}><Audio src={staticFile(`voice/demo-${v.id}.mp3`)} /></Sequence>
    ))}
  </AbsoluteFill>
);
