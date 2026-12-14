/**
 * A QR-looking mark drawn from a seed. Deliberately NOT a scannable code: a learner's phone
 * must never open a training URL. The Tools panel's QR decoder shows the payload instead.
 */
function hash(s: string): number {
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); }
  return h >>> 0;
}

export function PseudoQr({ seed, size = 132 }: { seed: string; size?: number }) {
  const n = 25;
  let x = hash(seed) || 1;
  const rnd = () => { x ^= x << 13; x ^= x >>> 17; x ^= x << 5; return (x >>> 0) / 4294967296; };
  const finder = (r: number, c: number) => {
    const inBox = (r0: number, c0: number) => r >= r0 && r < r0 + 7 && c >= c0 && c < c0 + 7;
    return inBox(0, 0) || inBox(0, n - 7) || inBox(n - 7, 0);
  };
  const cells: React.ReactNode[] = [];
  for (let r = 0; r < n; r++) for (let c = 0; c < n; c++) {
    if (finder(r, c)) continue;
    const sep = (r < 8 && (c < 8 || c >= n - 8)) || (r >= n - 8 && c < 8);
    if (sep) continue;
    if (rnd() < 0.48) cells.push(<rect key={`${r}-${c}`} x={c} y={r} width={1} height={1} />);
  }
  const Finder = ({ r, c }: { r: number; c: number }) => (
    <g>
      <rect x={c} y={r} width={7} height={7} />
      <rect x={c + 1} y={r + 1} width={5} height={5} fill="#fff" />
      <rect x={c + 2} y={r + 2} width={3} height={3} />
    </g>
  );
  return (
    <svg viewBox={`-2 -2 ${n + 4} ${n + 4}`} width={size} height={size} role="img" aria-label="QR code" shapeRendering="crispEdges" className="bg-white">
      <g fill="#111">
        {cells}
        <Finder r={0} c={0} /><Finder r={0} c={n - 7} /><Finder r={n - 7} c={0} />
      </g>
    </svg>
  );
}
