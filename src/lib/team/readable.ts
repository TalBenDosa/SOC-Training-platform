/**
 * Words a stakeholder can be told (Tal, 2026-12-06: a CISO card quoted a Tier-1 summary "sfdf"). Text the
 * team typed is quoted only when it reads as a phrase; otherwise the alert's own title stands in for it.
 */
/** Keyboard runs and a repeated chunk (asdf, qwer, asdasd). */
const MASH = /^(asd|qwe|zxc|sdf|dfg|jkl|hjk|fgh)|([a-z]{2,})/i;
export function readableText(t: string): boolean {
  const words = t.trim().split(/\s+/).filter(w => /[a-z]{2,}/i.test(w));
  const real = words.filter(w => w.length >= 3 && /[aeiouy]/i.test(w) && !/[bcdfghjklmnpqrstvwxz]{5,}/i.test(w) && !MASH.test(w));
  return words.length >= 2 && real.length >= 2;
}
export const readableOr = (t: string, fallback: string) => (t && readableText(t) ? t : fallback);
