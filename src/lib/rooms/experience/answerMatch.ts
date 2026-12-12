/**
 * Checking a typed answer in a room lab (worksheet, terminal, packet labs).
 *
 * The labs used to accept only an exact match, so a learner who wrote the
 * right word in a sentence ("The password was compromised") or added a full
 * stop ("compromised.") was marked wrong (learner report, Identity Basics,
 * 2026-12). An answer now passes when, after normalising, it equals an
 * accepted value, or when it is a short sentence that contains an accepted
 * word answer as a whole word and does not negate it.
 */

const EDGE_PUNCT = /^[\s"'“”‘’`.,;:!?()[\]]+|[\s"'“”‘’`.,;:!?()[\]]+$/g;

/** Lowercase, collapse spaces, strip quotes and punctuation at the ends; "9.0" = "9", "1,200" = "1200". */
export function normAnswer(s: string): string {
  const t = s.trim().toLowerCase().replace(/\s+/g, " ").replace(EDGE_PUNCT, "");
  const n = t.replace(/,/g, "");
  return /^-?\d+(\.\d+)?$/.test(n) ? String(Number(n)) : t;
}

const NEGATION = /(^|[^a-z])(not|no|never|none|neither|nor)([^a-z]|$)|n't|n’t/;
/** Extra words a sentence may carry around the accepted answer. */
const MAX_EXTRA_WORDS = 6;

const escape = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const words = (s: string) => (s ? s.split(" ").length : 0);

export function matchesAnswer(accepted: readonly string[], given: string): boolean {
  const g = normAnswer(given);
  if (!g) return false;
  const acc = accepted.map(normAnswer).filter(Boolean);
  if (acc.includes(g)) return true;
  const negated = NEGATION.test(g);
  return acc.some(a => {
    // Only word answers are found inside a sentence: a number, a time or an
    // address must still be typed as itself.
    if (!/[a-z]/.test(a) || a.length < 3) return false;
    if (negated && !NEGATION.test(a)) return false;
    if (words(g) > words(a) + MAX_EXTRA_WORDS) return false;
    return new RegExp(`(^|[^a-z0-9])${escape(a)}($|[^a-z0-9])`).test(g);
  });
}
