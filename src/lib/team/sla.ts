/**
 * The response targets the exercise admin expects from the team (Tal, 2026-12-03), set in the
 * Session Builder and measured per attack in the detailed report (MTTD / MTTR against them).
 *  - detectMin: from an attack's first log to the team's first action on it.
 *  - respondMin: from an attack's first log to the first response (containment, a report, a resolved escalation).
 */
export interface SlaTargets { detectMin: number; respondMin: number }

export const DETECT_CHOICES = [3, 5, 10, 15] as const;
export const RESPOND_CHOICES = [10, 15, 20, 30] as const;
export const DEFAULT_SLA: SlaTargets = { detectMin: 10, respondMin: 20 };

const pick = (v: unknown, choices: readonly number[]) => { const n = Number(v); return choices.includes(n) ? n : null; };

/** A clean SLA from client input, or null when it is the default or not valid. */
export function sanitizeSla(v: unknown): SlaTargets | null {
  const o = (v ?? {}) as { detectMin?: unknown; respondMin?: unknown };
  const detectMin = pick(o.detectMin, DETECT_CHOICES), respondMin = pick(o.respondMin, RESPOND_CHOICES);
  if (detectMin == null || respondMin == null) return null;
  return { detectMin, respondMin };
}

/** The session's SLA (config.sla); sessions without one get the default. */
export const slaOf = (config: unknown): SlaTargets => sanitizeSla((config as { sla?: unknown } | null)?.sla) ?? DEFAULT_SLA;
