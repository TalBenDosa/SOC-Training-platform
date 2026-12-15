/**
 * A lecture sign-up from the public /lectures page: the shape the form sends and its validation. Pure (no I/O) so
 * the route stays thin and every rule is unit-tested.
 *
 * The role is free text in the visitor's own words. The company is asked only when they say they work at one.
 */

export interface LectureSignup {
  email: string;
  role: string;
  /** Null when they do not work at a company. */
  company: string | null;
}

export type LectureSignupValidation =
  | { ok: true; value: LectureSignup; bot: boolean }
  | { ok: false; error: string; field: "email" | "role" | "employed" | "company" };

const EMAIL_RE = /^[^\s@<>"']+@[^\s@<>"']+\.[^\s@<>"']{2,}$/;
const CONTROL = /[\u0000-\u001f\u007f]/g;
const line = (v: unknown, max: number): string =>
  typeof v === "string" ? v.replace(CONTROL, " ").replace(/\s+/g, " ").trim().slice(0, max) : "";

/**
 * Validate an untrusted body. `website` is a honeypot hidden from people: a bot that fills it is answered as if it
 * worked (bot: true) and nothing is stored.
 */
export function validateLectureSignup(body: unknown): LectureSignupValidation {
  const b = (body && typeof body === "object" ? body : {}) as Record<string, unknown>;
  const bot = typeof b.website === "string" && b.website.trim() !== "";
  const email = line(b.email, 254).toLowerCase();
  const role = line(b.role, 100);
  const company = line(b.company, 120);

  if (!EMAIL_RE.test(email)) return { ok: false, error: "Enter a valid email address.", field: "email" };
  if (role.length < 2) return { ok: false, error: "Tell us your role.", field: "role" };
  if (b.employed !== true && b.employed !== false) return { ok: false, error: "Tell us whether you work at a company.", field: "employed" };
  if (b.employed && company.length < 2) return { ok: false, error: "Enter the company you work at.", field: "company" };
  return { ok: true, bot, value: { email, role, company: b.employed ? company : null } };
}

/** The WhatsApp group invite from server env. Only a chat.whatsapp.com invite is accepted, so a typo never sends people elsewhere. */
export function whatsappGroupUrl(raw: string | undefined): string | null {
  const v = raw?.trim();
  if (!v) return null;
  try {
    const u = new URL(v);
    return u.protocol === "https:" && u.hostname === "chat.whatsapp.com" && u.pathname.length > 1 ? u.toString() : null;
  } catch {
    return null;
  }
}
