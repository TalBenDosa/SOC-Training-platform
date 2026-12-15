/**
 * A lecture sign-up from the public /lectures page: the shape the form sends, its validation and the email the
 * platform owner receives. Pure (no I/O) so the route stays thin and every rule is unit-tested.
 *
 * The role is free text in the visitor's own words. The company is asked only when they say they work at one.
 * Nothing is stored (Tal, 2026-12-15: no database for this): each sign-up becomes one email to the owner, which is
 * also how sign-ups are counted.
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

const esc = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");

/** The email the platform owner receives for one sign-up. Every value is escaped; the subject has no line breaks. */
export function lectureSignupEmail(r: LectureSignup, receivedAt: Date): { subject: string; html: string; text: string } {
  const rows: [string, string][] = [["Email", r.email], ["Role", r.role], ["Company", r.company ?? "Not at a company"]];
  const when = receivedAt.toISOString().replace("T", " ").slice(0, 16) + " UTC";
  const subject = `Lecture sign-up: ${r.role}${r.company ? ` at ${r.company}` : ""}`.replace(CONTROL, " ").slice(0, 150);
  const html = `<div style="font-family:Arial,Helvetica,sans-serif;font-size:14px;color:#0f172a">
<h2 style="font-size:18px;margin:0 0 12px">New lecture sign-up</h2>
<table style="border-collapse:collapse">${rows.map(([k, v]) => `<tr><td style="padding:4px 12px 4px 0;color:#475569">${esc(k)}</td><td style="padding:4px 0">${esc(v)}</td></tr>`).join("")}</table>
<p style="margin:20px 0 0;color:#64748b;font-size:12px">Received ${esc(when)} from the /lectures page.</p>
</div>`;
  const text = `New lecture sign-up\n\n${rows.map(([k, v]) => `${k}: ${v}`).join("\n")}\n\nReceived ${when} from the /lectures page.`;
  return { subject, html, text };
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
