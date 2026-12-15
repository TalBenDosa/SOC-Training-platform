/**
 * Lecture sign-up: nothing is stored. A valid sign-up becomes one email to the owner and is answered with the
 * WhatsApp group invite, which the page turns into the "Join the WhatsApp group" button. Joining is the goal, so a
 * failed email never blocks the invite.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { NextRequest } from "next/server";

vi.mock("server-only", () => ({}));
vi.mock("@/lib/security/rateLimit", () => ({ checkRateLimit: vi.fn(async () => ({ ok: true, retryAfter: 0 })) }));
const mail = { sent: [] as { to: string | string[]; subject: string; text?: string; replyTo?: string }[], ok: true };
vi.mock("@/lib/email/sendEmail", () => ({
  sendEmail: vi.fn(async (m: { to: string | string[]; subject: string; text?: string; replyTo?: string }) => { mail.sent.push(m); return { ok: mail.ok }; }),
}));

const { POST } = await import("./route");
const INVITE = "https://chat.whatsapp.com/TestInvite123";
const call = async (body: unknown) => {
  const res = await POST(new NextRequest("https://www.hackthesoc.app/api/lectures/signup", { method: "POST", body: JSON.stringify(body), headers: { "content-type": "application/json" } }));
  return { status: res.status, json: await res.json() as { ok: boolean; whatsapp?: string | null; field?: string } };
};
const good = { email: "Dana@Example.com", role: "SOC analyst", employed: true, company: "Acme" };

beforeEach(() => {
  mail.sent = []; mail.ok = true;
  vi.stubEnv("LECTURES_WHATSAPP_URL", INVITE);
  vi.stubEnv("LECTURES_SIGNUP_TO", "owner@hackthesoc.app");
  vi.stubEnv("DEMO_REQUEST_TO", "");
});
afterEach(() => { vi.unstubAllEnvs(); });

describe("POST /api/lectures/signup", () => {
  it("emails the owner and answers with the WhatsApp invite", async () => {
    const r = await call(good);
    expect(r).toEqual({ status: 200, json: { ok: true, whatsapp: INVITE } });
    expect(mail.sent).toHaveLength(1);
    expect(mail.sent[0]).toMatchObject({ to: ["owner@hackthesoc.app"], subject: "Lecture sign-up: SOC analyst at Acme", replyTo: "dana@example.com" });
    expect(mail.sent[0].text).toContain("Company: Acme");
  });

  it("reports someone who does not work at a company", async () => {
    await call({ ...good, employed: false });
    expect(mail.sent[0].subject).toBe("Lecture sign-up: SOC analyst");
    expect(mail.sent[0].text).toContain("Company: Not at a company");
  });

  it("falls back to DEMO_REQUEST_TO when LECTURES_SIGNUP_TO is unset", async () => {
    vi.stubEnv("LECTURES_SIGNUP_TO", "");
    vi.stubEnv("DEMO_REQUEST_TO", "sales@hackthesoc.app");
    await call(good);
    expect(mail.sent[0].to).toEqual(["sales@hackthesoc.app"]);
  });

  it("still hands out the invite when the email fails or no inbox is set", async () => {
    mail.ok = false;
    expect((await call(good)).json).toEqual({ ok: true, whatsapp: INVITE });
    vi.stubEnv("LECTURES_SIGNUP_TO", "");
    mail.sent = [];
    expect((await call(good)).json).toEqual({ ok: true, whatsapp: INVITE });
    expect(mail.sent).toHaveLength(0);
  });

  it("refuses an invalid sign-up without an email or an invite", async () => {
    const r = await call({ ...good, company: "" });
    expect(r.status).toBe(400);
    expect(r.json).toMatchObject({ ok: false, field: "company" });
    expect(r.json.whatsapp).toBeUndefined();
    expect(mail.sent).toHaveLength(0);
  });

  it("is closed (503) while the invite is not configured", async () => {
    vi.stubEnv("LECTURES_WHATSAPP_URL", "");
    expect((await call(good)).status).toBe(503);
    expect(mail.sent).toHaveLength(0);
  });

  it("answers a bot as if it worked, with no email and no invite", async () => {
    const r = await call({ ...good, website: "spam" });
    expect(r.json).toEqual({ ok: true, whatsapp: null });
    expect(mail.sent).toHaveLength(0);
  });
});
