import { describe, expect, it } from "vitest";
import { lectureSignupEmail, validateLectureSignup, whatsappGroupUrl } from "./lectureSignup";

const good = { email: "Dana@Example.com", role: "SOC analyst", employed: true, company: "Acme" };

describe("validateLectureSignup", () => {
  it("accepts a full sign-up and lowercases the email", () => {
    const v = validateLectureSignup(good);
    expect(v).toEqual({ ok: true, bot: false, value: { email: "dana@example.com", role: "SOC analyst", company: "Acme" } });
  });

  it("drops the company when they do not work at one", () => {
    const v = validateLectureSignup({ ...good, employed: false, company: "Leftover" });
    expect(v.ok && v.value.company).toBe(null);
  });

  it("requires the company when they work at one", () => {
    expect(validateLectureSignup({ ...good, company: " " })).toMatchObject({ ok: false, field: "company" });
  });

  it("requires a valid email, a role and an employment answer", () => {
    expect(validateLectureSignup({ ...good, email: "nope" })).toMatchObject({ ok: false, field: "email" });
    expect(validateLectureSignup({ ...good, role: "x" })).toMatchObject({ ok: false, field: "role" });
    expect(validateLectureSignup({ ...good, employed: "yes" })).toMatchObject({ ok: false, field: "employed" });
    expect(validateLectureSignup(null)).toMatchObject({ ok: false, field: "email" });
  });

  it("strips line breaks and caps lengths", () => {
    const v = validateLectureSignup({ ...good, role: "Tier-1\r\nanalyst" + "x".repeat(200) });
    expect(v.ok && v.value.role.includes("\n")).toBe(false);
    expect(v.ok && v.value.role.length).toBe(100);
  });

  it("flags the honeypot", () => {
    expect(validateLectureSignup({ ...good, website: "http://spam" })).toMatchObject({ ok: true, bot: true });
  });
});

describe("lectureSignupEmail", () => {
  it("escapes every value and keeps the subject on one line", () => {
    const m = lectureSignupEmail({ email: "a@b.co", role: "<script>x</script>", company: "A&B\nCo" }, new Date("2026-12-15T10:00:00Z"));
    expect(m.html).not.toContain("<script>");
    expect(m.html).toContain("&lt;script&gt;");
    expect(m.html).toContain("A&amp;B");
    expect(m.subject).not.toMatch(/[\r\n]/);
    expect(m.text).toContain("2026-12-15 10:00 UTC");
  });
});

describe("whatsappGroupUrl", () => {
  it("accepts a WhatsApp group invite only", () => {
    expect(whatsappGroupUrl("https://chat.whatsapp.com/AbC123")).toBe("https://chat.whatsapp.com/AbC123");
    expect(whatsappGroupUrl(undefined)).toBe(null);
    expect(whatsappGroupUrl("https://chat.whatsapp.com/")).toBe(null);
    expect(whatsappGroupUrl("http://chat.whatsapp.com/AbC")).toBe(null);
    expect(whatsappGroupUrl("https://evil.example/chat.whatsapp.com")).toBe(null);
  });
});
