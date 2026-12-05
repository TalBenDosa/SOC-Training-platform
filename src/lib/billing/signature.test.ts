import { describe, it, expect } from "vitest";
import { createHmac } from "node:crypto";
import { verifyPaddleSignature } from "./signature";

const SECRET = "pdl_ntfset_test_secret_value_0123456789";
const BODY = `{"event_id":"evt_01hv8x2a3b4c5d6e7f8g9h0j1k","event_type":"subscription.created"}`;
const NOW = 1_700_000_000;

function sign(body: string, ts: number, secret = SECRET): string {
  return createHmac("sha256", secret).update(`${ts}:${body}`).digest("hex");
}

describe("verifyPaddleSignature", () => {
  it("accepts a correctly signed body", () => {
    const header = `ts=${NOW};h1=${sign(BODY, NOW)}`;
    expect(verifyPaddleSignature({ rawBody: BODY, header, secret: SECRET, now: NOW })).toEqual({ ok: true });
  });

  it("rejects a body that was changed after signing — even by whitespace", () => {
    const header = `ts=${NOW};h1=${sign(BODY, NOW)}`;
    expect(verifyPaddleSignature({ rawBody: BODY + " ", header, secret: SECRET, now: NOW })).toEqual({ ok: false, reason: "mismatch" });
    const forged = BODY.replace("subscription.created", "subscription.updated");
    expect(verifyPaddleSignature({ rawBody: forged, header, secret: SECRET, now: NOW })).toEqual({ ok: false, reason: "mismatch" });
  });

  it("rejects a signature made with another secret", () => {
    const header = `ts=${NOW};h1=${sign(BODY, NOW, "some-other-secret-entirely")}`;
    expect(verifyPaddleSignature({ rawBody: BODY, header, secret: SECRET, now: NOW })).toEqual({ ok: false, reason: "mismatch" });
  });

  it("rejects a replay: a valid signature whose timestamp is too old (or too far ahead)", () => {
    const old = NOW - 301;
    expect(verifyPaddleSignature({ rawBody: BODY, header: `ts=${old};h1=${sign(BODY, old)}`, secret: SECRET, now: NOW }))
      .toEqual({ ok: false, reason: "expired" });
    const ahead = NOW + 301;
    expect(verifyPaddleSignature({ rawBody: BODY, header: `ts=${ahead};h1=${sign(BODY, ahead)}`, secret: SECRET, now: NOW }))
      .toEqual({ ok: false, reason: "expired" });
    const recent = NOW - 299;
    expect(verifyPaddleSignature({ rawBody: BODY, header: `ts=${recent};h1=${sign(BODY, recent)}`, secret: SECRET, now: NOW }))
      .toEqual({ ok: true });
  });

  it("the timestamp is part of what is signed: changing ts invalidates h1", () => {
    const header = `ts=${NOW + 10};h1=${sign(BODY, NOW)}`;
    expect(verifyPaddleSignature({ rawBody: BODY, header, secret: SECRET, now: NOW })).toEqual({ ok: false, reason: "mismatch" });
  });

  it("accepts any matching h1 during secret rotation", () => {
    const header = `ts=${NOW};h1=${"0".repeat(64)};h1=${sign(BODY, NOW)}`;
    expect(verifyPaddleSignature({ rawBody: BODY, header, secret: SECRET, now: NOW })).toEqual({ ok: true });
  });

  it.each([
    [null, "missing"],
    ["", "missing"],
    ["garbage", "malformed"],
    [`ts=${NOW}`, "malformed"],
    [`h1=${"a".repeat(64)}`, "malformed"],
    [`ts=abc;h1=${"a".repeat(64)}`, "malformed"],
    [`ts=${NOW};h1=tooshort`, "malformed"],
    [`ts=${NOW};h1=${"z".repeat(64)}`, "malformed"],
  ])("refuses header %j as %s without throwing", (header, reason) => {
    expect(verifyPaddleSignature({ rawBody: BODY, header, secret: SECRET, now: NOW })).toEqual({ ok: false, reason });
  });
});
