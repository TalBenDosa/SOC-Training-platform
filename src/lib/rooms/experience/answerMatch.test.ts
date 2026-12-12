import { describe, it, expect } from "vitest";
import { matchesAnswer, normAnswer } from "./answerMatch";

const PW = ["correct", "it was correct", "valid", "known", "stolen", "compromised"];

describe("matchesAnswer", () => {
  it("accepts the learner's sentences from the Identity Basics report", () => {
    expect(matchesAnswer(PW, "compromised")).toBe(true);
    expect(matchesAnswer(PW, "The password was compromised")).toBe(true);
    expect(matchesAnswer(PW, "The password is compromised.")).toBe(true);
    expect(matchesAnswer(PW, "\"Compromised\"")).toBe(true);
    expect(matchesAnswer(PW, "the password is valid")).toBe(true);
  });

  it("rejects a negated or wrong answer", () => {
    expect(matchesAnswer(PW, "The password was not compromised")).toBe(false);
    expect(matchesAnswer(PW, "it wasn't correct")).toBe(false);
    expect(matchesAnswer(PW, "invalid")).toBe(false);
    expect(matchesAnswer(PW, "unknown")).toBe(false);
    expect(matchesAnswer(PW, "wrong")).toBe(false);
    expect(matchesAnswer(PW, "")).toBe(false);
  });

  it("does not accept a long list of guesses", () => {
    expect(matchesAnswer(PW, "maybe it is wrong or expired or locked or reset or compromised")).toBe(false);
  });

  it("keeps numbers, times and addresses exact", () => {
    expect(matchesAnswer(["3", "three"], "3.")).toBe(true);
    expect(matchesAnswer(["3", "three"], "13")).toBe(false);
    expect(matchesAnswer(["3", "three"], "there were three denials")).toBe(true);
    expect(matchesAnswer(["02:13:48"], "02:13:48")).toBe(true);
    expect(matchesAnswer(["02:13:48"], "at 02:13:48")).toBe(false);
    expect(matchesAnswer(["1200"], "1,200")).toBe(true);
    expect(normAnswer(" 9.0 ")).toBe("9");
  });

});
