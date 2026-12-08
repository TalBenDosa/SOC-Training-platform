import { describe, it, expect } from "vitest";
import {
  SPF_INCLUDES, authFacts, domainsInLookup, hostOf, lookupPhish, phishLibrary, publicReport, receivedHops, registrable, senderDomains, txtAt,
  type PhishSample, type StepKey,
} from "./library";
import { knownDomains } from "./shift";

const COMPANIES = ["nexacorp", "rocketstack", "medcore", "globallogis", "quantumbank"];
const SEEDS = ["preview", "s1", "s2", "s3"];
const all = () => COMPANIES.flatMap(c => SEEDS.flatMap(seed => phishLibrary(c, undefined, seed).map(s => [c, seed, s] as const)));
/** Every step the analyst could run on a sample. */
const stepsOf = (s: PhishSample): StepKey[] => {
  const base: StepKey[] = ["headers", "trace", "clicks", ...s.message.links.flatMap(l => [`link:${l.id}`, `sbx:${l.id}`] as StepKey[]), ...s.message.attachments.map(a => `att:${a.name}` as StepKey)];
  return [...base, ...knownDomains(s, base).map(d => `domain:${d}` as StepKey)];
};
const DOC_IP = /^(192\.0\.2|198\.51\.100|203\.0\.113|10)\./;
const ipsIn = (text: string) => text.match(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g) ?? [];
/** Answer words that must never appear in what the analyst sees before deciding. */
const ANSWER_WORDS = /malicious|phish|fake|spoof|suspicious/i;

describe("reported-message library", () => {
  it("is deterministic and mixes attacks with look-alikes that are fine, at every difficulty", () => {
    const a = phishLibrary("nexacorp"), b = phishLibrary("nexacorp");
    expect(JSON.stringify(a)).toBe(JSON.stringify(b));
    expect([...new Set(a.map(s => s.verdict))].sort()).toEqual(["legitimate", "malicious", "simulation", "spam"]);
    expect(a.filter(s => s.verdict !== "malicious").length).toBeGreaterThanOrEqual(5);
    for (const d of ["easy", "medium", "hard"] as const) {
      expect(a.some(s => s.difficulty === d && s.verdict === "malicious"), d).toBe(true);
      expect(a.some(s => s.difficulty === d && s.verdict !== "malicious"), d).toBe(true);
    }
    expect(new Set(a.map(s => s.id)).size).toBe(a.length);
  });

  it.each(COMPANIES)("%s: every message is complete and consistent", c => {
    for (const seed of SEEDS) for (const s of phishLibrary(c, undefined, seed)) {
      const h = (k: string) => s.headers.filter(([x]) => x === k).map(([, v]) => v);
      expect(h("From")[0]).toContain(s.message.fromAddr);
      expect(h("Subject")[0]).toBe(s.message.subject);
      expect(h("Authentication-Results")).toHaveLength(1);
      expect(receivedHops(s.headers).length).toBeGreaterThanOrEqual(3);
      for (const b of s.message.blocks) if ("link" in b && b.link) expect(s.message.links.some(l => l.id === b.link), `${s.id} ${b.link}`).toBe(true);
      expect(s.answer.signs.length).toBeGreaterThan(0);
      expect(s.answer.actions.length).toBeGreaterThan(0);
      // documentation address ranges only: headers, DNS, sandbox, proxy and sign-in logs
      const text = JSON.stringify([s.headers, s.investigation.domains, s.investigation.sandbox, s.investigation.clicks, s.message.links]);
      for (const ip of ipsIn(text)) expect(DOC_IP.test(ip), `${s.id}: ${ip}`).toBe(true);
      // no em dashes, no double periods
      expect(JSON.stringify(s)).not.toContain("—");
      expect(JSON.stringify(s.message.blocks), `${s.id} double period`).not.toMatch(/[a-z]\.\.(?!\.)/i);
    }
  });

  it("headers, DNS, WHOIS and authentication results agree for every sample", () => {
    for (const [c, seed, s] of all()) {
      const tag = `${c}/${seed} ${s.id}`;
      const doms = s.investigation.domains;
      const a = authFacts(doms, s.headers);
      const ar = s.headers.find(([k]) => k === "Authentication-Results")![1];
      const g = (k: string) => new RegExp(`${k}=(\\w+)`).exec(ar)?.[1];
      // the connecting IP: X-Forefront CIP, the AR "sender IP", Received-SPF client-ip and the Received hop into the edge all agree
      expect(ar, tag).toContain(`sender IP is ${a.ip}`);
      expect(s.headers.find(([k]) => k === "Received-SPF")![1], tag).toContain(`client-ip=${a.ip};`);
      const edgeHop = receivedHops(s.headers).find(x => /protection\.outlook\.com$|prod\.outlook\.com$/.test(x.by) && !/prod\.outlook\.com$/.test(x.from));
      expect(edgeHop?.ip, tag).toBe(a.ip);
      // SPF as the DNS really evaluates, the DKIM key published, DMARC derived from the two and the From domain's policy
      expect(g("spf"), tag).toBe(a.spf);
      expect(ar, tag).toContain(`smtp.mailfrom=${a.rp}`);
      if (a.dkimResult !== "none") {
        expect(txtAt(doms, `${a.selector}._domainkey.${a.d}`).some(v => v.startsWith("v=DKIM1")), `${tag} DKIM key ${a.selector}._domainkey.${a.d}`).toBe(true);
        expect(ar, tag).toContain(`header.d=${a.d}`);
      } else expect(s.headers.some(([k]) => k === "DKIM-Signature"), tag).toBe(false);
      expect(g("dmarc"), tag).toBe(a.dmarc);
      expect(/action=(\w+)/.exec(ar)?.[1], tag).toBe(a.dmarc === "fail" && a.policy !== "no_record" ? a.policy : "none");
      if (a.dmarc === "pass") expect(g("compauth"), tag).toBe("pass");
      // every sender-side domain has WHOIS and DNS, every SPF include resolves
      for (const d of senderDomains(publicReport(s))) expect(doms.some(x => x.domain === d), `${tag} facts for ${d}`).toBe(true);
      for (const f of doms) for (const rec of [f.spf, ...(f.txt ?? []).map(([, v]) => v)]) for (const m of rec.matchAll(/include:(\S+)/g))
        expect(txtAt(doms, m[1]).length + (SPF_INCLUDES[m[1]] ? 1 : 0), `${tag} include ${m[1]}`).toBeGreaterThan(0);
      // the worksheet truth is the derived one
      const t = s.answer.worksheet;
      expect([t.sendingIp, t.returnPathDomain, t.fromDomain, t.dkimDomain], tag).toEqual([a.ip, a.rp, a.from, a.d]);
      // a control the key names as failed really failed in the records
      if (t.failed.required.includes("spf")) expect(["fail", "softfail", "neutral"], tag).toContain(a.spf);
      if (t.failed.required.includes("dkim")) expect(a.dkimResult, tag).toBe("fail");
      if (t.failed.required.includes("dmarc_alignment")) expect(a.dmarc, tag).toBe("fail");
      if (t.failed.required.includes("reply_to")) expect(registrable(/@([^>\s]+)/.exec(s.message.replyTo ?? "")?.[1] ?? a.from), tag).not.toBe(registrable(a.from));
      if (t.failed.required.includes("domain_age")) {
        const f = doms.find(x => x.domain === registrable(a.from) || x.domain === registrable(a.rp));
        expect(!!f?.registered && (Date.parse(s.reportedAt) - Date.parse(f.registered)) / 86_400_000 < 31, `${tag} age`).toBe(true);
      }
      // "none failed" only where every control held
      if (t.failed.required.length === 0) expect([a.spf, a.dmarc], tag).toEqual(["pass", "pass"]);
    }
  });

  it("look-alikes both ways: an attacker domain that passes everything, and a legitimate one that fails SPF but passes DMARC", () => {
    for (const c of COMPANIES) {
      const lib = phishLibrary(c);
      const passAll = lib.filter(s => s.verdict === "malicious" && s.difficulty !== "easy").filter(s => {
        const a = authFacts(s.investigation.domains, s.headers);
        return a.spf === "pass" && a.dkimResult === "pass" && a.dmarc === "pass" && a.spfAligned && a.dkimAligned
          && s.answer.worksheet.failed.required.some(x => x === "domain_age" || x === "reply_to");
      });
      expect(passAll.length, c).toBeGreaterThanOrEqual(1);
      const honest = lib.filter(s => s.verdict === "legitimate" && s.difficulty !== "easy").filter(s => {
        const a = authFacts(s.investigation.domains, s.headers);
        return a.spf === "fail" && a.dkimResult === "pass" && a.dkimAligned && a.dmarc === "pass";
      });
      expect(honest.length, c).toBeGreaterThanOrEqual(1);
    }
  });

  it("a hard sample cloaks: the sandbox ends on a harmless domain, the proxy log of the user who clicked ends elsewhere with a form post", () => {
    const cloaks = all().filter(([, , x]) => x.id === "p13-cloak");
    expect(cloaks.length).toBe(COMPANIES.length * SEEDS.length);
    for (const [c, seed, s] of cloaks) {
      const tag = `${c}/${seed}`;
      expect(s.difficulty).toBe("hard");
      const sb = lookupPhish(s, "sbx:l1");
      const rep = sb?.kind === "sandbox" ? sb.report : null;
      expect(rep, tag).toBeTruthy();
      const sandboxFinal = registrable(hostOf(rep!.redirects!.at(-1)!.url));
      expect(rep!.formAction ?? null, tag).toBeNull();
      const click = s.investigation.clicks.find(k => k.proxyLog?.some(p => p.method === "POST"));
      expect(click, tag).toBeTruthy();
      const post = click!.proxyLog!.find(p => p.method === "POST")!;
      const postDomain = registrable(hostOf(post.url));
      expect(postDomain, tag).not.toBe(sandboxFinal);
      // the same link starts both chains
      expect(click!.proxyLog![0].url, tag).toBe(rep!.redirects![0].url);
      // the kit domain is reachable for a lookup only after the proxy log, and it is days old
      expect(knownDomains(s, ["sbx:l1"]), tag).not.toContain(postDomain);
      expect(knownDomains(s, ["clicks"]), tag).toContain(postDomain);
      const f = s.investigation.domains.find(d => d.domain === postDomain);
      expect((Date.parse(s.reportedAt) - Date.parse(f!.registered!)) / 86_400_000, tag).toBeLessThan(6);
      expect(s.answer.evidence.refs).toEqual(expect.arrayContaining(["sbx:l1", "clicks"]));
    }
  });

  it("the analyst's copy has no answer and no investigation results", () => {
    for (const s of phishLibrary("nexacorp")) {
      const p = JSON.stringify(publicReport(s));
      expect(p).not.toContain("\"answer\"");
      expect(p).not.toContain("\"verdict\"");
      expect(p).not.toContain(s.answer.summary.slice(0, 40));
      expect((publicReport(s) as Record<string, unknown>).investigation).toBeUndefined();
      expect(p).not.toContain("\"sandbox\"");
    }
  });

  it("no verdict word in what the analyst sees before deciding: the message, the headers and every tool result", () => {
    for (const [c, seed, s] of all()) {
      const pub = publicReport(s);
      // the reporter's own note is the user's words and may say "phishing"; everything else is artifact or tool output
      const visible = JSON.stringify({ message: pub.message, headers: pub.headers });
      expect(ANSWER_WORDS.test(visible), `${c}/${seed} ${s.id}: ${visible.match(ANSWER_WORDS)?.[0]}`).toBe(false);
      for (const step of stepsOf(s)) {
        const out = JSON.stringify(lookupPhish(s, step));
        expect(ANSWER_WORDS.test(out), `${c}/${seed} ${s.id} ${step}: ${out.match(ANSWER_WORDS)?.[0]}`).toBe(false);
        expect(out, `${s.id} ${step}`).not.toMatch(/"verdict"|\bclean\b/i);
      }
    }
  });

  it("raw sandbox reports: no verdict field, URL reports show the chain, file reports show what ran", () => {
    for (const [, , s] of all()) for (const [k, r] of Object.entries(s.investigation.sandbox)) {
      expect(Object.keys(r)).not.toContain("verdict");
      if (k.startsWith("sbx:")) {
        expect(s.message.links.some(l => `sbx:${l.id}` === k), `${s.id} ${k}`).toBe(true);
        expect(r.redirects?.length, `${s.id} ${k}`).toBeGreaterThan(0);
        expect(r.finalTitle, `${s.id} ${k}`).toBeTruthy();
      } else {
        expect(s.message.attachments.some(a => `att:${a.name}` === k), `${s.id} ${k}`).toBe(true);
        expect(r.file?.sha256, `${s.id} ${k}`).toBe(s.message.attachments.find(a => `att:${a.name}` === k)?.sha256);
      }
    }
    // every link has an authored URL report
    for (const [, , s] of all()) for (const l of s.message.links) expect(s.investigation.sandbox[`sbx:${l.id}`], `${s.id} ${l.id}`).toBeTruthy();
  });

  it.each(COMPANIES)("%s: every required check and every evidence reference can really be reached", c => {
    for (const s of phishLibrary(c)) {
      expect(s.investigation.required.length, s.id).toBeGreaterThan(0);
      const reachable = stepsOf(s);
      for (const step of s.investigation.required) {
        expect(lookupPhish(s, step) ?? (step === "headers" ? "ok" : null), `${s.id} ${step}`).not.toBeNull();
        expect(reachable, `${s.id} ${step}`).toContain(step.startsWith("domain:") ? `domain:${registrable(step.slice(7))}` : step);
      }
      for (const ref of s.answer.evidence.refs) if (!ref.startsWith("ws:")) expect(reachable, `${s.id} ${ref}`).toContain(ref);
      expect(s.answer.evidence.need, s.id).toBeLessThanOrEqual(s.answer.evidence.refs.length);
      // a password reset is only expected when someone really signed in after the lure
      const signedIn = s.investigation.clicks.some(k => k.signIn?.result === "success");
      expect(s.answer.actions.includes("reset_users"), `${s.id} reset`).toBe(signedIn);
      const t = s.investigation.trace;
      expect(t.inbox + t.junk + t.quarantined).toBeGreaterThanOrEqual(t.recipients.length);
      // proxy rows follow the click in time
      for (const k of s.investigation.clicks) for (const p of k.proxyLog ?? []) expect(Date.parse(p.at)).toBeGreaterThanOrEqual(Date.parse(k.at));
    }
  });

  it("seeds vary the samples, the same seed repeats them", () => {
    const a = JSON.stringify(phishLibrary("nexacorp", undefined, "s1"));
    expect(JSON.stringify(phishLibrary("nexacorp", undefined, "s1"))).toBe(a);
    const others = ["s2", "s3", "s4"].map(x => JSON.stringify(phishLibrary("nexacorp", undefined, x)));
    expect(others.every(o => o !== a)).toBe(true);
  });

  it("checks that name a domain make it available for a lookup", () => {
    for (const [, , s] of all()) {
      const reachable = stepsOf(s);
      const known = knownDomains(s, reachable);
      for (const st of reachable) for (const d of domainsInLookup(lookupPhish(s, st))) expect(known, `${s.id} ${st} ${d}`).toContain(d);
    }
  });
});
