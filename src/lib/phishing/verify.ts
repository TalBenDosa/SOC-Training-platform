/**
 * "Verify signatures" in the Headers tool (R3, Tal 2026-12-11): what a DKIM / ARC verifier prints for
 * each signature in the message source. Isomorphic and pure.
 *
 * Authored `verify` entries win. Otherwise one entry per DKIM-Signature is derived from data the
 * page already shows: the key in the case's DNS data (none, revoked, or found) and our gateway's
 * dkim= result for that d= in its stamp (pass, or fail with its reason). One entry per ARC instance:
 * the seal and the message signature verified unless an authored entry says otherwise (a broken ARC
 * chain is a deliberate case fact and is always authored).
 * R3 playtest: every ARC hop is listed, including the set our own tenant adds (marked `ours`), and
 * authored entries are completed with derived ones for the signatures they do not cover.
 */
import type { DomainIntel, SigVerify } from "./types";

interface Field { name: string; value: string }
function fieldsOf(raw: string): Field[] {
  const out: Field[] = [];
  for (const l of raw.replace(/\r\n/g, "\n").split("\n")) {
    if (l === "") break;
    if (/^[ \t]/.test(l) && out.length) { out[out.length - 1].value += " " + l.trim(); continue; }
    const m = /^([!-9;-~]+):\s?(.*)$/.exec(l);
    if (m) out.push({ name: m[1], value: m[2] });
  }
  return out;
}
const tag = (v: string, t: string) => new RegExp(`(?:^|;)\\s*${t}=([^;]*)`).exec(v)?.[1]?.replace(/\s+/g, "");

/** dkim= results our stamp wrote, per header.d (Authentication-Results above or below our MX hop). */
function stampDkim(stamp: string | undefined): Map<string, { result: string; reason: string }> {
  const out = new Map<string, { result: string; reason: string }>();
  if (!stamp) return out;
  for (const f of fieldsOf(stamp)) {
    if (!/^Authentication-Results$/i.test(f.name)) continue;
    for (const m of f.value.matchAll(/dkim=(\w+)\s*(?:\(([^)]*)\))?[^;]*?header\.d=([^\s;]+)/gi))
      out.set(m[3].toLowerCase(), { result: m[1].toLowerCase(), reason: m[2] ?? "" });
  }
  return out;
}

export function deriveVerify(raw: string, domains: DomainIntel[], stamp?: string): SigVerify[] {
  const out: SigVerify[] = [];
  const results = stampDkim(stamp);
  const ownArc = new Set(stamp ? fieldsOf(stamp).filter(f => /^ARC-/i.test(f.name)).map(f => f.value) : []);
  const fs = fieldsOf(raw);
  for (const f of fs) {
    if (!/^DKIM-Signature$/i.test(f.name)) continue;
    const d = (tag(f.value, "d") ?? "").toLowerCase(), s = (tag(f.value, "s") ?? "").toLowerCase();
    const alg = tag(f.value, "a") ?? "rsa-sha256";
    const key = domains.find(x => x.domain.toLowerCase() === d)?.dkim?.find(k => k.selector.toLowerCase() === s);
    const where = `${s}._domainkey.${d}`;
    if (!key) { out.push({ header: "DKIM-Signature", d, s, result: "permerror", lines: [`a=${alg}`, `key: no TXT record at ${where} (NXDOMAIN)`, "signature: not checked, no public key"] }); continue; }
    if (/\bp=\s*(;|$)/.test(key.record)) { out.push({ header: "DKIM-Signature", d, s, result: "permerror", lines: [`a=${alg}`, `key: ${where} publishes an empty p= (key revoked)`, "signature: not checked, no usable key"] }); continue; }
    const keyLine = `key: ${/k=ed25519/.test(key.record) ? "Ed25519" : "RSA"} public key found at ${where}${key.cname ? ` (CNAME to ${key.cname})` : ""}`;
    const r = results.get(d);
    if (r && r.result === "fail") {
      const body = /body/i.test(r.reason);
      out.push({ header: "DKIM-Signature", d, s, result: "fail", lines: [`a=${alg}`, keyLine,
        body ? "body hash: the computed hash of the body does not match bh=" : "body hash: the computed hash of the body matches bh=",
        body ? "signature b=: not reached (body hash failed)" : "signature b=: does not verify with this key"] });
      continue;
    }
    out.push({ header: "DKIM-Signature", d, s, result: "pass", lines: [`a=${alg}`, keyLine, "body hash: the computed hash of the body matches bh=", "signature b=: verifies with this key"] });
  }
  // Every ARC instance: the message's own, then the one our stamp adds (marked ours).
  const own = stamp ? fieldsOf(stamp) : [];
  const arcs = [
    ...fs.filter(f => /^ARC-Seal$/i.test(f.name) && !ownArc.has(f.value)).map(f => ({ seal: f, pool: fs, ours: false })),
    ...own.filter(f => /^ARC-Seal$/i.test(f.name)).map(f => ({ seal: f, pool: own, ours: true })),
  ].sort((x, y) => Number(tag(y.seal.value, "i") ?? 0) - Number(tag(x.seal.value, "i") ?? 0));
  for (const { seal, pool, ours } of arcs) {
    const i = Number(tag(seal.value, "i") ?? "0");
    const d = (tag(seal.value, "d") ?? "").toLowerCase(), s = (tag(seal.value, "s") ?? "").toLowerCase(), cv = tag(seal.value, "cv") ?? "";
    const aar = pool.find(f => /^ARC-Authentication-Results$/i.test(f.name) && tag(f.value, "i") === String(i));
    out.push({ header: "ARC-Seal", d, s, i, result: "pass", ...(ours ? { ours: true } : {}), lines: [
      `instance i=${i}, sealed by d=${d} s=${s}, cv=${cv}${cv === "none" ? " (first hop of the chain)" : ""}`,
      "ARC-Seal: verifies with the sealer's key",
      "ARC-Message-Signature: verifies with the sealer's key",
      ...(aar ? [`ARC-Authentication-Results (what the sealer saw): ${aar.value.replace(/^\s*i=\d+;\s*/, "")}`] : []),
    ] });
  }
  return out;
}

/**
 * The authored entries first, completed with the derived entry of every signature or ARC instance
 * they do not cover (R3 playtest: every hop shows, ours included).
 */
export function verifyReport(raw: string, domains: DomainIntel[], authored?: SigVerify[], stamp?: string): SigVerify[] {
  const derived = deriveVerify(raw, domains, stamp);
  if (!authored?.length) return derived;
  const covered = (v: SigVerify) => authored.some(a => v.header === "DKIM-Signature"
    ? a.header === "DKIM-Signature" && a.d === v.d && a.s === v.s
    : a.header !== "DKIM-Signature" && a.i === v.i);
  const ours = (v: SigVerify) => derived.some(x => x.ours && x.header === v.header && x.i === v.i && x.d === v.d);
  return [...authored.map(a => (ours(a) ? { ...a, ours: true } : a)), ...derived.filter(v => !covered(v))]
    .sort((x, y) => (x.header === "DKIM-Signature" ? 0 : 1) - (y.header === "DKIM-Signature" ? 0 : 1) || (y.i ?? 0) - (x.i ?? 0));
}

/** The result lines of our stamp (Authentication-Results and Received-SPF), as the debrief shows them. */
export function stampResults(stamp: string): string {
  const out: string[] = [];
  let keep = false;
  for (const l of stamp.replace(/\r\n/g, "\n").split("\n")) {
    if (/^[ \t]/.test(l)) { if (keep) out.push(l); continue; }
    keep = /^(Authentication-Results|Received-SPF):/i.test(l);
    if (keep) out.push(l);
  }
  return out.join("\n");
}

/** Only the Authentication-Results fields of a raw block (an earlier message carries our stamp inside its source). */
export function authResultsOnly(raw: string): string {
  return fieldsOf(raw).filter(f => /^Authentication-Results$/i.test(f.name)).map(f => `Authentication-Results: ${f.value}`).join("\n");
}
