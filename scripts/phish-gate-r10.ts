/**
 * Gate checks for round 9 (Tal 2026-12-14: the paste-and-run twin of portal-check-page). Called by
 * validate-phishing.ts.
 *
 *  G63  declared look twins stay twins. A pair is one case that is not malicious and one that is, built
 *       so that the first screen cannot tell them apart:
 *        a) both are listed, same channel and level, and exactly one of the two keys is malicious;
 *        b) web pairs: the same tab title, theme and block sequence, and the same visible text in every
 *           block once each case's own host name and 16-hex reference id are masked;
 *        c) no body spot whose masked text is the same in both cases is an indicator spot of the malicious
 *           key (a look the genuine twin shares cannot be what proves the attack), and each such spot is a
 *           decoy in at least one of the two keys;
 *        d) the two tickets quote the user's action in the same words, so the ticket does not decide.
 *        e) wave P (Tal 2026-12-14): text pairs: the same sender and device, the same number of texts, and the
 *           same wording in every text once digits and links are masked; c) then applies to the text spots and the
 *           sender spot, with digits and link paths masked (a link keeps its host, the one fact a tool must explain).
 *        f) wave S (Tal 2026-12-14): mail pairs: the same theme, avatar, block sequence, subject, display name and
 *           wording in every block once the pair's declared name swaps (`subs`, the people, firms and places of
 *           each organisation) and digits are masked; c) then applies to the body spots.
 */
import type { Block, Inline, PhishCase, PhishKey } from "../src/lib/phishing/types";

type Report = (code: string, id: string, msg: string) => void;

/** [not malicious, malicious] look twins, plus the ticket sentence both must carry. */
export const LOOK_TWINS: { pair: [string, string]; ticketLine: string; subs?: [string, string][] }[] = [
  { pair: ["portal-check-page", "guest-photos-page"], ticketLine: "I did what the check asked" },
  // Wave P (Tal 2026-12-14): "looks like a courier text" is not a verdict at beginner either.
  { pair: ["missed-delivery-text", "parcel-address-text"], ticketLine: "Is this real? Can I use the link to rebook the delivery?" },
  // Wave S item 1a: the same gift-card request, genuinely from the CEO and forged in his name.
  { pair: ["thank-you-cards-request", "ceo-quick-task"], ticketLine: "Should I go ahead and buy the cards?", subs: [["Owen Stallard", "Gareth Pennock"], ["Owen", "Gareth"], ["Leah", "Ben"], ["Tollmere Surveyors", "Quillbarrow Software"], ["London", "Manchester"], ["Hallowford", "Tarnwick"], ["Brindlecote", "Marlowfield"]] },
  // Wave S item 1b: Loqvane's genuine re-activation campaign and the copy of it.
  { pair: ["sign-in-app-activation", "authenticator-reregistration"], ticketLine: "Is this really from Loqvane? Several of us got it, and I don't want to scan a code from an email.", subs: [["e.vermeulen@lindemaas.nl", "l.declercq@azmeerhoven.be"], ["E. Vermeulen", "L. Declercq"], ["Waterschap Lindemaas", "AZ Meerhoven"]] },
  // Wave S item 2: Tripsela's real card update page on its payment domain and the copy of it.
  { pair: ["booking-payment-page", "booking-card-page"], ticketLine: "Before I type the company card in: is this page in order?" },
];

/** e) Text pairs: digits and link paths masked, link hosts kept. */
const maskSms = (s: string) => s.replace(/https?:\/\/([^/\s]+)\/\S*/g, "https://$1/<PATH>").replace(/\d/g, "#");
function smsSpotTexts(c: PhishCase): Map<string, string> {
  const out = new Map<string, string>();
  if (c.artifact.kind !== "sms") return out;
  out.set(c.artifact.senderSpot, c.artifact.sender);
  for (const m of c.artifact.messages) for (const i of m.inl) if (typeof i !== "string" && (i.t === "spot" || i.t === "link")) out.set(i.spot, i.text);
  return out;
}
function checkSmsTwins(a: PhishCase, b: PhishCase, ka: PhishKey, kb: PhishKey, report: Report): void {
  if (a.artifact.kind !== "sms" || b.artifact.kind !== "sms") return;
  const A = a.artifact, B = b.artifact;
  if (A.sender !== B.sender || A.device !== B.device) report("G63", b.id, `text twin of ${a.id} must show the same sender and device`);
  const ta = A.messages.filter(m => m.from === "them"), tb = B.messages.filter(m => m.from === "them");
  if (ta.length !== tb.length) report("G63", b.id, `text twin of ${a.id} must hold the same number of texts`);
  else ta.forEach((m, i) => {
    const whole = (t: string) => t.replace(/https?:\/\/\S+/g, "<LINK>").replace(/\d/g, "#");
    const x = whole(inlineText(m.inl)), y = whole(inlineText(tb[i].inl));
    if (x !== y) report("G63", b.id, `text ${i + 1} reads "${y.slice(0, 80)}", its look twin "${x.slice(0, 80)}"`);
  });
  const sa = smsSpotTexts(a), sb = smsSpotTexts(b);
  const indicatorSpots = new Set(kb.indicators.flatMap(i => i.spots));
  const decoySpots = new Set([...(ka.decoys ?? []), ...(kb.decoys ?? [])].map(d => d.spot));
  for (const [spot, t] of sb) {
    if (!sa.has(spot) || maskSms(sa.get(spot)!) !== maskSms(t)) continue;
    if (indicatorSpots.has(spot)) report("G63", b.id, `${spot} looks the same on ${a.id}, so it cannot be an indicator spot here`);
    if (!decoySpots.has(spot) && !/^[A-Za-z]+:$/.test(t)) report("G63", b.id, `${spot} looks the same on ${a.id}; make it a decoy in one of the two keys`);
  }
}

const inlineText = (inl: Inline[] = []): string => inl.map(i => (typeof i === "string" ? i : i.text)).join("");
/** f) Mail pairs: the first case's text with the declared swaps applied, digits masked, against the second's. */
function checkEmailTwins(a: PhishCase, b: PhishCase, kb: PhishKey, ka: PhishKey, subs: [string, string][], report: Report): void {
  if (a.artifact.kind !== "email" || b.artifact.kind !== "email") return;
  const A = a.artifact, B = b.artifact;
  const swap = (t: string) => subs.reduce((x, [from, to]) => x.split(from).join(to), t);
  const m = (t: string) => t.replace(/\d/g, "#");
  const same = (x: string, y: string) => m(swap(x)) === m(y);
  if (!same(A.subject, B.subject)) report("G63", b.id, `subject "${B.subject}" differs from its look twin's "${A.subject}"`);
  if (!same(A.fromName, B.fromName)) report("G63", b.id, `display name "${B.fromName}" differs from its look twin's "${A.fromName}"`);
  if (JSON.stringify(A.theme ?? null) !== JSON.stringify(B.theme ?? null) || (A.avatar ?? "") !== (B.avatar ?? "")) report("G63", b.id, "mail theme or avatar differs from its look twin's");
  if ((A.clientBanners?.length ?? 0) !== (B.clientBanners?.length ?? 0)) report("G63", b.id, "mail client banners differ from its look twin's");
  if (A.body.length !== B.body.length || A.body.some((x, i) => x.t !== B.body[i].t)) { report("G63", b.id, "block sequence differs from its look twin's"); return; }
  A.body.forEach((x, i) => {
    const ta = blockText(x), tb = blockText(B.body[i]);
    if (!same(ta, tb)) report("G63", b.id, `block ${i + 1} (${x.t}) reads "${m(tb).slice(0, 80)}", its look twin "${m(swap(ta)).slice(0, 80)}"`);
  });
  const sa = spotTexts(A.body), sb = spotTexts(B.body);
  const indicatorSpots = new Set(kb.indicators.flatMap(i => i.spots));
  const decoySpots = new Set([...(ka.decoys ?? []), ...(kb.decoys ?? [])].map(d => d.spot));
  for (const [spot, t] of sb) {
    if (!sa.has(spot) || !same(sa.get(spot)!, t)) continue;
    if (t.trim().split(/\s+/).length < 3 && !indicatorSpots.has(spot)) continue; // a greeting, a name, a sign-off
    if (indicatorSpots.has(spot)) report("G63", b.id, `${spot} reads the same on ${a.id}, so it cannot be an indicator spot here`);
    if (!decoySpots.has(spot)) report("G63", b.id, `${spot} reads the same on ${a.id}; make it a decoy in one of the two keys`);
  }
}

function blockText(b: Block): string {
  switch (b.t) {
    case "p": case "h": case "small": return inlineText(b.inl);
    case "hero": return `${inlineText(b.inl)} ${inlineText(b.sub)}`;
    case "banner": return b.text;
    case "button": return b.text;
    case "form": return `${b.submit}|${b.fields.map(f => f.label).join(",")}|${b.submitColor ?? ""}`;
    case "list": return b.items.map(inlineText).join("\n");
    case "table": return b.rows.map(r => r.map(inlineText).join("\t")).join("\n");
    case "brandmark": return `${b.brand}:${b.text ?? ""}`;
    case "logo": return `${b.brand}:${b.sub ?? ""}`;
    case "qr": return b.caption ?? "";
    case "footerlinks": return b.links.map(l => l.text).join("|");
    case "popup": return `${b.title}|${b.body.map(blockText).join("\n")}`;
    case "hr": return "";
  }
}
/** Spot id -> visible text, for the body spots of a block list. */
function spotTexts(blocks: Block[], out = new Map<string, string>()): Map<string, string> {
  const fromInl = (inl: Inline[] = []) => { for (const i of inl) if (typeof i !== "string" && (i.t === "spot" || i.t === "link")) out.set(i.spot, i.text); };
  for (const b of blocks) {
    if (b.t === "p" || b.t === "h" || b.t === "small") fromInl(b.inl);
    else if (b.t === "hero") { fromInl(b.inl); fromInl(b.sub); if (b.spot) out.set(b.spot, blockText(b)); }
    else if (b.t === "list") b.items.forEach(fromInl);
    else if (b.t === "table") b.rows.forEach(r => r.forEach(fromInl));
    else if (b.t === "popup") { out.set(b.spot, b.title); spotTexts(b.body, out); }
    else if (b.t === "footerlinks") b.links.forEach(l => out.set(l.spot, l.text));
    else if ("spot" in b && b.spot) out.set(b.spot, blockText(b));
  }
  return out;
}

export function checkR10Twins(cases: PhishCase[], keys: Map<string, PhishKey>, report: Report): void {
  for (const { pair, ticketLine, subs } of LOOK_TWINS) {
    const [aId, bId] = pair;
    const a = cases.find(c => c.id === aId), b = cases.find(c => c.id === bId);
    const ka = keys.get(aId), kb = keys.get(bId);
    if (!a || !b || !ka || !kb) { report("G63", bId, `look twin ${aId} / ${bId}: both cases and keys must be listed`); continue; }
    // a)
    if (a.channel !== b.channel || a.level !== b.level) report("G63", bId, `look twin of ${aId} must share its channel and level`);
    if (ka.verdict === "malicious" || kb.verdict !== "malicious") report("G63", bId, `look twin pair ${aId} / ${bId} must be [not malicious, malicious]`);
    // d)
    for (const c of [a, b]) if (!c.brief.includes(ticketLine)) report("G63", c.id, `the ticket must quote the user's action as "${ticketLine}" like its look twin`);
    // e)
    checkSmsTwins(a, b, ka, kb, report);
    // f)
    checkEmailTwins(a, b, kb, ka, subs ?? [], report);
    // b)
    if (a.artifact.kind !== "web" || b.artifact.kind !== "web") continue;
    const A = a.artifact, B = b.artifact;
    const mask = (s: string, url: string) => {
      const host = new URL(url).host;
      return s.split(host).join("<HOST>").replace(/\b[0-9a-f]{16}\b/g, "<RID>");
    };
    if (A.tabTitle !== B.tabTitle) report("G63", bId, `tab title "${B.tabTitle}" differs from its look twin's "${A.tabTitle}"`);
    if (JSON.stringify(A.theme) !== JSON.stringify(B.theme)) report("G63", bId, "page theme differs from its look twin's");
    if (A.body.length !== B.body.length || A.body.some((x, i) => x.t !== B.body[i].t)) report("G63", bId, "block sequence differs from its look twin's");
    else A.body.forEach((x, i) => {
      const ta = mask(blockText(x), A.url), tb = mask(blockText(B.body[i]), B.url);
      if (ta !== tb) report("G63", bId, `block ${i + 1} (${x.t}) reads "${tb.slice(0, 80)}", its look twin "${ta.slice(0, 80)}"`);
    });
    // c)
    const sa = spotTexts(A.body), sb = spotTexts(B.body);
    const shared = [...sb].filter(([spot, t]) => sa.has(spot) && mask(sa.get(spot)!, A.url) === mask(t, B.url)).map(([spot]) => spot);
    const indicatorSpots = new Set(kb.indicators.flatMap(i => i.spots));
    const decoySpots = new Set([...(ka.decoys ?? []), ...(kb.decoys ?? [])].map(d => d.spot));
    for (const s of shared) {
      if (indicatorSpots.has(s)) report("G63", bId, `${s} looks the same on ${aId}, so it cannot be an indicator spot here`);
      if (!decoySpots.has(s) && !/^<HOST>$/.test(mask(sb.get(s)!, B.url))) report("G63", bId, `${s} looks the same on ${aId}; make it a decoy in one of the two keys`);
    }
  }
}
