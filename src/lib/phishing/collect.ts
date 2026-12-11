/** Collect what the tools can look at from a case: every URL, QR payload and spot. */
import type { Block, Inline, PhishCase } from "./types";

export interface FoundUrl { url: string; where: string }

function fromInl(inl: Inline[], where: string, out: FoundUrl[]) {
  for (const i of inl) if (typeof i !== "string" && i.t === "link") out.push({ url: i.href, where: `${where}: "${i.text}"` });
}
function fromBlocks(blocks: Block[], out: FoundUrl[], qrs: string[]) {
  for (const b of blocks) {
    if (b.t === "p" || b.t === "h" || b.t === "small") fromInl(b.inl, "Link", out);
    else if (b.t === "list") b.items.forEach(it => fromInl(it, "Link", out));
    else if (b.t === "table") b.rows.forEach(r => r.forEach(c => fromInl(c, "Link", out)));
    else if (b.t === "button") out.push({ url: b.href, where: `Button: "${b.text}"` });
    else if (b.t === "qr") qrs.push(b.payload);
    else if (b.t === "form") out.push({ url: b.action, where: "Form action (where the form sends data)" });
    else if (b.t === "hero") { fromInl(b.inl, "Link", out); if (b.sub) fromInl(b.sub, "Link", out); }
    else if (b.t === "footerlinks") b.links.forEach(l => out.push({ url: l.href, where: `Footer link: "${l.text}"` }));
    else if (b.t === "popup") { out.push({ url: b.url, where: `Window inside the page: "${b.title}"` }); fromBlocks(b.body, out, qrs); }
  }
}

/**
 * Every place a URL appears in the artifact, in reading order. The same URL behind a button
 * and a text link is listed twice (W1-6): where a link sits is part of the evidence.
 */
export function collectCase(c: PhishCase): { urls: FoundUrl[]; qrs: string[] } {
  const urls: FoundUrl[] = [], qrs: string[] = [];
  const a = c.artifact;
  if (a.kind === "email") fromBlocks(a.body, urls, qrs);
  else if (a.kind === "web") { urls.push({ url: a.url, where: "Address bar" }); fromBlocks(a.body, urls, qrs); }
  else a.messages.forEach(m => fromInl(m.inl, `Link in the message of ${m.time.replace(/^Today /, "today ")}`, urls));
  return { urls, qrs };
}

/** Every clickable spot id of a case with a short label, in artifact order. Duplicates are reported. */
export function caseSpots(c: PhishCase): { spots: Map<string, string>; duplicates: string[] } {
  const m = new Map<string, string>();
  const duplicates: string[] = [];
  const add = (id: string | undefined, label: string) => {
    if (!id) return;
    if (m.has(id)) duplicates.push(id);
    m.set(id, label);
  };
  const inl = (xs: Inline[]) => xs.forEach(i => { if (typeof i !== "string" && (i.t === "spot" || i.t === "link")) add(i.spot, i.text); });
  const blocks = (bs: Block[]) => bs.forEach(b => {
    if (b.t === "p" || b.t === "h" || b.t === "small") inl(b.inl);
    else if (b.t === "list") b.items.forEach(inl);
    else if (b.t === "table") b.rows.forEach(r => r.forEach(inl));
    else if (b.t === "form") { add(b.spot, "form"); b.fields.forEach(f => add(f.spot, f.label)); }
    else if (b.t === "popup") { add(b.spot, "popup"); add(b.urlSpot, "popup url"); blocks(b.body); }
    else if (b.t === "footerlinks") b.links.forEach(l => add(l.spot, l.text));
    else if (b.t === "hero") { add(b.spot, "hero"); inl(b.inl); if (b.sub) inl(b.sub); }
    else if ("spot" in b) add(b.spot, b.t);
  });
  const a = c.artifact;
  if (a.kind === "email") {
    add(a.fromSpot, "from"); add(a.replyToSpot, "reply-to"); add(a.dateSpot, "date"); add(a.subjectSpot, "subject");
    a.clientBanners?.forEach(b => add(b.spot, "banner"));
    a.headerSpots?.forEach(h => add(h.spot, `${h.header}: ${h.match}`));
    a.attachments?.forEach(x => add(x.spot, x.name));
    blocks(a.body);
  } else if (a.kind === "web") { add(a.urlSpot, "url"); blocks(a.body); }
  else { add(a.senderSpot, "sender"); a.messages.forEach(msg => inl(msg.inl)); }
  return { spots: m, duplicates };
}
