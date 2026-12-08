/** Collect what the tools can look at from a case: every URL, QR payload and spot label. */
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

export function collectCase(c: PhishCase): { urls: FoundUrl[]; qrs: string[] } {
  const urls: FoundUrl[] = [], qrs: string[] = [];
  const a = c.artifact;
  if (a.kind === "email") fromBlocks(a.body, urls, qrs);
  else if (a.kind === "web") { urls.push({ url: a.url, where: "Address bar" }); fromBlocks(a.body, urls, qrs); }
  else a.messages.forEach(m => fromInl(m.inl, "Link in message", urls));
  // De-duplicate by URL, keep the first place it was seen.
  const seen = new Set<string>();
  return { urls: urls.filter(u => (seen.has(u.url) ? false : (seen.add(u.url), true))), qrs };
}
