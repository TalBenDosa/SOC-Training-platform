// emldump.py (tools/emldump.ts): the part numbering, lengths and dumps follow emldump 0.0.16 over
// Python's compat32 parser, checked on a hand-built message whose decoded lengths are known.
// (The shell drops a command's final line break from what it prints, as a terminal shows it.)
import { describe, it, expect } from "vitest";
import { createShell, run } from "../shell";
import type { MachineImage, ShellState } from "../types";
import { emlParts, qpDecode, b64Decode } from "./emldump";
import { sha256, utf8 } from "../bytes";

const att = "<html><body><form action=\"https://collect.example/x\">hi</form></body></html>\n";
const attB64 = Buffer.from(att).toString("base64").replace(/(.{76})/g, "$1\n");
const html = "<html><body><p>Hello <a href=\"https://a.example/?x=1&y=2\">the portal</a>, a long line that goes on and on so that it has to be soft-broken by quoted printable</p></body></html>";
// Quoted-printable by hand: '=' as =3D, a soft break every 70 characters.
const qp = html.replace(/=/g, "=3D").replace(/(.{70})/g, "$1=\n");

const MSG = [
  "Received: from mx.example (203.0.113.9) by edge.example",
  " (10.0.0.1) with Microsoft SMTP Server; Wed, 18 Nov 2026 08:00:00 +0000",
  "From: A Sender <a@sender.example>",
  "To: b@rcpt.example",
  "Subject: test",
  "Content-Type: multipart/mixed;",
  "\tboundary=\"_005_outer_\"",
  "MIME-Version: 1.0",
  "",
  "--_005_outer_",
  "Content-Type: multipart/related;",
  "\tboundary=\"_004_rel_\";",
  "\ttype=\"multipart/alternative\"",
  "",
  "--_004_rel_",
  "Content-Type: multipart/alternative; boundary=\"_000_alt_\"",
  "",
  "--_000_alt_",
  "Content-Type: text/plain; charset=\"us-ascii\"",
  "Content-Transfer-Encoding: quoted-printable",
  "",
  "Hello =3D world",
  "",
  "--_000_alt_",
  "Content-Type: text/html; charset=\"us-ascii\"",
  "Content-Transfer-Encoding: quoted-printable",
  "",
  qp,
  "",
  "--_000_alt_--",
  "",
  "--_004_rel_",
  "Content-Type: image/png; name=\"image001.png\"",
  "Content-Disposition: inline; filename=\"image001.png\"; size=4",
  "Content-Transfer-Encoding: base64",
  "",
  "iVBORw==",
  "",
  "--_004_rel_--",
  "",
  "--_005_outer_",
  "Content-Type: text/html; name=\"page.htm\"",
  "Content-Disposition: attachment; filename=\"page.htm\"",
  "Content-Transfer-Encoding: base64",
  "",
  attB64,
  "--_005_outer_",
  "Content-Type: message/rfc822",
  "",
  "From: inner@x.example",
  "Subject: inner",
  "Content-Type: text/plain",
  "",
  "inner body",
  "",
  "--_005_outer_--",
  "",
].join("\n");

/** readpst -e style: its boundary starts with "--", so delimiter lines start with four dashes. */
const PST = [
  "From: x@y.example",
  "Subject: s",
  "MIME-Version: 1.0",
  "Content-Type: multipart/mixed;",
  "\tboundary=\"--boundary-LibPST-iamunique-1804289383_-_-\"",
  "",
  "",
  "----boundary-LibPST-iamunique-1804289383_-_-",
  "Content-Type: multipart/alternative;",
  "\tboundary=\"alt---boundary-LibPST-iamunique-1804289383_-_-\"",
  "",
  "--alt---boundary-LibPST-iamunique-1804289383_-_-",
  "Content-Type: text/plain; charset=\"utf-8\"",
  "",
  "plain",
  "",
  "--alt---boundary-LibPST-iamunique-1804289383_-_-",
  "Content-Type: text/html; charset=\"utf-8\"",
  "",
  "<p>html</p>",
  "",
  "--alt---boundary-LibPST-iamunique-1804289383_-_---",
  "",
  "----boundary-LibPST-iamunique-1804289383_-_-",
  "Content-Type: application/pdf",
  "Content-Transfer-Encoding: base64",
  "Content-Disposition: attachment;",
  "\tfilename*=utf-8''Invoice%20NF.pdf;",
  "\tfilename=\"Invoice NF.pdf\"",
  "",
  "JVBERi0=",
  "",
  "----boundary-LibPST-iamunique-1804289383_-_---",
  "",
].join("\n");

const image: MachineImage = {
  id: "t", host: "casebench", user: "analyst", home: "/home/analyst", cwd: "/c", tools: ["emldump.py"], dirs: { "/tmp": { mode: "drwxrwxrwt" } },
  files: {
    "/c/m.eml": { content: MSG },
    "/c/pst.eml": { content: PST },
    "/c/mbox.eml": { content: "From MAILER-DAEMON Wed Nov 18 08:00:00 2026\nFrom: x@y.example\nSubject: s\n\nbody\n" },
    "/c/crlf.eml": { content: "From: x@y.example\r\nSubject: s\r\n\r\nhello\r\n" },
  },
};
let state: ShellState = createShell(image);
const sh = (line: string) => { const r = run(line, state); state = r.state; return r.output; };
/** emldump 0.0.16 prints this above the list for any file with Unix line endings (see the CRLF test). */
const FIRST_BLOCK = "Warning: the first block contains lines that are not a field.";
const list = (line: string) => { const out = sh(line).split("\n"); expect(out[0]).toBe(FIRST_BLOCK); return out.slice(1); };
const row = (i: number, len: number, rest: string) => `${i}:   ${String(len).padStart(7)} ${rest}`;

describe("emldump.py", () => {
  it("numbers every part depth first, M for multiparts, decoded lengths in seven columns", () => {
    expect(list("emldump.py m.eml")).toEqual([
      "1: M         multipart/mixed",
      "2: M         multipart/related",
      "3: M         multipart/alternative",
      row(4, "Hello = world\n".length, "text/plain"),
      row(5, html.length + 1, "text/html"),
      "6:         4 image/png (image001.png)",
      row(7, att.length, "text/html (page.htm)"),
      "8: M         message/rfc822",
      row(9, "inner body\n".length, "text/plain"),
    ]);
  });

  it("the break before a boundary belongs to the boundary: a part keeps its own last line break only", () => {
    const rows = emlParts(MSG);
    expect(rows[3].length).toBe("Hello = world\n".length);
    // feedparser strips it from the last message it created: here the inner message of the rfc822 part.
    expect(rows[8].length).toBe("inner body\n".length);
  });

  it("decodes quoted-printable soft breaks and =XX, and base64 across lines", () => {
    expect(new TextDecoder().decode(qpDecode(qp + "\n"))).toBe(html + "\n");
    expect(new TextDecoder().decode(b64Decode(attB64))).toBe(att);
    expect(sh("emldump.py -s 5 -d m.eml")).toBe(html);
  });

  it("-s TYPE takes the FIRST part of that type: the body, not the attachment", () => {
    expect(sh("emldump.py -s text/html -d m.eml")).toBe(html);
    expect(sh("emldump.py -s 7 -d m.eml")).toBe(att.trimEnd());
  });

  it("-E '%SHA256%' hashes the decoded payload; the same as -d piped into sha256sum", () => {
    expect(list("emldump.py -E '%SHA256%' m.eml")[6]).toBe(row(7, att.length, `text/html (page.htm) ${sha256(utf8(att))}`));
    expect(sh("emldump.py -s 7 -d m.eml | sha256sum")).toBe(`${sha256(utf8(att))}  -`);
    expect(list("emldump.py -E '!%INDEX% %HEADASCII%' m.eml")[6]).toBe("7 <html><body><for");
    // A multipart has no payload: its variables are empty, the separating space stays.
    expect(list("emldump.py -E '%SHA256%' m.eml")[0]).toBe("1: M         multipart/mixed ");
  });

  it("-E: an empty %INDICATOR% for a leaf, the \\t escape, %BYTESTATS%, and the script's usage line", () => {
    expect(list("emldump.py -E '!%INDEX%[%INDICATOR%]' m.eml").slice(0, 4)).toEqual(["1[M]", "2[M]", "3[M]", "4[]"]);
    expect(list("emldump.py -E '!%INDEX%\\t%LENGTH%' m.eml")[3]).toBe(`4\t${"Hello = world\n".length}`);
    // "Hello = world\n": no NULL, no control, 3 whitespace (two spaces, the line feed), 11 printable, no high bytes.
    expect(list("emldump.py -E '!%BYTESTATS%' m.eml")[3]).toBe("0,0,3,11,0");
    expect(sh("emldump.py -h").split("\n").slice(0, 2)).toEqual(["Usage: emldump.py [options] [mimefile]", "EML dump utility"]);
  });

  it("warns on a multipart or a missing selection, and dumps hex the script's two ways", () => {
    expect(sh("emldump.py -s 2 m.eml")).toBe("Warning: you selected a multipart stream");
    expect(sh("emldump.py -s 42 m.eml")).toBe("Warning: no part was selected with expression 42");
    expect(sh("emldump.py -s 6 m.eml")).toBe("00000000: 89 50 4E 47  " + " ".repeat(36) + ".PNG");
    expect(sh("emldump.py -s 6 -x m.eml")).toBe("89 50 4E 47");
  });

  it("-I lists the header names; -s picks one (exact case) and -E '%RAW%' prints its value with the folding", () => {
    expect(list("emldump.py -I m.eml").slice(0, 3)).toEqual(["Received", "From", "To"]);
    expect(sh("emldump.py -I -s Received -E '%RAW%' m.eml")).toBe("Received from mx.example (203.0.113.9) by edge.example\n (10.0.0.1) with Microsoft SMTP Server; Wed, 18 Nov 2026 08:00:00 +0000");
    expect(sh("emldump.py -I -s received m.eml")).toBe("");
  });

  it("reads readpst's boundaries and RFC 2231 file names", () => {
    expect(list("emldump.py pst.eml")).toEqual([
      "1: M         multipart/mixed",
      "2: M         multipart/alternative",
      row(3, 6, "text/plain"),
      row(4, 12, "text/html"),
      row(5, 5, "application/pdf (Invoice NF.pdf)"),
    ]);
  });

  it("warns about a leading line that is not a field, -H skips it, stdin works", () => {
    expect(sh("emldump.py mbox.eml")).toBe(`Warning: the first line does not contain a field.\n${FIRST_BLOCK}\n1:         5 text/plain`);
    // -H skips the line, but the first-block check runs first, on the file as read.
    expect(sh("emldump.py -H mbox.eml")).toBe(`${FIRST_BLOCK}\n1:         5 text/plain`);
    expect(sh("emldump.py -H -s 1 -d mbox.eml")).toBe("body");
    expect(list("cat m.eml | emldump.py")[0]).toBe("1: M         multipart/mixed");
    // The script does not catch a missing file: File2String returns None and data.decode() raises.
    expect(sh("emldump.py nothere.eml")).toContain("AttributeError: 'NoneType' object has no attribute 'decode'");
  });

  it("the first-block check stops only at a CRLF empty line: a CRLF file lists with no warning", () => {
    expect(sh("emldump.py crlf.eml")).toBe("1:         7 text/plain");
  });
});
