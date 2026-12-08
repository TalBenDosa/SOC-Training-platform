/**
 * `decode`: the workstation's CyberChef-style recipe runner, on the command line. It is the
 * platform's Decoder (src/lib/decode/ops.ts) with two operations an analyst needs on a
 * deobfuscation bench added: From Charcode (with the arithmetic obfuscators wrap around it)
 * and XOR. Operations run left to right over BYTES, like a CyberChef recipe, so a Base64 blob
 * that hides XORed bytes decodes cleanly; only the final result is shown as text.
 *
 *   decode RECIPE [INPUT...]      INPUT, or stdin when no INPUT is given
 *   decode -f FILE RECIPE         read the input from a file
 *   decode -l                     list the operations
 *
 * RECIPE is one quoted argument, operations separated by "|":
 *   decode 'from-base64 | charcode -31' NTQsMTMy...
 *   echo 4f5a | decode from-hex
 *
 * Text is shown the way ops.ts shows it: UTF-16LE when every second byte is zero (PowerShell
 * -EncodedCommand), UTF-8 otherwise, and hex bytes when it is not text at all.
 */
import type { Tool } from "../context";
import { base64ToBytes, OP_BY_ID } from "@/lib/decode/ops";

type Step = { op: string; args: string[] };

const LIST: [string, string][] = [
  ["from-base64", "Base64 or Base64URL to bytes"],
  ["to-base64", "bytes to Base64"],
  ["from-hex", "41 42 43, 0x41, \\x41 or 414243 to bytes"],
  ["to-hex", "bytes to hex pairs"],
  ["unescape", "\\xNN, \\uNNNN, \\u{N}, \\n, \\t escapes (JavaScript, JSON, PowerShell) to characters"],
  ["url-decode", "%XX and + to characters"],
  ["html-entities", "&lt; &#60; &#x3c; to characters"],
  ["charcode [BASE] [+N|-N]", "numbers (comma, space or ; separated) to characters; BASE 10 (default) or 16; +N/-N is added to each number first"],
  ["xor KEY", "XOR every byte with KEY: 0x4d or 0x4d1f (hex bytes), 77 (one byte), or a text key"],
  ["rot13", "letters rotated by 13"],
  ["reverse", "reverse the string"],
  ["ps-enc", "the Base64 after -enc / -EncodedCommand in a PowerShell command line, decoded (UTF-16LE)"],
];

const HELP = `Usage: decode RECIPE [INPUT...]
       decode -f FILE RECIPE
       decode -l
Runs a recipe of operations, left to right, like a CyberChef recipe.
RECIPE is one argument: quote it and separate the operations with "|".
Without INPUT, decode reads stdin (so it works at the end of a pipe).

Examples:
  decode from-base64 SGVsbG8=
  decode 'from-base64 | charcode -31' "$BLOB"
  grep -o "'[^']*'" page.js | decode unescape
  decode -f /tmp/blob.txt 'from-base64 | xor 0x4d'

Operations:
${LIST.map(([a, b]) => `  ${a.padEnd(26)} ${b}`).join("\n")}
`;

const enc = new TextEncoder();
const utf8 = (b: Uint8Array) => new TextDecoder("utf-8", { fatal: false }).decode(b);
/** Text of bytes for the next text operation: UTF-8 when it is valid, else one char per byte. */
function asText(b: Uint8Array): string {
  try { return new TextDecoder("utf-8", { fatal: true }).decode(b); } catch { return Array.from(b, x => String.fromCharCode(x)).join(""); }
}
/** Bytes of a string: one byte per char when every char fits, else UTF-8. */
function bytesOfText(s: string): Uint8Array {
  if ([...s].every(c => c.charCodeAt(0) < 256)) return Uint8Array.from(s, c => c.charCodeAt(0));
  return enc.encode(s);
}

function hexToBytes(input: string): Uint8Array | null {
  const s = input.replace(/0x/gi, "").replace(/\\x/gi, "").replace(/[\s:,-]/g, "");
  if (!s || s.length % 2 || /[^0-9a-f]/i.test(s)) return null;
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  return out;
}
const hexOf = (b: Uint8Array) => Array.from(b, x => x.toString(16).padStart(2, "0")).join(" ");

/** The final result as ops.ts shows it. */
function display(bytes: Uint8Array): { text: string; note?: string } {
  if (bytes.length >= 4) {
    let zeros = 0;
    for (let i = 1; i < bytes.length; i += 2) if (bytes[i] === 0) zeros++;
    if (zeros >= Math.floor(bytes.length / 2) * 0.9) return { text: new TextDecoder("utf-16le").decode(bytes), note: "decoded as UTF-16LE (the encoding PowerShell -EncodedCommand uses)" };
  }
  const t = utf8(bytes);
  const bad = (t.match(/�/g) ?? []).length;
  let ctrl = 0;
  for (const b of bytes) if (b < 0x20 && b !== 9 && b !== 10 && b !== 13) ctrl++;
  if ((bad > 0 && bad / Math.max(1, t.length) > 0.05) || (bytes.length && ctrl / bytes.length > 0.1)) return { text: hexOf(bytes), note: "the result is not text: shown as hex bytes (a wrong key or offset, or more layers to peel)" };
  return { text: t };
}

export function parseRecipe(recipe: string): Step[] | string {
  const steps: Step[] = [];
  for (const raw of recipe.split("|")) {
    const words = raw.trim().split(/\s+/).filter(Boolean);
    if (!words.length) continue;
    const op = words[0].toLowerCase().replace(/_/g, "-");
    const known = ["from-base64", "to-base64", "from-hex", "to-hex", "unescape", "url-decode", "html-entities", "charcode", "from-charcode", "xor", "rot13", "reverse", "ps-enc"];
    if (!known.includes(op)) return `unknown operation '${words[0]}' (decode -l lists them)`;
    steps.push({ op: op === "from-charcode" ? "charcode" : op, args: words.slice(1) });
  }
  return steps.length ? steps : "empty recipe";
}

function textOp(id: string, b: Uint8Array): Uint8Array | string {
  const r = OP_BY_ID.get(id)!.run(asText(b));
  if (r instanceof Promise) return `${id} is not available here`;
  if (!r.ok) return r.error;
  return bytesOfText(r.out);
}

export function runSteps(input: string, steps: Step[]): { bytes: Uint8Array } | { error: string } {
  let b: Uint8Array = bytesOfText(input);
  for (const [n, s] of steps.entries()) {
    const fail = (why: string) => ({ error: `step ${n + 1} (${s.op}): ${why}` });
    switch (s.op) {
      case "from-base64": {
        const x = base64ToBytes(asText(b));
        if (!x) return fail("not valid Base64: only A-Z, a-z, 0-9, +, / (or - and _) and = padding");
        b = x; break;
      }
      case "to-base64": { let bin = ""; for (const x of b) bin += String.fromCharCode(x); b = bytesOfText(btoa(bin)); break; }
      case "from-hex": { const x = hexToBytes(asText(b)); if (!x) return fail("not hex: an even number of 0-9 and a-f digits"); b = x; break; }
      case "to-hex": b = bytesOfText(hexOf(b)); break;
      case "unescape": { const x = textOp("unicode-escapes", b); if (typeof x === "string") return fail(x); b = x; break; }
      case "url-decode": case "html-entities": case "rot13": case "reverse": case "ps-enc": {
        const x = textOp(s.op, b); if (typeof x === "string") return fail(x); b = x; break;
      }
      case "charcode": {
        let base = 10, delta = 0;
        for (const a of s.args) {
          if (/^[+-]/.test(a)) { const v = /^[+-]0x/i.test(a) ? parseInt(a[0] + a.slice(3), 16) : Number(a); if (!Number.isFinite(v)) return fail(`'${a}' is not a number to add`); delta = v; }
          else if (a === "10" || a === "16") base = Number(a);
          else return fail(`'${a}': give the base (10 or 16) and/or +N / -N`);
        }
        const parts = asText(b).trim().split(/[\s,;]+/).filter(Boolean);
        if (!parts.length) return fail("no numbers to convert");
        let out = "";
        for (const p of parts) {
          const v = base === 16 ? parseInt(p.replace(/^0x/i, ""), 16) : /^0x[0-9a-f]+$/i.test(p) ? parseInt(p, 16) : /^\d+$/.test(p) ? parseInt(p, 10) : NaN;
          if (!Number.isFinite(v) || (base === 16 ? !/^(0x)?[0-9a-f]+$/i.test(p) : false)) return fail(`'${p}' is not a number in base ${base}`);
          const code = v + delta;
          if (code < 0 || code > 0x10ffff) return fail(`${p}${delta >= 0 ? "+" : ""}${delta} = ${code} is not a character code`);
          out += String.fromCodePoint(code);
        }
        b = bytesOfText(out); break;
      }
      case "xor": {
        const k = s.args.join(" ");
        if (!k) return fail("give a key: 0x4d (hex bytes), 77 (one byte) or text");
        let key: Uint8Array;
        if (/^0x[0-9a-f]+$/i.test(k)) { const h = k.slice(2); key = hexToBytes(h.length % 2 ? "0" + h : h)!; }
        else if (/^\d+$/.test(k) && Number(k) < 256) key = Uint8Array.of(Number(k));
        else key = enc.encode(k.replace(/^['"]|['"]$/g, ""));
        b = Uint8Array.from(b, (x, i) => x ^ key[i % key.length]); break;
      }
    }
  }
  return { bytes: b };
}

export const decodeTool: Tool = (args, stdin, ctx) => {
  if (!args.length || args.includes("-h") || args.includes("--help")) return { out: HELP };
  if (args[0] === "-l" || args[0] === "--list") return { out: LIST.map(([a, b]) => `${a.padEnd(26)} ${b}`).join("\n") + "\n" };
  let rest = args.slice(), input: string | null = null;
  if (rest[0] === "-f") {
    if (rest.length < 3) return { out: "", err: "decode: -f needs a FILE and a RECIPE\n", code: 2 };
    const r = ctx.read("decode", rest[1]);
    if (!r.ok) return { out: "", err: r.err, code: 1 };
    input = r.text.replace(/\r?\n$/, "");
    rest = rest.slice(2);
  }
  const steps = parseRecipe(rest[0]);
  if (typeof steps === "string") return { out: "", err: `decode: ${steps}\n`, code: 2 };
  if (input === null) {
    if (rest.length > 1) input = rest.slice(1).join(" ");
    else if (stdin !== null) input = stdin.replace(/\r?\n$/, "");
    else return { out: "", err: "decode: no input: give it after the recipe, pipe it in, or use -f FILE\n", code: 2 };
  }
  const r = runSteps(input, steps);
  if ("error" in r) return { out: "", err: `decode: ${r.error}\n`, code: 1 };
  const { text, note } = display(r.bytes);
  return { out: text.endsWith("\n") ? text : text + "\n", err: note ? `decode: ${note}\n` : undefined };
};
