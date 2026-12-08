// The paste-trap case tools: js-beautify (formatter), decode (recipe runner) and RegRipper (rip).
import { describe, it, expect } from "vitest";
import { beautify } from "./jsbeautify";
import { parseRecipe, runSteps } from "./decode";
import { createShell, run } from "../shell";
import type { MachineImage, ShellState } from "../types";
import type { RegHive } from "./regripper";

const hive: RegHive = {
  hive: "NTUSER.DAT",
  keys: [
    { path: "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU", lastWrite: "2026-10-16T12:03:12.418Z", values: [
      { name: "a", type: "REG_SZ", data: "mspaint\\1" }, { name: "MRUList", type: "REG_SZ", data: "bca" },
      { name: "c", type: "REG_SZ", data: "\\\\KADE-NAS\\scans\\1" }, { name: "b", type: "REG_SZ", data: "cmd /c echo hi\\1" },
    ] },
    { path: "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\TypedPaths", lastWrite: "2026-10-14T08:40:55Z", values: [
      { name: "url10", type: "REG_SZ", data: "D:\\ten" }, { name: "url2", type: "REG_SZ", data: "C:\\Users\\j.mol\\Documents" }, { name: "url1", type: "REG_SZ", data: "\\\\KADE-NAS\\scans" },
    ] },
  ],
};
const image: MachineImage = {
  id: "t", host: "casebench", user: "analyst", home: "/home/analyst", cwd: "/c", tools: ["js-beautify", "decode", "rip"], dirs: { "/tmp": { mode: "drwxrwxrwt" } },
  files: {
    "/c/NTUSER.DAT": { content: "regf", binary: true, records: hive },
    "/c/empty.DAT": { content: "regf", binary: true, records: { hive: "NTUSER.DAT", keys: [] } },
    "/c/a.js": { content: "var a=['\\x63\\x6c\\x69\\x63\\x6b','\\x27\\x71'];if(a){b();}else{c();}" },
    "/c/blob.txt": { content: "MTI0LDEyMyw=\n" },
  },
};
let state: ShellState = createShell(image);
const sh = (line: string) => { const r = run(line, state); state = r.state; return r.output; };
const dec = (input: string, recipe: string) => {
  const s = parseRecipe(recipe);
  if (typeof s === "string") return `ERR ${s}`;
  const r = runSteps(input, s);
  return "error" in r ? `ERR ${r.error}` : new TextDecoder().decode(r.bytes);
};

describe("js-beautify", () => {
  it("prints an obfuscator.io-style loader the way js-beautify's defaults do", () => {
    const src = "var _0x5e=['a','b'];(function(_0x2d,_0x4b){var _0x1c=function(_0x3a){while(--_0x3a){_0x2d['push'](_0x2d['shift']());}};_0x1c(++_0x4b);}(_0x5e,0x1d6));var _0x4a=function(_0x3f,_0x2b){_0x3f=_0x3f-0x12;var _0x51=_0x5e[_0x3f];return _0x51;};";
    expect(beautify(src)).toBe([
      "var _0x5e = ['a', 'b'];",
      "(function(_0x2d, _0x4b) {",
      "    var _0x1c = function(_0x3a) {",
      "        while (--_0x3a) {",
      "            _0x2d['push'](_0x2d['shift']());",
      "        }",
      "    };",
      "    _0x1c(++_0x4b);",
      "}(_0x5e, 0x1d6));",
      "var _0x4a = function(_0x3f, _0x2b) {",
      "    _0x3f = _0x3f - 0x12;",
      "    var _0x51 = _0x5e[_0x3f];",
      "    return _0x51;",
      "};",
    ].join("\n"));
  });
  it("handles try/catch, for loops, ternaries, unary minus, objects, var lists and else", () => {
    const out = beautify("try{if(x===-0x1){return;}}catch(e){}for(var i=0x0;i<n;i++){s+=f(i)-k;}var z=b?f(A,0x1f):f(B,0x17);var o={a:1,b:[1,2]};var m=1,n=2;if(a)b();else c();");
    expect(out).toBe([
      "try {", "    if (x === -0x1) {", "        return;", "    }", "} catch (e) {}",
      "for (var i = 0x0; i < n; i++) {", "    s += f(i) - k;", "}",
      "var z = b ? f(A, 0x1f) : f(B, 0x17);",
      "var o = {", "    a: 1,", "    b: [1, 2]", "};",
      "var m = 1,", "    n = 2;",
      "if (a) b();", "else c();",
    ].join("\n"));
  });
  it("-x unescapes printable \\xNN, keeps a quote escaped, and the CLI never writes the evidence", () => {
    expect(sh("js-beautify -x a.js")).toContain("var a = ['click', '\\'q'];");
    expect(sh("js-beautify a.js")).toContain("['\\x63\\x6c\\x69\\x63\\x6b'");
    expect(sh("js-beautify -r a.js")).toMatch(/read-only/);
    expect(sh("js-beautify -o /tmp/x.js a.js && head -1 /tmp/x.js")).toContain("var a = ");
    expect(sh("js-beautify -s 2 a.js")).toContain("\n  b();");
    expect(sh("js-beautify --nope a.js")).toMatch(/Unrecognized option/);
  });
});

describe("decode", () => {
  it("runs a recipe over bytes: Base64, charcode arithmetic, XOR, hex, unescape", () => {
    expect(dec("MTI0LDEyMyw=", "from-base64")).toBe("124,123,");
    expect(dec("MTI0LDEyMyw=", "from-base64 | charcode -12")).toBe("po");
    expect(dec("MTI0LDEyMyw=", "from-base64 | charcode 10 -0xc")).toBe("po");
    expect(dec("\\x70\\x6f", "unescape")).toBe("po");
    expect(dec("70 6f", "from-hex")).toBe("po");
    const x = btoa(String.fromCharCode(..."hello".split("").map(c => c.charCodeAt(0) ^ 0x4d)));
    expect(dec(x, "from-base64 | xor 0x4d")).toBe("hello");
    expect(dec(x, "from-base64 | xor 77")).toBe("hello");
    expect(dec("po", "to-hex")).toBe("70 6f");
    expect(dec("70,6f", "charcode 16")).toBe("po");
  });
  it("explains failures by step, and the CLI reads stdin, files and arguments", () => {
    expect(dec("!!", "from-base64")).toMatch(/^ERR step 1 \(from-base64\): not valid Base64/);
    expect(dec("1,x", "charcode")).toMatch(/'x' is not a number/);
    expect(dec("a", "frombase64")).toMatch(/unknown operation/);
    expect(sh("echo MTI0LDEyMyw= | decode 'from-base64 | charcode -12'")).toBe("po");
    expect(sh("decode -f blob.txt 'from-base64 | charcode -12'")).toBe("po");
    expect(sh("decode from-base64 MTI0LDEyMyw=")).toBe("124,123,");
    expect(sh("decode 'from-base64 | charcode -120' MTI0LDEyMyw=")).toMatch(/not text: shown as hex bytes/);
    // UTF-16LE is detected, as the platform Decoder does for PowerShell -EncodedCommand.
    expect(sh("decode from-base64 dwBoAG8AYQBtAGkA")).toBe("decode: decoded as UTF-16LE (the encoding PowerShell -EncodedCommand uses)\nwhoami");
    expect(sh("decode -l")).toContain("charcode [BASE] [+N|-N]");
  });
});

describe("rip (RegRipper 3.0 runmru / typedpaths)", () => {
  it("runmru prints the plugin's lines: banner, key, LastWrite in UTC, MRUList, values sorted", () => {
    const r = run("rip -r NTUSER.DAT -p runmru", state);
    expect(r.output).toBe([
      "Launching runmru v.20200525",
      "runmru v.20200525",
      "(NTUSER.DAT) Gets contents of user's RunMRU key",
      "",
      "RunMru",
      "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU",
      "LastWrite Time 2026-10-16 12:03:12Z",
      "MRUList = bca",
      "a   mspaint\\1",
      "b   cmd /c echo hi\\1",
      "c   \\\\KADE-NAS\\scans\\1",
    ].join("\n"));
  });
  it("typedpaths sorts numerically and pads like sprintf \"%-8s %-30s\"", () => {
    const out = sh("rip -r NTUSER.DAT -p typedpaths 2>/dev/null").split("\n");
    expect(out.slice(3, 6)).toEqual(["Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\TypedPaths", "LastWrite Time 2026-10-14 08:40:55Z", ""]);
    expect(out[6]).toBe(`url1     ${"\\\\KADE-NAS\\scans".padEnd(30)}`);
    expect(out[7]).toBe(`url2     ${"C:\\Users\\j.mol\\Documents".padEnd(30)}`);
    expect(out[8].startsWith("url10    D:\\ten")).toBe(true);
  });
  it("missing keys, bad hives, unknown plugins and the listing", () => {
    expect(sh("rip -r empty.DAT -p runmru 2>/dev/null")).toContain("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU not found.");
    expect(sh("rip -r a.js -p runmru")).toContain("Can't call method \"get_root_key\" on an undefined value");
    expect(sh("rip -r NTUSER.DAT -p userassist")).toBe("/usr/share/regripper/plugins/userassist.pl not found.");
    expect(sh("rip -p runmru")).toBe("You must enter a hive file path/name.");
    expect(sh("rip -l")).toContain("1. runmru v.20200525 [NTUSER.DAT]\n   - Gets contents of user's RunMRU key\n");
    expect(sh("rip -h").split("\n")[0]).toBe("Rip v.3.0 - CLI RegRipper tool");
  });
});
