import { describe, it, expect } from "vitest";
import { LDAP_INTERNAL, type LdapServerSpec } from "./ldap";
import { createShell, run } from "../shell";
import type { MachineImage, ShellState } from "../types";

const { parseLdif, parseFilter, matcher, dn2ufn, ldifLine, sidBytes } = LDAP_INTERNAL;
const B = "DC=lab,DC=example";
const b64 = (s: string) => Buffer.from(s, "utf8").toString("base64");
const BS = String.fromCharCode(92);
const esc = (hex: string) => hex.match(/../g)!.map(h => BS + h).join("");
const guidHex = "1e2a9c4f3d7b8f4e9a6c1d2e3f4a5b6c";
const guidB64 = Buffer.from(guidHex, "hex").toString("base64");
const LDIF = [
  `dn: ${B}`, "objectClass: top", "objectClass: domain", "objectClass: domainDNS", `distinguishedName: ${B}`, "",
  `dn: OU=Sales,${B}`, "objectClass: top", "objectClass: organizationalUnit", "ou: Sales", "",
  `dn: CN=Kai Wolf,OU=Sales,${B}`, "objectClass: top", "objectClass: person", "objectClass: organizationalPerson", "objectClass: user", "cn: Kai Wolf",
  "description: Key account manager, Basel and Bern regions, works Mon to Thu from home on Fridays", `info:: ${b64("Bereich: Münchenstein")}`,
  `objectGUID:: ${guidB64}`, "userAccountControl: 514", "sAMAccountName: k.wolf", "displayName: Kai Wolf", "sn: Wolf", `objectCategory: CN=Person,CN=Schema,CN=Configuration,${B}`, "",
  `dn: CN=svc_label,OU=Sales,${B}`, "objectClass: top", "objectClass: person", "objectClass: organizationalPerson", "objectClass: user", "cn: svc_label",
  "comment: pwd=Label-2024", "userAccountControl: 66048", "sAMAccountName: svc_label", `objectCategory: CN=Person,CN=Schema,CN=Configuration,${B}`, "",
  `dn: CN=WS-17,OU=Sales,${B}`, "objectClass: top", "objectClass: person", "objectClass: organizationalPerson", "objectClass: user", "objectClass: computer", "cn: WS-17",
  "userAccountControl: 4096", "sAMAccountName: WS-17$", `objectCategory: CN=Computer,CN=Schema,CN=Configuration,${B}`, "",
].join("\n");
const SPEC: LdapServerSpec = { uris: ["ldap://dc-lab1.lab.example:389"], base: B, dcHost: "DC-LAB1.lab.example", binds: [{ dn: `CN=reader,OU=Sales,${B}`, upn: "reader@lab.example", password: "pw-123" }], currentTime: "20260101000000.0Z" };
const image: MachineImage = {
  id: "t", host: "bench", user: "analyst", home: "/home/analyst", cwd: "/home/analyst", tools: ["ldapsearch"],
  files: {
    "/data/lab.ldif": { content: LDIF, records: { ldapServer: SPEC } },
    "/home/analyst/.ldaprc": { content: "URI ldap://dc-lab1.lab.example\nBASE DC=lab,DC=example\nBINDDN reader@lab.example\n" },
    "/home/analyst/.pw": { content: "pw-123" },
    "/home/analyst/.pwnl": { content: "pw-123\n" },
  },
};
let st: ShellState = createShell(image);
const sh = (l: string) => { const r = run(l, st); st = r.state; return r.output; };
const entries = parseLdif(LDIF);
const find = (f: string) => entries.filter(matcher(parseFilter(f), B)).map(e => e.dn.split(",")[0]);

describe("LDAP filters (RFC 4515 and AD's additions)", () => {
  it("equality, presence, substrings, AND/OR/NOT, case-insensitive, no outer parentheses", () => {
    expect(find("(sAMAccountName=K.WOLF)")).toEqual(["CN=Kai Wolf"]);
    expect(find("(comment=*)")).toEqual(["CN=svc_label"]);
    expect(find("(description=*bern*fri*)")).toEqual(["CN=Kai Wolf"]);
    expect(find("(&(objectClass=user)(!(comment=*)))")).toEqual(["CN=Kai Wolf", "CN=WS-17"]);
    expect(find("(|(info=*münchen*)(comment=*pwd*))")).toEqual(["CN=Kai Wolf", "CN=svc_label"]);
    expect(find("sAMAccountName=svc_label")).toEqual(["CN=svc_label"]);
  });

  it("objectCategory short names, bitwise rules, anr, binary GUIDs, escapes", () => {
    expect(find("(objectCategory=person)")).toEqual(["CN=Kai Wolf", "CN=svc_label"]);
    expect(find("(objectCategory=computer)")).toEqual(["CN=WS-17"]);
    expect(find("(userAccountControl:1.2.840.113556.1.4.803:=2)")).toEqual(["CN=Kai Wolf"]);
    expect(find("(userAccountControl:1.2.840.113556.1.4.804:=65538)")).toEqual(["CN=Kai Wolf", "CN=svc_label"]);
    expect(find("(anr=wol)")).toEqual(["CN=Kai Wolf"]);
    expect(find(`(objectGUID=${esc(guidHex)})`)).toEqual(["CN=Kai Wolf"]);
    expect(find(`(objectGUID=${esc("4f9c2a1e7b3d4e8f9a6c1d2e3f4a5b6c")})`)).toEqual([]);
    expect(find(`(comment=pwd${BS}3dLabel-2024)`)).toEqual(["CN=svc_label"]);
    expect(() => parseFilter("(&(a=b)")).toThrow();
    expect(() => parseFilter("(a=b))")).toThrow();
    expect(sidBytes("S-1-5-18")!.length).toBe(12);
  });

  it("ufn and LDIF lines: base64 as ldif_sput decides it, folding at 78 columns", () => {
    expect(dn2ufn(`CN=Kai Wolf,OU=Sales,${B}`)).toBe("Kai Wolf, Sales, lab.example");
    expect(ldifLine("info", Buffer.from("Bereich: Münchenstein").toString("latin1"), 76)).toBe(`info:: ${b64("Bereich: Münchenstein")}\n`);
    const folded = ldifLine("description", "x".repeat(200), 78).split("\n");
    expect(folded[0].length).toBe(78);
    expect(folded[1].length).toBe(78);
    expect(ldifLine("info", "a\tb", 78)).toBe(`info:: ${b64("a\tb")}\n`);
    expect(ldifLine("info", "trailing ", 78).startsWith("info:: ")).toBe(true);
    expect(ldifLine("info", ":x", 78).startsWith("info:: ")).toBe(true);
    expect(folded[1].startsWith(" ")).toBe(true);
    expect(ldifLine("description", "x".repeat(100), 0).split("\n").length).toBe(2);
    expect(ldifLine("dn", "", 78)).toBe("dn:\n");
  });
});

describe("ldapsearch over a snapshot", () => {
  it("prints the extended LDIF header, entries, references and the result", () => {
    const out = sh("ldapsearch -x -y ~/.pw '(sAMAccountName=k.wolf)' description info objectGUID");
    expect(out).toContain("# extended LDIF\n#\n# LDAPv3\n# base <DC=lab,DC=example> (default) with scope subtree\n# filter: (sAMAccountName=k.wolf)\n# requesting: description info objectGUID \n#\n\n# Kai Wolf, Sales, lab.example\ndn: CN=Kai Wolf,OU=Sales,DC=lab,DC=example\n");
    expect(out).toContain("description: Key account manager, Basel and Bern regions, works Mon to Thu fro\n m home on Fridays\n");
    expect(out).toContain(`objectGUID:: ${guidB64}\n`);
    expect(out).toContain("# search reference\nref: ldap://ForestDnsZones.lab.example/DC=ForestDnsZones,DC=lab,DC=example\n");
    expect(out).toMatch(/# search result\nsearch: 2\nresult: 0 Success\n\n# numResponses: 5\n# numEntries: 1\n# numReferences: 3/);
  });

  it("-LLL keeps entries only and prints references as comments; -o ldif_wrap=no stops folding; 1.1 returns DNs", () => {
    const out = sh("ldapsearch -x -y ~/.pw -LLL -o ldif_wrap=no '(sAMAccountName=k.wolf)' description");
    expect(out.startsWith("dn: CN=Kai Wolf")).toBe(true);
    expect(out).toContain("from home on Fridays");
    expect(out).toContain("# refldap://DomainDnsZones.lab.example/");
    expect(out).not.toContain("# search result");
    expect(sh(`ldapsearch -x -y ~/.pw -LLL -b 'OU=Sales,${B}' -s one '(objectClass=user)' 1.1`).match(/^dn: /gm)!.length).toBe(3);
  });

  it("answers like AD when something is wrong", () => {
    expect(sh("ldapsearch -x '(cn=*)'")).toContain("result: 1 Operations error\ntext: 000004DC");
    expect(sh("ldapsearch -x -y ~/.pwnl -LLL '(cn=*)'")).toContain("ldap_bind: Invalid credentials (49)");
    expect(sh("ldapsearch -x -w pw-123 -LLL -b 'OU=None,DC=lab,DC=example' '(cn=*)'")).toContain("No such object (32)\nMatched DN: DC=lab,DC=example\nAdditional information: 0000208D");
    expect(sh("ldapsearch -x -w pw-123 -b 'OU=None,DC=lab,DC=example' '(cn=*)'")).toContain("result: 32 No such object\nmatchedDN: DC=lab,DC=example\ntext: 0000208D");
    expect(sh("ldapsearch -x -w pw-123 -L -b 'OU=None,DC=lab,DC=example' '(cn=*)'")).not.toContain("search: 2");
    expect(sh("ldapsearch -x -w pw-123 -LLL -o ldif-wrap=no '(cn=*)'")).toContain("Invalid general option name: ldif-wrap");
    expect(sh("ldapsearch -x -h dc-lab1 -w pw-123 '(cn=*)'")).toContain("invalid option -- 'h'");
    expect(sh("ldapsearch -x -w pw-123 -LLL '(cn=*'")).toContain("Bad search filter (-7)");
    expect(sh("ldapsearch -x -H ldap://other.example -w pw-123 '(cn=*)'")).toContain("Can't contact LDAP server (-1)");
    expect(sh("ldapsearch -w pw-123 '(cn=*)'")).toContain("SASL(-1)");
    expect(sh("ldapsearch -x -w pw-123 -LLL -z 1 '(objectClass=user)' 1.1")).toContain("Size limit exceeded (4)");
    expect(sh("ldapsearch -x -b '' -s base -LLL defaultNamingContext")).toMatch(/^dn:\ndefaultNamingContext: DC=lab,DC=example\n*$/);
  });
});
