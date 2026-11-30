/**
 * Did the report name the attack that really happened? (Stage B1, dashboard review 2026-11; rebuilt in
 * wave 0 of the 2026-11-29 review, GRADE-001/002/008.)
 *
 * The first version matched the story's title words, technique words and a broad vocabulary per kind of
 * attack as substrings: "iso" inside "Isolate", "center" inside the trainee's own host name, "injection"
 * of Process Injection inside "SQL injection". A confident wrong report, a report that named no attack and
 * a report that listed every attack all passed.
 *
 * Now a report is read as a team lead reads it:
 *  - the trainee's own quoted values (hosts, emails, addresses, domains, paths) are removed first, so an
 *    entity name never names the attack;
 *  - every attack name is a whole-word pattern (ATTACK_NAMES), tied to the ATT&CK techniques it describes
 *    and to its kind of attack (the story categories of lib/team/storyCategory.ts);
 *  - a name is the story's own when its techniques are among the story's, or when it is a name of the
 *    story's own kind with no techniques of its own; otherwise it names another attack;
 *  - naming another attack and none of this one is the wrong attack, even when a broad word of this kind
 *    matched; naming two or more other kinds of attack is a list of possibilities, not a verdict.
 * The vocabulary stays generous for how analysts and vendors really name these attacks (GRADE-008), but
 * anchored.
 */
import { techniqueById } from "@/lib/mitre/attack";

type Family = "phishing" | "endpoint" | "identity" | "bec" | "ad" | "ransomware" | "insider" | "cloud" | "exploit" | "web" | "ai" | "fraud" | "other";

/** One way an analyst names an attack: its kind, whether it names one attack (specific) or a broad class, and its techniques. */
export interface AttackName { family: Family; specific: boolean; tech: string[]; re: RegExp; label: string }

const N = (family: Family, specific: boolean, tech: string[], label: string, re: RegExp): AttackName => ({ family, specific, tech, re, label });

/** How analysts, tickets and vendor alerts name each attack. Whole words, case-insensitive, read on the text without the trainee's quoted values. */
export const ATTACK_NAMES: AttackName[] = [
  // Phishing and malicious mail
  N("phishing", false, ["T1566", "T1598"], "phishing", /\b(spear-?)?phish(ing|ed|y)?\b|\bspearphish(ing)?\b|\blure\b/i),
  N("phishing", true, ["T1566.001", "T1204.002", "T1059.005", "T1137"], "malicious document", /\bmalicious (attachment|document|macro|word|excel|office)s?\b|\bmaldoc\b|\bweaponi[sz]ed (office |word |excel )?(document|file|attachment)\b|\bvba\b|\bmacros?\b|\bdocm\b|\bxlsm\b/i),
  N("phishing", true, ["T1566.002", "T1204.001"], "malicious link", /\bmalicious (link|url|e-?mail)s?\b/i),
  N("phishing", true, ["T1553.005", "T1204.002", "T1566"], "disk image delivery", /\b(iso|img|vhdx?)\b|\bdisk[- ]image\b|\bmounted (an? |the )?(iso|image|disk|drive)\b|\bmotw\b|\bmark[- ]of[- ]the[- ]web\b|\blnk\b|\bshortcut (file|lure)\b|\bcontainer[- ](file|smuggling|delivered|delivery|payload)\b/i),
  N("phishing", true, ["T1027.006", "T1566"], "HTML smuggling", /\bhtml smuggl(ing|ed)\b/i),
  N("phishing", true, ["T1566"], "QR or voice phishing", /\bquishing\b|\bsmishing\b|\bvishing\b|\bqr[- ]?code (phish|lure|attack)/i),

  // Malware and endpoint
  N("endpoint", false, ["T1204", "T1059", "T1105", "T1071", "T1053", "T1547", "T1218", "T1055", "T1189", "T1219", "T1056"], "malware", /\bmalware\b|\bmalicious (binary|executable|file|payload|software|code|script)\b|\bimplant(ed)?\b|\btrojan(i[sz]ed)?\b|\binfo-?stealer\b|\bstealer\b|\bloader\b|\bdropper\b|\bbackdoor(ed)?\b|\brat\b|\bremote access trojan\b/i),
  N("endpoint", true, ["T1053", "T1547", "T1543", "T1037"], "persistence", /\bpersist(ence|ent|s)?\b|\bscheduled task\b|\bschtasks\b|\btask scheduler\b|\bautorun\b|\bauto-?start\b|\brun key\b|\bstartup (folder|item)\b|\brelaunch(es|ed)?\b/i),
  N("endpoint", true, ["T1218", "T1105", "T1202"], "LOLBin proxy execution", /\blolbins?\b|\bliving[- ]off[- ]the[- ]land\b|\brundll32\b|\bregsvr32\b|\bmshta\b|\bcertutil\b|\bsigned binary proxy\b/i),
  N("endpoint", true, ["T1059.001", "T1027"], "encoded PowerShell", /\b(encoded|obfuscated|hidden|base64(-encoded)?) powershell\b|\bpowershell (download cradle|cradle|stager|downloader)\b|\bencodedcommand\b/i),
  N("endpoint", true, ["T1071", "T1105", "T1102", "T1573", "T1095", "T1571"], "command and control", /\bc2\b|\bc&c\b|\bcommand[- ]and[- ]control\b|\bbeacon(ing|s|ed)?\b|\bcall-?back\b/i),
  N("endpoint", true, ["T1105"], "second stage download", /\bstage[- ]?(two|2)\b|\bsecond[- ]stage\b|\bdownload(ed|s)? (a |the )?(payload|stager|second stage|implant)\b|\bdownloader\b/i),
  N("endpoint", true, ["T1189", "T1204"], "fake update or drive-by", /\bfake (browser |chrome |edge |firefox )?update\b|\bsocgholish\b|\bfake-?updates?\b|\bdrive[- ]by\b|\bwatering[- ]hole\b|\bcompromised (web ?site|site)\b/i),
  N("endpoint", true, ["T1204.004"], "ClickFix", /\bclickfix\b|\bfake captcha\b|\bpaste[- ]and[- ]run\b/i),
  N("endpoint", true, ["T1091", "T1052", "T1200"], "USB malware", /\busb (malware|drop|stick|device|drive)\b|\bremovable media\b/i),
  N("endpoint", true, ["T1176"], "malicious browser extension", /\b(malicious|rogue) (browser )?extension\b/i),
  N("endpoint", true, ["T1071.004", "T1572", "T1048"], "DNS tunnelling", /\bdns tunnel(l)?(ing|ed)?\b|\bdns exfil(tration)?\b/i),
  N("endpoint", true, ["T1055"], "process injection", /\bprocess injection\b|\bdll injection\b|\binjected (code )?into\b|\bprocess hollowing\b/i),
  N("endpoint", true, ["T1496"], "cryptomining", /\bcrypto-?min(er|ing)\b|\bcryptojack(ing)?\b|\bcoin-?miner\b/i),
  N("endpoint", true, ["T1219"], "remote access tool", /\banydesk\b|\bteamviewer\b|\bscreenconnect\b|\brmm (tool|software|agent)\b|\bremote (access|support) (tool|software)\b|\bhands[- ]on[- ]keyboard\b/i),

  // Identity and account takeover
  N("identity", true, ["T1110.003"], "password spray", /\bpassword[- ]spray(ing|ed)?\b|\bspray(ing)? attack\b/i),
  N("identity", true, ["T1110"], "brute force", /\bbrute[- ]?forc(e|ed|ing)\b|\bpassword guess(ing)?\b|\bguess(ed|ing) (the |a |her |his |their )?(login|logon|password|credentials?)\b|\b4625\b|\bfailed (logons?|logins?|sign-?ins?)\b.{0,60}\b(success(ful(ly)?)?|4624|logged (on|in))\b/i),
  N("identity", true, ["T1110.004"], "credential stuffing", /\bcredential stuffing\b/i),
  N("identity", true, ["T1621"], "MFA fatigue", /\bmfa (fatigue|bomb(ing)?|spam(ming)?|flood(ing)?|push(es)?)\b|\bpush (bomb(ing)?|fatigue|spam(ming)?|notifications?|prompts?|requests?)\b|\bprompt bombing\b/i),
  N("identity", false, ["T1078"], "account takeover", /\baccount takeover\b|\bcompromised (user )?account\b|\bstolen credentials?\b|\bcredential (theft|harvest(ing)?|compromise)\b/i),
  N("identity", true, [], "impossible travel", /\bimpossible travel\b/i),
  N("identity", true, ["T1539", "T1550.004", "T1185"], "session theft", /\bsession (hijack(ing|ed)?|theft|replay(ed)?)\b|\bstolen (session|cookie)s?\b|\b(session[- ])?cookie (theft|replay|stolen)\b|\bstole\b.{0,30}\b(session|cookie)s?\b|\bhijacked (operator |user )?session\b|\bpass[- ]the[- ]cookie\b/i),
  N("identity", true, ["T1557", "T1539"], "adversary in the middle", /\baitm\b|\badversary[- ]in[- ]the[- ]middle\b|\bevilginx\b/i),
  N("identity", true, [], "help desk social engineering", /\bhelp ?desk (social engineering|reset|impersonation)\b/i),

  // BEC and OAuth abuse
  N("bec", true, [], "business email compromise", /\bbusiness email compromise\b|\bbec\b|\bceo fraud\b|\binvoice fraud\b/i),
  N("bec", true, ["T1114.003", "T1564.008"], "mail forwarding rule", /\b(inbox|mailbox|forwarding|mail) (forwarding )?rules?\b|\bforward(ing|s|ed)? (all )?(mail|e-?mail)\b|\bmail forwarding\b/i),
  N("bec", true, ["T1528", "T1550.001", "T1114"], "illicit consent grant", /\b(illicit|malicious) consent\b|\bconsent (grant|phishing)\b|\boauth (consent|app|application|token|abuse)\b|\brogue (enterprise |oauth |entra )?app(lication)?\b|\bmalicious (entra|azure|oauth|enterprise) app(lication)?\b|\benterprise app(lication)?\b|\bmail\.read(write)?\b/i),
  N("bec", true, ["T1114"], "mailbox access", /\bmailbox (access|exfiltration|collection|read)\b|\bread(ing)? the mailbox\b/i),
  N("bec", true, ["T1528"], "token theft", /\b(access|refresh|oauth) token (theft|stolen)\b|\btoken theft\b/i),

  // Active Directory
  N("ad", true, ["T1558.003"], "Kerberoasting", /\bkerberoast(ing|ed)?\b/i),
  N("ad", true, ["T1558.004"], "AS-REP roasting", /\bas-?rep[- ]?roast(ing)?\b/i),
  N("ad", true, ["T1558.001", "T1558.002"], "forged Kerberos ticket", /\b(golden|silver|diamond) ticket\b/i),
  N("ad", true, ["T1557.001"], "LLMNR or NBT-NS poisoning", /\bllmnr\b|\bnbt-?ns\b|\bresponder\b|\binveigh\b|\bname (resolution )?poisoning\b/i),
  N("ad", true, ["T1557.001", "T1557", "T1187"], "NTLM relay", /\b(ntlm|smb) relay(ed|ing)?\b|\bntlmrelayx\b|\brelay(ed|ing)? (the )?(ntlm|credentials?|authentication|hash)\b/i),
  N("ad", true, ["T1550.002"], "pass the hash", /\bpass[- ]the[- ]hash\b|\bpth\b/i),
  N("ad", true, ["T1550.003"], "pass the ticket", /\bpass[- ]the[- ]ticket\b/i),
  N("ad", true, ["T1003.006"], "DCSync", /\bdcsync\b/i),
  N("ad", true, ["T1003.001", "T1003"], "credential dumping", /\blsass( memory)? (dump(ed|ing)?|access(ed)?)\b|\bdump(ed|ing)? lsass\b|\bcredential dump(ing|ed)?\b|\bmimikatz\b|\bprocdump\b|\bcomsvcs\b/i),
  N("ad", true, ["T1606.002", "T1552.004", "T1484.002"], "golden SAML", /\bgolden saml\b|\b(forged|forging|forge) (saml|tokens?)\b|\bsaml (token )?forg(ery|ing|ed)\b|\b(ad ?fs|token[- ]signing|signing) (certificate|cert|key)\b|\btoken[- ]signing\b|\badfsdump\b|\bfederation abuse\b|\bsolorigate\b/i),
  N("ad", true, ["T1021", "T1570", "T1550", "T1569.002"], "lateral movement", /\blateral movement\b|\bmoved laterally\b|\bpsexec\b|\bwmiexec\b|\bsmbexec\b|\bremote service (creation|execution)\b/i),

  // Ransomware and extortion
  N("ransomware", true, ["T1486", "T1490"], "ransomware", /\bransom(ware)?\b|\b(file )?encryption (of|attack)\b|\bencrypt(ed|ing|s)? (the )?(files?|data|servers?|shares?|vms?)\b|\blockbit\b|\bshadow cop(y|ies) (deleted|deletion|wiped)\b|\bvssadmin\b/i),
  N("ransomware", true, ["T1567", "T1486", "T1657"], "extortion", /\b(double |data[- ]theft )?extortion\b|\bleak site\b/i),
  N("ransomware", true, ["T1567.002", "T1048", "T1567"], "exfiltration to cloud storage", /\brclone\b|\bmega(\.nz|\.io)?\b|\bupload(ed|ing|s)? (it |them |the (data|archive|files?) )?to (a |the )?(cloud storage|mega|personal (drive|cloud|storage)|file[- ]sharing)\b|\blarge upload\b/i),

  // Insider threat and data theft
  N("insider", true, [], "insider threat", /\binsider\b|\bdeparting (employee|user)\b|\bdisgruntled\b|\bleaver\b/i),
  N("insider", false, ["T1567", "T1048", "T1041", "T1052", "T1537", "T1530", "T1213", "T1005", "T1039", "T1074", "T1560"], "data theft", /\bexfiltrat(ion|ed|ing|e)\b|\bexfil\b|\bdata (theft|leak(age)?|loss|staging)\b|\bstag(ed|ing) (the )?(data|files?|archives?)\b|\bbulk (download|export|copy)\b/i),

  // Cloud, DevOps and supply chain
  N("cloud", true, ["T1552.005", "T1078.004"], "instance credential theft", /\bimds\b|\binstance (metadata|profile|role|credentials?)\b|\b(ec2|vm|instance) role credentials?\b|\brole credentials?\b.{0,30}\b(stolen|used|exfiltrated|outside aws|off-?box)\b|\boff-?box\b|\binstancecredentialexfiltration\b|\bmetadata (service|endpoint) (abuse|credentials?)\b/i),
  N("cloud", true, ["T1555.006", "T1552"], "cloud secrets harvesting", /\bsecrets? manager\b|\bgetsecretvalue\b|\bparameter store\b|\bkey vault (secrets?|access|dump)\b|\bsecrets? harvest(ing)?\b/i),
  N("cloud", true, ["T1552.001", "T1078.004"], "leaked cloud key", /\b(leaked|exposed|stolen|committed) (aws |azure |gcp |cloud |access )?keys?\b|\bcloud key leak\b|\baccess key (leak|abuse|theft)\b/i),
  N("cloud", true, ["T1530", "T1619"], "cloud storage exposure", /\b(s3|bucket|blob|storage) (exfil(tration)?|exposure|enumeration|listing|access)\b/i),
  N("cloud", true, ["T1098.001", "T1098.003", "T1078.004"], "cloud privilege abuse", /\b(iam|cloud|role|privilege) (abuse|escalation)\b|\bservice principal (credential|secret|abuse)\b|\bglobal admin (role|assignment|added)\b|\brole assignment\b/i),
  N("cloud", true, ["T1195"], "supply chain", /\bsupply[- ]chain\b|\b(malicious|poisoned|typosquat(ted)?) (npm |pypi )?package\b|\bdependency confusion\b/i),
  N("cloud", true, ["T1610", "T1611"], "container escape", /\b(pod|container) escape\b|\bprivileged pod\b/i),
  N("cloud", true, [], "CI/CD poisoning", /\bci\/?cd (pipeline )?(poisoning|abuse|compromise)\b|\bpipeline poisoning\b|\biac backdoor\b/i),

  // Server and edge exploitation
  N("exploit", false, ["T1190", "T1203", "T1210", "T1068"], "exploitation", /\bexploit(ation|ed|ing|s)?\b|\bvulnerab(le|ility|ilities)\b|\bunpatched\b|\bcve-\d{4}-\d{3,}\b/i),
  N("exploit", true, ["T1190", "T1203", "T1210", "T1059.004"], "remote code execution", /\brce\b|\bremote code execution\b/i),
  N("exploit", true, ["T1505.003"], "web shell", /\bweb ?shell\b/i),
  N("exploit", true, ["T1068", "T1548"], "privilege escalation", /\bprivilege escalation\b|\bprivesc\b|\bsuid\b/i),

  // Web application attacks
  N("web", true, ["T1190"], "SQL injection", /\bsql ?injection\b|\bsqli\b|\bunion[- ]based\b|\btime[- ]based (blind )?(sql|injection)\b|\bblind sql\b/i),
  N("web", true, ["T1059.007", "T1189", "T1539"], "cross-site scripting", /\bxss\b|\bcross[- ]site[- ]scripting\b|\bscript in the (search |query )?(parameter|url|field)\b/i),
  N("web", true, ["T1190", "T1203"], "Log4Shell", /\blog4(j|shell)\b|\bjndi\b|\bldap callback\b/i),
  N("web", true, ["T1190", "T1552.005"], "SSRF", /\bssrf\b|\bserver[- ]side request forgery\b/i),
  N("web", true, ["T1190", "T1059"], "command injection", /\b(os )?command injection\b|\btemplate injection\b|\bssti\b/i),
  N("web", true, ["T1190"], "other web attack", /\bpath traversal\b|\bdirectory traversal\b|\bdeseriali[sz]ation\b|\bcsrf\b|\bnosql injection\b|\bprototype pollution\b/i),

  // AI and LLM attacks
  N("ai", true, [], "prompt injection", /\bprompt injection\b|\bindirect (prompt )?injection\b|\bjailbreak(s|ing|ed)?\b|\bdan\b|\brole-?play prompts?\b|\bprompt shields?\b/i),
  N("ai", true, [], "shadow AI", /\bshadow ai\b|\bgen ?ai\b|\bllms?\b|\b(unapproved|unsanctioned|public|personal|consumer|external) (ai|llm|chat ?bot|chat ?gpt|ai chat)( tool| app| service| assistant)?\b|\bdlp bypass\b|\bai (usage |acceptable use )?policy\b|\bdeepseek\b|\bchat ?gpt\b|\bai (chat|tool|assistant|chatbot)\b/i),
  N("ai", true, [], "AI abuse", /\bllm ?jacking\b|\bmodel (abuse|poisoning|theft)\b|\bdeepfake\b|\bvoice clon(e|ing)\b|\btool poisoning\b|\bdata poisoning\b/i),

  // Financial fraud
  N("fraud", false, ["T1657", "T1565"], "fraud", /\bfraud(ulent)?\b/i),
  N("fraud", true, ["T1657", "T1565.001"], "payment fraud", /\bpayment (redirect(ion)?|diversion|fraud)\b|\b(fraudulent|unauthori[sz]ed) (wire|transfer|payment|swift)\b|\bbeneficiary (change|tampering|swap)\b|\biban (tampering|change|swap)\b|\bswift (fraud|transfer)\b|\bwire fraud\b|\bmoney mule\b|\bpush payment\b/i),

  // Not a story kind: names trainees reach for that no solo story is
  N("other", true, ["T1498", "T1499"], "denial of service", /\bd?dos\b|\bdenial[- ]of[- ]service\b|\bflood(ing)? attack\b/i),
];

const KINDS: Family[] = ["phishing", "endpoint", "identity", "bec", "ad", "ransomware", "insider", "cloud", "exploit", "web", "ai", "fraud"];

/** Every name of a kind, as one pattern (kept for callers and tests that ask "does this story have a vocabulary?"). */
export const THEME_WORDS: Record<string, RegExp> = Object.fromEntries(
  KINDS.map(f => [f, new RegExp(ATTACK_NAMES.filter(n => n.family === f).map(n => n.re.source).join("|"), "i")]),
);

/** Common top-level domains: a token like "doc-share-invoice.net" is a quoted value, never a name. */
const TLD = /\.(com|net|org|io|de|ch|uk|co|xyz|info|biz|ru|cn|app|dev|cloud|example|local|corp|internal|ai|me|pro|site|online|top|us|eu|fr|nl|in|br|jp|au|ca|es|it|se|no|pl|cz|tk|ml|ga|cf|gq|ly|to|cc|ws|su|onion|lan|test|invalid)$/i;
const FILE_EXT = /^(.+)\.(exe|dll|iso|img|vhdx?|lnk|docm|xlsm|docx?|xlsx?|js|jse|vbs|vbe|hta|ps1|bat|cmd|zip|7z|rar|dat|scr|msi|jar|py|sh|bin|tmp)$/i;

/**
 * The report without the trainee's quoted values: emails, addresses, hosts, domains, URLs and paths are
 * removed, and a file name keeps only its name and extension ("Invoice_84421.iso" reads "invoice 84421 iso",
 * "adfsdump.exe" reads "adfsdump exe"), so "WH-TERM-012", "web-helpcenter-01" or "support.example.org"
 * never name an attack. `known` are values to remove whatever their shape (the story's indicators).
 */
export function stripQuotedValues(text: string, known: string[] = []): string {
  const knownSet = new Set(known.map(k => k.toLowerCase()));
  for (const k of known) { const at = k.indexOf("@"); if (at > 0) knownSet.add(k.slice(0, at).toLowerCase()); }
  return text.split(/\s+/).map(raw => {
    const tok = raw.replace(/^[("'`[{<]+|[)"'`\]}>,;:!?.]+$/g, "").replace(/'s$/i, "");
    if (!tok) return raw;
    const low = tok.toLowerCase();
    if (/^cve-\d{4}-\d+$/.test(low) || /^t1\d{3}(\.\d{3})?$/.test(low)) return raw;
    const file = FILE_EXT.exec(low);
    if (file && !low.includes("/") && !low.includes("\\")) return ` ${file[1].replace(/[._-]+/g, " ")} ${file[2]} `;
    if (knownSet.has(low)) return " ";
    if (low.includes("@")) return " ";
    if (/^\d{1,3}(\.\d{1,3}){3}(:\d+)?$/.test(low)) return " ";
    if (low.includes("\\") || /^https?:/.test(low) || low.startsWith("/") || (low.match(/\//g) ?? []).length >= 2) return " ";
    if (/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(low) && TLD.test(low)) return " ";
    if (/\d/.test(low) && /[-_.]/.test(low)) return " ";
    return raw;
  }).join(" ");
}

/**
 * Does a name's technique match one of the story's? A name's parent technique covers the story's sub-techniques
 * ("phishing", T1566, names a T1566.002 story); a name's sub-technique needs that very sub-technique (a cloud-key
 * name, T1078.004, does not name a story that only says Valid Accounts, T1078).
 */
function sameTech(name: string, story: string): boolean {
  const A = name.toUpperCase(), B = story.toUpperCase();
  if (A === B) return true;
  return !A.includes(".") && A === B.split(".")[0];
}
const techIntersects = (name: string[], story: string[]) => name.some(n => story.some(s => sameTech(n, s)));

export interface Identification {
  /** A name of this attack that names it on its own (password spray, golden SAML, ISO/LNK delivery). */
  strong: boolean;
  /** Only a broad name of this kind of attack ("malware", "phishing", "fraud"). */
  weak: boolean;
  /** Distinct names of this attack the report uses. */
  ownNames: string[];
  /** Names of other attacks the report uses, and their kinds. */
  foreignNames: string[];
  foreignFamilies: string[];
  /** Names another attack and nothing that names this one specifically. */
  wrongType: boolean;
  /** Names two or more other kinds of attack: a list of possibilities, not a verdict. */
  multiFamily: boolean;
  /** The attack is identified: its name is there, and no other attack, or list of attacks, is the verdict. */
  identified: boolean;
}

/**
 * Read the report's verdict against the story. `themes` are the story's kinds (storyThemes), `mitre` its
 * techniques; `known` are values removed before reading (the story's indicators), on top of anything shaped
 * like a quoted value.
 */
export function identifyAttack(summary: string, o: { mitre?: string[]; themes?: string[]; known?: string[] }): Identification {
  const text = stripQuotedValues(summary, o.known ?? []);
  const mitre = o.mitre ?? [];
  const themes = new Set<string>(o.themes ?? []);
  // The kinds the story's own techniques belong to: a broad word of one of them is neither its name nor another attack's.
  const derived = new Set<string>(ATTACK_NAMES.filter(n => techIntersects(n.tech, mitre)).map(n => n.family));
  const own: AttackName[] = [], foreign: AttackName[] = [];
  for (const n of ATTACK_NAMES) {
    if (!n.re.test(text)) continue;
    const mine = n.tech.length > 0
      ? techIntersects(n.tech, mitre) || (!n.specific && themes.has(n.family))
      : themes.has(n.family);
    if (mine) own.push(n);
    else if (n.specific || !derived.has(n.family)) foreign.push(n);
  }
  const strong = own.some(n => n.specific);
  const weak = !strong && own.length > 0;
  const foreignFamilies = [...new Set(foreign.map(n => n.family))];
  const foreignSpecific = foreign.some(n => n.specific);
  const wrongType = foreign.length > 0 && !strong && (foreignSpecific || own.length === 0);
  const multiFamily = foreignFamilies.length >= 2;
  return {
    strong, weak,
    ownNames: [...new Set(own.map(n => n.label))],
    foreignNames: [...new Set(foreign.map(n => n.label))],
    foreignFamilies,
    wrongType, multiFamily,
    identified: (strong || (weak && !foreignSpecific)) && !multiFamily,
  };
}

/** Words of a technique name that say nothing on their own. */
const STOP = new Set(["technique", "service", "services", "valid", "accounts", "account", "remote", "system", "systems",
  "execution", "access", "using", "other", "network", "local", "domain", "cloud", "default", "information", "discovery",
  "protocol", "protocols", "application", "layer", "standard", "command", "scripting", "interpreter", "user", "users",
  "injection", "process", "force", "brute", "transfer", "tool", "tools", "data", "from", "file", "files", "credentials",
  "content", "scheduled", "external", "internal", "session", "token", "tokens", "modify", "create", "creation"]);

/** The distinctive words of the ATT&CK techniques an attack used ("Phishing: Spearphishing Link" gives phishing, spearphishing). */
export function techniqueWords(mitre: string[]): string[] {
  const out = new Set<string>();
  for (const id of mitre) {
    const name = techniqueById(id)?.name ?? techniqueById(id.split(".")[0])?.name;
    if (!name) continue;
    for (const w of name.toLowerCase().split(/[^a-z0-9]+/)) if (w.length > 4 && !STOP.has(w)) out.add(w);
  }
  return [...out];
}

/** True when the report identifies the story's attack (and gives neither another attack nor a list of attacks as the verdict). */
export function namesTheStory(summary: string, o: { title?: string; mitre?: string[]; themes?: string[]; known?: string[] }): boolean {
  return identifyAttack(summary, o).identified;
}
