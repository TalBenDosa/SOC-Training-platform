// zeek-cut, tshark and capinfos on a small hand-made image: the CLI flags and
// output formats the case rooms rely on.
import { describe, it, expect } from "vitest";
import { createShell, run } from "../shell";
import type { MachineImage, ShellState } from "../types";
import { pcapHeaderBytes, pcapFileSize, sizeStr, type PcapPacket, type PcapRecords } from "./pcap";

const ZEEK = [
  "#separator \\x09",
  "#set_separator\t,",
  "#empty_field\t(empty)",
  "#unset_field\t-",
  "#path\tdns",
  "#open\t2026-03-02-00-00-00",
  "#fields\tts\tuid\tid.orig_h\tid.resp_h\tid.resp_p\tquery\tanswers",
  "#types\ttime\tstring\taddr\taddr\tport\tstring\tvector[string]",
  "1772409600.250000\tCa1\t192.168.88.10\t224.0.0.252\t5355\tfileshare-old\t-",
  "1772409601.100000\tCa2\t192.168.88.10\t192.168.88.99\t5355\tfileshare-old\t192.168.88.99",
  "1772409700.000000\tCa3\t192.168.88.11\t192.168.88.2\t53\tintranet.lab.local\t192.168.88.5,192.168.88.6",
].join("\n") + "\n";

const T0 = Date.UTC(2026, 2, 2, 0, 0, 0) * 1000;
const P: PcapPacket[] = [
  { us: T0 + 250_000, len: 74, eth: ["aa:bb:cc:00:00:10", "01:00:5e:00:00:fc"], ip: ["192.168.88.10", "224.0.0.252", 1], udp: [50111, 5355], app: ["llmnr"], col: "LLMNR", info: "Standard query 0x1a2b A fileshare-old", f: { "dns.id": "0x1a2b", "dns.flags.response": 0, "dns.qry.name": "fileshare-old", "dns.qry.type": 1 } },
  { us: T0 + 251_000, len: 92, eth: ["aa:bb:cc:00:00:10", "ff:ff:ff:ff:ff:ff"], ip: ["192.168.88.10", "192.168.88.255", 128], udp: [137, 137], app: ["nbns"], col: "NBNS", info: "Name query NB FILESHARE-OLD<00>", f: { "nbns.flags.response": 0, "nbns.name": "FILESHARE-OLD<00>" } },
  { us: T0 + 1_100_000, len: 90, eth: ["02:de:ad:00:00:99", "aa:bb:cc:00:00:10"], ip: ["192.168.88.99", "192.168.88.10", 64], udp: [5355, 50111], app: ["llmnr"], col: "LLMNR", info: "Standard query response 0x1a2b A fileshare-old A 192.168.88.99", f: { "dns.id": "0x1a2b", "dns.flags.response": 1, "dns.qry.name": "fileshare-old", "dns.qry.type": 1, "dns.a": ["192.168.88.99"] } },
  { us: T0 + 1_400_000, len: 66, eth: ["aa:bb:cc:00:00:10", "02:de:ad:00:00:99"], ip: ["192.168.88.10", "192.168.88.99", 128], tcp: [50200, 445, "S", 0, 0, 0], col: "TCP", info: "50200 → 445 [SYN] Seq=0" },
  { us: T0 + 1_401_000, len: 66, eth: ["02:de:ad:00:00:99", "aa:bb:cc:00:00:10"], ip: ["192.168.88.99", "192.168.88.10", 64], tcp: [445, 50200, "SA", 0, 1, 0], col: "TCP", info: "445 → 50200 [SYN, ACK] Seq=0 Ack=1" },
  { us: T0 + 1_500_000, len: 700, eth: ["aa:bb:cc:00:00:10", "02:de:ad:00:00:99"], ip: ["192.168.88.10", "192.168.88.99", 128], tcp: [50200, 445, "PA", 1, 1, 646], app: ["smb2", "gss-api", "ntlmssp"], col: "SMB2", info: "Session Setup Request, NTLMSSP_AUTH, User: LAB\\p.example", f: { "smb2.cmd": 1, "ntlmssp.messagetype": "0x00000003", "ntlmssp.auth.username": "p.example", "ntlmssp.auth.hostname": "PC-10" } },
];
const REC: PcapRecords = { linktype: "EN10MB", snaplen: 262144, packets: P };

const image: MachineImage = {
  id: "net-tools-test", host: "casebench", user: "analyst", home: "/home/analyst", cwd: "/ev", now: "2026-03-02T10:00:00Z",
  tools: ["zeek-cut", "tshark", "capinfos"],
  files: {
    "/ev/dns.log": { content: ZEEK },
    "/ev/cap.pcap": { content: pcapHeaderBytes(), binary: true, records: REC, size: pcapFileSize(REC), magic: "pcap capture file" },
  },
};

let state: ShellState = createShell(image);
const sh = (line: string) => { const r = run(line, state); state = r.state; return r.output; };

describe("zeek-cut", () => {
  it("cuts columns by name from stdin, in the order asked", () => {
    expect(sh("zeek-cut query id.orig_h < dns.log")).toBe("fileshare-old\t192.168.88.10\nfileshare-old\t192.168.88.10\nintranet.lab.local\t192.168.88.11");
    expect(sh("cat dns.log | zeek-cut answers | sort -u")).toBe("-\n192.168.88.5,192.168.88.6\n192.168.88.99");
  });
  it("-d and -u convert time columns; -D takes a format; -F changes the separator", () => {
    expect(sh("zeek-cut -d ts uid < dns.log | head -1")).toBe("2026-03-02T00:00:00+0000\tCa1");
    expect(sh("zeek-cut -u ts < dns.log | tail -1")).toBe("2026-03-02T00:01:40+0000");
    expect(sh("zeek-cut -D %H:%M:%S ts query < dns.log | head -1")).toBe("00:00:00\tfileshare-old");
    expect(sh("zeek-cut -F , uid id.resp_p < dns.log | head -1")).toBe("Ca1,5355");
  });
  it("-n prints every column except those named; -c keeps the header with only the chosen #fields", () => {
    expect(sh("zeek-cut -n ts uid id.orig_h id.resp_h answers < dns.log | head -1")).toBe("5355\tfileshare-old");
    const c = sh("zeek-cut -c uid query < dns.log").split("\n");
    expect(c[0]).toBe("#separator \\x09");
    expect(c).toContain("#fields\tuid\tquery");
    expect(c).toContain("#types\tstring\tstring");
    expect(c[c.length - 1]).toBe("Ca3\tintranet.lab.local");
  });
  it("behaves like zeek-cut.c: unknown columns are empty, options may follow columns, -m prints bare names", () => {
    expect(sh("zeek-cut uid nosuch query < dns.log | head -1")).toBe("Ca1\t\tfileshare-old");
    expect(sh("zeek-cut -c uid nosuch < dns.log").split("\n")).toContain("#fields\tuid\t");
    expect(sh("zeek-cut uid -F , query < dns.log | head -1")).toBe("Ca1,fileshare-old");
    expect(sh("zeek-cut -c -F , uid query < dns.log").split("\n")).toContain("#fields,uid,query");
    expect(sh("zeek-cut -m uid query < dns.log | head -1")).toBe("uid\tquery");
  });
  it("needs a log on stdin", () => {
    expect(sh("zeek-cut ts dns.log")).toMatch(/standard input/);
  });
});

describe("tshark", () => {
  const C = "cap.pcap";
  it("prints the one-line summary with relative times by default, and absolute UTC with -t ud", () => {
    const lines = sh(`tshark -r ${C}`).split("\n");
    expect(lines).toHaveLength(6);
    expect(lines[0]).toBe("    1   0.000000   192.168.88.10 → 224.0.0.252     LLMNR 74 Standard query 0x1a2b A fileshare-old");
    expect(sh(`tshark -r ${C} -t ud -c 1`)).toMatch(/^    1 2026-03-02 00:00:00\.250000 /);
  });
  it("display filters: protocols, ==, !=, &&, ||, !, contains, matches, CIDR and sets", () => {
    const n = (f: string) => sh(`tshark -r ${C} -Y '${f}'`).split("\n").filter(Boolean).length;
    expect(n("llmnr")).toBe(2);
    expect(n("nbns")).toBe(1);
    expect(n("llmnr || nbns")).toBe(3);
    expect(n("llmnr && dns.flags.response == 1")).toBe(1);
    expect(n("!llmnr")).toBe(4);
    expect(n("ip.addr == 192.168.88.0/24")).toBe(6);
    expect(n("ip.dst == 192.168.88.0/24")).toBe(5);
    expect(n("ip.src != 192.168.88.10")).toBe(2);
    expect(n("dns.qry.name contains \"share\"")).toBe(2);
    expect(n("nbns.name matches \"^fileshare\"")).toBe(1);
    expect(n("eth.src == 02-DE-AD-00-00-99")).toBe(2);
    expect(n("tcp.flags.syn == 1 and tcp.flags.ack == 0")).toBe(1);
    expect(n("ip.dst in {192.168.88.99 224.0.0.252}")).toBe(3);
    expect(n("ntlmssp.messagetype == 0x00000003")).toBe(1);
  });
  it("rejects names that are neither a field nor a protocol, like the real one", () => {
    expect(sh(`tshark -r ${C} -Y 'llmnr.name == x'`)).toMatch(/"llmnr.name" is neither a field nor a protocol name/);
    expect(sh(`tshark -r ${C} -T fields -e nope.field`)).toMatch(/Some fields aren't valid/);
  });
  it("-T fields -e, with -E header and separator; multiple values joined by commas", () => {
    expect(sh(`tshark -r ${C} -Y 'dns.flags.response == 1' -T fields -e ip.src -e eth.src -e dns.a`)).toBe("192.168.88.99\t02:de:ad:00:00:99\t192.168.88.99");
    expect(sh(`tshark -r ${C} -Y ntlmssp -T fields -E header=y -E separator=, -e ntlmssp.auth.username -e ip.addr`)).toBe("ntlmssp.auth.username,ip.addr\np.example,192.168.88.10,192.168.88.99");
    expect(sh(`tshark -r ${C} -c 1 -T fields -e frame.time -e frame.protocols`)).toBe("Mar  2, 2026 00:00:00.250000000 UTC\teth:ethertype:ip:udp:llmnr");
  });
  it("-q -z conv,ip and endpoints,ip", () => {
    const conv = sh(`tshark -r ${C} -q -z conv,ip`).split("\n");
    expect(conv[1]).toBe("IPv4 Conversations");
    expect(conv[2]).toBe("Filter:<No Filter>");
    expect(conv[5]).toMatch(/^192\.168\.88\.99 +<-> 192\.168\.88\.10 +2 766 bytes +2 156 bytes +4 922 bytes +0\.850000000 +0\.4000$/);
    const ep = sh(`tshark -r ${C} -q -z endpoints,ip`).split("\n");
    expect(ep[1]).toBe("IPv4 Endpoints");
    expect(ep[4]).toMatch(/^192\.168\.88\.10 {6,}6 +\d+ +\d+ +\d+ +\d+ +\d+   $/);
    const phs = sh(`tshark -r ${C} -q -z io,phs`).split("\n");
    expect(phs[0]).toBe("");
    expect(phs[1]).toMatch(/^=+$/);
    expect(phs[5]).toMatch(/^eth {38}frames:6 bytes:\d+$/);
  });
  it("-c counts packets read, before -Y, like tshark 3.6", () => {
    expect(sh(`tshark -r ${C} -Y nbns -c 1`)).toBe("");
    expect(sh(`tshark -r ${C} -Y nbns -c 2`)).toMatch(/NBNS/);
  });
  it("errors like tshark for a missing file and capture filters", () => {
    expect(sh("tshark -r nothere.pcap")).toMatch(/doesn't exist/);
    expect(sh(`tshark -r ${C} port 53`)).toMatch(/capture filter/);
  });
});

describe("capinfos", () => {
  it("reports count, duration and the time span", () => {
    const out = sh("capinfos cap.pcap");
    expect(out).toMatch(/^File name: +cap\.pcap$/m);
    expect(out).toMatch(/^Number of packets: +6$/m);
    expect(out).toMatch(/^Capture duration: +1\.250000 seconds$/m);
    // capinfos.c 3.6.2 labels and hash set.
    expect(out).toMatch(/^First packet time:   2026-03-02 00:00:00\.250000$/m);
    expect(out).toMatch(/^Last packet time:    2026-03-02 00:00:01\.500000$/m);
    expect(out).toMatch(/^File timestamp precision:  microseconds \(6\)$/m);
    expect(out).toMatch(/^SHA256: +[0-9a-f]{64}\nRIPEMD160: +[0-9a-f]{40}\nSHA1: +[0-9a-f]{40}$/m);
    expect(out).toMatch(/^Data byte rate: +[\d,]+ bytes\/s$/m);
    expect(out).toMatch(/^Average packet rate: +\d+ packets\/s$/m);
    expect(sh("capinfos -c cap.pcap")).toBe("File name:           cap.pcap\nNumber of packets:   6");
  });
  it("formats sizes the way Wireshark does", () => {
    expect(sizeStr(9_999)).toBe("9,999 bytes");
    expect(sizeStr(12_345)).toBe("12 kB");
    expect(sizeStr(10_999)).toBe("10 kB");
    expect(sizeStr(9_999_999)).toBe("9,999 kB");
    expect(sizeStr(10_000_000)).toBe("10 MB");
  });
});
