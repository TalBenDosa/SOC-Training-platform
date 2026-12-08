import { describe, it, expect } from "vitest";
import { createShell, run, complete, prompt } from "./shell";
import type { MachineImage, ShellState, UtmpRecord } from "./types";
import { md5, sha1, sha256, utf8 } from "./bytes";

const AUTH = [
  "Nov 17 01:14:02 bastion sshd[2001]: Invalid user oracle from 203.0.113.47 port 51334",
  "Nov 17 01:14:04 bastion sshd[2001]: Failed password for invalid user oracle from 203.0.113.47 port 51334 ssh2",
  "Nov 17 01:14:09 bastion sshd[2004]: Failed password for root from 203.0.113.52 port 40112 ssh2",
  "Nov 17 01:14:15 bastion sshd[2007]: Failed password for root from 203.0.113.47 port 51340 ssh2",
  "Nov 17 01:14:20 bastion sshd[2009]: Failed password for svc-x from 203.0.113.47 port 51342 ssh2",
  "Nov 17 02:00:01 bastion CRON[2100]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)",
  "Nov 17 03:05:52 bastion sshd[2200]: Accepted password for svc-x from 203.0.113.52 port 40200 ssh2",
  "Nov  8 04:12:43 bastion sshd[792]: Server listening on 0.0.0.0 port 22.",
].join("\n") + "\n";

const WTMP: UtmpRecord[] = [
  { type: "BOOT_TIME", user: "reboot", tty: "~", host: "5.15.0-88-generic", time: "2026-11-08T04:12:33Z" },
  { type: "USER_PROCESS", user: "admin.okafor", tty: "pts/0", host: "192.168.40.17", login: "2026-11-17T02:57:58Z", logout: "2026-11-17T03:47:20Z", pid: 3001 },
  { type: "USER_PROCESS", user: "svc-x", tty: "pts/1", host: "203.0.113.118", login: "2026-11-17T03:21:09Z", logout: "2026-11-17T04:07:45Z", pid: 3100 },
  { type: "USER_PROCESS", user: "admin.vandenberg", tty: "pts/0", host: "192.168.10.62", login: "2026-11-17T09:05:12Z", logout: null, pid: 3900 },
];

const IMAGE: MachineImage = {
  id: "test", host: "casebench", user: "analyst", home: "/home/analyst", cwd: "/cases/t", now: "2026-11-17T10:42:00Z",
  tools: ["last", "lastb", "utmpdump"],
  dirs: { "/tmp": {}, "/home/analyst": {} },
  files: {
    "/cases/t/var/log/auth.log": { content: AUTH, owner: "syslog:adm", mode: "-rw-r-----", mtime: "2026-11-17T09:14:22Z" },
    "/cases/t/var/log/auth.log.2.gz": { content: "Nov  1 00:00:01 bastion CRON[1]: old line\n", mtime: "2026-11-08T00:00:01Z", size: 1234 },
    "/cases/t/var/log/wtmp": { content: "", encoding: "utmp", records: WTMP, owner: "root:utmp", mode: "-rw-rw-r--", mtime: "2026-11-17T09:05:12Z" },
    "/cases/t/etc/passwd": { content: "root:x:0:0:root:/root:/bin/bash\nsvc-x:x:1003:1003::/home/svc-x:/bin/bash\n" },
    "/cases/t/README.txt": { content: "hello world\n" },
    "/cases/t/home/svc-x/.bash_history": { content: "id\nsudo -l\n", owner: "svc-x" },
    "/cases/t/data.csv": { content: "b,2\na,10\nc,1\na,3\n" },
  },
};

function sh(lines: string[], start?: ShellState): { out: string[]; state: ShellState } {
  let state = start ?? createShell(IMAGE);
  const out: string[] = [];
  for (const l of lines) { const r = run(l, state); out.push(r.output); state = r.state; }
  return { out, state };
}
const one = (line: string) => sh([line]).out[0];

describe("shell: the classic log pipeline", () => {
  it("grep | awk | sort | uniq -c | sort -nr | head", () => {
    expect(one(`grep "Failed password" var/log/auth.log | awk '{print $11}' | sort | uniq -c | sort -nr | head`)).toBe(
      ["      2 203.0.113.47", "      1 oracle", "      1 203.0.113.52"].join("\n"));
  });
  it("invalid-user lines shift the fields: $(NF-3) is the IP on both", () => {
    expect(one(`grep "Failed password" var/log/auth.log | awk '{print $(NF-3)}' | sort -u`)).toBe("203.0.113.47\n203.0.113.52");
  });
  it("awk arrays, for-in, printf and END", () => {
    expect(one(`awk '/Failed/ {n[$(NF-3)]++} END {for (ip in n) printf "%s %d\\n", ip, n[ip]}' var/log/auth.log | sort`)).toBe("203.0.113.47 3\n203.0.113.52 1");
  });
  it("awk -F, NR, NF, comparisons, string vs number", () => {
    expect(one(`awk -F, '$2 > 2 {print NR": "$1}' data.csv`)).toBe("2: a\n4: a");
    expect(one(`awk -F, '{s+=$2} END {print s, NR, NF}' data.csv`)).toBe("16 4 2");
    expect(one(`echo "a b c" | awk '{$2="X"; print; print NF}'`)).toBe("a X c\n3");
    expect(one(`awk 'BEGIN { x = 1; if (x == 1) print "one"; else print "other" }'`)).toBe("one");
    expect(one(`echo "10 9" | awk '{ print ($1 > $2) }'`)).toBe("1");
    expect(one(`awk 'BEGIN { print length("abc"), substr("hello", 2, 3), index("hello","l"), toupper("x") }'`)).toBe("3 ell 3 X");
    expect(one(`echo "a-b-c" | awk '{ n = split($0, p, "-"); print n, p[3]; gsub(/-/, "+"); print }'`)).toBe("3 c\na+b+c");
  });
  it("awk syntax errors read like mawk", () => {
    expect(one(`awk '{print $1' data.csv`)).toMatch(/^awk: line 1: syntax error at or near/);
  });
});

describe("shell: quoting, variables, lists", () => {
  it("single and double quotes and escapes", () => {
    expect(one(`echo 'a  b' "c  d" e\\ f`)).toBe("a  b c  d e f");
    expect(one(`echo "$HOME" '$HOME'`)).toBe("/home/analyst $HOME");
    expect(one(`echo "unterminated`)).toMatch(/unexpected EOF while looking for matching/);
  });
  it("variables, && and ||, $?", () => {
    expect(sh(["L=var/log/auth.log", "grep -c Accepted $L"]).out[1]).toBe("1");
    expect(one(`grep -q nothing-here README.txt && echo yes || echo no`)).toBe("no");
    expect(sh(["false", "echo $?"]).out[1]).toBe("1");
    expect(one(`echo one; echo two`)).toBe("one\ntwo");
  });
  it("globbing on paths", () => {
    expect(one(`ls var/log/auth*`)).toBe("var/log/auth.log  var/log/auth.log.2.gz");
    expect(one(`ls var/log/auth* | cat`)).toBe("var/log/auth.log\nvar/log/auth.log.2.gz");
    expect(one(`echo var/log/*.gz`)).toBe("var/log/auth.log.2.gz");
    expect(one(`echo "var/log/*"`)).toBe("var/log/*");
  });
  it("unknown command, syntax errors", () => {
    expect(one(`frobnicate now`)).toBe("bash: frobnicate: command not found");
    expect(one(`| grep x`)).toBe("bash: syntax error near unexpected token `|'");
    expect(one(`curl http://x.example`)).toMatch(/network tools are disabled/);
  });
});

describe("shell: redirection", () => {
  it("writing outside /tmp is refused like a read-only mount", () => {
    expect(one(`echo hi > notes.txt`)).toBe("bash: notes.txt: Read-only file system");
    expect(one(`echo hi > /nowhere/x`)).toBe("bash: /nowhere/x: No such file or directory");
  });
  it("/tmp keeps files for the session; >> appends; 2>/dev/null drops errors", () => {
    const { out } = sh([`grep Accepted var/log/auth.log > /tmp/acc.txt`, `echo more >> /tmp/acc.txt`, `wc -l /tmp/acc.txt`, `cat missing 2>/dev/null; echo done`, `ls /tmp`]);
    expect(out[0]).toBe("");
    expect(out[2]).toBe("2 /tmp/acc.txt");
    expect(out[3]).toBe("done");
    expect(out[4]).toBe("acc.txt");
  });
  it("2>&1 sends errors down the pipe", () => {
    expect(one(`cat missing 2>&1 | wc -l`)).toBe("1");
  });
});

describe("shell: coreutils", () => {
  it("cut, sort -t -k, uniq -c, wc", () => {
    expect(one(`cut -d, -f1 data.csv | sort | uniq -c`)).toBe("      2 a\n      1 b\n      1 c");
    expect(one(`sort -t, -k2,2n data.csv`)).toBe("c,1\nb,2\na,3\na,10");
    expect(one(`sort -t, -k2nr data.csv | head -1`)).toBe("a,10");
    expect(one(`wc -l data.csv`)).toBe("4 data.csv");
    expect(one(`cat data.csv | wc -l`)).toBe("4");
    expect(one(`wc data.csv README.txt`)).toBe(" 4  4 17 data.csv\n 1  2 12 README.txt\n 5  6 29 total");
  });
  it("head/tail forms", () => {
    expect(one(`head -n 2 data.csv`)).toBe("b,2\na,10");
    expect(one(`head -1 data.csv`)).toBe("b,2");
    expect(one(`tail -n +3 data.csv`)).toBe("c,1\na,3");
    expect(one(`tail -2 data.csv`)).toBe("c,1\na,3");
  });
  it("grep flags", () => {
    expect(one(`grep -c "Failed password" var/log/auth.log`)).toBe("4");
    expect(one(`grep -ci "failed PASSWORD" var/log/auth.log`)).toBe("4");
    expect(one(`grep -n Accepted var/log/auth.log`)).toMatch(/^7:Nov 17 03:05:52/);
    expect(one(`grep -oE "([0-9]{1,3}\\.){3}[0-9]{1,3}" var/log/auth.log | sort -u | head -2`)).toBe("0.0.0.0\n203.0.113.47");
    expect(one(`grep -v sshd var/log/auth.log | wc -l`)).toBe("1");
    expect(one(`grep -w root var/log/auth.log | wc -l`)).toBe("3");
    expect(one(`grep -e oracle -e svc-x var/log/auth.log | wc -l`)).toBe("4");
    expect(one(`grep -A1 "Invalid user" var/log/auth.log`)).toBe(AUTH.split("\n").slice(0, 2).join("\n"));
    expect(one(`grep -rl svc-x .`)).toBe("./etc/passwd\n./var/log/auth.log\n./var/log/wtmp");
    expect(one(`grep -rl svc-x`)).toBe("etc/passwd\nvar/log/auth.log\nvar/log/wtmp");
    expect(one(`grep x nothing.txt`)).toBe("grep: nothing.txt: No such file or directory");
    expect(one(`grep -i "user oracle" var/log/auth.log var/log/wtmp`)).toMatch(/^var\/log\/auth.log:Nov 17 01:14:02/);
  });
  it("zcat and zgrep read rotated logs; cat refuses them", () => {
    expect(one(`zcat var/log/auth.log.2.gz`)).toBe("Nov  1 00:00:01 bastion CRON[1]: old line");
    expect(one(`zgrep -c CRON var/log/auth.log.2.gz`)).toBe("1");
    expect(one(`cat var/log/auth.log.2.gz`)).toMatch(/gzip-compressed file, not shown/);
  });
  it("tr, sed, find, file", () => {
    expect(one(`echo "Hello  World" | tr -s ' ' | tr 'a-z' 'A-Z'`)).toBe("HELLO WORLD");
    expect(one(`echo "a1b2" | tr -d '[:digit:]'`)).toBe("ab");
    expect(one(`sed -n '2p' data.csv`)).toBe("a,10");
    expect(one(`sed 's/a/Z/g' data.csv | head -2`)).toBe("b,2\nZ,10");
    expect(one(`sed -E 's/([a-z]),([0-9]+)/\\2:\\1/' data.csv | head -1`)).toBe("2:b");
    expect(one(`find . -name "*.log*"`)).toBe("./var/log/auth.log\n./var/log/auth.log.2.gz");
    expect(one(`find home -type f`)).toBe("home/svc-x/.bash_history");
    expect(one(`find var -newermt "2026-11-17 09:10" -type f`)).toBe("var/log/auth.log");
    expect(one(`file README.txt var/log/wtmp var/log/auth.log.2.gz`).split("\n")[0]).toBe("README.txt:            ASCII text");
    expect(one(`file -b var/log/wtmp`)).toBe("data");
  });
  it("ls -l is realistic", () => {
    const out = one(`ls -l var/log`);
    expect(out.split("\n")[0]).toMatch(/^total \d+$/);
    expect(out).toContain("-rw-r----- 1 syslog adm  ");
    expect(out).toMatch(/Nov 17 09:14 auth\.log$/m);
    expect(one(`ls -la home/svc-x`)).toMatch(/^total/);
    expect(one(`ls nope`)).toBe("ls: cannot access 'nope': No such file or directory");
  });
  it("hashes are real digests", () => {
    const text = "hello world\n";
    expect(one(`sha256sum README.txt`)).toBe(`${sha256(utf8(text))}  README.txt`);
    expect(sha256(utf8("abc"))).toBe("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    expect(sha1(utf8("abc"))).toBe("a9993e364706816aba3e25717850c26c9cd0d89d");
    expect(md5(utf8("abc"))).toBe("900150983cd24fb0d6963f7d28e17f72");
    expect(md5(utf8(""))).toBe("d41d8cd98f00b204e9800998ecf8427e");
    expect(one(`echo -n abc | md5sum`)).toBe("900150983cd24fb0d6963f7d28e17f72  -");
  });
  it("base64, strings, xxd", () => {
    expect(one(`echo -n "hi there" | base64`)).toBe("aGkgdGhlcmU=");
    expect(one(`echo aGkgdGhlcmU= | base64 -d`)).toBe("hi there");
    expect(one(`strings var/log/wtmp | grep -c 203.0.113.118`)).toBe("1");
    expect(one(`xxd -l 16 var/log/wtmp`)).toBe("00000000: 0200 0000 0000 0000 7e00 0000 0000 0000  ........~.......");
  });
  it("cat on a binary file prints a notice, not bytes", () => {
    expect(one(`cat var/log/wtmp`)).toMatch(/binary file, not shown/);
  });
  it("cd, pwd, history, prompt", () => {
    const { out, state } = sh(["cd var/log", "pwd", "cd ..", "cd nope", "history 2"]);
    expect(out[1]).toBe("/cases/t/var/log");
    expect(out[3]).toBe("bash: cd: nope: No such file or directory");
    expect(out[4]).toBe("    4  cd nope\n    5  history 2");
    expect(prompt(state)).toBe("analyst@casebench:/cases/t/var$");
  });
  it("output is capped", () => {
    const big: MachineImage = { ...IMAGE, files: { ...IMAGE.files, "/cases/t/big": { content: Array.from({ length: 5000 }, (_, i) => `l${i}`).join("\n") + "\n" } } };
    const out = run("cat big", createShell(big)).output;
    expect(out.split("\n").length).toBe(3001);
    expect(out).toMatch(/output truncated: 2000 more lines/);
  });
});

describe("domain tools: last, lastb, utmpdump", () => {
  it("last -f prints util-linux format, newest first, with the trailer", () => {
    expect(one(`last -f var/log/wtmp`)).toBe([
      "admin.va pts/0        192.168.10.62    Tue Nov 17 09:05   still logged in",
      "svc-x    pts/1        203.0.113.118    Tue Nov 17 03:21 - 04:07  (00:46)",
      "admin.ok pts/0        192.168.40.17    Tue Nov 17 02:57 - 03:47  (00:49)",
      "reboot   system boot  5.15.0-88-generi Sun Nov  8 04:12   still running",
      "",
      "wtmp begins Sun Nov  8 04:12:33 2026",
    ].join("\n"));
  });
  it("last -F full times, -w full names, -i addresses, user filter", () => {
    expect(one(`last -F -f var/log/wtmp svc-x`).split("\n")[0]).toBe("svc-x    pts/1        203.0.113.118    Tue Nov 17 03:21:09 2026 - Tue Nov 17 04:07:45 2026  (00:46)");
    expect(one(`last -w -f var/log/wtmp admin.okafor`).split("\n")[0]).toBe("admin.okafor pts/0        192.168.40.17    Tue Nov 17 02:57 - 03:47  (00:49)");
    expect(one(`last -i -f var/log/wtmp reboot`).split("\n")[0]).toBe("reboot   system boot  0.0.0.0          Sun Nov  8 04:12   still running");
  });
  it("last without -f looks for the workstation's own wtmp", () => {
    expect(one(`last`)).toBe("last: cannot open /var/log/wtmp: No such file or directory");
  });
  it("utmpdump shows the raw records", () => {
    const out = one(`utmpdump var/log/wtmp 2>/dev/null`).split("\n");
    expect(out[0]).toMatch(/^\[2\] \[00000\] \[~~  \] \[reboot  \] \[~           \] \[5\.15\.0-88-generic   \] \[0\.0\.0\.0        \] \[2026-11-08T04:12:33,\d{6}\+00:00\]$/);
    expect(out.find(l => l.includes("203.0.113.118"))).toMatch(/^\[7\] \[03100\] \[ts\/1\] \[svc-x   \] \[pts\/1       \] \[203\.0\.113\.118       \] \[203\.0\.113\.118  \] \[2026-11-17T03:21:09,/);
    expect(out.filter(l => l.startsWith("[8]")).length).toBe(2);
  });
  it("tools an image did not opt into are not there", () => {
    const bare = { ...IMAGE, tools: [] };
    expect(run("last -f var/log/wtmp", createShell(bare)).output).toBe("bash: last: command not found");
  });
});

describe("tab completion", () => {
  it("completes paths and commands", () => {
    const s = createShell(IMAGE);
    expect(complete("cat var/lo", s).line).toBe("cat var/log/");
    expect(complete("cat var/log/a", s).line).toBe("cat var/log/auth.log");
    expect(complete("cat var/log/auth.log", s).options).toEqual(["auth.log", "auth.log.2.gz"]);
    expect(complete("utmpd", s).line).toBe("utmpdump ");
  });
});
