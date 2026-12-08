/**
 * Learning Rooms -- Batch 56
 *
 * Rooms in this batch:
 *  1. cold-bastion -- Cold Bastion: Investigating an SSH Spray on a Linux Jump Host
 *
 * The first room on the analysis workstation (src/lib/machine): a terminal that
 * behaves like a Linux analysis box, running in the browser over the triage
 * collection from MedCore's jump host (image "cold-bastion",
 * src/lib/missions/machines/coldBastion.ts). The learner works the case with real
 * text tools (grep, awk, sort, uniq, last, find) and types what the evidence
 * shows; the server grades it (missions in src/lib/missions/rooms/coldBastion.ts).
 *
 * LOG RULES: every log line in the image is in Ubuntu 22.04's own syslog format;
 * readings use other hosts and other addresses for their examples, never the case's.
 */
import { COLD_BASTION_M1, COLD_BASTION_M2, COLD_BASTION_M3, COLD_BASTION_M4 } from "@/lib/missions/rooms/coldBastion";

export const roomsBatch56 = [
  {
    id: "cold-bastion",
    title: "Cold Bastion: Investigating an SSH Spray on a Linux Jump Host",
    description: "Work a real Linux case on your own analysis workstation: a terminal over the triage collection from a hospital's SSH jump host. Separate a password spray from internet noise with grep, awk, sort and uniq, find the password that worked, rebuild the session from wtmp, follow the sudo path to root and find every way back in the attacker left.",
    difficulty: "intermediate" as const,
    category: "Incident Response",
    estimatedMinutes: 80,
    xp: 305,
    icon: "🧊",
    prerequisites: ["linux-log-analysis", "persistence-mechanisms"],
    tasks: [
      {
        type: "reading" as const,
        id: "cold-bastion-r1",
        heading: "The Case Letter",
        content: `**What this room is.** A Linux incident investigation worked the way an analyst really works one: on an analysis workstation, over a copy of the evidence, with command-line text tools. The goal is to come out able to take a triage collection from a Linux host and answer, with proof, who got in, how, what they did and what they left behind.

**From:** Noor Willems, Incident Response Lead, MedCore Regional Hospital
**To:** you
**Case:** IR-2026-1117, mc-bastion-01

Good morning. You are on this one with me.

**The host.** mc-bastion-01 is our SSH jump host: Ubuntu 22.04, the one box IT logs in to before they reach the clinical networks (the EMR, PACS and lab systems). It also has a public address, because three clinical device vendors connect to it for remote support. That makes it the most valuable Linux machine we have, and the most exposed.

**What we know.**
- At 01:20 UTC on Tuesday 17 November, monitoring raised an alert for a spike of failed SSH logins on mc-bastion-01. It auto-closed at 03:30 when the failures stopped. Nobody looked at it overnight.
- Separately, our on-call admin, Chidi Okafor, was paged at 02:50 for a disk-space alert on the same host. He says he logged in from home over the VPN at about three, cleared some cache, and noticed nothing unusual.
- At 09:06 this morning Joris van den Berg (IT infrastructure) ran our triage collector on the host and copied the results to your workstation. The host is still up and still in service.

**What I need from you, in this order.**
1. The spray: which hosts ran it, and how many accounts it tried.
2. Whether it worked: which account, when, from where, and what that session looked like.
3. If someone got in: how far (did they get root, and how).
4. Everything they left behind to come back.
5. A finding the change board can act on at noon, mapped to ATT&CK.

**The evidence** is mounted read-only at /cases/cold-bastion on your workstation. Start with README.txt: it lists what was collected and MedCore's address ranges. In short:
- var/log/auth.log, auth.log.1, auth.log.2.gz: the authentication log, rotated weekly.
- var/log/wtmp and var/log/btmp: the binary login records (successful and failed).
- etc/: passwd, group, sudoers and sudoers.d, sshd_config, the cron files.
- home/*/.bash_history and home/*/.ssh/, root/.bash_history, and the users' crontabs.

**Time.** The host runs UTC and so does everything in the collection. Answer in UTC.

**Rules of the house.** Work on the copy, never on the live host. Write scratch files to /tmp on your workstation; the evidence cannot be changed, and that is on purpose. Do not fetch any address you find in the evidence: an analysis box that talks to the attacker's server tells them you are looking.

Thank you. Shout when you have the spray.`,
      },
      {
        type: "reading" as const,
        id: "cold-bastion-r2",
        heading: "Your Tools for This Evidence",
        content: `**What this reading covers.** The few log messages and tools this case turns on: what sshd, sudo and the account tools write to auth.log, how to count with grep, awk, sort and uniq, and how to read the binary login records with last. The examples use a different host (web-07) and different addresses from the case.

### auth.log: the messages that matter

Every line has the same front: \`Mmm dd HH:MM:SS host program[pid]: message\`. The day is padded with a space (\`Nov  8\`), the year and time zone are not written (the README tells you: UTC), and the pid ties together all lines of one connection.

| Message | Means |
|---|---|
| \`Failed password for alice from IP port P ssh2\` | a wrong password for an account that exists |
| \`Invalid user bob from IP port P\` then \`Failed password for invalid user bob from IP ...\` | a name that does not exist on this host |
| \`Accepted password for alice from IP ...\` | a successful password login |
| \`Accepted publickey for alice from IP ... ED25519 SHA256:...\` | a successful key login (the fingerprint names the key) |
| \`Connection closed by authenticating user alice IP port P [preauth]\` | the client hung up before logging in |
| \`pam_unix(sshd:session): session opened for user alice(uid=1001) by (uid=0)\` | the session starts; \`closed\` when it ends |
| \`systemd-logind[..]: New session 12 of user alice.\` | the session number for that login |
| \`sudo:   alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/apt update\` | a command run as root; \`TTY=unknown\` means no terminal (a script) |
| \`useradd[..]: new user: name=...\`, \`usermod[..]: add 'x' to group 'y'\`, \`passwd[..]: ... password changed for x\` | account changes |
| \`CRON[..]: pam_unix(cron:session): session opened for user root\` | a scheduled job started for that user |

### Fields move: count from the end

\`awk\` splits a line on runs of spaces and numbers the pieces $1, $2, and so on ($NF is the last). On a \`Failed password for alice from 192.0.2.200 port 51022 ssh2\` line the address is field 11. On a \`Failed password for invalid user bob from 192.0.2.200 ...\` line, the words \`invalid user\` push it to field 13. Counting from the end works for both: the address is always \`$(NF-3)\`. Another way is to delete the two words first with \`sed 's/invalid user //'\`, after which the user name is always field 9.

### The counting idiom

Filter, cut out one field, sort, count, sort by the count:

\`\`\`
grep 'Failed password' auth.log | awk '{print $(NF-3)}' | sort | uniq -c | sort -nr | head
     41 192.0.2.200
      3 10.4.4.21
\`\`\`

\`uniq -c\` only merges lines that are next to each other, which is why \`sort\` comes first. \`sort -u\` lists distinct values; add \`| wc -l\` to count them. Rotated logs that end in .gz are compressed: read them with \`zcat\` or \`zgrep\`.

### wtmp and btmp: the binary login records

wtmp holds one record for every login that got a terminal and one for every logout, plus reboots. btmp holds failed logins. They are binary, so \`cat\` shows nothing useful. On the analysis box, point the tools at the copies with \`-f\`:

\`\`\`
last -f var/log/wtmp
alice    pts/0        10.4.4.21        Mon Nov  9 10:02 - 11:30  (01:28)
reboot   system boot  5.15.0-88-generi Sun Nov  8 04:12   still running
\`\`\`

The columns: user, terminal (pts/N), source address, login, logout, and the duration as (hours:minutes). \`still logged in\` means no logout record yet. \`last\` cuts names to 8 characters: add \`-w\` for full names and \`-F\` for full times with seconds. \`lastb -f var/log/btmp\` lists failed logins the same way, and \`utmpdump\` prints every raw record.

A login without a terminal (a script that runs one command, or a tool that only checks a password) appears in auth.log but not in wtmp. When the two sources disagree, that difference is evidence too.

### Files and their times

\`ls -la\` shows owner, mode and the last-modified time; \`ls -lt\` sorts newest first. \`find . -newermt '2026-11-09 06:00' -type f\` lists every file changed after a moment. On Linux, the usual places to keep a way back in are the authorized_keys files under ~/.ssh, /etc/cron.d, /etc/crontab and the users' crontabs in /var/spool/cron/crontabs, and /etc/sudoers.d.

A cron line is five time fields (minute, hour, day of month, month, day of week), then, in /etc/crontab and /etc/cron.d only, the user, then the command. \`*/20\` in the minute field means every 20 minutes.

A sudo rule that allows a program which can run another program (an editor, a pager, a scripting tool, a file-search tool with an execute option) is a root shell: \`sudo awk 'BEGIN {system("/bin/bash")}'\` starts bash as root.

### The workstation

Type \`help\` for the tool list. Up and Down walk your history, Tab completes a path, and a click on a file in the evidence tree puts its path at the prompt. Each step offers a few starting commands: they type the command for you, and you still press Enter.

### Why this matters in an investigation

- **The question it answers:** did the spray get in, with which account, from which address, and what did that session do?
- **Where it shows in evidence:** auth.log lines (Failed password, Invalid user, Accepted password or publickey) with the user and source IP; btmp for failures (lastb) and wtmp for sessions (last); file times on ~/.ssh/authorized_keys and other changed files.
- **What you do next:** take the source IP and the account that succeeded, search every other host's logs for them, and check what that session changed.
- **Classic pitfall:** counting fields from the start of a line. Messages such as 'Invalid user' shift the fields, so count from the end, or the user and IP columns come out wrong.`,
        checkpoint: {
          question: "You have a copy of a host's wtmp at var/log/wtmp. Which command lists its logins?",
          options: [
            "cat var/log/wtmp | grep pts",
            "last -f var/log/wtmp",
            "last var/log/wtmp",
            "tail -n 20 var/log/wtmp",
          ],
          answer: 1,
          explanation: "wtmp is binary, so `last` has to read it, and `-f` points it at the copy. `last var/log/wtmp` treats the path as a user name to filter on and reads the analysis box's own /var/log/wtmp instead. `cat ... | grep pts` and `tail` print raw bytes: the record layout is lost, and with it the login and logout times.",
        },
      },
      {
        type: "question" as const,
        id: "cold-bastion-q1",
        question: "On another host you run `grep 'Failed password' auth.log | awk '{print $11}'`. The output mixes IP addresses with words such as `oracle` and `test`. Why?",
        options: [
          "awk splits on single spaces, so the double space in a date such as Nov  8 shifts every field by one",
          "On lines for names that do not exist, the words invalid user push the address from field 11 to 13",
          "grep also matched the pam_unix lines, and those lines carry the user name in field 11",
          "sshd writes the source address before the user name when the account does not exist",
        ],
        answer: 1,
        explanation: "A `Failed password for invalid user oracle from ...` line has two extra words, so field 11 is the user name and the address is field 13; counting from the end (`$(NF-3)`) or removing `invalid user ` first fixes it. awk's default splitting treats a run of spaces as one separator, so the padded day does not shift anything. pam_unix lines say `authentication failure`, not `Failed password`, so grep never matched them. sshd keeps the same order on both kinds of line: the name, then `from`, then the address.",
        xp: 30,
      },
      COLD_BASTION_M1,
      COLD_BASTION_M2,
      COLD_BASTION_M3,
      COLD_BASTION_M4,
    ],
  },
];
