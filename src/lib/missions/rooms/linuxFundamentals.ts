/**
 * linux-fundamentals, signature exercise (room review wave 2): "Find the Way Back In".
 * The learner reads the listings a responder pulls from a Linux web server (cron files, the
 * SUID list, the account list, SSH key files) and names each way the intruder can come back.
 * Replaces linux-fund-q1 (SUID meaning, given in the question), linux-fund-q3 (cron line,
 * given in the question) and linux-fund-flag1 (re-reading a uid from the log task).
 *
 * Sources: crontab(5) and find(1) man pages; Debian cron.d layout (user field in system crontabs);
 * MITRE ATT&CK T1053.003 (Cron), T1548.001 (Setuid and Setgid), T1098.004 (SSH Authorized Keys).
 */
import type { MissionTask } from "../types";

export const LINUX_FUND_PERSISTENCE: MissionTask = {
  type: "mission",
  id: "linux-fund-m1",
  heading: "Find the Way Back In: web-srv-01's Listings",
  mentor: "Omar Haddad",
  story: "The web team patched the upload bug on web-srv-01 this morning and wants to call it closed. Omar is not convinced: the access log shows a web shell ran commands at 03:10 last night. He pulled the listings a responder always pulls and pasted them into the case. \"Patching the door does not help if they built another one. Read these and tell me every way back in.\"",
  objective: "Find the scheduled job, the privilege backdoor and the SSH key the intruder left on web-srv-01.",
  artifacts: [
    {
      id: "lf-m1-cron", title: "ls -la /etc/cron.d/ and the content of each file", format: "mono",
      body: [
        "$ ls -la /etc/cron.d/",
        "total 32",
        "drwxr-xr-x   2 root root 4096 May 12 03:14 .",
        "drwxr-xr-x 104 root root 4096 May 12 03:17 ..",
        "-rw-r--r--   1 root root  102 Feb  3  2025 .placeholder",
        "-rw-r--r--   1 root root  201 Mar 18  2025 certbot",
        "-rw-r--r--   1 root root  396 Jan 22  2025 e2scrub_all",
        "-rw-r--r--   1 root root  712 Jan 22  2025 php",
        "-rw-r--r--   1 root root   70 May 12 03:14 php-sessionclean",
        "",
        "$ cat /etc/cron.d/certbot",
        "0 */12 * * * root test -x /usr/bin/certbot -a \\! -d /run/systemd/system && perl -e 'sleep int(rand(43200))' && certbot -q renew",
        "$ cat /etc/cron.d/e2scrub_all",
        "30 3 * * 0 root test -e /run/systemd/system || SERVICE_MODE=1 /usr/lib/x86_64-linux-gnu/e2fsprogs/e2scrub_all_cron",
        "$ cat /etc/cron.d/php",
        "09,39 *     * * *     root   [ -x /usr/lib/php/sessionclean ] && if [ ! -d /run/systemd/system ]; then /usr/lib/php/sessionclean; fi",
        "$ cat /etc/cron.d/php-sessionclean",
        "*/10 * * * * www-data /var/tmp/.php-sess/sessclean >/dev/null 2>&1",
      ].join("\n"),
    },
    {
      id: "lf-m1-suid", title: "find / -perm -4000 -type f 2>/dev/null, and ls -la of the odd directory", format: "mono",
      body: [
        "$ find / -perm -4000 -type f 2>/dev/null",
        "/usr/bin/chfn",
        "/usr/bin/gpasswd",
        "/usr/bin/mount",
        "/usr/bin/newgrp",
        "/usr/bin/passwd",
        "/usr/bin/su",
        "/usr/bin/sudo",
        "/usr/bin/umount",
        "/usr/bin/chsh",
        "/usr/lib/openssh/ssh-keysign",
        "/usr/lib/dbus-1.0/dbus-daemon-launch-helper",
        "/var/tmp/.php-sess/bash",
        "",
        "$ ls -la /var/tmp/.php-sess/",
        "total 1384",
        "drwxr-xr-x 2 www-data www-data    4096 May 12 03:13 .",
        "drwxrwxrwt 9 root     root        4096 May 12 03:12 ..",
        "-rwsr-xr-x 1 root     root     1396520 May 12 03:12 bash",
        "-rwxr-xr-x 1 www-data www-data   14328 May 12 03:13 sessclean",
      ].join("\n"),
    },
    {
      id: "lf-m1-ssh", title: "/etc/passwd (accounts with a login shell) and every authorized_keys file", format: "mono",
      body: [
        "$ grep -v -E 'nologin|/bin/false|/bin/sync' /etc/passwd",
        "root:x:0:0:root:/root:/bin/bash",
        "editor:x:1001:1001:Web Editor,,,:/home/editor:/bin/bash",
        "mediasync:x:1002:1002:CMS media sync,,,:/home/mediasync:/bin/bash",
        "",
        "$ ls -la /root/.ssh/ /home/*/.ssh/",
        "/root/.ssh/:",
        "-rw------- 1 root      root       0 Sep  4  2024 authorized_keys",
        "/home/editor/.ssh/:",
        "-rw------- 1 editor    editor   399 Oct 14  2024 authorized_keys",
        "/home/mediasync/.ssh/:",
        "-rw------- 1 mediasync mediasync 806 May 12 03:16 authorized_keys",
        "",
        "$ cat /home/editor/.ssh/authorized_keys",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKq2v8XG1d9m3uY4rWb7lZp0Qh5nT2aVJcE6s1oFz8yR editor@bw-mac-114",
        "$ cat /home/mediasync/.ssh/authorized_keys",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIM4c1pQyT7wR2uE9vX0bN6aJ3hK8sL5dF1gZ2mC4nB7x cms-sync@bw-cms-01",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB9tW2yX5qR8vN1mK4jH7gF3dS6aP0lZ2cV8bE5nM1uQ root@localhost",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "cron-suid", xp: 30,
      prompt: "1. In the cron listing, look at the dates: which file was written last night, and does its content look like the packaged ones?\n2. Read that file's line field by field: minute, hour, day, month, weekday, the user it runs as, the command.\n3. In the SUID list, find the file that does not belong to the system, then check its owner and mode in the ls output.",
      artifactIds: ["lf-m1-cron", "lf-m1-suid"],
      fields: [
        { id: "cronfile", label: "The cron file the intruder added (full path)", format: "text", placeholder: "/etc/cron.d/...", accept: ["/etc/cron.d/php-sessionclean", "php-sessionclean"], coach: "Three cron files come from packages (certbot, e2fsprogs, php) and date from 2025. One was written at 03:14 last night, four minutes after the web shell ran.", traps: [{ value: "/etc/cron.d/php", say: "That is the php package's own session cleaner: root runs /usr/lib/php/sessionclean, dated January 2025. Its look-alike was written last night." }, { value: "php", say: "That is the php package's own session cleaner, dated January 2025. Its look-alike was written last night." }] },
        { id: "every", label: "How often it runs (minutes)", format: "int", placeholder: "minutes", accept: ["10"], coach: "The first field is the minute. */N in it means every N minutes." },
        { id: "runas", label: "The account it runs as", format: "account", placeholder: "account", accept: ["www-data"], coach: "Files in /etc/cron.d have a user field after the five time fields." },
        { id: "suid", label: "The SUID file that should not exist (full path)", format: "text", placeholder: "/path/file", accept: ["/var/tmp/.php-sess/bash"], coach: "System SUID binaries live under /usr. One sits in a world-writable temp area, in a hidden directory, and is owned by root with the s bit set." },
      ],
      hint: "Sort the cron files by date. Then look for the one SUID path that is not under /usr.",
      where: "ls -la /etc/cron.d dates; the user field in the new file; the last line of the find output and its ls line.",
      worked: "/etc/cron.d/php-sessionclean, written 03:14, runs /var/tmp/.php-sess/sessclean every 10 minutes as www-data. The SUID file is /var/tmp/.php-sess/bash: a copy of bash owned by root with the setuid bit, created 03:12.",
      debrief: "The intruder named the job after a real package file (php) and hid the payload in /var/tmp, which survives reboots. A root-owned SUID copy of bash is a way back to root: bash -p keeps the root privilege for any user who runs it. Creating it needed root, so the intruder had root at 03:12.",
    },
    {
      kind: "fields", id: "ssh", xp: 30,
      prompt: "1. List the accounts that can log in (they have a shell).\n2. Compare the dates of their authorized_keys files with the time of the attack.\n3. Read the changed file line by line: which key does not belong to the account's usual source?\n4. Decide what this set of findings means for the web team's plan to close the case.",
      artifactIds: ["lf-m1-ssh", "lf-m1-cron", "lf-m1-suid"],
      fields: [
        { id: "keyacct", label: "Account whose authorized_keys file the intruder changed", format: "account", placeholder: "account", accept: ["mediasync"], coach: "Look for an authorized_keys file modified last night, then for a key whose comment does not match the account's normal source host.", traps: [{ value: "editor", say: "editor's key file dates from October 2024 and holds one key from a Brightwave Mac. Nothing changed there last night." }, { value: "root", say: "root's authorized_keys is empty and dates from 2024." }] },
        {
          id: "plan", label: "Is patching the upload bug enough?", format: "choice",
          options: [
            "No: the cron job, the SUID bash and the SSH key each give a way back without the upload bug, so all three must be removed and the server investigated",
            "Yes: every finding depends on the web shell, so closing the bug closes them",
            "Yes, after deleting the cron file only, since it is the only thing that runs by itself",
            "No, but only because the SSH key needs rotating; the other two need the web shell",
          ],
          accept: ["No: the cron job, the SUID bash and the SSH key each give a way back without the upload bug, so all three must be removed and the server investigated"],
          coach: "Ask of each finding: does it still work if the upload bug is gone? A cron job runs by itself, an SSH key logs in over port 22, and a SUID shell works for anyone with a login.",
        },
      ],
      hint: "Two key files are old. One was written two minutes after the cron file.",
      where: "The ls dates of each .ssh directory, then the comment at the end of each key line.",
      worked: "mediasync's authorized_keys was modified at 03:16 and gained a second key with the comment root@localhost, next to the expected cms-sync@bw-cms-01 key. Patching is not enough: the cron job, the SUID bash and the key each work without the upload bug.",
      debrief: "Three persistence mechanisms in six minutes: a cron job (T1053.003), a setuid shell (T1548.001) and an SSH key (T1098.004). Responders look in these same places on every Linux case, because a fix for the way in does not remove the ways back. Keep the listings as evidence before anyone deletes the files.",
    },
  ],
};
