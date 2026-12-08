/**
 * Room "plugin-night-day-after": the sequel to "plugin-night", worked on the analysis
 * workstation over the second collection from RocketStack's marketing WordPress server
 * (image "plugin-night-day-after", src/lib/missions/machines/pluginNightDayAfter.ts).
 *
 *   m1  did yesterday's cleanup hold; who knocked on the old doors     (fields, fields)
 *   m2  the new way in: the account, the key, the spare key            (fields, fields, fields)
 *   m3  the change with no file; why the old detections were silent    (fields, fields)
 *   m4  ATT&CK, then the follow-up note to the incident manager         (fields, report)
 *
 * Every answer below was read off the image with the workstation's own tools;
 * pluginNightDayAfter.case.test.ts runs those commands and checks they still agree.
 * Mission text never names the site's domain or a real domain other than google.com
 * (the fixture check in missions.integrity.test.ts).
 */
import type { MissionTask } from "../types";

const MENTOR = "Shira Golan, SOC Lead, RocketStack";
const MACHINE = "plugin-night-day-after";

const OTHERS = {
  "203.0.113.58": "203.0.113.58 is a sprayer at 04:30: every one of its requests carries a user name in field 3 and every one got 401. A user name in field 3 is what the client CLAIMED; the status says whether WordPress agreed.",
  "192.0.2.205": "192.0.2.205 is Pixel Harbor's monitor (README.txt and the handover, CHG-7731): one plugin-list read at five past every hour, with its own approved key.",
  "192.0.2.233": "192.0.2.233 probed dotfiles and backup names at 00:52 and got 403s and 404s. It never went near the old shell or the REST API.",
  "198.51.100.212": "198.51.100.212 read a dozen plugin readme files at 03:31: a version sweep, reads only.",
  "203.0.113.140": "203.0.113.140 is yesterday's operator. It does not appear in tonight's log at all: look at who came tonight.",
  "198.51.100.24": "198.51.100.24 is RocketStack's office: the marketing manager at 08:36.",
} as const;
const others = (ips: (keyof typeof OTHERS)[]) => ips.map(ip => ({ value: ip, say: OTHERS[ip] }));

// ─── M1. Did the cleanup hold? ────────────────────────────────────────────────

export const PLUGIN_NIGHT_DAY_AFTER_M1: MissionTask = {
  type: "mission",
  id: "plugin-night-day-after-m1",
  heading: "Did Yesterday's Cleanup Hold?",
  mentor: MENTOR,
  machine: MACHINE,
  story: "Shira has the second collection on your workstation and your own handover note beside it. \"Before anyone says the word 'again', check the note. Every line in section 2 is a claim. Test the ones that would put the old door back: the footer, the shell, the crontab, the plugin. Then tell me who came knocking last night.\"",
  objective: "Prove from the evidence that the four key remediation steps held, then name the address that tried the old doors and what it got.",
  steps: [
    {
      kind: "fields", id: "held", xp: 35,
      prompt: "Test four claims of the handover against the evidence: footer.php's **change time** (UTC), the **status** nginx gave tonight to a request for the old shell's path, the number of **www-data cron runs** logged on 24 November, and the **installed version** of Starboard Forms.",
      fields: [
        {
          id: "footer", label: "footer.php ctime (UTC)", format: "utc", placeholder: "yyyy-mm-dd hh:mm:ss", accept: ["2026-11-23 13:10:44"], tolerance: 0,
          coach: "stat prints all four times. The Change line is the kernel's record of the last time the file's inode changed; compare it with the handover's restore time and ask whether anything came after.",
          traps: [
            { value: "2025-06-12 14:03:27", say: "That is the Birth line: the inode was created at the 2025 deploy, and cp onto an existing file keeps the inode. The restore shows in Modify and Change." },
            { value: "2026-11-23 03:27:12", say: "03:27:12 was the timestomp of the first night, when the file still held the redirect. The restore changed the inode again after that." },
          ],
        },
        {
          id: "shell", label: "Status for the old shell's path tonight", format: "int", accept: ["403"], tolerance: 0,
          coach: "Search tonight's access log for the shell's file name and read field 9; the error log says which rule answered.",
          traps: [
            { value: "404", say: "A 404 would mean the request reached the file check and found nothing. nginx refused it before that, with the deny rule added at 12:58: see the error log line at the same second." },
            { value: "200", say: "A 200 is what D1 alerts on. Tonight's request for that path was refused." },
          ],
        },
        {
          id: "cron", label: "www-data cron runs on 24 November", format: "int", accept: ["0"], tolerance: 0,
          coach: "cron writes one CMD line per run to syslog. Tonight's file is var/log/syslog; yesterday's is syslog.1.",
          traps: [
            { value: "38", say: "38 is the count in syslog.1: yesterday, from 03:30 until the crontab was removed at 12:52. Count today's file." },
            { value: "13", say: "13 is the runs yesterday between the first case's snapshot and the removal. Today's file is the one that answers this." },
          ],
        },
        {
          id: "version", label: "Starboard Forms version installed", format: "text", accept: ["2.4.2", "re:^v?2\\.4\\.2$"],
          coach: "WP-CLI's plugin list reads the version from the plugin's own header.",
          traps: [{ value: "2.4.1", say: "2.4.1 was the vulnerable version of the first night. The plugin folder was replaced at 13:14." }],
        },
      ],
      hint: "Each claim leaves its own trace: a file time, a status code, a syslog line, a plugin header. The handover says when each step was done; the evidence says whether it is still true.",
      where: "`stat` the footer in var/www/rs-marketing/wp-content/themes/rocketstack-marketing/. `grep img-cache var/log/nginx/access.log var/log/nginx/error.log`. `grep -c 'www-data) CMD' var/log/syslog var/log/syslog.1`. `wp --path=var/www/rs-marketing plugin list`.",
      try: ["cat HANDOVER.txt", "stat var/www/rs-marketing/wp-content/themes/rocketstack-marketing/footer.php", "grep -c 'www-data) CMD' var/log/syslog var/log/syslog.1", "wp --path=var/www/rs-marketing plugin list"],
      worked: "```\n$ stat .../footer.php\nModify: 2026-11-23 13:10:44.305600662 +0000\nChange: 2026-11-23 13:10:44.305600662 +0000\n Birth: 2025-06-12 14:03:27.551204381 +0000\n$ grep img-cache var/log/nginx/access.log var/log/nginx/error.log\naccess.log:198.51.100.169 - - [24/Nov/2026:01:47:31 +0000] \"POST /wp-content/uploads/.../img-cache-5c1e.php HTTP/1.1\" 403 162 ...\nerror.log:2026/11/24 01:47:31 [error] 48211#48211: *65093 access forbidden by rule, client: 198.51.100.169, ...\n$ grep -c 'www-data) CMD' var/log/syslog var/log/syslog.1\nvar/log/syslog:0\nvar/log/syslog.1:38\n```\nfooter.php changed last at **2026-11-23 13:10:44**, the restore, and never since; the old shell's path got **403** from the new deny rule; **0** www-data cron runs today (the last was 12:45 yesterday); Starboard Forms **2.4.2**. The footer's content has no script, and auth.log holds the sudo line of each step at the handover's times.",
      debrief: "A handover is a list of claims. Each one is worth testing against a trace the attacker cannot fake: the kernel's ctime, the web server's own refusal, cron's own log. Here every step that would have brought the old door back held, which is good news and also the point: whatever happened tonight came through a door yesterday's cleanup never touched.",
    },
    {
      kind: "fields", id: "knock", xp: 30,
      prompt: "Someone tried the old doors tonight. Which **address**, at what **time** (UTC) did it request the old shell's path, and what came of its **login attempt** on wp-login.php?",
      fields: [
        {
          id: "ip", label: "Address", format: "ip", accept: ["198.51.100.169"],
          coach: "The request for the shell's path names it. Then read everything that address did, in order.",
          traps: others(["203.0.113.58", "192.0.2.233", "203.0.113.140", "192.0.2.205"]),
        },
        {
          id: "time", label: "Time of the shell-path request (UTC)", format: "utc", placeholder: "hh:mm:ss", accept: ["2026-11-24 01:47:31"], tolerance: 0,
          coach: "Field 4 of that line.",
          traps: [{ value: "01:48", say: "01:48 is the login page and the login POST. The shell's path came first." }],
        },
        {
          id: "login", label: "Its wp-login.php attempt", format: "choice",
          options: ["It failed: WordPress showed the login form again (200)", "It worked: a 302 into wp-admin", "nginx's rate limit refused it (503)", "The login page was gone (404)"],
          accept: ["It failed: WordPress showed the login form again (200)"],
          coach: "A successful WordPress login is a POST answered 302. Read field 9 of its POST.",
          traps: [
            { value: "It worked: a 302 into wp-admin", say: "Its POST to wp-login.php got 200, about 5 KB: the login form drawn again with an error. Only a 302 is a login." },
            { value: "nginx's rate limit refused it (503)", say: "One POST is well inside the limit (6 a minute, burst 5): it reached WordPress, which said no." },
          ],
        },
      ],
      hint: "Find the request for the old shell's file name, take its address, and read every line of that address.",
      where: "`grep img-cache var/log/nginx/access.log`, then `grep '^198.51.100.169 ' var/log/nginx/access.log` and read fields 4, 6, 7 and 9.",
      try: ["grep img-cache var/log/nginx/access.log", "grep -c 'access forbidden' var/log/nginx/error.log"],
      worked: "```\n$ grep '^198.51.100.169 ' var/log/nginx/access.log | head -4\n198.51.100.169 - - [24/Nov/2026:01:47:10 +0000] \"GET / HTTP/1.1\" 200 ...\n198.51.100.169 - - [24/Nov/2026:01:47:31 +0000] \"POST /wp-content/uploads/.../img-cache-5c1e.php HTTP/1.1\" 403 162 ...\n198.51.100.169 - - [24/Nov/2026:01:48:02 +0000] \"GET /wp-login.php HTTP/1.1\" 200 4893 ...\n198.51.100.169 - - [24/Nov/2026:01:48:19 +0000] \"POST /wp-login.php HTTP/1.1\" 200 5143 ...\n```\n**198.51.100.169**, the shell's path at **01:47:31** (403), then **a failed login** (200, the form again). Four minutes later the same address appears again, and this time field 3 is no longer a dash.",
      debrief: "Someone who knew yesterday's doors tried them in order: the shell, then a login (the POST body, and so the user name it tried, is not in the log). Both were shut. An attacker who checks the old doors first and then succeeds anyway is telling you they kept a key you did not know about.",
    },
  ],
};

// ─── M2. The way back in ──────────────────────────────────────────────────────

export const PLUGIN_NIGHT_DAY_AFTER_M2: MissionTask = {
  type: "mission",
  id: "plugin-night-day-after-m2",
  heading: "The Key Nobody Revoked",
  mentor: MENTOR,
  machine: MACHINE,
  story: "\"No login, no shell, no cron,\" Shira says, \"and yet they were in. Field 3 of the access log is usually a dash; tonight it is not. Find out whose name it carries, which credential sat behind it, when that credential was made and by whom, and whether they left another one.\"",
  objective: "Name the account and the authentication method, identify the application password used and its history, and find the second key planted tonight.",
  steps: [
    {
      kind: "fields", id: "auth", xp: 35,
      prompt: "The address you found came back at 01:52. Which **account** did its requests authenticate as, by which **method**, which **log field** shows it, and how many of its requests tonight **succeeded** with that account?",
      fields: [
        {
          id: "account", label: "Account", format: "account", accept: ["pixelharbor-dev"],
          coach: "Field 3 of the combined format is the user name from an HTTP Basic Authorization header, or a dash.",
          traps: [
            { value: "stack-support", say: "stack-support was deleted at 13:03 yesterday: wp user list no longer shows it, and no request tonight names it." },
            { value: "rs-webadmin", say: "rs-webadmin appears in field 3 only on the sprayer's 401s. The address you are following used another account, and did something TO rs-webadmin later." },
          ],
        },
        {
          id: "method", label: "Authentication method", format: "choice",
          options: ["HTTP Basic authentication with a WordPress application password", "A stolen wp-admin login cookie", "A new password set through the lost-password form", "XML-RPC with the account's normal password"],
          accept: ["HTTP Basic authentication with a WordPress application password"],
          coach: "Ask what puts a user name in field 3, and which WordPress credential is accepted that way on REST requests.",
          traps: [
            { value: "A stolen wp-admin login cookie", say: "A cookie never shows in field 3, and the new salts made every cookie from before 13:20 worthless. These requests carried a Basic Authorization header." },
            { value: "XML-RPC with the account's normal password", say: "The address never touched xmlrpc.php, and WordPress refuses the account's normal password on REST requests: only an application password works there over Basic." },
          ],
        },
        {
          id: "field", label: "Log field", format: "choice",
          options: ["Field 3 ($remote_user): the user name from an HTTP Basic Authorization header", "Field 2 (ident)", "Field 11 (the referer)", "Field 12 onward (the user agent)"],
          accept: ["Field 3 ($remote_user): the user name from an HTTP Basic Authorization header"],
          coach: "In `combined`, the first three fields are $remote_addr, a literal dash and $remote_user.",
        },
        {
          id: "count", label: "Its successful authenticated requests tonight", format: "int", accept: ["7"], tolerance: 0,
          coach: "Keep the lines from that address whose field 3 is not a dash, and check field 9 of each.",
          traps: [
            { value: "12", say: "12 is every request from that address, including the four anonymous ones before 01:52 and its check of the pricing page as a phone. Count only the ones with a user name in field 3." },
            { value: "17", say: "17 counts every 2xx with pixelharbor-dev in field 3, including Pixel Harbor's own monitor from 192.0.2.205 (ten plugin-list reads). Filter on the address too." },
          ],
        },
      ],
      hint: "Field 3 is a dash on almost every line. Print only the lines where it is not, and count by address, user and status.",
      where: "`awk '$3 != \"-\"' var/log/nginx/access.log | awk '{print $1, $3, $9}' | sort | uniq -c`, then `awk '$1 == \"198.51.100.169\" && $3 != \"-\"' var/log/nginx/access.log`.",
      try: ["awk '$3 != \"-\"' var/log/nginx/access.log | head -3", "awk '{print $3}' var/log/nginx/access.log | sort | uniq -c"],
      worked: "```\n$ awk '$3 != \"-\"' var/log/nginx/access.log | awk '{print $1, $3, $9}' | sort | uniq -c\n     10 192.0.2.205 pixelharbor-dev 200\n      5 198.51.100.169 pixelharbor-dev 200\n      2 198.51.100.169 pixelharbor-dev 201\n      2 203.0.113.58 admin 401\n      ...\n```\n**pixelharbor-dev**, over **HTTP Basic authentication with an application password**, shown in **field 3 ($remote_user)**: **7** requests from 198.51.100.169, all 2xx (users/me, sidebars, widgets, the widget POST, the administrators, a key POST and a key list).",
      debrief: "nginx fills $remote_user from any Basic Authorization header, whether or not it checks the password itself; WordPress then accepts an application password there on REST and XML-RPC requests, never on wp-login.php. So the user name in field 3 is a claim, and the status code is the verdict: the sprayer's 401s name the same accounts and got nowhere.",
    },
    {
      kind: "fields", id: "key", xp: 40,
      prompt: "pixelharbor-dev holds more than one application password. Which **key** did the attacker use, when was it **created** (UTC), from which **address** was it created, and when was it **last really used** (UTC)?",
      fields: [
        {
          id: "name", label: "Key name", format: "text", accept: ["PH Deploy"],
          coach: "WP-CLI lists the account's application passwords with created, last_used and last_ip. The handover says which one Pixel Harbor made.",
          traps: [{ value: "PH SiteCheck", say: "PH SiteCheck is Pixel Harbor's own monitor key, created at 15:41 and approved in the handover (CHG-7731). Its last_ip is the agency's address." }],
        },
        {
          id: "created", label: "Created (UTC)", format: "utc", placeholder: "yyyy-mm-dd hh:mm:ss", accept: ["2026-11-23 10:21:07"], tolerance: 0,
          coach: "created is a Unix time. date -d @N turns it into a date.",
          traps: [{ value: "2026-11-23 15:41:26", say: "15:41:26 is the agency's key. The other one is older." }],
        },
        {
          id: "creator", label: "Address that created it", format: "ip", accept: ["203.0.113.140"],
          coach: "WordPress keeps no creator address. The access log of the 23rd does: the profile screen creates a key with a POST to the REST route for that user's application passwords.",
          traps: others(["192.0.2.205", "198.51.100.24"]),
        },
        {
          id: "lastuse", label: "Last real use (UTC)", format: "utc", placeholder: "yyyy-mm-dd hh:mm:ss", accept: ["2026-11-24 02:20:10"], tolerance: 0,
          coach: "The database's last_used is not a log of uses. Trust the access log for the last one.",
          traps: [{ value: "2026-11-23 10:22:30", say: "That is last_used in the database. WordPress records a key's use at most once a day, so the uses tonight, less than 24 hours later, never reached it. The access log has the last one." }],
        },
      ],
      hint: "List the keys, convert the times, then go to the extract of the 23rd for the moment the key was created and the address that made it.",
      where: "`wp --path=var/www/rs-marketing user application-password list pixelharbor-dev`, `date -d @1795429267`, `grep application-passwords extracts/access.log.1-after-snapshot`, and the last line of `awk '$1 == \"198.51.100.169\" && $3 != \"-\"' var/log/nginx/access.log`.",
      try: ["wp --path=var/www/rs-marketing user application-password list pixelharbor-dev", "head -5 extracts/access.log.1-after-snapshot"],
      worked: "```\n$ wp --path=var/www/rs-marketing user application-password list pixelharbor-dev --fields=name,created,last_used,last_ip\n| PH SiteCheck | 1795448486 | 1795449914 | 192.0.2.205   |\n| PH Deploy    | 1795429267 | 1795429350 | 203.0.113.140 |\n$ date -d @1795429267\nMon Nov 23 10:21:07 UTC 2026\n$ grep 'application-passwords?' extracts/access.log.1-after-snapshot\n203.0.113.140 - - [23/Nov/2026:10:21:07 +0000] \"POST /wp-json/wp/v2/users/4/application-passwords?_locale=user HTTP/2.0\" 201 395 \".../user-edit.php?user_id=4...\" \"...Firefox/132.0\"\n192.0.2.205 - - [23/Nov/2026:15:41:26 +0000] \"POST /wp-json/wp/v2/users/4/application-passwords?_locale=user HTTP/2.0\" 201 398 \".../profile.php\" ...\n```\n**PH Deploy**, created **2026-11-23 10:21:07** by **203.0.113.140** (still holding the stack-support cookie, on pixelharbor-dev's profile in wp-admin, 43 minutes after the first case's snapshot), tested at 10:22:30 with curl, and last used tonight at **2026-11-24 02:20:10**.",
      debrief: "The key was made in the gap between the first collection (09:38) and the cleanup (12:52 onward), by the first night's operator through the session that was still alive. Every remediation step was right and none of them touched it: salts sign cookies, not application passwords; a new account password does not revoke them; deleting stack-support removed only stack-support's own keys. And last_used, recorded once a day, still points at yesterday.",
    },
    {
      kind: "fields", id: "spare", xp: 35,
      prompt: "Tonight they made sure one key was not enough. On which **account** did they add another, what is its **name**, when was it **created** (UTC), and has it been **used** yet?",
      fields: [
        {
          id: "user", label: "Account", format: "account", accept: ["rs-webadmin"],
          coach: "The address's last three requests read the administrators, then POSTed to one user's application-passwords route. The number in that route is a user ID.",
          traps: [{ value: "pixelharbor-dev", say: "pixelharbor-dev is the account whose key they USED. The 02:19:44 POST went to /users/1/." }],
        },
        {
          id: "name", label: "Key name", format: "text", accept: ["Site Health Sync"],
          coach: "List that account's application passwords.",
        },
        {
          id: "created", label: "Created (UTC)", format: "utc", placeholder: "hh:mm:ss", accept: ["2026-11-24 02:19:44"], tolerance: 0,
          coach: "Its created value, or the 201 in tonight's log.",
        },
        {
          id: "used", label: "Used yet?", format: "choice",
          options: ["No: its last_used and last_ip are empty", "Yes, from 198.51.100.169", "Yes, from 192.0.2.205"],
          accept: ["No: its last_used and last_ip are empty"],
          coach: "A key that has never authenticated has no last_used and no last_ip. Check the log for any request as that account that succeeded.",
          traps: [{ value: "Yes, from 198.51.100.169", say: "198.51.100.169 created it while authenticated as pixelharbor-dev; it never authenticated AS rs-webadmin. The only rs-webadmin lines tonight are the sprayer's 401s." }],
        },
      ],
      hint: "User ID 1 is the site's first administrator. WP-CLI takes a login or an ID.",
      where: "`grep '/users/1/' var/log/nginx/access.log`, `wp --path=var/www/rs-marketing user get 1 --field=user_login`, then `wp --path=var/www/rs-marketing user application-password list rs-webadmin`.",
      try: ["wp --path=var/www/rs-marketing user list --fields=ID,user_login,roles"],
      worked: "```\n$ grep '/users/1/' var/log/nginx/access.log\n198.51.100.169 - pixelharbor-dev [24/Nov/2026:02:19:44 +0000] \"POST /wp-json/wp/v2/users/1/application-passwords HTTP/1.1\" 201 402 ...\n198.51.100.169 - pixelharbor-dev [24/Nov/2026:02:20:10 +0000] \"GET /wp-json/wp/v2/users/1/application-passwords HTTP/1.1\" 200 361 ...\n$ wp --path=var/www/rs-marketing user application-password list rs-webadmin --fields=name,created,last_used,last_ip\n| Site Health Sync | 1795486784 |  |  |\n```\nOn **rs-webadmin** (ID 1), **Site Health Sync**, created **02:19:44** (date -d @1795486784), **never used**: a spare, waiting for the day someone revokes PH Deploy.",
      debrief: "An administrator may create application passwords for other users (the capability behind it is edit_user). So one key on one account is enough to plant keys on every other administrator, under names that read like housekeeping. Revoking only the key you found would leave the one you did not look for; the cleanup is every key on every administrator, then the ones that are wanted are issued again.",
    },
  ],
};

// ─── M3. A change without a file, and why nothing fired ───────────────────────

export const PLUGIN_NIGHT_DAY_AFTER_M3: MissionTask = {
  type: "mission",
  id: "plugin-night-day-after-m3",
  heading: "A Change That Never Touched a File",
  mentor: MENTOR,
  machine: MACHINE,
  story: "\"The footer is clean, D5 ran at two and found nothing, and a customer's phone still landed on a pharmacy at 07:42,\" Shira says. \"So the redirect is somewhere our file check cannot see. Find it. Then explain to me, one detection at a time, why yesterday's five rules slept through this.\"",
  objective: "Find what the key wrote and where it lives, decode where it sends visitors, and explain why each old detection stayed silent.",
  steps: [
    {
      kind: "fields", id: "widget", xp: 40,
      prompt: "What did the attacker **write** with the key? Give the **route** (method and path), the **widget** it created, the **sidebar** it sits in, the **domain** its script loads from, and **which visitors** it targets.",
      fields: [
        {
          id: "route", label: "Route (method and path)", format: "text", placeholder: "e.g. POST /wp-json/...",
          accept: ["POST /wp-json/wp/v2/widgets", "/wp-json/wp/v2/widgets", "re:^(post\\s+)?(https?://[^/]+)?/wp-json/wp/v2/widgets/?$"],
          coach: "Of the address's authenticated requests, which one wrote, and got 201 Created?",
          traps: [
            { value: "GET /wp-json/wp/v2/sidebars", say: "The sidebars route was read (GET, 200) to see where widgets could go. Nothing was written there." },
            { value: "POST /wp-json/wp/v2/users/1/application-passwords", say: "That 201 is the spare key, the step you already found. The other 201 is the one that changed the site." },
          ],
        },
        {
          id: "widget", label: "Widget id", format: "text", accept: ["custom_html-3"],
          coach: "WP-CLI lists the widgets of a sidebar with their ids and settings.",
          traps: [{ value: "custom_html-2", say: "custom_html-2 is the status badge (MKT-430): its script loads RocketStack's own status page and it was there before last night. The new one has the next number." }],
        },
        {
          id: "sidebar", label: "Sidebar", format: "text", accept: ["footer-3"],
          coach: "The widget request named it in its query string before the POST.",
        },
        {
          id: "domain", label: "Domain its script loads from", format: "domain", accept: ["cdn-pagestats.example"],
          coach: "The address is not written as text: it is built with String.fromCharCode(...). The workstation's decode tool has a charcode operation.",
          traps: [
            { value: "rx-deals-outlet.example", say: "rx-deals-outlet.example was the first night's footer. Tonight's script names another host." },
            { value: "static-cdn-node.example", say: "static-cdn-node.example served the shell to yesterday's cron job." },
          ],
        },
        {
          id: "who", label: "Visitors it targets", format: "choice",
          options: ["Phones and tablets arriving from a search engine", "Every visitor", "Desktop visitors arriving from a search engine", "Logged-in administrators"],
          accept: ["Phones and tablets arriving from a search engine"],
          coach: "Read the two tests at the start of the script: one on navigator.userAgent, one on document.referrer. Both must pass.",
          traps: [{ value: "Desktop visitors arriving from a search engine", say: "The first test returns unless the user agent contains Android, iPhone, iPad or Mobile. That is also why Shira saw nothing on her laptop." }],
        },
      ],
      hint: "Widgets are not files: WordPress keeps them in two options, sidebars_widgets (which widget sits where) and widget_<type> (each widget's settings).",
      where: "`awk '$1 == \"198.51.100.169\" && $9 == 201' var/log/nginx/access.log`, then `wp --path=var/www/rs-marketing widget list footer-3`, then `decode charcode 104,116,...` with the numbers from the script.",
      try: ["wp --path=var/www/rs-marketing option get sidebars_widgets", "decode -l"],
      worked: "```\n$ wp --path=var/www/rs-marketing widget list footer-3 --fields=name,id,position\n| text        | text-2        | 1 |\n| custom_html | custom_html-2 | 2 |\n| custom_html | custom_html-3 | 3 |\n$ decode charcode 104,116,116,112,115,58,47,47,99,100,110,45,112,97,103,101,115,116,97,116,115,46,101,120,97,109,112,108,101,47,115,47,114,115,46,106,115\nhttps://cdn-pagestats.example/s/rs.js\n```\n**POST /wp-json/wp/v2/widgets** at 01:55:12 (201) created **custom_html-3** in **footer-3**. Its script returns unless the browser is a phone or tablet AND the referrer is a search engine; then it loads **cdn-pagestats.example**'s script, which does the sending. **Phones and tablets arriving from a search engine.** At 01:56:02 the same address fetched /pricing/ as an iPhone with a search referer: checking that it fired.",
      debrief: "The redirect moved from a file into the database: a Custom HTML widget is a row in wp_options, printed by the clean footer's own dynamic_sidebar() call. Administrators may save raw script in it (the unfiltered_html capability). And the destination is no longer in the site at all: the widget only loads a script from elsewhere, so the attacker can change where people are sent without touching RocketStack again.",
    },
    {
      kind: "fields", id: "gap", xp: 40,
      prompt: "Explain the silence. For three of the handover's detections, say **why** it did not fire tonight, then name the **signal** that would have caught this method.",
      fields: [
        {
          id: "d2", label: "Why D2 (WP-LOGIN-NEW-IP) stayed silent", format: "choice",
          options: [
            "An application password is sent with every API request; nothing was ever POSTed to wp-login.php with a 302",
            "The attacker came from the office address, which D2 allows",
            "nginx's rate limit dropped the login before WordPress saw it",
            "D2 only looks at requests from the monitoring network",
          ],
          accept: ["An application password is sent with every API request; nothing was ever POSTed to wp-login.php with a 302"],
          coach: "D2 needs one specific line: a POST to wp-login.php answered 302. How many such lines did 198.51.100.169 produce?",
          traps: [{ value: "nginx's rate limit dropped the login before WordPress saw it", say: "Its one login POST reached WordPress and failed (200). The requests that worked never went near wp-login.php." }],
        },
        {
          id: "d3", label: "Why D3 (WP-NEW-ADMIN) stayed silent", format: "choice",
          options: [
            "No administrator was added: the new credentials hang off accounts that already existed",
            "The administrator was created and deleted between two daily runs",
            "WP-CLI hides accounts created through the REST API",
            "D3 only compares the user_email column",
          ],
          accept: ["No administrator was added: the new credentials hang off accounts that already existed"],
          coach: "Compare wp user list --role=administrator with the handover's list.",
          traps: [{ value: "The administrator was created and deleted between two daily runs", say: "Nothing in the log or the database shows an account created tonight. The keys are rows in the usermeta of pixelharbor-dev and rs-webadmin." }],
        },
        {
          id: "d5", label: "Why D5 (THEME-INTEGRITY) stayed silent", format: "choice",
          options: [
            "The script is stored in the database (the widget_custom_html option); no file under themes, plugins or mu-plugins changed",
            "The attacker set the widget file's ctime back with touch",
            "D5 ran before the widget was added",
            "Widgets are stored under uploads, which D5 does not watch",
          ],
          accept: ["The script is stored in the database (the widget_custom_html option); no file under themes, plugins or mu-plugins changed"],
          coach: "find -newerct over wp-content: what does it return for tonight, and is any of it the widget?",
          traps: [
            { value: "The attacker set the widget file's ctime back with touch", say: "There is no widget file, and ctime cannot be set back with touch anyway: that was the lesson of the first night." },
            { value: "D5 ran before the widget was added", say: "D5 ran at 02:00, five minutes after the widget (01:55:12). It would have found nothing at any hour: tonight's only new files are the marketing manager's image and its sizes, under uploads." },
          ],
        },
        {
          id: "signal", label: "A signal that catches this method", format: "choice",
          options: [
            "A successful REST request with a user name in field 3 from an address outside the known list, above all a write (POST) to widgets, users or application-passwords",
            "Any request whose user agent is not a browser",
            "A 403 for a .php path under uploads",
            "More than ten requests a minute to /wp-json/",
          ],
          accept: ["A successful REST request with a user name in field 3 from an address outside the known list, above all a write (POST) to widgets, users or application-passwords"],
          coach: "What was different on every one of the seven requests that worked, and what made Pixel Harbor's monitor look different from them?",
          traps: [
            { value: "Any request whose user agent is not a browser", say: "Tonight's REST requests carried an ordinary Chrome user agent; Pixel Harbor's monitor, which is legitimate, does not. User agents are whatever the client writes." },
            { value: "A 403 for a .php path under uploads", say: "That catches the knock on the old door, which got nowhere. The method that worked left no 403." },
          ],
        },
      ],
      hint: "For each rule, write down the exact line or state it needs, then look for that line or state tonight.",
      where: "`grep 'POST /wp-login.php' var/log/nginx/access.log | awk '$9 == 302'`, `wp --path=var/www/rs-marketing user list --role=administrator`, `find var/www -newerct '2026-11-23 13:35' -type f`, and `wp --path=var/www/rs-marketing option get widget_custom_html`.",
      try: ["grep 'POST /wp-login.php' var/log/nginx/access.log | awk '$9 == 302' | wc -l", "find var/www -newerct '2026-11-23 13:35' -type f"],
      worked: "```\n$ grep 'POST /wp-login.php' var/log/nginx/access.log | awk '$9 == 302' | wc -l\n0\n$ find var/www -newerct '2026-11-23 13:35' -type f\n.../uploads/2026/11/pricing-q1-preview.webp   (and its four sizes)\n```\n**D2**: application passwords authenticate each API request with a Basic header, so there was no wp-login.php 302 to see. **D3**: no new administrator, only new keys on existing ones. **D5**: the script is a row in wp_options; the only new files are a legitimate image upload. The **signal**: successful requests with a user name in field 3 from an address that is not on the known list, and writes to widgets, users or application-passwords routes.",
      debrief: "Each of yesterday's rules was written against yesterday's method: the login it used, the account it made, the file it changed, the cron it planted. A returning attacker reads the cleanup the same way you wrote it and picks a door the rules do not watch. Write detections on the capability (an authenticated write from an unknown address, a new credential on any account, a change to stored content) rather than on the one path you saw.",
    },
  ],
};

// ─── M4. ATT&CK and the follow-up note ────────────────────────────────────────

export const PLUGIN_NIGHT_DAY_AFTER_M4: MissionTask = {
  type: "mission",
  id: "plugin-night-day-after-m4",
  heading: "The Follow-Up Note",
  mentor: MENTOR,
  machine: MACHINE,
  story: "\"Ilan Mor runs the incident now that it has reopened,\" Shira says. \"He has the first finding. He needs a follow-up he can act on this morning: what held, how they got back in, what was different, why we missed it, and what we do, in order. Map it first, so the note and the ticket speak the same language.\"",
  objective: "Map tonight's behaviors to ATT&CK, then write the follow-up note for the incident manager.",
  steps: [
    {
      kind: "fields", id: "attack", xp: 30,
      prompt: "Map tonight to MITRE ATT&CK (v19): one ID for each behavior.",
      fields: [
        {
          id: "use", label: "Signing in to the REST API with pixelharbor-dev's key", format: "text", placeholder: "Txxxx(.xxx)", accept: ["T1078", "T1078.003"],
          coach: "Valid Accounts: the account exists and the credential is accepted. ATT&CK's Local Accounts sub-technique covers accounts that live on a single system or service.",
          traps: [
            { value: "T1136", say: "T1136 (Create Account) was the first night's stack-support. Tonight no account was created." },
            { value: "T1185", say: "T1185 (Browser Session Hijacking) is taking over a browser session. Tonight's requests carried a credential, not a session." },
          ],
        },
        {
          id: "keys", label: "Adding application passwords to existing accounts", format: "text", placeholder: "Txxxx", accept: ["T1098"],
          coach: "Adding a credential to an account that already exists, so it can be used later, is Account Manipulation.",
          traps: [{ value: "T1098.001", say: "T1098.001 is Additional Cloud Credentials (keys on cloud identities and service principals). A WordPress application password belongs to the parent technique." }],
        },
        {
          id: "widget", label: "The widget that loads a script for visitors", format: "text", placeholder: "Txxxx.xxx", accept: ["T1608.004"],
          coach: "Stage Capabilities has a sub-technique for preparing a website so that its visitors' browsers are sent to, or load, the attacker's content.",
          traps: [
            { value: "T1189", say: "T1189 (Drive-by Compromise) is the visitor's side: a browser compromised by visiting a site. Preparing the site for it is a Resource Development sub-technique." },
            { value: "T1505.003", say: "T1505.003 (Web Shell) was the first night's file in uploads. Tonight's change is content that runs in visitors' browsers, not code on the server." },
          ],
        },
      ],
      hint: "One ID per behavior; sub-techniques where one fits.",
      where: "Valid Accounts (or its Local Accounts sub-technique). Account Manipulation. Stage Capabilities: Drive-by Target. Look each one up in the ATT&CK library.",
      worked: "Using the key **T1078** or **T1078.003** (a WordPress account is configured on a single service, like the first case's T1136.001); adding keys **T1098**; the widget **T1608.004** (Stage Capabilities: Drive-by Target, which covers injecting script into a compromised site for its visitors). The key's creation yesterday from the live stack-support session is also T1098.",
      debrief: "The map shows what changed between the two nights: the first was exploit, shell, new account, file edit, cron (T1190, T1505.003, T1136, T1070.006, T1053.003); the second is valid credentials, account manipulation and stored content (T1078, T1098, T1608.004). Each new ID points at a control yesterday's list did not have.",
    },
    {
      kind: "report", id: "note", xp: 50,
      prompt: "The follow-up note to Ilan Mor, incident manager, case RS-IR-2611-0318. Short sentences; every claim from the evidence.",
      slots: [
        {
          id: "held", label: "What held from yesterday", maxWords: 60, placeholder: "The remediation steps you proved",
          checks: [
            { label: "The footer restore held", anyOf: ["footer"] },
            { label: "The shell and the uploads rule held", anyOf: ["403", "deny", "img-cache", "shell"] },
            { label: "The crontab stayed gone", anyOf: ["cron"] },
          ],
          forbidden: [{ pattern: "re:\\b(cleanup|remediation) (failed|did not hold)\\b", say: "Every step you tested held. The way back in was something the cleanup never covered, which is a different finding." }],
        },
        {
          id: "wayin", label: "How they got back in", maxWords: 70, placeholder: "The credential, its account, when and by whom it was made",
          checks: [
            { label: "Names the application password", anyOf: ["application password", "app password", "ph deploy"] },
            { label: "Names the account (pixelharbor-dev)", anyOf: ["pixelharbor-dev", "pixel harbor"] },
            { label: "Says when it was made (23 November, 10:21)", anyOf: ["10:21"] },
            { label: "Names tonight's address", anyOf: ["198.51.100.169"] },
          ],
          forbidden: [{ pattern: "re:\\bph sitecheck\\b[^.]{0,60}\\b(attacker|malicious|used by|compromised)\\b", say: "PH SiteCheck is Pixel Harbor's approved monitor key, used only from 192.0.2.205." }],
        },
        {
          id: "different", label: "What they did differently", maxWords: 70, placeholder: "Where the redirect lives now, and what else they left",
          checks: [
            { label: "Names the widget", anyOf: ["widget", "custom_html"] },
            { label: "Says it is in the database, not a file", anyOf: ["database", "wp_options", "widget_custom_html", "no file", "not a file", "option"] },
            { label: "Names the spare key on rs-webadmin", anyOf: ["rs-webadmin", "site health sync", "second key", "spare"] },
          ],
        },
        {
          id: "missed", label: "Why the old detections missed it", maxWords: 70, placeholder: "One line per rule that stayed silent",
          checks: [
            { label: "No wp-login.php login (D2)", anyOf: ["wp-login", "login", "d2"] },
            { label: "No new administrator (D3)", anyOf: ["new admin", "no admin", "existing", "d3"] },
            { label: "No file changed (D5)", anyOf: ["no file", "file", "d5", "integrity"] },
          ],
        },
        {
          id: "actions", label: "What we do now, in order", maxWords: 100, placeholder: "Contain, remove, prevent, detect",
          checks: [
            { label: "Revokes the application passwords", anyOf: ["re:(revoke|delete|remove)[^.]{0,80}(application password|app password|keys?)", "re:(application password|app password|keys?)[^.]{0,40}(revoked|deleted|removed)"] },
            { label: "Covers every administrator, not only the key found", anyOf: ["rs-webadmin", "every", "all"] },
            { label: "Removes the widget", anyOf: ["custom_html-3", "widget"] },
            { label: "Limits or turns off application passwords", anyOf: ["wp_is_application_passwords_available", "re:(disable|turn off|switch off|restrict|limit|allow[- ]?list)[^.]{0,60}application passwords?", "re:application passwords?[^.]{0,40}(disabled|off|restricted|limited)"] },
            { label: "Adds a detection on authenticated REST requests", anyOf: ["field 3", "remote_user", "basic auth", "authenticated rest", "re:\\bd6\\b", "rest api"] },
          ],
          forbidden: [{ pattern: "re:rotat\\w*[^.]{0,40}salts?[^.]{0,60}(revoke|invalidate|kill)s?[^.]{0,30}(application|app) passwords?", say: "Salts sign login cookies. Application passwords are hashed without them, which is exactly why yesterday's rotation left PH Deploy working." }],
        },
      ],
      solution: {
        slots: {
          held: "Yesterday's steps held: footer.php unchanged since the 13:10 restore, the old shell path refused with 403 by the new rule, no www-data cron run today, Starboard Forms 2.4.2.",
          wayin: "They used an application password, PH Deploy, on pixelharbor-dev. 203.0.113.140 created it on 23 November at 10:21:07 with the still-live stack-support session, before the cleanup. Tonight 198.51.100.169 used it over Basic auth on the REST API.",
          different: "No file this time: a Custom HTML widget, custom_html-3, stored in the database (widget_custom_html) in footer-3, loads a script from cdn-pagestats.example for phones from search. They also added a spare key, Site Health Sync, on rs-webadmin.",
          missed: "D2 watches wp-login.php logins, and application passwords never log in there. D3 saw no new admin because the keys sit on existing accounts. D5 checks files, and the widget is a database row.",
          actions: "First revoke all application passwords on every administrator (PH Deploy, Site Health Sync, then reissue PH SiteCheck), then remove widget custom_html-3, restrict application passwords to the accounts that need them or disable them, and add a detection on authenticated REST writes (field 3 not a dash) from unknown addresses.",
        },
      },
      hint: "One slot, one job. The checklist looks for the facts and the order, not for length.",
      where: "Everything is in your earlier answers: what held, the key and its history, the widget and the spare key, the three silent rules, the signal.",
      worked: "Held: footer restore (13:10), the 403 on the old shell path, no www-data cron, plugin 2.4.2.\nWay in: application password PH Deploy on pixelharbor-dev, made 23 Nov 10:21:07 by 203.0.113.140 before the cleanup; used tonight from 198.51.100.169.\nDifferent: widget custom_html-3 in footer-3, a database row, loading cdn-pagestats.example for phones from search; spare key Site Health Sync on rs-webadmin.\nMissed: D2 no wp-login, D3 no new admin, D5 no file.\nActions: revoke every application password on every administrator, remove the widget, restrict application passwords, detect authenticated REST writes from unknown addresses.",
      debrief: "A follow-up note is not a second incident report. It says what the first remediation got right (so nobody redoes it), names the gap precisely (a credential type the checklist did not list), and turns that gap into two things: a cleanup step that reaches every place the credential type can live, and a detection written on the behavior rather than on the last path seen.",
    },
  ],
};

export const PLUGIN_NIGHT_DAY_AFTER_MISSIONS = { m1: PLUGIN_NIGHT_DAY_AFTER_M1, m2: PLUGIN_NIGHT_DAY_AFTER_M2, m3: PLUGIN_NIGHT_DAY_AFTER_M3, m4: PLUGIN_NIGHT_DAY_AFTER_M4 };
