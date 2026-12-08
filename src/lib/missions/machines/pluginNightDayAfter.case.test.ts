// The Day After case, checked end to end on the workstation itself:
//  - the evidence continues the first case's image exactly (same site, database rows, auth.log and
//    syslog lines up to that night's snapshot) and is in native formats, in time order;
//  - the cleanup in the handover is what the evidence shows (sudo lines, file times, syslog);
//  - the commands a learner would run produce exactly the answers the missions accept, and the
//    traps are what you get when you skip a filter;
//  - the image is fictional (documentation IPs, .example attacker domains) and has no em dashes.
import { describe, it, expect } from "vitest";
import { buildPluginNightDayAfter, PLUGIN_NIGHT_DAY_AFTER_INTERNAL as I } from "./pluginNightDayAfter";
import { buildPluginNight } from "./pluginNight";
import { getMachine, machineIds } from "./index";
import { createShell, run } from "@/lib/machine/shell";
import type { ShellState } from "@/lib/machine/types";
import type { WpDbRecords } from "@/lib/machine/tools/wp";
import { PLUGIN_NIGHT_DAY_AFTER_M1 as M1, PLUGIN_NIGHT_DAY_AFTER_M2 as M2, PLUGIN_NIGHT_DAY_AFTER_M3 as M3 } from "../rooms/pluginNightDayAfter";
import type { MissionField, MissionTask } from "../types";
import { gradeMissionStep } from "../grade";

const image = buildPluginNightDayAfter();
const day1 = buildPluginNight();
const BASE = "/cases/plugin-night-day-after";
const WP = "var/www/rs-marketing";
const THEME = `${WP}/wp-content/themes/rocketstack-marketing`;
let state: ShellState = createShell(image);
const sh = (line: string) => { const r = run(line, state); state = r.state; return r.output; };
const field = (task: MissionTask, step: string, id: string): MissionField => {
  const s = task.steps.find(x => x.id === step)!;
  return (s as { fields: MissionField[] }).fields.find(f => f.id === id)!;
};
const text = (p: string) => image.files[`${BASE}/${p}`].content;
const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

describe("plugin-night-day-after image: realism and continuity", () => {
  it("is registered, deterministic and opts into wp and decode", () => {
    expect(machineIds()).toContain("plugin-night-day-after");
    expect(JSON.stringify(getMachine("plugin-night-day-after"))).toBe(JSON.stringify(buildPluginNightDayAfter()));
    expect(image.tools).toEqual(["wp", "decode"]);
  });

  it("continues the first case: its auth.log and syslog lines open this case's files, unchanged", () => {
    const a1 = day1.files["/cases/plugin-night/var/log/auth.log"].content.split("\n").filter(Boolean);
    const s1 = day1.files["/cases/plugin-night/var/log/syslog"].content.split("\n").filter(Boolean);
    expect(text("var/log/auth.log").split("\n").slice(0, a1.length)).toEqual(a1);
    expect(text("var/log/syslog.1").split("\n").slice(0, s1.length)).toEqual(s1);
    // the same theme files where nothing was restored, the same users minus stack-support
    expect(text(`${THEME}/header.php`)).toBe(day1.files[`/cases/plugin-night/${THEME}/header.php`].content);
    const db = image.files[`${BASE}/db/rs_wordpress-excerpt.sql`].records as WpDbRecords;
    expect(db.users.map(u => u.user_login)).toEqual(["rs-webadmin", "j.alvarez", "m.okonkwo", "pixelharbor-dev", "t.berg", "seo-team", "s.ito", "k.marsh"]);
    expect(text("db/rs_wordpress-excerpt.sql")).toMatch(/-- Dump completed on 2026-11-24 09:20:05\n$/);
    expect(text("db/rs_wordpress-excerpt.sql")).not.toContain("stack-support");
  });

  it("access.log: the combined format with $remote_user, time never runs backwards, inside the rotation and the snapshot", () => {
    const lines = text("var/log/nginx/access.log").split("\n").filter(Boolean);
    expect(lines.length).toBeGreaterThan(15000);
    const COMBINED = /^(\d{1,3}(?:\.\d{1,3}){3}) - (-|[a-z.-]+) \[(\d\d)\/(\w{3})\/(\d{4}):(\d\d):(\d\d):(\d\d) \+0000\] "(GET|POST|HEAD) (\S+) (HTTP\/1\.1|HTTP\/2\.0)" (\d{3}) (\d+) "([^"]*)" "([^"]+)"$/;
    const bad: string[] = [];
    let last = 0;
    for (const l of [...lines, ...text("extracts/access.log.1-after-snapshot").split("\n").filter(Boolean)]) {
      const m = COMBINED.exec(l);
      if (!m) bad.push(l);
    }
    for (const l of lines) {
      const m = COMBINED.exec(l)!;
      const t = Date.UTC(+m[5], MON.indexOf(m[4]), +m[3], +m[6], +m[7], +m[8]);
      if (t < last) bad.push(`out of order: ${l}`);
      last = t;
    }
    expect(bad.slice(0, 3)).toEqual([]);
    expect(lines[0]).toMatch(/\[24\/Nov\/2026:00:0[3-9]/);
    expect(lines[lines.length - 1]).toMatch(/\[24\/Nov\/2026:09:1[0-2]/);
    // the extract is what its README command keeps: after 09:38:20 and only these paths
    for (const l of text("extracts/access.log.1-after-snapshot").split("\n").filter(Boolean)) {
      expect(l).toMatch(/wp-login\.php|\/wp-admin\/|\/wp-json\/|xmlrpc\.php/);
      expect(/\[(\d\d)\/Nov\/2026:(\d\d:\d\d:\d\d)/.exec(l)!.slice(1).join(" ") >= "23 09:38:20").toBe(true);
    }
  });

  it("error.log, php8.1-fpm.log, auth.log and syslog are native and in time order; nginx's workers are new after the reload", () => {
    const ERR = /^\d{4}\/\d\d\/\d\d \d\d:\d\d:\d\d \[error\] (48211|48212)#\1: \*\d+ .+, client: [\d.]+, server: www\.rocketstack\.io, request: "[^"]+"(, upstream: "[^"]+")?, host: "www\.rocketstack\.io"(, referrer: "[^"]+")?$/;
    expect(text("var/log/nginx/error.log").split("\n").filter(Boolean).filter(l => !ERR.test(l))).toEqual([]);
    const FPM = /^\[\d\d-\w{3}-\d{4} \d\d:\d\d:\d\d\] (NOTICE|WARNING): .+$/;
    expect(text("var/log/php8.1-fpm.log").split("\n").filter(Boolean).filter(l => !FPM.test(l))).toEqual([]);
    const SYS = /^(Nov) [ \d]\d \d\d:\d\d:\d\d rs-mkt-web01 (CRON|crontab|cron|sshd|sudo|systemd|systemd-logind)(\[\d+\])?: +\S/;
    for (const f of ["var/log/auth.log", "var/log/syslog", "var/log/syslog.1"]) {
      const lines = text(f).split("\n").filter(Boolean);
      expect(lines.filter(l => !SYS.test(l))).toEqual([]);
      const stamps = lines.map(l => l.slice(0, 15).replace(/^Nov  /, "Nov 0"));
      expect(stamps.every((s, i) => i === 0 || s >= stamps[i - 1]), f).toBe(true);
    }
    const pids = text("var/log/auth.log").split("\n").map(l => /(?:CRON|sshd)\[(\d+)\]: (?:pam_unix\(cron:session\): session opened|Accepted|Invalid|Connection closed by auth)/.exec(l)?.[1]).filter(Boolean).map(Number);
    expect(pids.every((p, i) => i === 0 || p > pids[i - 1])).toBe(true);
  });

  it("the handover's cleanup is in auth.log, syslog.1, .bash_history and the file times", () => {
    const auth = text("var/log/auth.log");
    for (const c of ["COMMAND=/usr/bin/crontab -r -u www-data", "COMMAND=/usr/bin/rm /var/www/rs-marketing/wp-content/uploads/starboard-forms/2026/11/img-cache-5c1e.php", "COMMAND=/usr/bin/systemctl reload nginx", "USER=www-data ; COMMAND=/usr/local/bin/wp user delete stack-support", "COMMAND=/usr/local/bin/wp plugin update starboard-forms", "COMMAND=/usr/local/bin/wp user reset-password rs-webadmin j.alvarez pixelharbor-dev"]) expect(auth).toContain(c);
    expect(sh("grep DELETE var/log/syslog.1")).toMatch(/^Nov 23 12:52:10 rs-mkt-web01 crontab\[\d+\]: \(root\) DELETE \(www-data\)$/);
    expect(sh("grep 'www-data) CMD' var/log/syslog.1 | tail -1")).toMatch(/^Nov 23 12:45:0\d /);
    expect(sh("ls -a var/spool/cron/crontabs")).toBe(".  ..");
    expect(sh(`ls ${WP}/wp-content/uploads/starboard-forms/2026/11/`).split(/\s+/).sort()).toEqual(["IMG_3381.jpg", "error-dialog.png", "screenshot-2026-11-19.png"]);
    expect(sh(`grep -c 'wp_scrape\\|atob' ${THEME}/footer.php`)).toBe("0");
    expect(sh(`grep DISALLOW_FILE_EDIT ${WP}/wp-config.php`)).toContain("true");
    expect(sh(`stat -c '%z' ${WP}/wp-config.php`)).toMatch(/^2026-11-23 13:20:31\./);
    expect(sh("grep -A2 'uploads/.*php' etc/nginx/sites-available/rocketstack.io")).toContain("deny all;");
    expect(sh(`stat -c '%w' ${WP}/wp-content/plugins/starboard-forms/includes/class-sbf-rest.php`)).toMatch(/^2026-11-23 13:14:0/);
    expect(sh(`grep -c wp_check_filetype_and_ext ${WP}/wp-content/plugins/starboard-forms/includes/class-sbf-rest.php`)).toBe("1");
  });

  it("is fictional: documentation and private addresses, .example attacker domains, the loader only as character codes, no em dashes", () => {
    const blob = JSON.stringify(image);
    const ips = [...new Set([...blob.matchAll(/(?<![\w./-])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])/g)].map(m => m[1]))];
    const ok = (ip: string) => /^(10\.|192\.168\.|203\.0\.113\.|198\.51\.100\.|192\.0\.2\.|127\.|0\.0\.0\.0$)/.test(ip) || ip.split(".").some(o => Number(o) > 255);
    expect(ips.filter(ip => !ok(ip))).toEqual([]);
    const domains = [...new Set([...blob.matchAll(/\b([a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|net|org|io|co|uk|ru|cn|info|biz|xyz|top|studio))\b/gi)].map(m => m[1].toLowerCase()))];
    const allowed = /^(www\.|2fwww\.)?(rocketstack\.io|docs\.rocketstack\.io|status\.rocketstack\.io|google\.com|bing\.com|duckduckgo\.com|linkedin\.com|news\.ycombinator\.com|t\.co|uptimerobot\.com|ahrefs\.com|semrush\.com|yandex\.com|apple\.com|openai\.com|facebook\.com|feedly\.com|wpscan\.com|wordpress\.org|downloads\.wordpress\.org|akismet\.com|wpmailsmtp\.com|redirection\.me|googletagmanager\.com|pixelharbor\.example|schemas\.wp\.org|w\.org|trac\.nginx\.org|www\.w3\.org)$/;
    // (2fwww: the %2F before www in an encoded redirect_to)
    expect(domains.filter(d => !allowed.test(d))).toEqual([]);
    expect(blob).not.toContain("cdn-pagestats");
    expect(blob.includes(String.fromCharCode(0x2014))).toBe(false);
  });

  it("the evidence never names an answer in a label", () => {
    expect(Object.keys(image.files).join("\n")).not.toMatch(/backdoor|attacker|malicious|shell|rogue|implant|persist/i);
  });
});

describe("plugin-night-day-after: the learner's commands give the missions' answers", () => {
  it("m1: the four claims held, and 198.51.100.169 knocked at 01:47:31", () => {
    expect(sh(`stat ${THEME}/footer.php | grep Change`)).toMatch(/^Change: 2026-11-23 13:10:44\.\d{9} \+0000$/);
    expect(sh(`stat -c '%w' ${THEME}/footer.php`)).toBe(sh(`stat -c '%w' ${THEME}/footer.php`));
    expect(field(M1, "held", "footer").accept[0]).toBe("2026-11-23 13:10:44");
    const probe = sh("grep img-cache var/log/nginx/access.log").split("\n");
    expect(probe).toHaveLength(1);
    expect(probe[0]).toMatch(/^198\.51\.100\.169 - - \[24\/Nov\/2026:01:47:31 \+0000\] "POST \/wp-content\/uploads\/starboard-forms\/2026\/11\/img-cache-5c1e\.php HTTP\/1\.1" 403 /);
    expect(sh("grep img-cache var/log/nginx/error.log")).toContain("access forbidden by rule, client: 198.51.100.169");
    expect(sh("grep -c 'www-data) CMD' var/log/syslog var/log/syslog.1")).toBe("var/log/syslog:0\nvar/log/syslog.1:38");
    expect(sh(`wp --path=${WP} plugin list --name=starboard-forms --field=version`)).not.toBe("");
    expect(sh(`wp --path=${WP} plugin list | grep starboard`).split("\t")).toEqual(["starboard-forms", "active", "none", "2.4.2", "", "off"]);
    const knock = sh("grep '^198.51.100.169 ' var/log/nginx/access.log | head -4 | awk '{print $4, $6, $7, $9}'").split("\n");
    expect(knock).toEqual([
      '[24/Nov/2026:01:47:10 "GET / 200',
      '[24/Nov/2026:01:47:31 "POST /wp-content/uploads/starboard-forms/2026/11/img-cache-5c1e.php 403',
      '[24/Nov/2026:01:48:02 "GET /wp-login.php 200',
      '[24/Nov/2026:01:48:19 "POST /wp-login.php 200',
    ]);
    expect(field(M1, "knock", "ip").accept).toEqual([I.C_IP]);
  });

  it("m2: field 3 names pixelharbor-dev; seven successes from the address; 12 and 17 are the traps", () => {
    const by = sh(`awk '$3 != "-"' var/log/nginx/access.log | awk '{print $1, $3, $9}' | sort | uniq -c`).split("\n").map(s => s.trim());
    expect(by).toContain("10 192.0.2.205 pixelharbor-dev 200");
    expect(by).toContain("5 198.51.100.169 pixelharbor-dev 200");
    expect(by).toContain("2 198.51.100.169 pixelharbor-dev 201");
    expect(by.filter(l => / 203\.0\.113\.58 /.test(` ${l} `)).every(l => l.endsWith(" 401"))).toBe(true);
    expect(sh(`awk '$1 == "198.51.100.169" && $3 != "-"' var/log/nginx/access.log | wc -l`)).toBe(field(M2, "auth", "count").accept[0]);
    expect(sh(`grep -c '^198.51.100.169 ' var/log/nginx/access.log`)).toBe("12");
    expect(sh(`awk '$3 == "pixelharbor-dev" && $9 ~ /^2/' var/log/nginx/access.log | wc -l`)).toBe("17");
    // no wp-login.php success from the address, ever
    expect(sh(`grep 'POST /wp-login.php' var/log/nginx/access.log | awk '$9 == 302' | wc -l`)).toBe("0");
  });

  it("m2: the key PH Deploy, made 10:21:07 by 203.0.113.140, last_used stuck on the 23rd; the spare on rs-webadmin", () => {
    const keys = sh(`wp --path=${WP} user application-password list pixelharbor-dev --fields=name,created,last_used,last_ip --format=csv`);
    expect(keys).toBe("name,created,last_used,last_ip\n\"PH SiteCheck\",1795448486,1795449914,192.0.2.205\n\"PH Deploy\",1795429267,1795429350,203.0.113.140");
    expect(sh("date -d @1795429267")).toBe("Mon Nov 23 10:21:07 UTC 2026");
    expect(sh("date -d @1795429350")).toBe("Mon Nov 23 10:22:30 UTC 2026");
    expect(field(M2, "key", "created").accept[0]).toBe("2026-11-23 10:21:07");
    const made = sh("grep 'application-passwords?_locale' extracts/access.log.1-after-snapshot").split("\n");
    expect(made).toHaveLength(2);
    expect(made[0]).toMatch(/^203\.0\.113\.140 - - \[23\/Nov\/2026:10:21:07 \+0000\] "POST \/wp-json\/wp\/v2\/users\/4\/application-passwords\?_locale=user HTTP\/2\.0" 201 \d+ "https:\/\/www\.rocketstack\.io\/wp-admin\/user-edit\.php\?user_id=4/);
    expect(made[1]).toMatch(/^192\.0\.2\.205 - - \[23\/Nov\/2026:15:41:26 /);
    expect(sh("grep pixelharbor-dev extracts/access.log.1-after-snapshot | head -1")).toMatch(/^203\.0\.113\.140 - pixelharbor-dev \[23\/Nov\/2026:10:22:30 .* "curl\/8\.5\.0"$/);
    // the last real use is in the log, less than a day after last_used: the once-a-day rule
    const lastUse = sh(`awk '$1 == "198.51.100.169" && $3 != "-"' var/log/nginx/access.log | tail -1`);
    expect(lastUse).toMatch(/\[24\/Nov\/2026:02:20:10 /);
    expect(Date.UTC(2026, 10, 24, 2, 20, 10) / 1000 - 1795429350).toBeLessThan(86400);
    expect(field(M2, "key", "lastuse").accept[0]).toBe("2026-11-24 02:20:10");
    // the spare key
    expect(sh(`wp --path=${WP} user get 1 --field=user_login`)).toBe("rs-webadmin");
    expect(sh(`wp --path=${WP} user application-password list rs-webadmin --fields=name,created,last_used,last_ip --format=csv`)).toBe("name,created,last_used,last_ip\n\"Site Health Sync\",1795486784,,");
    expect(sh("date -d @1795486784")).toBe("Tue Nov 24 02:19:44 UTC 2026");
    expect(sh(`grep '/users/1/' var/log/nginx/access.log | awk '{print $3, $4, $6, $9}'`)).toBe('pixelharbor-dev [24/Nov/2026:02:19:44 "POST 201\npixelharbor-dev [24/Nov/2026:02:20:10 "GET 200');
    // the old cookie refused after the salts
    expect(sh("grep '15:02:4' extracts/access.log.1-after-snapshot | head -1")).toMatch(/^203\.0\.113\.140 - - \[23\/Nov\/2026:15:02:44 \+0000\] "GET \/wp-admin\/ HTTP\/2\.0" 302 0 /);
  });

  it("m3: custom_html-3 in footer-3, written by the 201 on /wp/v2/widgets; the loader decodes to cdn-pagestats.example", () => {
    expect(sh(`awk '$1 == "198.51.100.169" && $9 == 201' var/log/nginx/access.log | awk '{print $4, $7}'`)).toBe("[24/Nov/2026:01:55:12 /wp-json/wp/v2/widgets\n[24/Nov/2026:02:19:44 /wp-json/wp/v2/users/1/application-passwords");
    expect(sh(`wp --path=${WP} widget list footer-3 --fields=name,id,position --format=csv`)).toBe("name,id,position\ntext,text-2,1\ncustom_html,custom_html-2,2\ncustom_html,custom_html-3,3");
    const opts = sh(`wp --path=${WP} widget list footer-3 --fields=id,options --format=json`);
    const w3 = (JSON.parse(opts) as { id: string; options: { content: string } }[]).find(w => w.id === "custom_html-3")!;
    expect(w3.options.content).toBe(I.WIDGET_JS);
    const codes = /fromCharCode\(([\d,]+)\)/.exec(w3.options.content)![1];
    expect(sh(`decode charcode ${codes}`)).toBe(I.LOADER);
    expect(field(M3, "widget", "domain").accept).toEqual(["cdn-pagestats.example"]);
    expect(sh(`grep 'widgets?sidebar=' var/log/nginx/access.log`)).toContain("sidebar=footer-3");
    // the phone check right after, and phones from search stop at one page afterwards
    expect(sh(`grep '^198.51.100.169 ' var/log/nginx/access.log | grep iPhone`)).toMatch(/01:56:02 .*"GET \/pricing\/ HTTP\/2\.0" 200 \d+ "https:\/\/www\.google\.com\/" "Mozilla\/5\.0 \(iPhone/);
  });

  it("m3: the silent rules: no 302 login, the same three administrators, only an image upload changed files", () => {
    expect(sh(`wp --path=${WP} user list --role=administrator --field=user_login`).split("\n").sort()).toEqual(["j.alvarez", "pixelharbor-dev", "rs-webadmin"]);
    const changed = sh(`find ${WP} -newerct '2026-11-23 13:35' -type f`).split("\n");
    expect(changed).toHaveLength(5);
    expect(changed.every(p => p.includes("/uploads/2026/11/pricing-q1-preview"))).toBe(true);
    expect(sh(`find ${WP}/wp-content/themes ${WP}/wp-content/plugins ${WP}/wp-content/mu-plugins -newerct '2026-11-23 13:35'`)).toBe("");
    // the mu-plugin look-alike changed in the cleanup window, and the handover names it
    expect(sh(`stat -c '%z' ${WP}/wp-content/mu-plugins/rs-cache-headers.php`)).toMatch(/^2026-11-23 13:31:05\./);
    expect(text("HANDOVER.txt")).toContain("HOST-2211");
  });

  it("grading: traps coach, formats forgive", () => {
    const g = gradeMissionStep(M2, 1, { values: { name: "PH Deploy", created: "10:21:07", creator: "203.0.113[.]140", lastuse: "2026-11-23 10:22:30" } }, 1, 0);
    expect(g.ok && !g.correct).toBe(true);
    const say = g.ok ? (g.reveal.fields as { id: string; say?: string }[]).find(f => f.id === "lastuse")!.say : "";
    expect(say).toMatch(/once a day/);
    const ok = gradeMissionStep(M1, 1, { values: { ip: "198.51.100.169", time: "01:47:31 UTC", login: "It failed: WordPress showed the login form again (200)" } }, 1, 0);
    expect(ok.ok && ok.correct).toBe(true);
  });
});
