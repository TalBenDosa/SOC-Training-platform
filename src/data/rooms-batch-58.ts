/**
 * Learning Rooms -- Batch 58
 *
 * Rooms in this batch:
 *  1. plugin-night -- Plugin Night: A WordPress Compromise from the Access Log to the Crontab
 *
 * A web-server case on the analysis workstation (src/lib/machine): about 20,000 lines of
 * nginx access log in the combined format, the nginx error log, the PHP-FPM log, auth.log
 * and syslog, the WordPress tree with its ext4 times, the plugin and theme sources and a
 * mysqldump excerpt, from RocketStack's marketing server rs-mkt-web01 (image "plugin-night",
 * src/lib/missions/machines/pluginNight.ts). The learner works it with grep, awk, sort,
 * uniq, stat, find and WP-CLI (`wp`), and types what the evidence shows; the server grades
 * it (missions in src/lib/missions/rooms/pluginNight.ts).
 *
 * LOG RULES: every artefact in the image is in its source's native format; the readings use
 * another site (events.example, /var/www/events) and other addresses for their examples.
 */
import { PLUGIN_NIGHT_M1, PLUGIN_NIGHT_M2, PLUGIN_NIGHT_M3, PLUGIN_NIGHT_M4 } from "@/lib/missions/rooms/pluginNight";

export const roomsBatch58 = [
  {
    id: "plugin-night",
    title: "Plugin Night: A WordPress Compromise from the Access Log to the Crontab",
    description: "Work a real web-server case on your own analysis workstation: a marketing WordPress site on nginx and PHP-FPM that began sending search visitors to a spam shop overnight. Triage twenty thousand access-log lines with grep, awk, sort and uniq, separate the one upload that worked from the scanners that failed, find the web shell by its request pattern, decode the commands run through it, catch a timestomped theme file by its ctime, name the rogue administrator with WP-CLI and remove the crontab that keeps putting the shell back.",
    difficulty: "advanced" as const,
    category: "Incident Response",
    estimatedMinutes: 95,
    xp: 460,
    icon: "🔌",
    prerequisites: ["web-attacks-practice", "linux-log-analysis"],
    tasks: [
      {
        type: "reading" as const,
        id: "plugin-night-r1",
        heading: "The Case Letter",
        content: `**What this room is.** A web-server investigation worked from the evidence a SOC really gets after a WordPress site misbehaves: the nginx and PHP-FPM logs, the site's files with their timestamps, a database excerpt and the system logs, read on an analysis workstation with grep, awk, sort, uniq, stat and WP-CLI.
By the end you will be able to take a compromised WordPress server and prove, request by request and file by file, how the attacker got in, what they ran, what they changed, and what will bring them back if the cleanup is done in the wrong order.

**From:** Shira Golan, SOC Lead, RocketStack Technologies
**To:** you
**Case:** RS-IR-2611-0312, rs-mkt-web01 (the marketing web site)

Morning. Different kind of case today: no endpoint agent, no SIEM rule, just a web server and its logs.

**The host.** rs-mkt-web01 serves our marketing site: Ubuntu 22.04, nginx in front of PHP-FPM, WordPress with MariaDB on the same box. An agency, Pixel Harbor Studio, built the theme in 2023 and still has an administrator account. Marketing edits the content. Platform ops patch the operating system. Nobody owns the plugins, which is a sentence I would like to stop saying.

**What we know (Monday 23 November, all UTC).**
- 07:52: sales forwarded an email from a prospect: "I searched for your pricing page and your link sent me to an online pharmacy."
- 08:10: support chat had two more of the same, both from people who came from a search engine.
- 08:31: Julia Alvarez (marketing) logged in, looked at the site and saw nothing wrong. She published the edit she had planned to the release-notes post.
- 08:55: from her phone, through a search result, she got the pharmacy page once. Then never again.
- 09:14: Daniel from platform ops logged in over SSH. At 09:38 the hosting team snapshotted the VM's disk; at 09:46 Daniel dumped three tables from the database. The site is still up and still serving.

**What I need from you, in this order.**
1. The way in: which component, which request, and the first one that worked.
2. What they planted and how they used it: the file, the addresses, the commands.
3. What they changed in WordPress: accounts, files, and where the redirect sends people.
4. Whatever keeps them in, and the cleanup order that actually gets them out.
5. ATT&CK mapping and a finding for the incident channel.

**The evidence** is mounted read-only at /cases/plugin-night on your workstation. Start with README.txt: it says how each piece was collected and lists our own addresses. In short:
- var/log/nginx/access.log and error.log, since the midnight rotation; var/log/php8.1-fpm.log.
- var/log/auth.log and var/log/syslog.
- var/www/rs-marketing/: the WordPress site from the disk snapshot, with its real file times.
- etc/: the nginx, PHP-FPM and cron configuration; var/spool/cron/crontabs/: per-user crontabs.
- db/rs_wordpress-excerpt.sql: wp_users, wp_usermeta and selected wp_options rows. The workstation's \`wp\` command (WP-CLI) reads the site copy with these tables.

**Time.** The host runs UTC and so does every file. Answer in UTC.

**Rules of the house.** Work on the copy. Scratch files go to /tmp. Do not visit any address you find in the evidence, and do not "just check" the live site from the workstation: whoever planted the redirect may be watching who looks.

Thanks. Ping me with the plugin as soon as you have it.`,
      },
      {
        type: "reading" as const,
        id: "plugin-night-r2",
        heading: "WordPress on nginx: How a Plugin Bug Becomes a Foothold",
        content: `**What this reading covers.** How a request travels through nginx and PHP-FPM into WordPress, where WordPress keeps its code, its uploads and its users, how plugins expose code to the internet, what a web shell is and which traces it can and cannot leave, and what attackers do with a WordPress foothold. You will be able to read a WordPress tree and database like an investigator and predict where each step of an attack shows up. The examples use another site, events.example, installed in /var/www/events.

### The stack, one request at a time

A browser asks for \`https://events.example/agenda/\`. Four programs handle it:

| Layer | Program | What it does with the request | What it logs |
|---|---|---|---|
| Web server | **nginx** | matches the path against its \`location\` blocks: a static file is sent from disk; a path ending in \`.php\` (or one that falls through \`try_files\` to \`/index.php\`) is passed on | access.log, one line per request; error.log for problems |
| Application server | **PHP-FPM** (FastCGI Process Manager) | keeps a pool of PHP worker processes, runs the script nginx named, kills a worker that runs past \`request_terminate_timeout\` | its own log (\`/var/log/php8.1-fpm.log\` on Ubuntu 22.04) |
| Application | **WordPress** (PHP) | routes the request to a page, an admin screen, an AJAX action or a REST route; loads every active plugin and the theme on every request | nothing by default |
| Database | **MariaDB** or MySQL | stores users, posts and settings | usually nothing useful (no query log in production) |

Two facts follow. First, **every PHP file under the web root can be run by asking for it**, unless an nginx rule forbids it: the standard config passes any path matching \`\\.php$\` to PHP-FPM. Second, the processes run as **www-data**, and on most WordPress hosts www-data also owns the files, so anything PHP can do, an attacker who controls PHP can do: write files, read wp-config.php, run commands.

### WordPress on disk

| Path (under the web root) | Holds | Changes legitimately when |
|---|---|---|
| \`wp-config.php\` | database name, user and **password**, the eight authentication keys and salts, table prefix, constants such as \`DISALLOW_FILE_EDIT\` | almost never |
| \`wp-admin/\`, \`wp-includes/\`, root \`*.php\` | WordPress core; \`wp-includes/version.php\` says which release | core updates (all files get the update's time) |
| \`wp-content/plugins/<slug>/\` | each plugin; the main file starts with a header comment (\`Plugin Name:\`, \`Version:\`) | plugin installs and updates |
| \`wp-content/mu-plugins/\` | must-use plugins: always loaded, cannot be switched off in the admin | hosting or developer changes |
| \`wp-content/themes/<slug>/\` | templates: \`header.php\`, \`footer.php\` (printed on every page), \`functions.php\` (runs on every request), \`style.css\` (whose header names the theme) | theme deploys, and the theme file editor |
| \`wp-content/uploads/YYYY/MM/\` | the media library, and any plugin's own upload folder | every time an editor or a visitor uploads |

**uploads is the only folder PHP must be able to write to in normal operation**, which is exactly why attackers aim for it. Nothing in it should ever be executed. A hardening rule makes that true at the web server:

\`\`\`
location ~* ^/wp-content/uploads/.*\\.php$ { deny all; }
\`\`\`

### The database: three tables that matter in an incident

| Table | Columns to know | Investigator's use |
|---|---|---|
| \`wp_users\` | \`ID\`, \`user_login\`, \`user_email\`, \`user_registered\` (stored in **UTC**), \`user_pass\` (\`$P$\` is the old phpass hash; \`$wp$2y$\` the bcrypt format of WordPress 6.8 and later) | who exists, and when each account was created |
| \`wp_usermeta\` | one row per setting: \`wp_capabilities\` (the role), \`wp_user_level\`, \`session_tokens\` (one entry per logged-in session: \`expiration\`, \`ip\`, \`ua\`, \`login\` as Unix seconds), \`dismissed_wp_pointers\`, \`community-events-location\` (the dashboard's events widget stores the visitor's address with the last octet zeroed) | the role, and who logged in from where with which browser |
| \`wp_options\` | \`siteurl\`, \`home\`, \`users_can_register\`, \`default_role\`, \`active_plugins\`, \`_site_transient_update_plugins\` (the last update check: which plugins had a newer version waiting) | the site's settings, which plugins run, what was unpatched |

Arrays are stored **PHP-serialized**: \`a:1:{s:13:"administrator";b:1;}\` is an array of one element whose key is the 13-character string administrator and whose value is the boolean true. \`a:\` array with a count, \`s:\` string with its byte length, \`i:\` integer, \`b:\` boolean, \`O:8:"stdClass"\` an object. In a mysqldump the double quotes appear escaped (\`s:13:\\"administrator\\"\`), so grep for the words, not for the punctuation.

### How a plugin exposes code

A plugin runs on every request and can open its own doors:

| Door | Registered with | URL | Who may call it |
|---|---|---|---|
| REST route | \`register_rest_route( 'ns/v1', '/route', array( 'methods' => ..., 'callback' => ..., 'permission_callback' => ... ) )\` | \`/wp-json/ns/v1/route\` (or \`/?rest_route=/ns/v1/route\`) | whatever \`permission_callback\` returns; \`'__return_true'\` means **anyone** |
| AJAX action | \`add_action( 'wp_ajax_NAME', ... )\` for logged-in users, \`wp_ajax_nopriv_NAME\` for everyone | \`POST /wp-admin/admin-ajax.php\` with \`action=NAME\` in the body | logged-in users only, unless the nopriv hook exists |
| Direct file | any \`.php\` in the plugin folder | \`/wp-content/plugins/slug/file.php\` | anyone, unless the file checks \`ABSPATH\` |

The REST route is the best case for an investigator, because the route is in the URL, so in the access log. An AJAX action hides in the POST body: the log only shows \`POST /wp-admin/admin-ajax.php\` for all of them. \`GET /wp-json/\` returns the REST index, a list of every route on the site, which is why attackers fetch it first; a plugin's \`readme.txt\` (with its \`Stable tag:\`) tells them the version.

Two bug classes account for a large share of serious plugin vulnerabilities:

1. **Unauthenticated file upload.** The handler trusts what the client says: it checks \`$_FILES['file']['type']\` (the Content-Type the client wrote into its own request) or keeps the client's file name and extension. A file named \`x.php\` labeled \`image/gif\` is stored under uploads, and nginx will run it. The safe pattern checks the real extension and content (\`wp_check_filetype_and_ext()\`, or \`wp_handle_upload()\` with an allow-list of types) and never stores a script extension.
2. **Arbitrary option update.** A handler passes request fields to \`update_option()\` without a capability check. Setting \`users_can_register\` to 1 and \`default_role\` to administrator turns the public sign-up form into an admin factory; changing \`siteurl\` hijacks the site. The trace is a request to the route followed, in the database, by settings nobody chose.

### Web shells: what they are and what they leave

A web shell is a script on the server that takes an instruction in a request and executes it: one or two lines of PHP are enough. Attackers dress it to survive a glance: a name like \`thumb-cache.php\` or \`wp-tmp.php\`, a GIF header (\`GIF89a\`) in front of the PHP so that \`file\` calls it an image, a key that must be sent with each request so that anyone else gets a 404.

What the access log can show, and what it cannot:

| Shows | Does not show |
|---|---|
| the method, the path and the **query string** | the POST body (a command or key sent in the body) |
| the status and the size of the response (output sizes vary with each command) | the response itself |
| the client address, referer and user agent | anything that happened inside PHP |

The tells of a web shell in an access log: **requests for a .php file under uploads** (or any folder that holds data, not code); **POST** to a file that no page links to; one or two addresses, often with a tool's user agent (\`curl/\`, \`python-requests/\`, \`Go-http-client/\`) and no referer; a burst of requests whose sizes vary. Around it: a PHP warning naming the file in error.log, a PHP-FPM \`execution timed out\` when a command runs too long.

Commands run through a web shell are started by PHP (\`system()\`, \`shell_exec()\`, \`proc_open()\`) as non-interactive shells. **They are never written to a bash history**: www-data's home (\`/var/www\`) has no \`.bash_history\`, and finding none proves nothing. The record is whatever the request carried, and the side effects on disk and in the database.

### What attackers do with a WordPress foothold

| Goal | Typical move | Where it shows |
|---|---|---|
| Credentials | \`cat wp-config.php\` (database password and salts) | the command, if it traveled in a URL; plan to rotate both regardless |
| An account to come back with | \`wp user create NAME EMAIL --role=administrator\` with WP-CLI, or an INSERT into wp_users and wp_usermeta | \`user_registered\`; no request to \`user-new.php\`; the account's \`session_tokens\` once it logs in |
| Code on every page | the theme file editor (Appearance, Theme File Editor): \`GET /wp-admin/theme-editor.php?file=single.php&theme=...\`, then the save as \`POST /wp-admin/admin-ajax.php\` (action \`edit-theme-plugin-file\`); for a PHP file of the active theme, before answering that POST, WordPress makes two loopback requests with the same \`wp_scrape_key=...&wp_scrape_nonce=...\` to check the edit did not break the site: the editor page for that file (\`theme-editor.php?theme=...&file=...&wp_scrape_key=...\`), then, if it came back clean, its own home page (\`/?wp_scrape_key=...\`) | those loopbacks, from the server's own address with the user agent \`WordPress/VERSION; SITE\`, logged just before the save's POST (nginx logs a request when it finishes). \`define( 'DISALLOW_FILE_EDIT', true );\` removes the editor entirely |
| Money | a redirect or spam script, often only for visitors whose \`document.referrer\` is a search engine, once per browser (a cookie), so the owners who type the address never see it | the file's content; visitors from search who never load a second page |
| Staying | a crontab for www-data (\`crontab -\` writes \`/var/spool/cron/crontabs/www-data\`) that re-downloads the shell; a must-use plugin; a hidden administrator | syslog \`crontab[PID]: (www-data) REPLACE (www-data)\` and \`CRON[PID]: (www-data) CMD (...)\`; auth.log \`pam_unix(cron:session)\` for www-data |
| Hiding | \`touch -r other.php changed.php\` to copy an old timestamp onto a changed file | the file's **ctime** (next reading) |

**Order matters when you clean up.** A job that restores the shell every few minutes turns "delete the shell" into "delete the shell for fifteen minutes". Remove what restores things first, then what it restores.

### Why this matters in an investigation

- **The question it answers:** how did one plugin bug become code running on the server, and where would a foothold sit?
- **Where it shows in evidence:** new PHP files under wp-content (especially uploads), plugin endpoints in the access log, and new or changed rows in wp_users, wp_usermeta and wp_options.
- **What you do next:** list files changed in the window, check for new administrators, and follow the web server process to anything it started.
- **Classic pitfall:** deleting the web shell first. Scope with it in place, then remove it with everything else in one go.`,
        image: {
          src: "/lesson-images/webapp/wordpress-compromise-traces.svg",
          alt: "A diagram of a WordPress site on nginx and PHP-FPM, on an example site. On the left, the site's folder tree: the WordPress root with wp-config.php, wp-admin, wp-includes and wp-content, and inside wp-content the plugins, themes and uploads folders. Five numbered steps of a typical compromise are drawn against the tree: a vulnerable plugin route stores a file in uploads; the file is a PHP web shell then requested with POST; its commands create an administrator in the database; the administrator edits a theme file in the theme file editor; a crontab for the web server user restores the shell. A right-hand column lists the trace each step leaves: a 201 to the plugin route in the access log, POST requests to a .php file under uploads, user_registered and session_tokens in the database, a theme-editor.php request, then two wp_scrape_key loopbacks from the server itself and the admin-ajax.php POST of the save, and a crontab file with CRON lines in syslog and auth.log.",
          caption: "Every step of a plugin compromise lands in a different place: the access log, the uploads folder, the database, the theme and the crontab. Read them together.",
          credit: "Figure authored for this course.",
        },
        checkpoint: {
          question: "On events.example, a plugin registers a REST route with 'permission_callback' => '__return_true' and stores uploaded files after checking only $_FILES['file']['type']. What can an unauthenticated attacker do?",
          options: [
            "Store a .php file under uploads by sending it with an image Content-Type, and then run it by requesting its URL",
            "Nothing: REST routes always require a logged-in user with the upload_files capability",
            "Upload only real images, because PHP checks the file's content before setting $_FILES['file']['type']",
            "Read wp-config.php through the route, because REST routes run with administrator rights",
          ],
          answer: 0,
          explanation: "__return_true lets anyone call the route, and $_FILES['file']['type'] is copied from the Content-Type header the client wrote, so a script labeled image/gif passes. Stored under uploads with its .php extension, it runs as soon as nginx is asked for it. REST routes require only what permission_callback demands. PHP does not inspect content when it fills in the type: that is the client's claim. A route has the rights of the code behind it, not an administrator's, and this one writes files rather than reading them.",
        },
      },
      {
        type: "question" as const,
        id: "plugin-night-q1",
        question: "In events.example's access log, at 14:02:31, 192.0.2.150 (Firefox) sends POST /wp-admin/admin-ajax.php with the referer /wp-admin/theme-editor.php?file=functions.php&theme=events-theme. In the same second, the server's own address requests GET /?wp_scrape_key=5f0c...&wp_scrape_nonce=88231977 with the user agent WordPress/6.8.3; https://events.example. What happened?",
        options: [
          "WP-Cron ran a scheduled event, and its loopback always fetches the home page with a scrape key and a nonce",
          "An outside scanner forged the server's own address to probe the theme editor while an admin was logged in",
          "An administrator saved functions.php in the theme file editor, and WordPress checked its own home page afterwards",
          "The editor's heartbeat request expired, so the server reloaded the home page to hand the browser a new nonce",
        ],
        answer: 2,
        explanation: "A theme or plugin file save is an admin-ajax POST from the editor page; for a PHP file of the active theme WordPress then requests its own pages with wp_scrape_key and wp_scrape_nonce, from the server itself (the editor page for the file, then the home page), to make sure the edit did not cause a fatal error. WP-Cron's loopback is POST /wp-cron.php?doing_wp_cron=..., not a scrape key. A spoofed source address cannot complete a TCP handshake, so it never reaches the access log as a served request. The heartbeat is an admin-ajax POST too, but it never makes the server fetch its own home page.",
        xp: 30,
      },
      {
        type: "reading" as const,
        id: "plugin-night-r3",
        heading: "Your Tools for This Evidence: Access-Log Triage, File Times and WP-CLI",
        content: `**What this reading covers.** How to read nginx's combined log format field by field and triage tens of thousands of lines with grep, awk, sort and uniq; how to decode URL-encoded strings; what the nginx error log and the PHP-FPM log say and when; what Linux's four file times record and how timestomping is caught; and how WP-CLI reads a WordPress site's users, plugins and settings. You will be able to go from "something is wrong with the site" to a list of requests, files and accounts with times. The examples use events.example and its server.

### The combined log format

nginx's default \`access_log\` format is called \`combined\`:

\`\`\`
log_format combined '$remote_addr - $remote_user [$time_local] '
                    '"$request" $status $body_bytes_sent '
                    '"$http_referer" "$http_user_agent"';
\`\`\`

\`\`\`
192.0.2.200 - - [14/Mar/2026:02:10:07 +0000] "POST /wp-content/uploads/x.php?c=id HTTP/1.1" 200 54 "-" "curl/8.5.0"
\`\`\`

| awk field | Value | Meaning |
|---|---|---|
| \`$1\` | \`192.0.2.200\` | client address (the TCP peer; behind a proxy or CDN it is the proxy unless real_ip is configured) |
| \`$2\` \`$3\` | \`-\` \`-\` | ident (always -) and the HTTP Basic user (- without one) |
| \`$4\` \`$5\` | \`[14/Mar/2026:02:10:07\` \`+0000]\` | time and zone. **Written when the response is sent**: a request that ran 30 seconds is stamped at its end |
| \`$6\` \`$7\` \`$8\` | \`"POST\` \`/wp-content/...?c=id\` \`HTTP/1.1"\` | the request line: method, path with **query string**, protocol (\`HTTP/2.0\` for browsers on HTTP/2) |
| \`$9\` | \`200\` | status |
| \`$10\` | \`54\` | bytes of body sent (after gzip); 0 for a redirect without body or a HEAD |
| \`$11\` | \`"-"\` | referer: the page that linked or loaded it |
| \`$12\` to \`$NF\` | \`"curl/8.5.0"\` | user agent; it has spaces, so it spans several fields |

To get the user agent whole, split on the double quote instead: with \`awk -F'"'\` the request is \`$2\`, the status and size are in \`$3\`, the referer is \`$4\` and the agent \`$6\`.

Status codes you will meet in a WordPress log:

| Code | Here it usually means |
|---|---|
| 200, 201 | served; 201 Created is what a REST route returns when it stores something |
| 301, 302, 304 | redirect (http to https, \`?author=N\`, a successful login is a **302** from wp-login.php); not modified |
| 400, 403, 404, 405 | bad request (a REST route missing a parameter), forbidden (nginx \`deny\`, dotfiles), not found (also WordPress's own 404 page, which is large), method not allowed |
| 413, 415 | body larger than \`client_max_body_size\`; unsupported media type (a plugin refusing a file type) |
| 499 | nginx's own code: the client closed the connection first (WordPress's non-blocking wp-cron.php loopback does this constantly) |
| 502, 503, 504 | upstream died (PHP-FPM killed the worker), \`limit_req\` refused the request (rate limiting), upstream too slow |

### Triage idioms

The same idiom as any text log: filter, cut one field, sort, count, sort by count.

\`\`\`
awk '{print $1}' access.log | sort | uniq -c | sort -nr | head        # busiest clients
awk '{print $9}' access.log | sort | uniq -c | sort -nr               # status mix
awk '$6 == "\\"POST"' access.log | awk '{print $7}' | sort | uniq -c | sort -nr | head   # what gets POSTed
awk '$9 == 201' access.log                                            # every 201
grep '^192\\.0\\.2\\.200 ' access.log                                     # everything one client did, in order
awk -F'"' '{print $6}' access.log | sort | uniq -c | sort -nr | head  # user agents
awk '$7 ~ /^\\/wp-content\\/uploads\\/.*\\.php/' access.log               # code requested from the uploads folder
grep -o 'POST /wp-json/[^ ?]*' access.log | sort | uniq -c            # REST routes written to
\`\`\`

A time window: the bracketed time sorts as text within one day, so \`awk '$4 >= "[14/Mar/2026:02:00" && $4 < "[14/Mar/2026:03:00"'\` keeps one hour. For "what came right before and after", grep for the address and read the lines around the moment. Pitfalls: \`grep 'x.php'\` also matches \`x.php.bak\` and referers that mention it (filter on \`$7\` with awk to look only at the path); a path such as \`/wp-login.php\` appears in referers of many requests; bots and monitors (Googlebot, bingbot, AhrefsBot, UptimeRobot every five minutes, an internal health check every minute) are most of the volume, so count first and read second.

### Reading a URL-encoded query

Query strings are percent-encoded: a byte becomes \`%\` and two hex digits. A client that encodes everything but letters, digits and \`- . _ ~\` (curl's --data-urlencode does) produces this for \`find / -name "*.sql"\`:

\`\`\`
find%20%2F%20-name%20%22%2A.sql%22
\`\`\`

| Code | Char | Code | Char | Code | Char |
|---|---|---|---|---|---|
| %20 | space | %2F | / | %3A | : |
| %22 | " | %27 | ' | %2A | * |
| %2B | + | %3D | = | %7C | \\| |
| %3E | > | %3C | < | %26 | & |

In HTML forms a space may also be \`+\`. sed turns them back, one substitution per code:

\`\`\`
awk '{print $7}' access.log | grep 'c=' | sed -e 's/.*c=//' -e 's/%20/ /g' -e 's/%2F/\\//g' -e 's/%22/"/g' -e 's/%2A/*/g'
\`\`\`

A string ending in \`=\` or made only of letters, digits, \`+\` and \`/\` is probably base64: \`echo STRING | base64 -d\`.

### The other two web logs

**nginx error.log**: \`YYYY/MM/DD HH:MM:SS [level] PID#TID: *CONN message, client: ..., server: ..., request: "...", host: "..."\`. The messages that matter:

| Message | Means |
|---|---|
| \`open() ".../apple-touch-icon.png" failed (2: No such file or directory)\` | a static file that does not exist (served by nginx directly; a \`try_files ... =404\` miss is not logged) |
| \`access forbidden by rule\` | a \`deny\` rule refused the request (a 403 in access.log) |
| \`limiting requests, excess: 5.420 by zone "wplogin"\` | \`limit_req\` refused a request (a 503 in access.log) |
| \`FastCGI sent in stderr: "PHP message: PHP Warning:  Undefined array key "x" in FILE on line N" while reading response header from upstream\` | a PHP warning, with the script's path and line |
| \`upstream prematurely closed connection while reading response header from upstream\` | the PHP worker died mid-request (a 502) |
| \`client intended to send too large body: N bytes\` | above \`client_max_body_size\` (a 413) |

**PHP-FPM log** (\`[DD-Mon-YYYY HH:MM:SS] LEVEL: message\`): \`[pool www] child 31502, script '/var/www/.../x.php' (request: "POST /...?c=...") execution timed out (37.412806 sec), terminating\` is a request killed by \`request_terminate_timeout\` (30s here; the master process checks only every third of that, so the time shown runs up to ten seconds over), with its full query string; \`child N exited on signal 15 (SIGTERM)\` and \`child N started\` follow it. \`server reached pm.max_children setting\` and \`seems busy ... spawning\` are load, not attack.

### Four times on every file

ext4 keeps four timestamps per inode, to the nanosecond:

| Time | Set when | Can the file's owner set it? |
|---|---|---|
| **mtime** (Modify) | the content is written | yes: \`touch -d DATE\`, \`touch -r REF\` |
| **ctime** (Change) | the inode changes: a write, chmod, chown, rename, link count, **and any touch** | no: the kernel stamps the current time |
| **atime** (Access) | the content is read; under \`relatime\` (the default) only when atime is not newer than mtime or ctime, or is a day old | yes, with touch |
| **Birth** (crtime) | the inode is created; writing into an existing file keeps it | no |

**Timestomping**: \`touch -r header.php single.php\` copies header.php's atime and mtime onto single.php. \`ls -l\` and \`find -newermt\` now say single.php has not changed since the reference file did, but ctime records the moment of the touch, and the two files share an mtime to the nanosecond, which deploys almost never produce.

\`\`\`
$ stat single.php
Access: 2026-03-14 02:31:09.114209611 +0000
Modify: 2025-06-02 11:20:48.551940032 +0000
Change: 2026-03-14 02:31:07.660214008 +0000
 Birth: 2025-06-02 11:20:48.902114310 +0000
\`\`\`

| Command | Shows |
|---|---|
| \`ls -l\`, \`ls -lt\` | mtime (sorted newest first with -t) |
| \`ls -lc\`, \`ls -ltc\` | ctime instead (and sorts by it with -t) |
| \`ls -lu\` | atime |
| \`ls -l --full-time\` | the time to the nanosecond |
| \`stat FILE\` | all four |
| \`stat -c '%n %y %z %w' FILE\` | name, mtime, ctime, birth on one line (\`%x\` atime) |
| \`find . -newermt '2026-03-14 02:00'\` | mtime after that moment |
| \`find . -newerct '2026-03-14 02:00'\` | ctime after it: catches timestomped files |
| \`find . -mmin -90\`, \`-cmin -90\` | changed in the last 90 minutes (relative to the workstation's clock) |

Times are only evidence on the original filesystem or a faithful image. Copying a file (cp, scp, an archive tool) gives the copy a new ctime and birth. That is why the collection is a disk snapshot mounted read-only.

### WP-CLI: WordPress from the command line

WP-CLI (\`wp\`) loads a WordPress site's code and database and prints what you ask. Point it at the site with \`--path=DIR\` or run it from inside the site's folder.

\`\`\`
$ wp --path=/var/www/events user list --role=administrator
+----+--------------+--------------+--------------------+---------------------+---------------+
| ID | user_login   | display_name | user_email         | user_registered     | roles         |
+----+--------------+--------------+--------------------+---------------------+---------------+
| 1  | events-admin | Events Admin | web@events.example | 2024-02-01 10:12:44 | administrator |
+----+--------------+--------------+--------------------+---------------------+---------------+
\`\`\`

| Command | Gives |
|---|---|
| \`wp user list\` | ID, user_login, display_name, user_email, user_registered (UTC), roles; sorted by login, so look at the times |
| \`wp user list --role=administrator --fields=user_login,user_registered --format=csv\` | a filter, chosen columns, CSV (also json, ids, count) |
| \`wp user get NAME\` | every field of one user, including the password hash |
| \`wp user meta list NAME --keys=session_tokens --unserialize\` | the stored value, which is PHP-serialized text (\`a:1:{s:64:"...";a:4:{...}}\`) unless --unserialize turns it into JSON: each session's login time (Unix seconds), IP and browser |
| \`wp plugin list\` | name, status (active, inactive, must-use), update (available or none), version, update_version, auto_update |
| \`wp theme list\`, \`wp core version\` | themes and their status; the WordPress release |
| \`wp option get NAME\` | one setting; arrays print in PHP's var_export form |

Piped into another command, WP-CLI's table becomes tab-separated lines with a header, ready for awk and grep. \`date -d @1773454308\` turns a Unix time into a date. Run WP-CLI on a copy: on the live host it executes the site's plugins, including the compromised ones.

### The workstation

Type \`help\` for the tool list. Up and Down walk your history, Tab completes a path, and a click on a file in the evidence tree puts its path at the prompt. Each step offers starting commands: they type the command for you, and you still press Enter.

### Why this matters in an investigation

- **The question it answers:** which requests hit the bug, from where, and what did they change on disk and in WordPress?
- **Where it shows in evidence:** combined-format access log lines (client, time, request, status, bytes, referrer, user agent), the error and PHP logs, file times on the changed files, and WP-CLI output for users and options.
- **What you do next:** URL-decode the suspicious queries, line up each request with the file that changed, and list every account and option the intruder touched.
- **Classic pitfall:** trusting a file's modification time alone. It can be set; the change time and the logs are harder to forge.`,
        image: {
          src: "/lesson-images/webapp/access-log-and-file-times.svg",
          alt: "Two panels. The top panel splits one nginx combined-format access log line from an example site into its parts and shows the awk field number of each: field 1 the client address, fields 2 and 3 the identity and user dashes, field 4 the time with its opening bracket, field 5 the time zone, field 6 the method with its opening quote, field 7 the path and query string, field 8 the protocol, field 9 the status, field 10 the bytes sent, field 11 the referer, and field 12 onward the user agent, which contains spaces. A note says the time is when the response finished. The bottom panel is a timeline of one file's four ext4 times through three events: a deploy sets all four; an edit in the theme editor moves mtime and ctime; then touch -r copies another file's mtime and atime back onto it, so mtime returns to the deploy while ctime moves forward to the moment of the touch and birth never changes.",
          caption: "The two skills of this case on one page: which awk field holds what in a combined log line, and which file time an attacker can set back and which one the kernel keeps.",
          credit: "Figure authored for this course.",
        },
        checkpoint: {
          question: "On events.example you suspect someone changed a theme file last night and hid it. `find wp-content/themes -newermt '2026-03-14 00:00'` prints nothing. What do you run next?",
          options: [
            "`find wp-content/themes -mtime -1`, because -mtime counts in days and catches what -newermt misses",
            "`ls -lt wp-content/themes/*`, because sorting by time shows the newest file first",
            "Nothing more: if mtime did not change, the file content did not change",
            "`find wp-content/themes -newerct '2026-03-14 00:00'`, because touch can set mtime back but the kernel stamps ctime with the time of the touch",
          ],
          answer: 3,
          explanation: "touch -d and touch -r set mtime (and atime) to any value, which is exactly what hides a change from -newermt; ctime cannot be set back, so -newerct finds the inode that changed. -mtime reads the same mtime as -newermt, only rounded to days. ls -lt sorts by the same mtime. An unchanged mtime proves nothing once someone with write access has had a chance to run touch.",
        },
      },
      {
        type: "question" as const,
        id: "plugin-night-q2",
        question: "On events.example, `stat single.php` shows Modify 2025-06-02 11:20:48.551940032, Change 2026-03-14 02:31:07.660214008, Birth 2025-06-02 11:20:48.902114310, and `stat header.php` shows Modify 2025-06-02 11:20:48.551940032 with Change equal to its Modify. What is the most likely explanation?",
        options: [
          "Both files were deployed together, so identical modification times are expected, and the Change time is a backup job reading the file",
          "single.php's mtime was copied from header.php with touch -r on 14 March at 02:31:07; its content may have changed then or shortly before",
          "single.php was deleted and recreated on 14 March, which is why its Change time is new",
          "The filesystem clock was wrong in 2025, and the Change time is the corrected value",
        ],
        answer: 1,
        explanation: "Two files from one deploy get different nanoseconds; an identical mtime to the nanosecond is a copy, and touch -r is the tool that copies it. Touch also updates ctime to the real time, which is why Change says 14 March. Reading a file updates atime, never ctime. A deleted and recreated file would have a new Birth, but single.php's Birth is still the 2025 deploy. A wrong clock would shift every time on the disk, not one file's ctime.",
        xp: 30,
      },
      {
        type: "matching" as const,
        id: "plugin-night-mt1",
        heading: "Which Artifact Answers It?",
        instructions: "Match each question you ask in a WordPress compromise to the artifact that answers it directly.",
        pairs: [
          { id: "a", left: "When was this WordPress account created?", right: "wp_users.user_registered (wp user list)" },
          { id: "b", left: "From which IP and browser did this account log in?", right: "session_tokens in wp_usermeta" },
          { id: "c", left: "Was a theme file saved in the file editor, and when?", right: "theme-editor.php, then wp_scrape_key loopbacks and an admin-ajax.php POST in access.log" },
          { id: "d", left: "When did this file's inode really last change?", right: "the Change line of stat (ctime)" },
          { id: "e", left: "Which request did PHP kill for running too long?", right: "php8.1-fpm.log: execution timed out, with the request and query string" },
          { id: "f", left: "When did a user install a new crontab?", right: "syslog: crontab[PID]: (user) REPLACE (user)" },
          { id: "g", left: "Which plugins run, at which versions, with updates waiting?", right: "wp plugin list" },
        ],
        explanation: "user_registered is written once at creation, in UTC; session_tokens hold each live session's login time, IP and user agent. The theme editor's save is an AJAX POST whose referer names the file, confirmed by the server fetching its own page with a scrape key. ctime is the kernel's record of an inode change and cannot be set back. PHP-FPM logs the killed request with its query string. cron's crontab command logs REPLACE when a crontab is installed and syslog logs each CMD. wp plugin list combines active_plugins, the plugin headers and the last update check.",
        xp: 40,
      },
      PLUGIN_NIGHT_M1,
      PLUGIN_NIGHT_M2,
      PLUGIN_NIGHT_M3,
      PLUGIN_NIGHT_M4,
      {
        type: "ordering" as const,
        id: "plugin-night-o1",
        heading: "Rebuild the Night",
        instructions: "Put rs-mkt-web01's events in the order they happened (UTC, 23 November).",
        items: [
          { id: "f", text: "The theme file editor saves a theme file, and WordPress fetches the editor page and its own home page with a scrape key" },
          { id: "b", text: "The upload route answers 201 to the attacker" },
          { id: "h", text: "www-data's crontab runs for the first time" },
          { id: "d", text: "A shell command creates a new WordPress administrator" },
          { id: "a", text: "The first attacker address reads the REST index and the plugin's readme.txt" },
          { id: "g", text: "touch -r copies another file's times onto the edited theme file" },
          { id: "c", text: "The second attacker address runs its first command through the shell" },
          { id: "e", text: "The new administrator logs in to wp-admin" },
        ],
        correct_order: ["a", "b", "c", "d", "e", "f", "g", "h"],
        explanation: "Recon at 02:38, the upload at 02:41:54, the first command (id) at 02:52:10, the account at 03:04:37, its login at 03:12:58, the footer save at 03:19:46, the touch at 03:27:12 and the first cron run at 03:30:01. The account had to exist before it could log in, and the edit before its time could be hidden; the crontab was installed at 03:29:40 and cron picks up a new crontab at the next minute.",
        xp: 40,
      },
    ],
  },
];
