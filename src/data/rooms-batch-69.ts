/**
 * Learning Rooms -- Batch 69
 *
 * Rooms in this batch:
 *  1. plugin-night-day-after -- The Day After Plugin Night: The Key the Cleanup Missed
 *
 * The first "Day After" sequel case: it starts the morning after "plugin-night" was closed, on
 * the same RocketStack marketing server, with the learner's own handover note in the evidence.
 * The second collection (image "plugin-night-day-after", src/lib/missions/machines/
 * pluginNightDayAfter.ts) is built from the first case's image and generators, so the site, the
 * database and the system logs continue that night exactly. The learner proves the remediation
 * held, finds the new way back in (an application password created before the cleanup), proves
 * what changed (a Custom HTML widget stored in the database, a spare key on another
 * administrator) and why each of yesterday's detections stayed silent, then writes the follow-up
 * note to the incident manager (missions in src/lib/missions/rooms/pluginNightDayAfter.ts).
 *
 * LOG RULES: every artefact in the image is in its source's native format; the readings use
 * another site (harbourfest.example, /var/www/harbourfest) and other addresses for their examples.
 */
import { PLUGIN_NIGHT_DAY_AFTER_M1, PLUGIN_NIGHT_DAY_AFTER_M2, PLUGIN_NIGHT_DAY_AFTER_M3, PLUGIN_NIGHT_DAY_AFTER_M4 } from "@/lib/missions/rooms/pluginNightDayAfter";

export const roomsBatch69 = [
  {
    id: "plugin-night-day-after",
    title: "The Day After Plugin Night: The Key the Cleanup Missed",
    description: "The sequel to Plugin Night. The morning after you closed the WordPress case, a customer's phone lands on a pharmacy again. With your own handover note and a second collection from the same server, prove which remediation steps held, find the application password the attacker made before the cleanup, show how they changed the site without touching a single file, and explain why each of yesterday's detections stayed silent. Then write the follow-up note to the incident manager.",
    difficulty: "advanced" as const,
    category: "Incident Response",
    estimatedMinutes: 90,
    xp: 505,
    icon: "🔑",
    prerequisites: ["plugin-night"],
    tasks: [
      {
        type: "reading" as const,
        id: "plugin-night-day-after-r1",
        heading: "The Case Letter: Tuesday Morning",
        content: `**What this room is.** A sequel case: the same WordPress server as Plugin Night, collected again the morning after that case was closed, with the handover note you wrote yesterday in the evidence.
By the end you will be able to test a remediation claim by claim, find a way back in that a sound cleanup did not cover, prove how a returning attacker changed method, and write the follow-up that closes the gap.

**From:** Shira Golan, SOC Lead, RocketStack Technologies
**To:** you
**Case:** RS-IR-2611-0318, rs-mkt-web01 (reopens RS-IR-2611-0312)

Morning. I am sorry to do this to you after yesterday.

**What we know (Tuesday 24 November, all UTC).**
- 07:42: a prospect wrote to sales from their phone: "Searched for RocketStack pricing, your site sent me to a pharmacy shop again."
- 07:55: I tried it on my laptop, from a search result, three times. Nothing. Marketing tried too. Nothing.
- 08:20: your handover note says the footer was restored, the shell is gone and the plugin is patched. I believe it, and I want it proven before anyone says the word "again" in the incident channel.
- 09:12: hosting snapshotted the disk again; at 09:20 rs-ops dumped the same three tables, this time with the widget settings. Ilan Mor (incident manager) has reopened the incident and expects a follow-up note this morning.

**What I need from you, in this order.**
1. Did yesterday's cleanup hold? Not "I think so": each step, with the trace that proves it.
2. How did they get back in, with which credential, made when and by whom?
3. What did they do differently this time, and what else did they leave?
4. Why did none of the five detections from your handover fire?
5. ATT&CK mapping, and the follow-up note for Ilan: what held, the way in, what changed, why we missed it, and what we do now, in order.

**The evidence** is mounted read-only at /cases/plugin-night-day-after. Start with README.txt and HANDOVER.txt.
- HANDOVER.txt: your note from yesterday at 16:20: the summary, the cleanup with times, your checks, the five detections D1 to D5, and what was agreed with Pixel Harbor.
- var/log/nginx/access.log and error.log since tonight's 00:03 rotation, var/log/php8.1-fpm.log.
- extracts/access.log.1-after-snapshot: yesterday after 09:38:20 (where your first copy ended), only the lines for the login page, wp-admin, the REST API and XML-RPC.
- var/log/auth.log (since Sunday, so your cleanup's sudo lines are in it), var/log/syslog and syslog.1.
- var/www/rs-marketing/: the site with its real file times; db/rs_wordpress-excerpt.sql: wp_users, wp_usermeta and selected wp_options rows, which the workstation's \`wp\` reads.

**Time.** UTC everywhere.

**Rules of the house.** Same as yesterday: work on the copy, scratch files in /tmp, and do not visit any address you find. Whoever is back has already shown they are watching what we do.

Thanks. Start with the note. If something in it is wrong, I would rather hear it from you.`,
      },
      {
        type: "reading" as const,
        id: "plugin-night-day-after-r2",
        heading: "What a Cleanup Leaves Behind: Application Passwords, the REST API and Widgets",
        content: `**What this reading covers.** The places a WordPress site keeps access and content that a standard cleanup does not reach: application passwords (how they are made, sent, stored, checked and revoked), what an administrator credential can do through the REST API, and how widgets are stored and printed. You will be able to list, for a cleaned site, every way back in that still works, and predict which traces each one leaves. The examples use another site, harbourfest.example, installed in /var/www/harbourfest.

### What the usual cleanup resets, and what it does not

A typical WordPress incident cleanup has five moves: rotate the eight keys and salts in wp-config.php, reset the administrators' passwords, delete the intruder's account, remove what they scheduled, and restore the files they changed. Each one resets exactly one kind of thing:

| Cleanup move | What it resets | What it leaves alone |
|---|---|---|
| New \`AUTH_KEY\`, \`SECURE_AUTH_KEY\`, \`LOGGED_IN_KEY\`, \`NONCE_KEY\` and their four salts | every login cookie: cookies are HMACs keyed with these values, so old ones stop verifying | application passwords (hashed with a fixed key, see below), stored content, files |
| \`wp user reset-password\` or a new password on the profile | the account's own password | that account's application passwords; other accounts |
| \`wp user delete NAME --reassign=1\` | that account, all its usermeta: its sessions and **its own** application passwords | keys it created on **other** accounts |
| \`crontab -r -u www-data\` | that user's crontab | WP-Cron events (the \`cron\` option in wp_options), system cron files |
| Restore a file from the deploy | that file | anything stored in the database; files you did not compare |

An analogy: changing the locks on the front door (salts) and taking back the intruder's own key (deleting their account) does nothing about a spare key they cut and hung on a colleague's key ring.

The places that survive, in a single-site WordPress install:

| Where | What can live there | How you list it |
|---|---|---|
| wp_usermeta \`_application_passwords\` | an API credential on any account | \`wp user application-password list USER\` |
| wp_options \`sidebars_widgets\`, \`widget_*\` | a widget printed on every page, including raw script | \`wp widget list SIDEBAR\`, \`wp option get widget_custom_html\` |
| wp_options \`cron\` | WP-Cron events calling any registered hook | \`wp cron event list\` on a live copy |
| wp_options \`active_plugins\`, \`siteurl\`, \`home\`, \`users_can_register\`, \`default_role\` | a plugin switched on, a hijacked address, an open sign-up that makes administrators | \`wp option get NAME\` |
| wp-content/mu-plugins/*.php | code loaded on every request, never shown as deactivatable | \`ls -la\`, \`wp plugin list --status=must-use\` |
| wp-content drop-ins: \`object-cache.php\`, \`advanced-cache.php\`, \`db.php\` | code WordPress loads before almost everything else | \`ls -la wp-content/*.php\` |
| wp_users with an administrator role | an account nobody compared with a known list | \`wp user list --role=administrator\` |

### Application passwords

Application passwords arrived in WordPress 5.6 (December 2020) so that scripts and apps could call a site's API without the account's real password.

**What one is.** \`wp_generate_password( 24, false )\`: 24 letters and digits, no symbols. WordPress shows it once, split into six groups of four (\`abcd EFGH ijkl MNOP qrst UVWX\`); when it is used, every character that is not a letter or a digit is stripped first, so the spaces do not matter.

**How it is sent.** In an HTTP Basic \`Authorization\` header: \`Basic\` and the base64 of \`USER:PASSWORD\`, where USER is the login or the email address. WordPress accepts it **only on API requests**: when \`REST_REQUEST\` (a \`/wp-json/\` or \`?rest_route=\` request) or \`XMLRPC_REQUEST\` (xmlrpc.php) is set. wp-login.php never accepts one, so **using an application password never produces a login**: no POST to wp-login.php, no 302, no login cookie, no session token. Every API request carries the credential again.

**Where it is available.** \`wp_is_application_passwords_available()\` is true when the site runs over HTTPS (or its environment type is \`local\`), unless a plugin or the theme returns false from the \`wp_is_application_passwords_available\` filter. The per-user filter \`wp_is_application_passwords_available_for_user\` can switch it off for chosen accounts.

**How it is stored.** One user-meta row per account, \`_application_passwords\`, holding a PHP-serialized array with one item per key:

| Key | Holds |
|---|---|
| \`uuid\` | the key's id (version 4 UUID); revoking one key names it |
| \`app_id\` | a UUID the requesting application supplied on the Authorize Application screen; empty for a key made on the profile screen |
| \`name\` | whatever the creator typed: "Deploy", "Backup Sync", anything |
| \`password\` | the hash. Since WordPress 6.8, \`wp_fast_hash()\`: \`$generic$\` and a BLAKE2b hash computed with a **fixed** key (\`wp_fast_hash_6.8+\`), not with the salts; older keys keep a phpass \`$P$\` hash and still work |
| \`created\` | Unix seconds |
| \`last_used\`, \`last_ip\` | Unix seconds and the address of a recorded use; both empty (null) until the key is first used |

**The once-a-day rule.** After a successful check, \`record_application_password_usage()\` returns early when \`last_used + DAY_IN_SECONDS > time()\`. So \`last_used\` and \`last_ip\` are written at most once every 24 hours: they record **the first use of a 24-hour window**, not the last use. A key used on Monday at 10:05 and again on Tuesday at 06:00 still shows Monday 10:05 and Monday's address.

**How one is made.** Three ways, and each leaves a different trace:
1. The profile screen (Users, Profile or Edit User, "Add New Application Password"): the page's script POSTs to \`/wp-json/wp/v2/users/ID/application-passwords?_locale=user\`, which answers 201 with the plain password in the body (the only time it exists in plain text). The referer is \`profile.php\` (your own account) or \`user-edit.php?user_id=ID\` (someone else's).
2. The Authorize Application screen, \`/wp-admin/authorize-application.php?app_name=...&app_id=...&success_url=...\`, which apps send users to; on approval the key is passed to \`success_url\`.
3. WP-CLI on the server: \`wp user application-password create USER NAME\`, which leaves no web request at all.

**Who may make one for whom.** The capability behind creating, listing and deleting keys (\`create_app_password\` and friends) maps to \`edit_user\` on the target account. An administrator can edit every user on a single site, so **one administrator credential can plant a key on every other administrator**, and a key on any administrator can do the same.

**How one is revoked.** Only by deleting it: one key with \`DELETE /wp-json/wp/v2/users/ID/application-passwords/UUID\` or \`wp user application-password delete USER UUID\`; all of a user's keys with \`DELETE /wp-json/wp/v2/users/ID/application-passwords\` or \`wp user application-password delete USER --all\`; or by deleting the user. A new account password, new salts, and "Log Out Everywhere Else" (which destroys session tokens) leave every key working.

### What a key can do through the REST API

A request with a valid key runs as that user, with that user's capabilities. For an administrator on a single site that is almost everything:

| Route | Method | Capability it checks | Investigator's note |
|---|---|---|---|
| \`/wp/v2/users/me?context=edit\` | GET | logged in | the first request of a script testing a credential |
| \`/wp/v2/users?roles=administrator&context=edit\` | GET | \`list_users\` | who else is worth a key |
| \`/wp/v2/users/ID/application-passwords\` | GET, POST, DELETE | \`edit_user\` on ID | list, plant or wipe keys |
| \`/wp/v2/sidebars\`, \`/wp/v2/widgets\` | GET, POST, PUT, DELETE | \`edit_theme_options\` | read or change what every page prints |
| \`/wp/v2/plugins\` | GET, POST, PUT | \`activate_plugins\`, \`install_plugins\` | list, install from the directory, switch on or off |
| \`/wp/v2/settings\` | GET, POST | \`manage_options\` | title, address, email and the other registered settings |
| \`/wp/v2/posts\`, \`/wp/v2/pages\` | POST, PUT | \`edit_posts\` and friends | content, including script for users who hold \`unfiltered_html\` |

Two details matter when you read a log of it. A route can be called as \`/wp-json/wp/v2/widgets\` or as \`/?rest_route=/wp/v2/widgets\`: search for both. And WordPress honors a \`_method\` query parameter (or an \`X-HTTP-Method-Override\` header): \`POST /wp-json/wp/v2/users/3/application-passwords/UUID?_method=DELETE\` is a deletion, even though the log says POST.

### Widgets: content that lives in the database

A classic theme declares widget areas (\`register_sidebar( array( 'id' => 'sidebar-footer', ... ) )\`) and prints one with \`dynamic_sidebar( 'sidebar-footer' )\`, usually in footer.php or sidebar.php. What sits in each area is not in any file:

- **\`sidebars_widgets\`** maps each area to an ordered list of widget ids, plus \`wp_inactive_widgets\` and \`array_version\` (3). A widget id is the type and a number: \`text-2\`, \`custom_html-4\`.
- **\`widget_TYPE\`** holds every widget of that type, keyed by its number, plus \`_multiwidget => 1\`: \`widget_custom_html\` holds \`a:2:{i:4;a:2:{s:5:"title";...;s:7:"content";...}s:12:"_multiwidget";i:1;}\`. A new widget takes the number after the highest one of its type.

The **Custom HTML** widget (\`custom_html\`) stores a title and raw HTML. When it is saved, the content is kept exactly as sent only if the saving user has the \`unfiltered_html\` capability; otherwise it is filtered like a post. On a single site, administrators and editors hold \`unfiltered_html\` unless wp-config.php defines \`DISALLOW_UNFILTERED_HTML\` as true. Through the REST API, \`POST /wp-json/wp/v2/widgets\` with \`{"id_base":"custom_html","sidebar":"sidebar-footer","instance":{"raw":{"title":"","content":"<script>...</script>"}}}\` creates one in one request and answers 201.

So a script injected this way:
- changes **no file**: a restored footer.php is still clean, and \`find -newerct\` shows nothing;
- appears on every page that calls \`dynamic_sidebar()\` for that area;
- can hold no destination at all: a few lines that load a script from elsewhere let the attacker change where visitors go without touching the site again.

### Reading targeted redirects

Injected scripts are written to be seen by the visitors who pay and missed by the owners who look. The tests at the top of the script say who is targeted:

| Test in the script | Who it lets through | Who never sees it |
|---|---|---|
| \`/google\\.|bing\\.|duckduckgo\\./i.test(document.referrer)\` | visitors from a search result | anyone who types the address or uses a bookmark |
| \`/Android|iPhone|iPad|Mobile/i.test(navigator.userAgent)\` | phones and tablets | everyone testing on a laptop |
| \`document.cookie.indexOf("seen=")\` with a cookie set on first run | the first visit per browser | anyone who reloads to check |
| \`document.cookie\` containing \`wordpress_logged_in\` | anyone who is not logged in (where that cookie is readable) | the site's own editors |

The destination is often not written as text: \`atob("...")\` (base64), \`String.fromCharCode(104,116,...)\` (character codes), a reversed string, or \`\\x68\\x74\` escapes. Decode it on the workstation; never open it.

### Why this matters in an investigation

- **The question it answers:** what access survives the usual cleanup of passwords, files and plugins?
- **Where it shows in evidence:** application passwords stored in wp_usermeta under _application_passwords, REST API requests that use them, and widget content in wp_options (sidebars_widgets, widget_custom_html).
- **What you do next:** revoke every application password, read every widget's stored content, and check the access log for REST calls since the cleanup.
- **Classic pitfall:** assuming a password reset revokes application passwords. They are separate keys and keep working.`,
        image: {
          src: "/lesson-images/webapp/wordpress-cleanup-survivors.svg",
          alt: "A diagram of what a standard WordPress cleanup resets and what it leaves, on an example site. Top: rotating the keys and salts invalidates every login cookie, resetting passwords replaces account passwords, deleting an account removes it with its sessions and its own application passwords, removing a crontab stops that job, restoring a file replaces that file. Middle: the site as three stores, files on disk, the database and credentials. Bottom: what those moves do not reach: application passwords on other accounts in wp_usermeta, Custom HTML widgets and settings in wp_options, WP-Cron events in the cron option, must-use plugins and drop-ins, and administrators nobody compared with a known list. A note says application passwords are hashed with a fixed key, not the salts.",
          caption: "Each cleanup move resets one kind of thing. Application passwords, stored content and scheduled events need moves of their own.",
          credit: "Figure authored for this course.",
        },
        checkpoint: {
          question: "On harbourfest.example the team rotated the keys and salts, reset every administrator's password and deleted the intruder's account hf-temp. The intruder had used hf-temp to add an application password to the editor account hf-editor. What still works?",
          options: [
            "Nothing: rotating the salts invalidates every credential WordPress issued, application passwords included",
            "The key on hf-editor, on REST and XML-RPC requests, until it is revoked or hf-editor is deleted",
            "The key on hf-editor, but only on wp-login.php, because REST requests need a login cookie",
            "Nothing: deleting hf-temp deletes every application password it ever created, on any account",
          ],
          answer: 1,
          explanation: "Application passwords are hashed with a fixed key, so new salts leave them valid, and a password reset changes only the account password. Deleting hf-temp removes hf-temp's own usermeta, not a key stored in hf-editor's usermeta. The key works only where WordPress accepts application passwords, which is API requests (REST and XML-RPC), never wp-login.php.",
        },
      },
      {
        type: "question" as const,
        id: "plugin-night-day-after-q1",
        question: "harbourfest.example's options show sidebars_widgets with 'sidebar-footer' => array('text-2', 'custom_html-4', 'custom_html-5'), and footer.php's ctime is three weeks old. Visitors from search on phones are being redirected since last night. Where is the redirect most likely to be, and why did a file-integrity check miss it?",
        options: [
          "In footer.php, timestomped with touch -r so the integrity check skipped it",
          "In the widget_custom_html option, as the content of custom_html-5, printed by footer.php's dynamic_sidebar() call; no file changed",
          "In wp-config.php, because widgets are defined there",
          "In a file under uploads, because widgets are stored as HTML files in the media library",
        ],
        answer: 1,
        explanation: "sidebars_widgets lists what each area prints; the newest number in the footer area, custom_html-5, is the likely addition, and its HTML lives in the widget_custom_html option. footer.php only calls dynamic_sidebar(), so it stays unchanged and a ctime-based check has nothing to find. touch cannot set ctime back, so a three-week-old ctime means the footer really did not change. wp-config.php holds constants, not widgets, and widgets are never stored as files in uploads.",
        xp: 30,
      },
      {
        type: "reading" as const,
        id: "plugin-night-day-after-r3",
        heading: "Your Tools for This Evidence: Field 3, Key Records, Widget Storage and Two Collections",
        content: `**What this reading covers.** How to find authenticated API traffic in an nginx access log and judge it, what the REST API's status codes say about a credential, how to read WordPress's own record of application passwords and widgets with WP-CLI without being fooled by \`last_used\`, how to decode the usual script encodings, and how to compare two collections of one server with file times. You will be able to go from "it is happening again" to the request, the key and the stored content behind it. The examples use harbourfest.example.

### Field 3 of the combined format

The \`combined\` format starts \`$remote_addr - $remote_user [$time_local]\`. \`$remote_user\` is the user name from an HTTP Basic \`Authorization\` header. nginx decodes it from the header **whether or not nginx itself checks Basic authentication**, so on a WordPress site field 3 is a dash for browsers and bots and a user name for anything sending application passwords:

\`\`\`
192.0.2.90 - hf-editor [14/Mar/2026:03:11:52 +0000] "POST /wp-json/wp/v2/widgets HTTP/1.1" 201 1402 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64) ..."
203.0.113.44 - hf-admin [14/Mar/2026:04:02:10 +0000] "GET /wp-json/wp/v2/users/me HTTP/1.1" 401 121 "-" "python-requests/2.32.3"
\`\`\`

Field 3 is what the client **claimed**. The status is WordPress's verdict:

| Status | On a REST request with Basic credentials |
|---|---|
| 200, 201 | the key was accepted and the route ran (201 Created: something new was stored) |
| 401 \`incorrect_password\` | the user exists, the key does not match ("The provided password is an invalid application password.") |
| 401 \`invalid_username\` / \`invalid_email\` | no such user |
| 401 \`application_passwords_disabled\` | the site or the filter switched application passwords off |
| 401 \`rest_not_logged_in\` | no credential at all on a route that needs one |
| 403 \`rest_forbidden\`, \`rest_cannot_*\` | the key was accepted but the user lacks the capability |

The triage idioms:

\`\`\`
awk '$3 != "-"' access.log | awk '{print $1, $3, $9}' | sort | uniq -c | sort -nr   # who authenticated as whom, with what result
awk '$3 != "-" && $9 ~ /^2/' access.log                                           # only the accepted ones
awk '$3 != "-" && $6 != "\\"GET"' access.log                                       # authenticated writes
grep -E 'POST /(wp-json/)?(\\?rest_route=/)?wp/v2/(widgets|users|settings|plugins)' access.log
grep '_method=' access.log                                                        # POSTs that are really DELETE or PUT
\`\`\`

Pitfalls: a user name in field 3 with a 401 is a failed guess, however familiar the name; a legitimate integration (a monitor, a backup service) uses the same field, so compare addresses with the known list before you count; and the log never holds the POST body, so the widget's content, the key's name and the new key itself must come from the database.

### Joining a request to a key

The log says which **account** authenticated, never which of its keys. WordPress's record says which keys exist, when each was made and its first use in the last day:

\`\`\`
$ wp --path=/var/www/harbourfest user application-password list hf-editor --fields=name,created,last_used,last_ip
+--------------+------------+------------+--------------+
| name         | created    | last_used  | last_ip      |
+--------------+------------+------------+--------------+
| Backup agent | 1773453600 | 1773453900 | 192.0.2.90   |
| Newsletter   | 1765982400 | 1773447603 | 198.51.100.7 |
+--------------+------------+------------+--------------+
$ date -d @1773453600
Sat Mar 14 02:00:00 UTC 2026
\`\`\`

WP-CLI prints the stored values as they are: \`created\` and \`last_used\` are Unix seconds (\`date -d @N\` converts them), and a key never used has both \`last_used\` and \`last_ip\` empty. The default order is newest \`created\` first; \`--format=csv\` or \`json\` for scripts; any field works as a filter (\`--name="Backup agent"\`).

To tie a key to its creation, look for its \`created\` second in the access log: a \`POST .../users/ID/application-passwords\` answered 201 at that second names the address, the browser and, in the referer, the screen it came from. No such line means the key was made outside the web server (WP-CLI on the host, or straight into the database).

**The \`last_used\` trap.** Because the use is recorded at most once in 24 hours, \`last_used\` and \`last_ip\` describe the first use in a window. If the log shows the account authenticating from a new address and the database still shows an older \`last_used\` from another address, nothing is inconsistent: the newer uses fell inside the window. Take "when was it last used" from the access log, and treat \`last_ip\` as one sighting, not the only one.

### Reading widget storage

\`\`\`
$ wp --path=/var/www/harbourfest widget list sidebar-footer --fields=name,id,position
+-------------+---------------+----------+
| name        | id            | position |
+-------------+---------------+----------+
| text        | text-2        | 1        |
| custom_html | custom_html-4 | 2        |
| custom_html | custom_html-5 | 3        |
+-------------+---------------+----------+
\`\`\`

\`wp widget list AREA\` reads \`sidebars_widgets\` and, for each widget, its own instance from \`widget_TYPE\`; \`position\` counts from 1 and the \`options\` column is that instance as JSON. JSON escapes every \`/\` as \`\\/\` and every double quote as \`\\"\`, so \`<\\/script>\` is \`</script>\`. An unknown area gives "Error: Invalid sidebar." \`wp option get sidebars_widgets\` and \`wp option get widget_custom_html\` print the raw options in PHP's \`var_export\` form. A new widget takes the number after the highest one of its type in use, so the highest number is usually the most recent of that type; confirm it with the log's 201 on \`/wp/v2/widgets\`.

### Decoding without running

| You see | It is | On the workstation |
|---|---|---|
| \`atob("aHR0cHM6...")\` | base64 | \`echo aHR0cHM6... | base64 -d\` or \`decode from-base64 aHR0cHM6...\` |
| \`String.fromCharCode(104,116,116,112)\` | decimal character codes | \`decode charcode 104,116,116,112\` |
| \`"\\x68\\x74\\x74\\x70"\` | hex escapes | \`decode unescape '\\x68\\x74\\x74\\x70'\` |
| \`"sj.r/elpmaxe..."\` with \`.split("").reverse().join("")\` | a reversed string | \`decode reverse 'sj.r/elpmaxe...'\` |

Read the decoded address, write it down, and never fetch it from the workstation.

### Two collections of one server

A second collection lets you test a remediation, because you know when each step happened (the handover, the sudo lines in auth.log) and the file times say what has changed since:

| Cleanup action | Times it leaves on the file |
|---|---|
| \`cp CLEAN FILE\` onto the existing file | Modify and Change at the copy; **Birth unchanged** (same inode) |
| \`cp -p\`, \`tar -x\`, \`rsync -t\` | Modify set back to the source's time; Change at the restore |
| \`wp plugin update NAME\` | the whole plugin folder replaced: new Birth, Modify and Change on every file |
| \`rm FILE\` | the file is gone; its folder's Modify and Change move to the deletion |
| \`crontab -r -u USER\` | the crontab file is gone; \`crontabs/\` changes; syslog \`crontab[PID]: (root) DELETE (USER)\` |

Then the test is one line per claim: \`stat\` the restored file and check that **Change** is the restore and nothing later; \`find WEBROOT -newerct 'END OF CLEANUP'\` lists everything changed since, and each hit needs a reason (a marketing upload makes an image and its resized copies); a count of zero in today's log for a job that should be gone (\`grep -c 'www-data) CMD' syslog\`); a refusal for a path that should be refused (\`403\` in access.log with \`access forbidden by rule\` in error.log at the same second).

### Why this matters in an investigation

- **The question it answers:** which requests used a leftover key, and what did they plant?
- **Where it shows in evidence:** field 3 of the combined log (the authenticated user), the key records, widget storage, and the difference between two collections of the same server.
- **What you do next:** join each request to its key, decode stored content without running it, and diff the two collections to see what changed.
- **Classic pitfall:** reading a dash in field 3 as 'no logged-in user'. Field 3 holds only an HTTP Basic user name, so a cookie-based admin session shows a dash too.`,
        image: {
          src: "/lesson-images/webapp/application-password-trail.svg",
          alt: "Three panels on an example site. First, a request's Authorization: Basic header is decoded by nginx into remote_user, written as field 3 of a combined log line that shows the user hf-editor and status 201; a note says field 3 is what the client claimed and the status is the verdict. Second, the _application_passwords record with uuid, app_id, name, password as a $generic$ hash, created, last_used and last_ip, the times as Unix seconds. Third, a two-day timeline for one key: created day one 10:00, used 10:05 and recorded, used 18:00 and day two 06:00 without being recorded, used day two 11:00 and recorded, because last_used is written at most once a day.",
          caption: "The log names the account on every use; the database names the key, its creation and one use a day. Read them together.",
          credit: "Figure authored for this course.",
        },
        checkpoint: {
          question: "harbourfest.example's access log shows hf-editor in field 3 with status 201 at 03:11 today from 192.0.2.90. wp user application-password list hf-editor shows the key 'Backup agent' with last_used yesterday 20:40 and last_ip 198.51.100.61. What do you conclude?",
          options: [
            "The log is wrong: WordPress updates last_used on every request, so the 03:11 request cannot have used that key",
            "Nothing contradicts: last_used is recorded at most once in 24 hours, so a use at 03:11 inside that window was not written; the key was used from two addresses",
            "The 03:11 request used the account's normal password, because application passwords always update last_ip",
            "192.0.2.90 is a proxy for 198.51.100.61, because last_ip and field 1 always agree",
          ],
          answer: 1,
          explanation: "record_application_password_usage() returns early while last_used + one day is in the future, so the 03:11 use, under seven hours later, left the record as it was. The access log is the complete account of uses; last_ip is one sighting a day. The account's normal password is refused on REST requests, and there is no rule tying field 1 to last_ip: they agree only when the recorded use came from the address you are looking at.",
        },
      },
      {
        type: "question" as const,
        id: "plugin-night-day-after-q2",
        question: "On harbourfest.example you find: 198.51.100.90 - hf-admin [15/Mar/2026:01:20:44 +0000] \"POST /wp-json/wp/v2/users/3/application-passwords/0c1e7f42-5b6a-4d1e-9a3c-2f8e6d4b7a10?_method=DELETE HTTP/1.1\" 200 198 \"-\" \"python-httpx/0.27.2\". What did this request do?",
        options: [
          "It created a new application password for user 3, because the method is POST",
          "It deleted one application password of user 3, the one with that UUID: WordPress takes the method from _method",
          "Nothing: the status 200 with 198 bytes is an error page",
          "It logged hf-admin in to wp-admin from a script",
        ],
        answer: 1,
        explanation: "WordPress's REST server sets the request method from a _method query parameter (or an X-HTTP-Method-Override header), so this POST ran as DELETE on one key, named by its UUID, and answered 200 with deleted set to true and the deleted key's record (its name, created, last_used and last_ip, never the password). A creation would be a POST to the collection route, without a UUID, answered 201. REST errors are 4xx with a JSON body, not 200. Application passwords never log anyone in to wp-admin: they only authenticate API requests.",
        xp: 30,
      },
      {
        type: "reading" as const,
        id: "plugin-night-day-after-r4",
        heading: "Proving a Fix Held and Finding a Detection's Blind Spot",
        content: `**What this reading covers.** How to turn a handover into a list of testable claims and prove each one held, and how to replay a new attack against the detections written after the old one to find out, rule by rule, why they stayed silent. You will be able to write a follow-up that says what held, names the gap exactly, and replaces path-specific rules with rules on the attacker's capability. The examples use harbourfest.example.

### A handover is a list of claims

Every line of "what we did" is a claim about the state of the system after a moment. Testing it needs three things: the **state** it promises, the **trace** that proves the state, and the **time** after which nothing may have changed it.

| Claim (harbourfest.example) | State it promises | Trace that proves it | Command |
|---|---|---|---|
| "single.php restored at 11:02" | the clean content, unchanged since | Change at 11:02 and nothing later; content without the injection | \`stat\`, \`tail\` |
| "uploads no longer runs PHP" | a .php request under uploads is refused | 403 in access.log, \`access forbidden by rule\` in error.log | \`grep\` both logs for a .php path under uploads |
| "the www-data crontab is gone" | no runs since | zero \`(www-data) CMD\` lines in today's syslog; the DELETE line in yesterday's | \`grep -c\` per file |
| "plugin updated to 3.1.4" | the fixed version installed | the plugin header, a new Birth on the plugin's files | \`wp plugin list\`, \`stat\` |
| "all sessions killed" | no login cookie from before the rotation works | the old address answered 302 to the login page | \`grep\` the address in the log after the rotation |

Two habits make the test trustworthy. Prove each claim from a trace the attacker could not have produced for you (the kernel's ctime, the server's own refusal, cron's own log), not from the absence of something you expected to see. And check that the claim is the **right** claim: "all sessions killed" is true and says nothing about application passwords, because they were never sessions.

### When everything held and they are back anyway

If every claim holds, the way back in is something the checklist did not name. Work outwards from what is new:
1. **New addresses.** Who appears tonight that did not appear before, and what did they touch first? Returning attackers often test the old doors before they use the new one: a 403 on the old shell path and a failed login, then success elsewhere.
2. **New identities on the wire.** \`awk '$3 != "-"'\`: which accounts authenticated with Basic credentials, from where, with what result.
3. **New credentials and content in the database.** Every account's keys (\`wp user application-password list\` for each administrator, then the others), every widget area, the options that can redirect or admit (\`siteurl\`, \`home\`, \`users_can_register\`, \`default_role\`, \`active_plugins\`), the WP-Cron events.
4. **The gap between collections.** The first collection stops at its snapshot; the cleanup starts later. Anything the attacker did in between, with a session that was still alive, is in neither the first case nor the cleanup's checks.

### Replaying an attack against yesterday's rules

A detection is a precise trigger: a log line or a state with stated conditions. To learn why it stayed silent, write the trigger out and look for it in tonight's evidence.

| Rule (harbourfest.example) | Its exact trigger | Tonight's activity | Fires? | Blind spot class |
|---|---|---|---|---|
| LOGIN-NEW-IP | \`POST /wp-login.php\` answered 302 from an address not on the list | REST requests with an application password | no | **path**: watches one way to authenticate |
| NEW-ADMIN | the daily administrator list differs | a new key on an existing administrator | no | **object**: watches accounts, not credentials |
| CODE-INTEGRITY | a file under themes, plugins or mu-plugins with a ctime after the last run | a Custom HTML widget in wp_options | no | **storage**: watches files, not the database |
| UPLOADS-PHP | a 200 for a .php path under uploads | a 403 on the old shell path | no (by design) | **outcome**: counts successes only, so a probe of a closed door is invisible |
| WWW-CRON | syslog: a crontab REPLACE by www-data, or a CRON CMD run as www-data | nothing scheduled | no | **mechanism**: one persistence method of many |

Five more blind-spot classes to test every rule against: **time** (a nightly job sees a change hours later, or after it is undone), **allow-list** (an address or user agent on the list is never examined, and user agents are whatever the client writes), **threshold** (one request under a count), **parser** (the field the rule reads is empty in this log format), **ownership** (the rule watches a system nobody reads at night).

### Rules on the capability, not the path

The fix for a path rule is a rule on what the attacker needs to do, whatever door they use:

| Capability the attacker needs | Rule that sees it | Where |
|---|---|---|
| to act as a user from an unknown place | a 2xx with a user name in field 3 from an address not on the integration list | access log |
| to change what visitors receive | any POST, PUT, PATCH or DELETE (including \`_method\`) to \`/wp/v2/widgets\`, \`/wp/v2/sidebars\`, \`/wp/v2/settings\`, \`/wp/v2/plugins\`, \`/wp/v2/users\`, in both the \`/wp-json/\` and \`?rest_route=\` forms | access log |
| to keep a credential | the set of key UUIDs per account changes (a nightly \`wp user application-password list USER --field=uuid\` per administrator, compared with yesterday) | database |
| to store script | the hash of \`sidebars_widgets\` and \`widget_custom_html\` changes | database |

And the hardening that removes the capability where the site does not need it: switch application passwords off with \`add_filter( 'wp_is_application_passwords_available', '__return_false' );\` in a must-use plugin (or per account with \`wp_is_application_passwords_available_for_user\`), define \`DISALLOW_UNFILTERED_HTML\` as true so no account can save raw script, and give agencies and integrations their own least-privileged accounts.

### Mapping a return visit to ATT&CK

Map what the attacker did on the return visit, not what the first night already covered:

| What happened | Technique | Why this one |
|---|---|---|
| A stolen application password used on the REST API | T1078 Valid Accounts (.003 Local Accounts for a site's own WordPress users) | The attacker logs in as a real account with a real credential |
| A new application password added to an account | T1098 Account Manipulation | A credential was added to keep access; T1098.001 Additional Cloud Credentials is for cloud identity providers, not a web app's own users |
| A script stored in the site so that visitors load it | T1608.004 Stage Capabilities: Drive-by Target | The attacker prepares the site to serve code; T1189 Drive-by Compromise is the visitor's side, when a browser runs it |

### The follow-up note

A follow-up to the incident manager is short and in this order: **what held** (so nobody redoes it), **how they got back in** (the credential, the account, when and by whom it was made), **what they did differently** (where the change lives now, what else they left), **why the detections missed it** (one line per rule, naming its trigger), and **what we do now, in order** (contain: revoke every key on every administrator; remove: the stored content; prevent: switch off or restrict the capability; detect: the new rules).

### Why this matters in an investigation

- **The question it answers:** did each fix in the handover hold, and why did the detection not see the return?
- **Where it shows in evidence:** the handover's claims checked against logs and collections, and yesterday's rules replayed against today's evidence.
- **What you do next:** write the follow-up note claim by claim, and rewrite the rule to match the capability, not the path.
- **Classic pitfall:** concluding a fix failed when the intruder came back through a door nobody closed.`,
        diagram: `flowchart LR
  A[Handover claims] --> B{Trace proves each claim?}
  B -- no --> C[Reopen that step]
  B -- yes --> D[Find what is new tonight]
  D --> E[Addresses, field 3, keys, widgets, options]
  E --> F[Replay tonight against each rule]
  F --> G[Name each blind spot]
  G --> H[Rules on the capability and hardening]`,
        checkpoint: {
          question: "harbourfest.example's rule LOGIN-NEW-IP fires on a POST to wp-login.php answered 302 from an address not on the office list. Which of these would it catch?",
          options: [
            "An intruder adding a widget through the REST API with an application password",
            "An intruder signing in to wp-admin with a stolen administrator password from a hotel network",
            "An intruder reusing a stolen login cookie from a new address",
            "An intruder calling xmlrpc.php with an application password",
          ],
          answer: 1,
          explanation: "Only a password login on wp-login.php produces the POST answered 302 that the rule needs. An application password authenticates each REST or XML-RPC request with a Basic header and never touches wp-login.php, and a replayed cookie skips the login page entirely, so all three of those are outside the rule's trigger: the path blind spot.",
        },
      },
      {
        type: "question" as const,
        id: "plugin-night-day-after-q3",
        question: "After a cleanup on harbourfest.example, which nightly check would have seen a spare application password planted on a second administrator?",
        options: [
          "find wp-content -newerct with the previous run's time",
          "Comparing wp user list --role=administrator with the day before",
          "Comparing, per administrator, wp user application-password list USER --field=uuid with the day before",
          "Counting POST /wp-login.php answered 302 from new addresses",
        ],
        answer: 2,
        explanation: "A key is a row in the account's _application_passwords meta, so only a check of the keys themselves sees a new one: the UUID set changes. No file changes, so a ctime check finds nothing. The administrator list stays the same because no account was added. Planting a key through the REST API never involves wp-login.php.",
        xp: 30,
      },
      {
        type: "matching" as const,
        id: "plugin-night-day-after-mt1",
        heading: "Where Each Way Back In Lives, and What Removes It",
        instructions: "Match each way back into a WordPress site to the action that actually removes it.",
        pairs: [
          { id: "a", left: "A login cookie stolen before the cleanup", right: "new keys and salts in wp-config.php" },
          { id: "b", left: "An application password on another administrator", right: "wp user application-password delete USER --all, for every account" },
          { id: "c", left: "A Custom HTML widget with a script", right: "remove it from sidebars_widgets and widget_custom_html" },
          { id: "d", left: "A crontab for www-data", right: "crontab -r -u www-data" },
          { id: "e", left: "An extra administrator account", right: "wp user delete NAME --reassign=1" },
          { id: "f", left: "A must-use plugin that loads attacker code", right: "delete the file from wp-content/mu-plugins" },
          { id: "g", left: "A modified theme file", right: "restore it from the deploy and check its ctime" },
        ],
        explanation: "Each persistence lives in one place and only an action on that place removes it. Salts sign cookies, so new salts end every cookie at once, but nothing else. Application passwords are rows in each account's usermeta and survive salts and password resets, so they must be deleted account by account. Widgets are two options in wp_options. A user crontab is a file in the crontabs spool. Accounts are rows in wp_users. A must-use plugin is a file that WordPress loads without asking. A theme file is restored from a known-good copy and proven by its ctime.",
        xp: 40,
      },
      PLUGIN_NIGHT_DAY_AFTER_M1,
      PLUGIN_NIGHT_DAY_AFTER_M2,
      PLUGIN_NIGHT_DAY_AFTER_M3,
      PLUGIN_NIGHT_DAY_AFTER_M4,
      {
        type: "ordering" as const,
        id: "plugin-night-day-after-o1",
        heading: "Rebuild the Two Days",
        instructions: "Put these events on rs-mkt-web01 in the order they happened (UTC, 23 and 24 November).",
        items: [
          { id: "e", text: "Pixel Harbor adds its monitoring key from its office" },
          { id: "b", text: "203.0.113.140 creates an application password on pixelharbor-dev's profile" },
          { id: "g", text: "A Custom HTML widget appears in footer-3" },
          { id: "a", text: "The first case's disk snapshot is taken" },
          { id: "d", text: "203.0.113.140's old login cookie is sent to the login page" },
          { id: "i", text: "A second key is added to rs-webadmin" },
          { id: "c", text: "New keys and salts are written to wp-config.php" },
          { id: "f", text: "198.51.100.169's request for the old shell path is refused" },
          { id: "h", text: "D5's nightly file check runs and finds nothing" },
        ],
        correct_order: ["a", "b", "c", "d", "e", "f", "g", "h", "i"],
        explanation: "The snapshot at 09:38 on the 23rd, the key at 10:21:07 while the stack-support session was still alive, the new salts at 13:20:31, the old cookie refused at 15:02:44, Pixel Harbor's key at 15:41:26; then on the 24th the knock on the old shell path at 01:47:31, the widget at 01:55:12, D5 at 02:00 (a file check, with no file to find), and the spare key at 02:19:44. The key existed two and a half hours before the cleanup began, which is why no step of it could see it.",
        xp: 40,
      },
    ],
  },
];
