import type { RoomExperience } from "./types";

// "Operation The Day After" for the "plugin-night-day-after" room: the sequel to Plugin Night,
// the morning after that case was closed, on the same RocketStack marketing server.
// Station task ids must match the room's task order exactly (see getRoomExperience).
//
// TASK ORDER: r1 (case letter) | r2 (what a cleanup leaves), q1, r3 (tools), q2, r4 (proving a fix,
// finding a blind spot), q3, mt1 | m1 (did the cleanup hold) | m2 (the key) | m3 (the widget and the
// silent rules) | m4 (ATT&CK, the follow-up note), o1 (boss).
// The missions ARE the practice, on the workstation image "plugin-night-day-after". The teaching
// readings carry labs on ANOTHER site (harbourfest.example, its users hf-admin and hf-editor, its
// addresses), so no lab hands over a graded answer. Signature mechanic: replaying an attack against
// the rules written after the last one (the simulate lab). No films.
// Scene: the island campus, with this case's own buildings (FacilityPluginNightDayAfter).

export const PLUGIN_NIGHT_DAY_AFTER: RoomExperience = {
  roomId: "plugin-night-day-after",
  codename: "Operation The Day After",
  theme: "webops",
  handler: { name: "Shira Golan", role: "SOC Lead, RocketStack Technologies" },
  briefing: [
    "RocketStack Technologies. The WordPress case closed yesterday afternoon, with a handover note you wrote.",
    "This morning a prospect's phone, arriving from a search, landed on a pharmacy shop again.",
    "On a laptop, nobody can make it happen. Your note says the door is shut.",
    "Shira Golan has a second collection from the same server, and your note beside it. Prove what held, then find the door nobody listed.",
  ],
  mission: "On your analysis workstation: test yesterday's handover claim by claim, follow field 3 of the access log to an application password made before the cleanup, find the widget that changed the site without a file, explain why each detection slept, and write the follow-up note.",
  estimate: "~90 min",
  look: { primary: "#fcd34d", secondary: "#a5b4fc", warn: "#fca5a5" },
  scene: "facilitypluginnightdayafter",
  layout: "facility",
  stations: [
    {
      id: "letter",
      label: "Tuesday Morning",
      topic: "The complaint · the handover note · the second collection",
      tagline: "Read the letter",
      building: "reception",
      taskIds: ["plugin-night-day-after-r1"],
    },
    {
      id: "mechanics",
      label: "Keys, Widgets and Blind Spots",
      topic: "What a cleanup resets · application passwords · REST routes · widget storage · field 3 · last_used · comparing collections · replaying rules",
      tagline: "Learn what survives, and how to see it",
      building: "lab",
      taskIds: ["plugin-night-day-after-r2", "plugin-night-day-after-q1", "plugin-night-day-after-r3", "plugin-night-day-after-q2", "plugin-night-day-after-r4", "plugin-night-day-after-q3", "plugin-night-day-after-mt1"],
    },
    {
      id: "held",
      label: "Did It Hold?",
      topic: "stat and ctime · a refused path · cron's own log · the plugin header · the knock on the old doors",
      tagline: "Test the note",
      building: "control",
      taskIds: ["plugin-night-day-after-m1"],
    },
    {
      id: "key",
      label: "The Key Nobody Revoked",
      topic: "$remote_user · application-password records · once-a-day last_used · the spare key",
      tagline: "Whose name is in field 3?",
      building: "vault",
      taskIds: ["plugin-night-day-after-m2"],
    },
    {
      id: "widget",
      label: "No File Changed",
      topic: "sidebars_widgets and widget_custom_html · charcode decoding · why each rule slept",
      tagline: "Where does the redirect live now?",
      building: "office",
      taskIds: ["plugin-night-day-after-m3"],
    },
    {
      id: "note",
      label: "The Follow-Up",
      topic: "ATT&CK for the second night · the note to the incident manager · the two days in order",
      tagline: "Close the gap, in order",
      building: "ticket",
      taskIds: ["plugin-night-day-after-m4", "plugin-night-day-after-o1"],
      boss: true,
    },
  ],
  briefings: {
    "plugin-night-day-after-r2": [
      {
        kind: "sort",
        title: "What Survives the Cleanup",
        hints: ["Ask what each new secret actually signs or checks: salts sign login cookies, and the new passwords replace what the intruder knew.", "Anything stored separately, such as usermeta keys, options, extra files, cron events and extra accounts, keeps working until it is removed on its own."],
        teaches: "Sorting ways back into a WordPress site by whether new salts and new passwords already ended them. It practices the reading's list of what the usual cleanup resets and what it does not. On the job application passwords, widgets and cron entries need their own removal steps.",
        prompt: "harbourfest.example was cleaned last night: new keys and salts in wp-config.php, new passwords for every administrator. Sort each way back in by whether those two moves already ended it.",
        primer: {
          title: "Two moves, two things reset",
          points: [
            "New keys and salts: every login cookie stops verifying.",
            "New passwords: the account passwords the intruder knew stop working.",
            "Everything stored elsewhere (usermeta rows, options, files, crontabs) needs its own step.",
          ],
          example: { label: "One that the salts end", lines: ["A wordpress_logged_in_ cookie copied from hf-admin's browser yesterday: its HMAC was keyed with the old salts, so it no longer verifies."] },
        },
        buckets: [
          { id: "dies", label: "Ended by new salts and new passwords" },
          { id: "survives", label: "Still works until it is removed on its own" },
        ],
        items: [
          { id: "s1", text: "A login cookie copied from hf-admin's browser yesterday", bucket: "dies", why: "Auth cookies are HMACs keyed with the salts. New salts, and the old cookie fails verification: the browser is sent to wp-login.php." },
          { id: "s2", text: "The intruder knows hf-admin's old account password", bucket: "dies", why: "The reset replaced it; the old password no longer matches user_pass." },
          { id: "s3", text: "An application password on hf-editor", bucket: "survives", why: "It is a row in hf-editor's usermeta, hashed with a fixed key, not the salts. Neither move touches it." },
          { id: "s4", text: "A Custom HTML widget holding a script in the footer area", bucket: "survives", why: "It lives in wp_options (sidebars_widgets and widget_custom_html) and is printed on every page whatever the credentials." },
          { id: "s5", text: "A file the intruder added to wp-content/mu-plugins", bucket: "survives", why: "Must-use plugins load on every request; no credential is involved at all." },
          { id: "s6", text: "A WP-Cron event that calls a plugin's hook every hour", bucket: "survives", why: "Scheduled events are stored in the cron option and run on page views, signed in or not." },
          { id: "s7", text: "XML-RPC calls signed with hf-admin's old account password", bucket: "dies", why: "XML-RPC checks the account password like a login does; the reset ended it." },
          { id: "s8", text: "XML-RPC calls signed with an application password", bucket: "survives", why: "XML-RPC is one of the two API entry points that accept application passwords, and the key is untouched." },
          { id: "s9", text: "A second administrator account the intruder created", bucket: "survives", why: "Only the passwords of the accounts you reset changed. An account you did not know about keeps its own password." },
        ],
        fieldNote: "On the job: after any WordPress cleanup, list every administrator's application passwords (wp user application-password list USER), every widget area (wp widget list), the cron option and mu-plugins, and write each into the cleanup record as checked.",
      },
      {
        kind: "inspect",
        title: "One Key, Field by Field",
        hints: ["Open each field and ask whether it was set by WordPress or typed by a person: some fields prove nothing about intent.", "The created and last_used fields are Unix timestamps; convert them to read when the key was made and last used, and read last_ip for where."],
        teaches: "Reading one application password record field by field: uuid, app_id, name, created, last_used and last_ip. It practices the reading's application passwords section. On the job these fields tell you when a key was made, where it was last used, and the UUID to revoke it.",
        primer: {
          title: "What an application password record holds",
          points: [
            "**uuid:** the key's ID, used to revoke it.",
            "**name:** free text chosen by whoever made it, so it proves nothing.",
            "**created**, **last_used** and **last_ip:** when it was made and where it was last used. last_used is not updated on every request.",
            "The secret itself is stored hashed and can never be read back.",
          ],
          example: {
            label: "One key on a club's site",
            lines: [
              "name 'Sync', created 03:05 the night of the break-in, last_ip 203.0.113.80.",
              "Made during the intrusion and used from an outside address: revoke it by its uuid.",
            ],
          },
        },
        prompt: "wp user meta list hf-editor --keys=_application_passwords --unserialize, from harbourfest.example, shows one key. Read each part and what it can and cannot tell you.",
        artifact: "hf-editor · _application_passwords · one item",
        items: [
          { id: "uuid", text: "uuid: 2d0e6c1a-8f3b-4c55-a1d2-7e9b0c4f6a13", tag: "the key's id", tone: "info", note: "Version 4 UUID. Revoking one key names it: DELETE .../application-passwords/UUID or wp user application-password delete hf-editor UUID." },
          { id: "app", text: "app_id: (empty)", tag: "made on the profile screen", tone: "info", note: "Empty when a person made the key on Profile or Edit User. The Authorize Application screen fills it with the app's own UUID." },
          { id: "name", text: "name: Backup agent", tag: "free text", tone: "warn", note: "Whatever the creator typed. Intruders choose names that look like housekeeping, so the name proves nothing either way." },
          { id: "hash", text: "password: $generic$Vq3...k9 (40 characters after the prefix)", tag: "wp_fast_hash", tone: "info", note: "BLAKE2b with a fixed key, since WordPress 6.8. Not keyed with the salts, which is why a salt rotation leaves it valid. The plain key is shown once, at creation, and never stored." },
          { id: "created", text: "created: 1773453600", tag: "Unix seconds", tone: "info", note: "date -d @1773453600 gives Sat Mar 14 02:00:00 UTC 2026. Look for a 201 on the application-passwords route at that second to find who made it." },
          { id: "used", text: "last_used: 1773453900", tag: "first use in 24 hours", tone: "warn", note: "Written at most once a day. Uses within 24 hours of this one are not recorded here: the access log has them." },
          { id: "ip", text: "last_ip: 192.0.2.90", tag: "one sighting", tone: "warn", note: "The address of the recorded use only. Other addresses may have used the key since, inside the window." },
        ],
        fieldNote: "Where you meet it: the wp_usermeta table (meta_key _application_passwords) in a database dump, or WP-CLI's application-password list, which prints the same fields with the times as stored.",
      },
    ],
    "plugin-night-day-after-r3": [
      {
        kind: "trace",
        title: "From a Phone Complaint to the Key",
        hints: ["Start in the access log rows with a user name in field 3 and look for a request that writes to the REST API rather than reads.", "Follow it to the stored widget, then match the request's client address to the key whose last_ip it is, then find when that key was created."],
        teaches: "Following a redirect complaint from the access log to the stored widget, the key that wrote it and the moment the key was made. It practices the reading's field 3 join and widget storage. On the job this proves a cleanup missed a key rather than a file.",
        primer: {
          title: "Four hops",
          points: [
            "**Access log:** a REST request that writes (POST or PUT to /wp-json/...) with a user name in field 3.",
            "**Widget storage:** the option that changed, read with wp option get.",
            "**Key record:** the application password whose last_ip and last_used match the request.",
            "**Creation:** the key's created time, which dates the intruder's access.",
          ],
          example: {
            label: "The same path at a theatre",
            lines: [
              "02:40 POST /wp-json/wp/v2/widgets, field 3 th-editor; widget_custom_html now holds a script; th-editor's key 'Backup' was created 01:55.",
            ],
          },
        },
        prompt: "harbourfest.example's footer.php has not changed in three weeks, yet phones from search are being sent elsewhere. Follow the trail from the access log to the stored widget, to the key, to the moment it was made.",
        lead: "Since about 03:15 on 14 March, phones arriving from a search land on a betting site. footer.php's ctime is three weeks old.",
        steps: [
          {
            id: "write", source: "access.log · harbourfest.example · lines with a user name in field 3",
            ask: "Which request changed what the site prints?",
            columns: ["time", "client", "field 3", "request", "status"],
            rows: [
              ["00:20:03", "198.51.100.7", "hf-editor", "GET /wp-json/wp/v2/posts?status=draft", "200"],
              ["02:58:40", "203.0.113.44", "hf-admin", "GET /wp-json/wp/v2/users/me", "401"],
              ["03:10:31", "192.0.2.90", "hf-editor", "GET /wp-json/wp/v2/sidebars?context=edit", "200"],
              ["03:11:52", "192.0.2.90", "hf-editor", "POST /wp-json/wp/v2/widgets", "201"],
              ["03:13:05", "192.0.2.90", "hf-editor", "GET /wp-json/wp/v2/widgets?sidebar=sidebar-footer", "200"],
              ["04:20:03", "198.51.100.7", "hf-editor", "GET /wp-json/wp/v2/posts?status=draft", "200"],
            ],
            answer: 3,
            why: "The only write that succeeded: a POST to the widgets route answered 201 Created. The 401 is a guess that failed; the newsletter service only reads drafts.",
            learned: "03:11:52 POST /wp/v2/widgets 201 as hf-editor from 192.0.2.90",
          },
          {
            id: "widget", source: "wp widget list sidebar-footer --fields=name,id,position",
            ask: "Which widget did that request create?",
            columns: ["name", "id", "position"],
            rows: [["text", "text-2", "1"], ["custom_html", "custom_html-4", "2"], ["custom_html", "custom_html-5", "3"]],
            answer: 2,
            why: "A new widget takes the number after the highest of its type, and the REST route appends it to the end of the area: custom_html-5, third in sidebar-footer.",
            learned: "custom_html-5 in sidebar-footer",
          },
          {
            id: "key", source: "wp user application-password list hf-editor (times through date -d @)",
            ask: "Which of hf-editor's keys belongs to 192.0.2.90?",
            columns: ["name", "created", "last_used", "last_ip"],
            rows: [
              ["Newsletter", "2025-12-17 14:40:00", "2026-03-14 00:20:03", "198.51.100.7"],
              ["Backup agent", "2026-03-14 02:00:00", "2026-03-14 02:05:00", "192.0.2.90"],
            ],
            answer: 1,
            why: "Backup agent was made at 02:00 and first used from 192.0.2.90 at 02:05; its 03:10 to 03:13 uses fell inside the 24-hour window and were not recorded. Newsletter is the old integration from 198.51.100.7.",
            learned: "Backup agent, created 02:00:00",
          },
          {
            id: "made", source: "access.log · 14 March, 01:55 to 02:06",
            ask: "Which line created the key?",
            columns: ["time", "client", "field 3", "request", "status", "referer"],
            rows: [
              ["01:58:12", "192.0.2.90", "-", "POST /wp-login.php", "302", "/wp-login.php"],
              ["01:58:13", "192.0.2.90", "-", "GET /wp-admin/", "200", "/wp-login.php"],
              ["01:59:40", "192.0.2.90", "-", "GET /wp-admin/user-edit.php?user_id=3", "200", "/wp-admin/users.php"],
              ["02:00:00", "192.0.2.90", "-", "POST /wp-json/wp/v2/users/3/application-passwords?_locale=user", "201", "/wp-admin/user-edit.php?user_id=3"],
              ["02:05:00", "192.0.2.90", "hf-editor", "GET /wp-json/wp/v2/users/me", "200", "-"],
            ],
            answer: 3,
            why: "The 201 at exactly the key's created second, from the Edit User screen of user 3, in a browser session that had logged in at 01:58. The 02:05 request is the first use, the one last_used recorded.",
            learned: "made 02:00:00 from user-edit.php?user_id=3 by a session logged in at 01:58:12",
          },
        ],
        fieldNote: "On the job the same trail runs through awk '$3 != \"-\"' on the access log, wp widget list, wp user application-password list and date -d @, then back to the log at the key's created second. The 01:58 password login is the next lead: whose password was that?",
      },
    ],
    "plugin-night-day-after-r4": [
      {
        kind: "simulate",
        title: "Replay Four Nights Against Three Rules",
        hints: ["Read each rule's exact trigger: a login form POST, a change in the admin list, or a changed file under themes or plugins.", "For each night, ask whether that exact record would exist. A key used through the API never posts to the login form."],
        teaches: "Replaying different intrusion paths against existing rules to see which fire and which stay silent. It practices the reading's section on rules built on the capability, not the path. On the job this is how you find a detection's blind spot before the next intruder does.",
        prompt: "harbourfest.example's team wrote three rules after its last incident. Run four different nights against them and watch which rule fires: green means the rule fires, red means it stays silent.",
        primer: {
          title: "A rule is its trigger",
          points: [
            "LOGIN-NEW-IP: a POST to wp-login.php answered 302 from an address not on the office list.",
            "NEW-ADMIN: the daily administrator list differs from the day before.",
            "CODE-INTEGRITY: a file under themes, plugins or mu-plugins has a ctime after the last nightly run.",
          ],
          example: { label: "Write the trigger, then look for it", lines: ["Rule: LOGIN-NEW-IP", "Needs: \"POST /wp-login.php ...\" 302 from an unlisted $1", "Tonight: zero such lines, so it cannot fire, whatever else happened."] },
          fold: true,
        },
        checks: [
          { name: "LOGIN-NEW-IP", question: "Does a wp-login.php login with a 302 from an unlisted address happen?" },
          { name: "NEW-ADMIN", question: "Does the administrator list change?" },
          { name: "CODE-INTEGRITY", question: "Does a file under themes, plugins or mu-plugins change?" },
        ],
        scenarios: [
          {
            id: "editor", label: "Stolen password, theme editor",
            detail: "From a hotel network, the intruder signs in as hf-admin with a stolen password and saves single.php in the theme file editor.",
            results: ["pass", "fail", "pass"],
            why: ["The login is a POST to wp-login.php answered 302 from an address not on the list.", "No account was created; hf-admin already was an administrator.", "single.php's ctime moves to the save."],
            verdict: "The night the rules were written for: two of three fire. Rules written after an incident catch that incident.",
          },
          {
            id: "key", label: "Application password, widget",
            detail: "With an application password on hf-editor, a script adds a Custom HTML widget through POST /wp-json/wp/v2/widgets and plants a second key on hf-admin.",
            results: ["fail", "fail", "fail"],
            why: ["Application passwords authenticate each REST request with a Basic header; nothing is ever POSTed to wp-login.php.", "No account was added, only credentials on existing ones.", "The widget is a row in wp_options; no file changed."],
            verdict: "Every rule silent: a path blind spot, an object blind spot and a storage blind spot at once. The capability rules (authenticated writes from unknown addresses, key sets per account, a hash of the widget options) would each have fired.",
          },
          {
            id: "shell", label: "Web shell, new admin, mu-plugin",
            detail: "Through a web shell, the intruder runs wp user create with --role=administrator and writes a file into wp-content/mu-plugins.",
            results: ["fail", "pass", "pass"],
            why: ["A shell never logs in; WP-CLI writes straight to the database.", "The new account appears in the next daily list.", "The new file in mu-plugins has a new ctime."],
            verdict: "Two of three fire, but NEW-ADMIN only at its next daily run: a time blind spot of up to a day.",
          },
          {
            id: "agency", label: "The agency's own login",
            detail: "The theme agency signs in from its own office, which is not on the list, and updates the theme.",
            results: ["pass", "fail", "pass"],
            why: ["A real login from an unlisted address: the rule fires.", "No account changed.", "The theme update changes files."],
            verdict: "Two alerts on legitimate work. Rules on the path are noisy where the path is shared; record known partners and their addresses, and expect the alert when they work.",
          },
        ],
        fieldNote: "On the job: for each rule in the handover, write its trigger as the exact log line or state, then grep tonight's evidence for that line. A rule that cannot see the new method needs a sibling written on the capability, not a wider version of the same path.",
      },
    ],
  },
};
