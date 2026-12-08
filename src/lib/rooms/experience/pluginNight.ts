import type { RoomExperience } from "./types";

// "Operation Plugin Night" for the "plugin-night" room: a web-server case on the analysis
// workstation (src/lib/machine). RocketStack (fictional), its marketing WordPress server.
// Station task ids must match the room's task order exactly (see getRoomExperience).
//
// TASK ORDER: r1 (case letter) | r2 (WordPress mechanics), q1, r3 (tools), q2, mt1 | m1 (the way in) |
// m2 (the shell and its commands) | m3 (the administrator and the footer) | m4 (cron, ATT&CK, finding), o1 (boss).
// The missions ARE the practice: every step is worked on the workstation over the case image
// ("plugin-night", src/lib/missions/machines/pluginNight.ts). The two teaching readings carry field
// labs on ANOTHER site (events.example, its addresses, a shell called thumb-x.php, a timestomped
// functions.php), so no lab hands over a graded answer. No films.
// Scene: the island campus, with this case's own buildings (FacilityPluginNight).

const Q = '"';
const line = (ip: string, time: string, req: string, status: number, bytes: number, ref: string, ua: string) =>
  `${ip} - - [14/Mar/2026:${time} +0000] ${Q}${req}${Q} ${status} ${bytes} ${Q}${ref}${Q} ${Q}${ua}${Q}`;
const CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const GBOT = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";
const AGENDA = "https://events.example/agenda/";
const SIGNUP = "https://events.example/speak/";

export const PLUGIN_NIGHT: RoomExperience = {
  roomId: "plugin-night",
  codename: "Operation Plugin Night",
  theme: "webops",
  handler: { name: "Shira Golan", role: "SOC Lead, RocketStack Technologies" },
  briefing: [
    "RocketStack Technologies. One marketing web site, one WordPress server, and a plugin nobody owns.",
    "Since the early hours, visitors who find the site through a search engine land on a pharmacy shop instead.",
    "Marketing sees nothing wrong. Hosting has snapshotted the disk and dumped the user tables.",
    "Shira Golan has twenty thousand access-log lines, the site's files and the database on your workstation. Find the request that worked, and every door it opened.",
  ],
  mission: "On your analysis workstation: find the plugin route that stored a file, the web shell and its operator, decode the commands, name the rogue administrator, catch the timestomped theme file by its ctime, and remove the crontab that keeps putting the shell back.",
  estimate: "~95 min",
  look: { primary: "#fbbf24", secondary: "#7dd3fc", warn: "#fca5a5" },
  scene: "facilitypluginnight",
  layout: "facility",
  stations: [
    {
      id: "letter",
      label: "The Case Letter",
      topic: "The marketing site · the complaints · the evidence hosting collected",
      tagline: "Read the letter",
      building: "reception",
      taskIds: ["plugin-night-r1"],
    },
    {
      id: "mechanics",
      label: "WordPress, Logs and File Times",
      topic: "nginx, PHP-FPM and WordPress · plugin routes and upload bugs · web shells · combined log fields · URL decoding · mtime, ctime, atime, birth · WP-CLI",
      tagline: "Learn the stack and the tools",
      building: "lab",
      taskIds: ["plugin-night-r2", "plugin-night-q1", "plugin-night-r3", "plugin-night-q2", "plugin-night-mt1"],
    },
    {
      id: "wayin",
      label: "The Way In",
      topic: "WP-CLI plugin list · register_rest_route · statuses per route · a 201 among scanners",
      tagline: "Which request worked?",
      building: "control",
      taskIds: ["plugin-night-m1"],
    },
    {
      id: "shell",
      label: "The Shell in Uploads",
      topic: ".php under uploads · the operator's address · URL-decoded commands · a killed request",
      tagline: "What did they type?",
      building: "vault",
      taskIds: ["plugin-night-m2"],
    },
    {
      id: "footer",
      label: "The Footer Nobody Wrote",
      topic: "user_registered and session_tokens · the theme editor's trace · stat and ctime",
      tagline: "Who changed what, and when really?",
      building: "office",
      taskIds: ["plugin-night-m3"],
    },
    {
      id: "doors",
      label: "The Door That Reopens",
      topic: "per-user crontab · ATT&CK mapping · the finding and the cleanup order · the night's timeline",
      tagline: "Close it in the right order",
      building: "ticket",
      taskIds: ["plugin-night-m4", "plugin-night-o1"],
      boss: true,
    },
  ],
  briefings: {
    "plugin-night-r2": [
      {
        kind: "reader",
        title: "An Upload Route and What Came Next",
        hints: ["Look for a POST to a plugin route answered with 201 Created: that request stored something.", "Then look for requests to the uploads folder that end in .php. Count every one of them; a media file should never be requested as PHP."],
        teaches: "Finding, in an nginx access log, the request that stored a file through a plugin route and the requests that then ran it. It practices the reading's plugin-to-foothold path. On the job this is how you date the first web shell and count how often it was used.",
        prompt: "events.example's nginx access log around 02:10 one night, every client but the bots and monitors cut away. Find the request that stored a file, the file that was then run, and how many times code ran from the uploads folder.",
        source: "access.log · events.example (nginx, combined format)",
        lines: [
          line("203.0.113.71", "02:01:44", "GET /speak/ HTTP/2.0", 200, 14210, "https://www.google.com/", CHROME),
          line("203.0.113.71", "02:03:02", "POST /wp-json/forms/v1/upload HTTP/2.0", 201, 97, SIGNUP, CHROME),
          line("203.0.113.71", "02:03:09", "POST /wp-json/forms/v1/send HTTP/2.0", 200, 58, SIGNUP, CHROME),
          line("192.0.2.230", "02:06:31", "GET /wp-json/ HTTP/1.1", 200, 35120, "-", "python-requests/2.31.0"),
          line("192.0.2.230", "02:06:33", "GET /wp-content/plugins/forms-plugin/readme.txt HTTP/1.1", 200, 3880, "-", "python-requests/2.31.0"),
          line("192.0.2.230", "02:07:10", "POST /wp-json/forms/v1/upload HTTP/1.1", 415, 91, "-", "python-requests/2.31.0"),
          line("192.0.2.230", "02:07:12", "POST /wp-json/forms/v1/upload HTTP/1.1", 201, 96, "-", "python-requests/2.31.0"),
          line("192.0.2.230", "02:07:13", "POST /wp-content/uploads/forms/2026/03/thumb-x.php HTTP/1.1", 200, 0, "-", "python-requests/2.31.0"),
          line("203.0.113.243", "02:08:40", "GET /agenda/ HTTP/1.1", 200, 18322, "-", GBOT),
          line("192.0.2.230", "02:09:55", "POST /wp-content/uploads/forms/2026/03/thumb-x.php?c=whoami HTTP/1.1", 200, 9, "-", "curl/8.5.0"),
          line("192.0.2.230", "02:10:07", "POST /wp-content/uploads/forms/2026/03/thumb-x.php?c=cat%20..%2F..%2F..%2F..%2Fwp-config.php HTTP/1.1", 200, 3410, "-", "curl/8.5.0"),
          line("203.0.113.88", "02:10:20", "GET /agenda/ HTTP/2.0", 200, 18190, "https://www.bing.com/", CHROME),
          line("203.0.113.88", "02:10:21", "GET /wp-content/uploads/2026/03/stage-map.webp HTTP/2.0", 200, 52114, AGENDA, CHROME),
          line("192.0.2.230", "02:11:30", "POST /wp-content/uploads/forms/2026/03/thumb-x.php?c=crontab%20-l HTTP/1.1", 200, 0, "-", "curl/8.5.0"),
        ],
        notes: {
          0: "A visitor arriving from a search, on the speaker sign-up page.",
          1: "The same visitor attaching a file from the sign-up page (the referer says so). A 201 from legitimate use of the route: its file is never requested afterwards.",
          2: "The visitor's form being sent: text only.",
          3: "The REST index: a list of every route on the site. A script reading it is looking for a door.",
          4: "The plugin's readme: its Stable tag tells the reader which version runs here.",
          5: "Refused: 415 is the plugin rejecting the declared file type. The script tries again two seconds later.",
          8: "Googlebot crawling a page.",
          11: "A visitor from a search reading the agenda.",
          12: "The image on the agenda page: a static file from uploads, which is exactly what uploads is for.",
        },
        objectives: [
          { id: "stored", type: "line", task: "Tap the request that stored the attacker's file.", hint: "A 201 from the route, from a client with no referer that went on to request a .php under uploads.", answer: [6], why: "The second POST from 192.0.2.230 got 201 Created after a 415, and one second later the same client POSTed to a .php file inside uploads: the file it had just stored. The visitor's 201 at 02:03:02 came from the sign-up page and its file was never requested." },
          { id: "file", type: "value", task: "Which file name was then run as code?", hint: "The path of the first POST into the uploads folder.", answer: ["thumb-x.php"], why: "thumb-x.php sits under uploads/forms/2026/03/ and is POSTed to, then called with ?c= commands: a web shell in the folder that should only hold media." },
          { id: "count", type: "count", task: "How many requests ran code from the uploads folder?", hint: "Count the requests for a .php path under /wp-content/uploads/.", answer: 4, match: "\"POST /wp-content/uploads/[^ \"]*\\.php", why: "Four POSTs to thumb-x.php: the uploader's test call and three commands (whoami, reading wp-config.php, crontab -l). The .webp from uploads is a normal static image." },
        ],
        lesson: "A 201 on an upload route is not an attack by itself: real visitors get it too. What separates them is the company the request keeps: a REST-index read and a readme first, a refusal and a retry, no referer, a tool's user agent, and a POST into uploads one second later.",
        primer: {
          title: "Reading an upload in an access log",
          points: [
            "Field 1 is the client, field 4 the time the response was sent, field 7 the path and query, field 9 the status.",
            "201 Created means the route stored something; 415 means it refused the declared type.",
            "Nothing under /wp-content/uploads/ should ever be requested as .php.",
          ],
          example: { label: "A normal media request", lines: [line("203.0.113.88", "02:10:21", "GET /wp-content/uploads/2026/03/stage-map.webp HTTP/2.0", 200, 52114, AGENDA, CHROME)] },
        },
        fieldNote: "On the job this is `awk '$7 ~ /^\\/wp-content\\/uploads\\/.*\\.php/' access.log`, then every line of each address it returns, in order. Behind a CDN, check that field 1 is the real client before you block it.",
      },
    ],
    "plugin-night-r3": [
      {
        kind: "worksheet",
        title: "Which File Lied About Its Age",
        hints: ["Compare Modify with Change on each row. touch can set Modify, but the kernel sets Change to the moment of the edit.", "A file whose Modify equals its neighbors' to the nanosecond while its Change is in the night had a date copied onto it. Birth tells you when a file was created, and a later Change without a new Birth means it was rewritten in place."],
        teaches: "Telling real file times from set ones with stat's Modify, Change and Birth. It practices the reading's four times on every file. On the job ctime and Birth, which touch cannot set, show when a theme file was really changed.",
        prompt: "stat for six files of events.example's theme and uploads, collected from a read-only disk image the morning after a suspected break-in. Work out which times are real.",
        caption: "stat -c '%n | %y | %z | %w' on each file (Modify | Change | Birth), times UTC, nanoseconds kept",
        columns: ["File", "Modify (mtime)", "Change (ctime)", "Birth"],
        rows: [
          ["themes/events-theme/header.php", "2025-06-02 11:20:48.551940032", "2025-06-02 11:20:48.551940032", "2025-06-02 11:20:48.551940032"],
          ["themes/events-theme/functions.php", "2025-06-02 11:20:48.551940032", "2026-03-14 02:31:07.660214008", "2025-06-02 11:20:48.902114310"],
          ["themes/events-theme/footer.php", "2025-06-02 11:20:49.016620417", "2025-06-02 11:20:49.016620417", "2025-06-02 11:20:49.016620417"],
          ["themes/events-theme/style.css", "2026-02-10 09:14:05.330218745", "2026-02-10 09:14:05.330218745", "2025-06-02 11:20:48.410332018"],
          ["uploads/2026/03/stage-map.webp", "2026-03-11 16:02:44.771039211", "2026-03-11 16:02:44.771039211", "2026-03-11 16:02:44.771039211"],
          ["uploads/forms/2026/03/thumb-x.php", "2026-03-14 07:45:01.208114506", "2026-03-14 07:45:01.208114506", "2026-03-14 02:07:12.511040927"],
        ],
        questions: [
          { id: "stomp", q: "Which file's modification time was copied from another file? (file name)", hint: "Look for an mtime identical to another file's to the nanosecond, with a ctime that disagrees.", answer: ["functions.php", "themes/events-theme/functions.php"], why: "functions.php has header.php's exact mtime, 2025-06-02 11:20:48.551940032, but its ctime is 14 March 2026 02:31:07: touch -r header.php functions.php. Files from one deploy never share nine digits of nanoseconds." },
          { id: "when", q: "When was it really changed? (UTC, hh:mm:ss)", hint: "ctime cannot be set back.", answer: ["02:31:07", "2026-03-14 02:31:07"], why: "The Change line: the kernel stamped the inode at 02:31:07 on 14 March when touch ran, and touch is not the only thing that happened to that file that night." },
          { id: "rewritten", q: "One file was created in the night and rewritten later in the morning without being deleted. Which? (file name)", hint: "Birth is set once; writing into an existing file moves only Modify and Change.", answer: ["thumb-x.php", "uploads/forms/2026/03/thumb-x.php"], why: "thumb-x.php was born at 02:07:12 (the upload) but its Modify and Change say 07:45:01: something overwrote it in place five and a half hours later, the signature of a scheduled job putting a file back." },
          { id: "honest", q: "style.css has a newer Modify than its Birth. Is that suspicious on its own? (yes or no)", hint: "Compare its Modify and Change.", answer: ["no"], why: "Its Modify and Change agree (10 February 2026), so the content was written and the inode changed at the same moment, as any normal edit or deploy does. A gap between Modify and Change, not between Modify and Birth, is what timestomping leaves." },
        ],
        primer: {
          title: "Four times per file",
          points: [
            "mtime (Modify): the content was written. Any owner can set it with touch.",
            "ctime (Change): the inode changed. The kernel stamps it; touch moves it to now.",
            "Birth: the inode was created. Writing into the file keeps it.",
          ],
          example: { label: "A file deployed once and never touched", lines: ["Modify: 2025-06-02 11:20:48.551940032", "Change: 2025-06-02 11:20:48.551940032", " Birth: 2025-06-02 11:20:48.551940032"] },
        },
        fieldNote: "On the job: `find webroot -newerct 'DATE'` lists what changed, timestomped or not; `stat` each hit; then compare with the access log (theme-editor.php, uploads) and the crontabs. Only a read-only image or the live disk has true ctimes: a copied file gets new ones.",
      },
    ],
  },
};
