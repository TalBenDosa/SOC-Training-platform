// WP-CLI emulation and the file-time additions (stat, ls -c/--full-time, find -newerct), on a tiny
// synthetic site: output shapes follow WP-CLI 2.x (php-cli-tools Ascii table on a terminal, Tabular
// with a header when piped, fputcsv quoting) and GNU coreutils 8.32.
import { describe, it, expect } from "vitest";
import { createShell, run } from "../shell";
import type { MachineImage, ShellState } from "../types";
import { phpSerialize, phpUnserialize, type WpDbRecords } from "./wp";

const SITE = "/srv/site";
const db: WpDbRecords = {
  kind: "wp-db", path: SITE, prefix: "wp_",
  users: [
    { ID: 1, user_login: "zed", user_pass: "$P$Babc", user_nicename: "zed", user_email: "zed@site.example", user_url: "", user_registered: "2024-01-02 03:04:05", user_activation_key: "", user_status: 0, display_name: "Zed Admin" },
    { ID: 2, user_login: "amy", user_pass: "$wp$2y$10$x", user_nicename: "amy", user_email: "amy@site.example", user_registered: "2026-03-14 02:15:00", user_url: "", user_activation_key: "", user_status: 0, display_name: "amy" },
  ],
  usermeta: [
    { umeta_id: 1, user_id: 1, meta_key: "wp_capabilities", meta_value: phpSerialize({ administrator: true }) },
    { umeta_id: 2, user_id: 2, meta_key: "wp_capabilities", meta_value: phpSerialize({ author: true }) },
    { umeta_id: 3, user_id: 2, meta_key: "nickname", meta_value: "amy" },
  ],
  options: [
    { option_id: 1, option_name: "siteurl", option_value: "https://site.example", autoload: "yes" },
    { option_id: 2, option_name: "active_plugins", option_value: phpSerialize(["alpha/alpha.php"]), autoload: "yes" },
    { option_id: 3, option_name: "_site_transient_update_plugins", option_value: phpSerialize({ __class: "stdClass", props: [["response", { __assoc: [["alpha/alpha.php", { __class: "stdClass", props: [["new_version", "1.1"]] }]] } as never]] }), autoload: "no" },
    { option_id: 4, option_name: "stylesheet", option_value: "plain", autoload: "yes" },
    { option_id: 5, option_name: "template", option_value: "plain", autoload: "yes" },
  ],
};

const image: MachineImage = {
  id: "wp-test", host: "bench", user: "analyst", home: "/home/analyst", cwd: "/", now: "2026-03-14T10:00:00Z", tools: ["wp"],
  files: {
    [`${SITE}/wp-load.php`]: { content: "<?php\n" },
    [`${SITE}/wp-includes/version.php`]: { content: "<?php\n$wp_version = '6.8.3';\n" },
    [`${SITE}/wp-content/plugins/alpha/alpha.php`]: { content: "<?php\n/**\n * Plugin Name: Alpha Tools\n * Version: 1.0\n */\n" },
    [`${SITE}/wp-content/plugins/beta/beta.php`]: { content: "<?php\n/*\nPlugin Name: Beta\nVersion: 2.3.4\n*/\n" },
    [`${SITE}/wp-content/themes/plain/style.css`]: { content: "/*\nTheme Name: Plain\nVersion: 1.2\n*/\n" },
    "/dump.sql": { content: "-- dump\n", records: db },
    "/t/a.php": { content: "a", mtime: "2025-06-02T11:20:48.551940032Z", ctime: "2025-06-02T11:20:48.551940032Z", birth: "2025-06-02T11:20:48.551940032Z" },
    "/t/b.php": { content: "b", mtime: "2025-06-02T11:20:48.551940032Z", ctime: "2026-03-14T02:31:07.660214008Z", birth: "2025-06-02T11:20:48.902114310Z", atime: "2026-03-14T02:31:09.1Z" },
    "/t/old.txt": { content: "c", mtime: "2024-01-01T00:00:00Z" },
  },
};

let st: ShellState = createShell(image);
const sh = (l: string) => { const r = run(l, st); st = r.state; return r.output; };

describe("PHP serialize", () => {
  it("round-trips arrays, objects and byte-counted strings", () => {
    expect(phpSerialize({ administrator: true })).toBe('a:1:{s:13:"administrator";b:1;}');
    expect(phpSerialize(["x", 2])).toBe('a:2:{i:0;s:1:"x";i:1;i:2;}');
    expect(phpSerialize("é")).toBe('s:2:"é";');
    const p = phpUnserialize('a:2:{s:2:"ip";s:11:"203.0.113.0";s:5:"login";i:17;}');
    expect(p).toEqual({ t: "a", v: [["ip", { t: "s", v: "203.0.113.0" }], ["login", { t: "i", v: 17 }]] });
    expect(phpUnserialize("plain text")).toBeNull();
  });
});

describe("wp (WP-CLI)", () => {
  it("finds the install from --path or the current folder, and says so when it cannot", () => {
    expect(sh("wp user list")).toBe("Error: This does not seem to be a WordPress installation.\nThe used path is: /\nPass --path=`path/to/wordpress` or run `wp core download`.");
    expect(sh(`wp --path=${SITE} core version`)).toBe("6.8.3");
    sh(`cd ${SITE}/wp-content`);
    expect(sh("wp core version")).toBe("6.8.3");
    sh("cd /");
  });

  it("user list: default columns, sorted by login, ASCII table on a terminal", () => {
    expect(sh(`wp --path=${SITE} user list`)).toBe([
      "+----+------------+--------------+------------------+---------------------+---------------+",
      "| ID | user_login | display_name | user_email       | user_registered     | roles         |",
      "+----+------------+--------------+------------------+---------------------+---------------+",
      "| 2  | amy        | amy          | amy@site.example | 2026-03-14 02:15:00 | author        |",
      "| 1  | zed        | Zed Admin    | zed@site.example | 2024-01-02 03:04:05 | administrator |",
      "+----+------------+--------------+------------------+---------------------+---------------+",
    ].join("\n"));
  });

  it("user list: piped output is tab-separated with a header; filters, fields and formats", () => {
    expect(sh(`wp --path=${SITE} user list --role=administrator | cat`)).toBe("ID\tuser_login\tdisplay_name\tuser_email\tuser_registered\troles\n1\tzed\tZed Admin\tzed@site.example\t2024-01-02 03:04:05\tadministrator");
    expect(sh(`wp --path=${SITE} user list --fields=user_login,user_registered --format=csv`)).toBe('user_login,user_registered\namy,"2026-03-14 02:15:00"\nzed,"2024-01-02 03:04:05"');
    expect(sh(`wp --path=${SITE} user list --field=user_login --orderby=registered --order=desc`)).toBe("amy\nzed");
    expect(sh(`wp --path=${SITE} user list --format=count`)).toBe("2");
    expect(sh(`wp --path=${SITE} user list --format=ids`)).toBe("2 1");
    expect(sh(`wp --path=${SITE} user list --fields=nope`)).toBe("Error: Invalid field: nope.");
  });

  it("user get and user meta list", () => {
    expect(sh(`wp --path=${SITE} user get zed --field=user_email`)).toBe("zed@site.example");
    expect(sh(`wp --path=${SITE} user get nobody`)).toBe("Error: Invalid user ID, email or login: 'nobody'");
    // as stored by default; JSON-encoded only with --unserialize (CommandWithMeta::list_)
    expect(sh(`wp --path=${SITE} user meta list amy --format=csv`)).toBe('user_id,meta_key,meta_value\n2,wp_capabilities,"a:1:{s:6:""author"";b:1;}"\n2,nickname,amy');
    expect(sh(`wp --path=${SITE} user meta list amy --unserialize --format=csv`)).toBe('user_id,meta_key,meta_value\n2,wp_capabilities,"{""author"":true}"\n2,nickname,amy');
    expect(sh(`wp --path=${SITE} user meta list amy --keys=wp_capabilities --unserialize --format=json`)).toBe('[{"user_id":2,"meta_key":"wp_capabilities","meta_value":{"author":true}}]');
  });

  it("plugin list: headers from the files, status from active_plugins, update from the transient", () => {
    expect(sh(`wp --path=${SITE} plugin list`)).toBe([
      "+-------+----------+-----------+---------+----------------+-------------+",
      "| name  | status   | update    | version | update_version | auto_update |",
      "+-------+----------+-----------+---------+----------------+-------------+",
      "| alpha | active   | available | 1.0     | 1.1            | off         |",
      "| beta  | inactive | none      | 2.3.4   |                | off         |",
      "+-------+----------+-----------+---------+----------------+-------------+",
    ].join("\n"));
    expect(sh(`wp --path=${SITE} plugin list --status=active --field=name`)).toBe("alpha");
    expect(sh(`wp --path=${SITE} theme list --field=name`)).toBe("plain");
  });

  it("option get: scalars plainly, arrays as var_export, json on request; unknown commands", () => {
    expect(sh(`wp --path=${SITE} option get siteurl`)).toBe("https://site.example");
    expect(sh(`wp --path=${SITE} option get active_plugins`)).toBe("array (\n  0 => 'alpha/alpha.php',\n)");
    expect(sh(`wp --path=${SITE} option get active_plugins --format=json`)).toBe('["alpha\\/alpha.php"]');
    expect(sh(`wp --path=${SITE} option get nope`)).toBe("Error: Could not get 'nope' option. Does it exist?");
    expect(sh(`wp --path=${SITE} post list`)).toBe("Error: 'post' is not a registered wp command. See 'wp help' for available commands.");
  });
});

describe("file times: stat, ls -c and --full-time, find -newerct", () => {
  it("stat prints all four times to the nanosecond, and -c formats them", () => {
    const out = sh("stat /t/b.php").split("\n");
    expect(out.slice(4)).toEqual([
      "Access: 2026-03-14 02:31:09.100000000 +0000",
      "Modify: 2025-06-02 11:20:48.551940032 +0000",
      "Change: 2026-03-14 02:31:07.660214008 +0000",
      " Birth: 2025-06-02 11:20:48.902114310 +0000",
    ]);
    expect(sh("stat -c '%n %Y %Z %W' /t/a.php")).toBe("/t/a.php 1748863248 1748863248 1748863248");
    expect(sh("stat /t/old.txt | tail -1")).toBe(" Birth: -");
    expect(sh("stat -c %i /t/a.php")).not.toBe(sh("stat -c %i /t/b.php"));
  });

  it("ls -lc shows ctime, --full-time the nanoseconds; find -newerct catches what -newermt misses", () => {
    expect(sh("ls -l --full-time /t/b.php")).toMatch(/ 2025-06-02 11:20:48\.551940032 \+0000 \/t\/b\.php$/);
    expect(sh("ls -lc --full-time /t/b.php")).toMatch(/ 2026-03-14 02:31:07\.660214008 \+0000 \/t\/b\.php$/);
    expect(sh("ls -ltc /t")).toMatch(/b\.php\n.*a\.php\n.*old\.txt$/);
    expect(sh("find /t -newermt '2026-03-01' -type f")).toBe("");
    expect(sh("find /t -newerct '2026-03-01' -type f")).toBe("/t/b.php");
    expect(sh("find /t -cmin -600 -type f")).toBe("/t/b.php");
  });
});

describe("wp user application-password list and wp widget list", () => {
  const S = "/srv/keys";
  const keys = phpSerialize([
    { __assoc: [["uuid", "0b5e4c1a-7f43-4e0c-9a51-2f7d0c1e9b11"], ["app_id", ""], ["name", "Ticketing sync"], ["password", "$generic$abc"], ["created", 1767225600], ["last_used", 1773446400], ["last_ip", "192.0.2.51"]] },
    { __assoc: [["uuid", "5d2f0a77-1c9b-4a1e-8e3f-6b4c2d9a0f22"], ["app_id", ""], ["name", "Backup agent"], ["password", "$generic$def"], ["created", 1773450000], ["last_used", null], ["last_ip", null]] },
  ] as never);
  const kdb: WpDbRecords = {
    kind: "wp-db", path: S, prefix: "wp_",
    users: [{ ID: 1, user_login: "zed", user_pass: "$P$Babc", user_nicename: "zed", user_email: "zed@site.example", user_url: "", user_registered: "2024-01-02 03:04:05", user_activation_key: "", user_status: 0, display_name: "Zed" }],
    usermeta: [{ umeta_id: 1, user_id: 1, meta_key: "_application_passwords", meta_value: keys }],
    options: [
      { option_id: 1, option_name: "sidebars_widgets", option_value: phpSerialize({ __assoc: [["wp_inactive_widgets", []], ["sidebar-1", ["text-2", "custom_html-4"]], ["array_version", 3]] } as never), autoload: "yes" },
      { option_id: 2, option_name: "widget_text", option_value: phpSerialize({ __assoc: [[2, { title: "Visit", text: "Open daily", filter: false, visual: false }], ["_multiwidget", 1]] } as never), autoload: "yes" },
      { option_id: 3, option_name: "widget_custom_html", option_value: phpSerialize({ __assoc: [[4, { title: "", content: "<a href=\"/map/\">Map</a>" }], ["_multiwidget", 1]] } as never), autoload: "yes" },
    ],
  };
  let ks: ShellState = createShell({ id: "wp-keys", host: "bench", user: "analyst", home: "/home/analyst", cwd: "/", tools: ["wp"], files: { [`${S}/wp-load.php`]: { content: "<?php\n" }, "/k.sql": { content: "--\n", records: kdb } } });
  const k = (l: string) => { const r = run(l, ks); ks = r.state; return r.output; };

  it("lists the stored items newest first, timestamps raw, an unused key with empty last_used and last_ip", () => {
    expect(k(`wp --path=${S} user application-password list zed --fields=name,created,last_used,last_ip --format=csv`)).toBe("name,created,last_used,last_ip\n\"Backup agent\",1773450000,,\n\"Ticketing sync\",1767225600,1773446400,192.0.2.51");
    expect(k(`wp --path=${S} user application-password list zed --field=name --order=asc`)).toBe("Ticketing sync\nBackup agent");
    expect(k(`wp --path=${S} user application-password list zed --name='Backup agent' --format=count`)).toBe("1");
    expect(k(`wp --path=${S} user application-password list zed --format=json --fields=name,last_ip`)).toBe('[{"name":"Backup agent","last_ip":null},{"name":"Ticketing sync","last_ip":"192.0.2.51"}]');
    expect(k(`wp --path=${S} user application-password list nobody`)).toBe("Error: Invalid user ID, email or login: 'nobody'");
  });

  it("widget list: position from 1, the instance as JSON with escaped slashes, unknown sidebars refused", () => {
    expect(k(`wp --path=${S} widget list sidebar-1 --format=csv`)).toBe('name,id,position,options\ntext,text-2,1,"{""title"":""Visit"",""text"":""Open daily"",""filter"":false,""visual"":false}"\ncustom_html,custom_html-4,2,"{""title"":"""",""content"":""<a href=\\""\\/map\\/\\"">Map<\\/a>""}"');
    expect(k(`wp --path=${S} widget list sidebar-1 --fields=id --format=json`)).toBe('[{"id":"text-2"},{"id":"custom_html-4"}]');
    expect(k(`wp --path=${S} widget list footer-9`)).toBe("Error: Invalid sidebar.");
  });
});
