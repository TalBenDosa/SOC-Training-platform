/**
 * Room "unsecured-credentials-practice", signature exercise (room review wave 2):
 * a defender's secret sweep. The learner reads a grep sweep over copies of SYSVOL
 * and the deployment share, the file timestamps and the rotation log, decides which
 * hits are live secrets (not placeholders, not values rotated after the file was
 * written), names the one that reaches every workstation, and hands over the
 * rotation list.
 *
 * The room-review proposal runs the sweep on an analysis workstation image; that
 * needs a new entry in the shared machine registry, so this version reads the
 * sweep output.
 */
import type { MissionTask } from "../types";

const SWEEP = [
  "analyst@ir-ws01:~/sweep$ grep -rniE 'cpassword|password|passwd|pwd=|BEGIN .*PRIVATE KEY|secret' sysvol/ deploy/ scripts/",
  "",
  "sysvol/brightloop.example/Policies/{8B4D2E61-3A7C-4F09-B6E2-5C1D9A7F3E84}/Machine/Preferences/Groups/Groups.xml:3:  <User clsid=\"{DF5F1855-51E5-4d24-8B1A-D9BDE98BA1D1}\" name=\"BL-LocalAdmin\" image=\"2\" changed=\"2024-11-04 08:12:44\" uid=\"{3E0A6B71-9C2D-4F1B-8E5A-27D4C6B1F0E9}\"><Properties action=\"U\" cpassword=\"Rk3vYq9mTnL2wXc7bH5pJd8sZa1QeU4fGo6iVy0rKtM\" neverExpires=\"1\" acctDisabled=\"0\" userName=\"BL-LocalAdmin\"/></User>",
  "deploy/billing-api/.env:3:DB_PASSWORD=Qx7!rTb92mLs",
  "deploy/billing-api/.env.example:3:DB_PASSWORD=changeme",
  "deploy/reports/appsettings.json:9:    \"ConnectionString\": \"Server=sql-prod-01;Database=reports;User Id=rpt_reader;Password=Lm4#vR8qP2;\"",
  "deploy/keys/webdeploy_ed25519:1:-----BEGIN OPENSSH PRIVATE KEY-----",
  "deploy/docs/README-setup.md:12:    password: \"<your-password-here>\"   # example_user, replace before use",
  "scripts/map-drives.bat:4:net use Z: \\\\fs02\\finance /user:BRIGHTLOOP\\svc-mapdrive Winter2026! /persistent:no",
  "scripts/rotate-secrets.ps1:22:# secret values are pulled from Key Vault at run time; nothing stored here",
  "",
  "analyst@ir-ws01:~/sweep$ grep -n 'DB_USER' deploy/billing-api/.env deploy/billing-api/.env.example",
  "deploy/billing-api/.env:2:DB_USER=billing_app",
  "deploy/billing-api/.env.example:2:DB_USER=your_db_user",
  "",
  "analyst@ir-ws01:~/sweep$ grep -n '^svc-webdeploy\\|^# key' deploy/keys/README",
  "1:# key webdeploy_ed25519: svc-webdeploy@build-01, authorized on web-01 to web-06",
  "",
  "analyst@ir-ws01:~/sweep$ ls -l --time-style=+%Y-%m-%d deploy/billing-api/.env deploy/reports/appsettings.json scripts/map-drives.bat deploy/keys/webdeploy_ed25519",
  "-rw-r--r-- 1 analyst analyst  412 2026-06-20 deploy/billing-api/.env",
  "-rw-r--r-- 1 analyst analyst 1288 2026-05-02 deploy/reports/appsettings.json",
  "-rw-r--r-- 1 analyst analyst  301 2025-09-14 scripts/map-drives.bat",
  "-rw------- 1 analyst analyst  411 2026-01-08 deploy/keys/webdeploy_ed25519",
  "",
  "analyst@ir-ws01:~/sweep$ cat gpo-links.txt",
  "GPO {8B4D2E61-3A7C-4F09-B6E2-5C1D9A7F3E84}  'Workstation Baseline'   linked at: brightloop.example (domain root), enforced",
  "  applies to: Authenticated Users (all workstations and member servers)",
].join("\n");

const ROTATION = [
  "secret_id,account,system,rotated_utc,ticket",
  "reports-db,rpt_reader,sql-prod-01,2026-07-10T14:02Z,CHG-5120",
  "billing-db,billing_app,sql-prod-02,2026-03-01T09:15Z,CHG-4410",
  "fs-mapping,svc-backupmap,fs01,2026-06-30T11:40Z,CHG-5077",
].join("\n");

export const UC_SHARE_SWEEP: MissionTask = {
  type: "mission",
  id: "uc-sweep",
  heading: "Sweep the Share, Hand Over a Rotation List",
  mentor: "Valentina Osei, Credential Exposure Analyst",
  story: "After the Secrets Manager scare, Valentina wants to know what an attacker would find without touching a vault at all. \"Here is a sweep over copies of SYSVOL, the deploy share and the scripts folder, the file dates, and the rotation log. Grep finds strings. You decide which ones are secrets that still work, and I give the owners a list they can act on today.\"",
  objective: "Separate live secrets from placeholders and rotated values, name the one with domain-wide reach, and write the rotation hand-over.",
  artifacts: [
    { id: "sweep", title: "Secret sweep over the share copies", format: "mono", body: SWEEP },
    { id: "rotation", title: "rotation-log.csv", format: "mono", body: ROTATION },
  ],
  steps: [
    {
      kind: "fields", id: "live", xp: 40,
      prompt: "1. For each hit, decide: a **real value**, a **placeholder**, or a comment with no secret.\n2. For each real value, compare the **file date** with the **rotation date** for its account. A value written before the last rotation no longer works.\n3. List the **accounts** whose secret in these files still works.",
      artifactIds: ["sweep", "rotation"],
      fields: [
        {
          id: "accounts", label: "Accounts with a live secret in the files", format: "set", item: "text",
          accept: ["BL-LocalAdmin", "billing_app", "svc-webdeploy", "svc-mapdrive"],
          coach: "Four accounts. A rotation only kills the value if it happened after the file was last written.",
          traps: [
            { value: "rpt_reader", item: true, say: "rpt_reader was rotated on 10 July; appsettings.json was last written on 2 May. That password is dead. Still remove it from the share, but it is not on the rotation list." },
            { value: "your_db_user", item: true, say: ".env.example is a template: your_db_user and changeme are placeholders." },
            { value: "example_user", item: true, say: "README-setup.md shows a placeholder, <your-password-here>, not a value." },
            { value: "svc-backupmap", item: true, say: "svc-backupmap is in the rotation log, not in any hit. The account in map-drives.bat is a different one." },
          ],
        },
      ],
      hint: "Three kinds of hit are not secrets that work: a template value, an example in documentation, and a value rotated after the file was written.",
      where: "The DB_USER lines tie the .env files to accounts; the keys README ties the key to an account; ls gives the file dates; rotation-log.csv gives the rotation dates.",
      worked: "**BL-LocalAdmin** (cpassword in Groups.xml), **billing_app** (.env written 20 June, after the 1 March rotation), **svc-webdeploy** (private key, never in the rotation log), **svc-mapdrive** (map-drives.bat). Not live: rpt_reader (rotated 10 July, file from 2 May), and the two placeholders.",
      debrief: "Grep is the easy half; the judgment is the other half. A rotation date older than the file means someone wrote the new value back into the file, which is common: the team rotated billing_app and then pasted the new password into the same .env.",
    },
    {
      kind: "fields", id: "reach", xp: 25,
      prompt: "1. Name the account whose secret reaches **every workstation and member server**.\n2. Pick why that secret still works even though MS14-025 was installed years ago.",
      artifactIds: ["sweep"],
      fields: [
        {
          id: "widest", label: "Account with domain-wide reach", format: "text", accept: ["BL-LocalAdmin"],
          coach: "Which hit is delivered by a GPO, and where is that GPO linked?",
          traps: [
            { value: "svc-webdeploy", say: "The key is authorized on web-01 to web-06: six servers, not the domain." },
            { value: "svc-mapdrive", say: "svc-mapdrive maps one finance share. Check its rights, but it is not local admin anywhere." },
          ],
        },
        {
          id: "why", label: "Why the cpassword still works", format: "choice",
          options: [
            "MS14-025 stops new passwords being saved in preferences, but it does not delete existing XML files, and the AES key that decrypts cpassword is public",
            "MS14-025 re-encrypts existing cpassword values, so the value works only for accounts that are members of the GPO's security filter",
            "The cpassword is a hash, so it works for pass-the-hash but not as a password",
            "It only works on workstations that have not applied the latest Group Policy refresh",
          ],
          accept: ["MS14-025 stops new passwords being saved in preferences, but it does not delete existing XML files, and the AES key that decrypts cpassword is public"],
          coach: "What did the patch change, and what did it leave in SYSVOL?",
        },
      ],
      hint: "Look at the GPO link line under the sweep.",
      where: "gpo-links.txt shows where the GPO holding Groups.xml is linked and who it applies to.",
      worked: "**BL-LocalAdmin**: Groups.xml sits in 'Workstation Baseline', linked at the domain root and applied to all workstations and member servers, so one decrypted cpassword is local admin everywhere. MS14-025 only blocks creating new ones; old files stay and decrypt with the published key.",
      debrief: "One shared local admin password on every machine is the shortest path from one foothold to all of them. The fix is not only rotation: delete the preference, and move local admin passwords to Windows LAPS so each machine has its own.",
    },
    {
      kind: "report", id: "handover", xp: 35,
      prompt: "Write the hand-over for the owners. One slot per action.",
      slots: [
        {
          id: "rotate", label: "1. Rotate now (account and where it lives)", maxWords: 60, placeholder: "Each account, and its system",
          checks: [
            { label: "The GPO local admin", anyOf: ["bl-localadmin"] },
            { label: "The billing database account", anyOf: ["billing_app"] },
            { label: "The deploy key", anyOf: ["svc-webdeploy", "webdeploy_ed25519"] },
            { label: "The drive-mapping account", anyOf: ["svc-mapdrive"] },
          ],
          forbidden: [
            { pattern: "re:\\brotate\\b[^.]{0,30}\\brpt_reader\\b", say: "rpt_reader was already rotated after the file was written. Put it under cleanup, not rotation." },
          ],
        },
        {
          id: "remove", label: "2. Remove from the shares", maxWords: 50, placeholder: "Files or entries to delete",
          checks: [
            { label: "Deletes the Groups.xml preference", anyOf: ["groups.xml", "cpassword", "preference"] },
            { label: "Moves the key or .env out of the share", anyOf: ["webdeploy_ed25519", "private key", ".env", "key vault", "vault"] },
          ],
        },
        {
          id: "fix", label: "3. The lasting fix", maxWords: 40, placeholder: "So it does not come back",
          checks: [{ label: "Per-machine local admin passwords", anyOf: ["laps"] }],
        },
        {
          id: "hunt", label: "4. Check whether they were used", maxWords: 40, placeholder: "What to look for",
          checks: [{ label: "Looks for logons by the exposed accounts", anyOf: ["4624", "logon", "sign-in", "authorized_keys", "ssh"] }],
        },
      ],
      solution: {
        slots: {
          rotate: "BL-LocalAdmin (all workstations and member servers), billing_app on sql-prod-02, svc-webdeploy key on web-01 to web-06, svc-mapdrive on fs02.",
          remove: "Delete the Groups.xml preference with the cpassword; move webdeploy_ed25519 and the billing .env out of the share into the vault; remove the old rpt_reader string from appsettings.json.",
          fix: "Deploy Windows LAPS for local admin passwords.",
          hunt: "Search 4624 network logons by BL-LocalAdmin and svc-mapdrive, and SSH logons with the webdeploy key on the web servers, since the files were written.",
        },
      },
      hint: "Rotation kills the copies you found; removal stops the next copy; the lasting fix and the usage check close the loop.",
      where: "Your two earlier answers, plus the systems in the sweep.",
      worked: "Rotate BL-LocalAdmin, billing_app, svc-webdeploy, svc-mapdrive; delete Groups.xml and move the key and .env into the vault; deploy LAPS; hunt for 4624 and SSH logons by those accounts.",
      debrief: "A sweep finding is only finished when each owner has one line they can act on. The usage check matters as much as the rotation: if BL-LocalAdmin was already used, this is an incident, not hygiene.",
    },
  ],
};
