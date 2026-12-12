// Every team story row renders its product's native record (TSA-045 / TSA-046, team-story audit 2026-12-11).
// Renders every team story on every company it lists (medium and hard, seed 1) and runs each row through the
// native renderer the team console uses (nativeView, company stack). A row with no native record shows
// "Native record: none" to the player. The only rows allowed to have none are listed below, each with the reason;
// an EDR process start or connection is never allowed (every EDR module renders those).
import { describe, it, expect, vi } from "vitest";
vi.mock("server-only", () => ({}));
import { buildTeamTimeline } from "@/lib/team/buildTimeline";
import { nativeView, stackFor, authoredOf } from "@/lib/logs/native";
import { sourceFor } from "@/lib/logs/native/stack";
import { ATTACK_STORIES } from "@/app/(app)/dashboard/attackStories";
import type { TelemetryEvent } from "@/lib/sim/types";

type Rec = Record<string, unknown>;
const ALL = ["nexacorp", "medcore", "globallogis", "quantumbank", "rocketstack"];
const PLATFORMS = ["azure", "aws", "gcp", "k8s", "linux", "vmware", "github", "cyberark"];

/** `<product or (no module)>|<event_type>|<authored row id>` → why that row has no native record. */
const ALLOWED: Record<string, string> = {};
const allow = (reason: string, keys: string[]) => { for (const k of keys) ALLOWED[k] = reason; };

allow("Sophos for Linux has no file-change record: the official Data Lake schema lists changed_files_windows_sophos for Windows only, and runtime_activity records runtime techniques, not plain writes. The story's next rows (the dropped file executing, its connection) render as Data Lake rows.",
  ["sophos|file_create|web_pg_013", "sophos|file_create|web_up_005", "sophos|file_modify|web_sk_002", "sophos|file_modify|web_sk_007"]);
allow("A plain file read: Sophos has no file-read record (access_productivity_documents covers Office documents on Windows only). A story whose key step is such a read is never dealt on a Sophos session (AttackStory.notOnEdr: ai-agent-skill-host-cloud-azure ai4sk12, ai-extension-agent-token-reuse r5ex06); ai4cs02b and ai4rf06b are low-severity supporting reads.",
  ["sophos|file_access|ai4cs02b", "sophos|file_access|ai4rf06b", "sophos|file_access|r5ex06"]);
allow("A read of an ordinary file (a script, a config file on a share, a .env file): Defender records reads only of sensitive files (DeviceEvents SensitiveFileRead), never in DeviceFileEvents.",
  ["mde|file_access|ai4cs02b", "mde|file_access|ai4rf06b", "mde|file_access|r5lk05"]);
// Researched 2026-12-12 (TSA-045/046 follow-up). Falcon: the FDR schema's only file-access record is the critical-file
// event, "generated every time a critical file is accessed or modified" (a fixed set of OS credential and config
// files such as the SAM and NTDS hives), https://docs.panther.com/data-onboarding/supported-logs/crowdstrike/falcon-data-replicator
// ; a .env, a build script, .git-credentials or an app settings file on a share is not one of them.
allow("A read of an ordinary file (.env, a build script, .git-credentials, an app settings file on a share): Falcon records file access only for its fixed list of critical OS files (FDR critical-file event), not for these.",
  ["crowdstrike|file_access|ai4cs02b", "crowdstrike|file_access|ai4rf06b", "crowdstrike|file_access|r5ex06", "crowdstrike|file_access|r5lk05"]);
// SentinelOne Deep Visibility / Cloud Funnel 2.0 file event types are File Creation, File Modification, File Deletion,
// File Rename and File Scan, with no file-read type: https://docs.sekoia.com/integration/categories/endpoint/sentinelone_cloudfunnel2.0/
allow("A plain file read: SentinelOne Deep Visibility has no file-read event type (only File Creation / Modification / Deletion / Rename / Scan).",
  ["sentinelone|file_access|r5lk05"]);
allow("A clean message: Proofpoint TAP's SIEM API reports only messages associated with a threat (email-proofpoint.md), so the supplier's real reply, the look-alike of core-thread-hijack-smuggling, has no TAP record. Defender for Office 365 shops show it as an EmailEvents row.",
  ["proofpoint|email_received|cth02a"]);

describe("team story rows: native record coverage", () => {
  it("no row on any company renders with no native record, except the listed ones; never an EDR process or connection", () => {
    const missing = new Map<string, string[]>();
    const team = (ATTACK_STORIES as unknown as Rec[]).filter(s => s.teamOnly);
    expect(team.length).toBeGreaterThan(50);
    let rows = 0;
    for (const s of team) {
      const cos = (Array.isArray(s.companies) && s.companies.length ? s.companies : ALL) as string[];
      for (const co of cos) for (const diff of ["medium", "hard"] as const) {
        const tl = buildTeamTimeline(co, diff, "1", String(s.id), undefined, {}, null, { platforms: PLATFORMS } as never);
        const stack = stackFor(co);
        for (const e of tl) {
          if (e.channel === "inject") continue;
          const b = e.body as Rec, a = (e.answer ?? {}) as Rec;
          const ev = { ...b, id: a.original_id ?? b.id } as unknown as TelemetryEvent;
          rows++;
          let v: ReturnType<typeof nativeView> = null;
          try { v = nativeView(ev, co, stack); } catch { v = null; }
          if (v) continue;
          const key = `${sourceFor(authoredOf(ev), stack) ?? "(no module)"}|${b.event_type}|${String(ev.id).split("__")[0]}`;
          const edrCore = b.source === "edr" && (b.event_type === "process_create" || b.event_type === "net_connection");
          if (!ALLOWED[key] || edrCore) missing.set(key, [...(missing.get(key) ?? []), `${s.id}@${co}/${diff}`].slice(0, 3));
        }
      }
    }
    expect(rows).toBeGreaterThan(50_000);
    expect([...missing.entries()].map(([k, w]) => `${k} (${w.join(", ")})`)).toEqual([]);
  }, 600_000);
});
