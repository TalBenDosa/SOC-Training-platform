// The tell check (teamStoryTells.ts) on every Team Training story of a round, on every company the story lists: the
// team timeline is built with the story pinned, and the story's attack rows are compared with its look-alike rows and
// with the feed's ordinary rows of the same data source. A later round is added to ROUNDS.
//
// TELL_REPORT=<file> writes what was found per story and company (failing, by design, owed, reported only).
import { writeFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
vi.mock("server-only", () => ({}));
import type { AiStoryDef } from "@/app/(app)/dashboard/ai-stories/wave2";
import { CLOUD_ROUND7_STORIES } from "@/app/(app)/dashboard/cloud-stories/round7";
import { CLOUD_ROUND7_AZURE } from "@/app/(app)/dashboard/cloud-stories/round7-azure";
import { CLOUD_ROUND7_K8S } from "@/app/(app)/dashboard/cloud-stories/round7-k8s";
import { CLOUD_ROUND7_GCP } from "@/app/(app)/dashboard/cloud-stories/round7-gcp";
import { AI_ROUND7_STORIES } from "@/app/(app)/dashboard/ai-stories/round7-ai";
import { buildTeamTimeline } from "@/lib/team/buildTimeline";
import { allowed, findTells, type TellAllow, type TellFinding } from "./teamStoryTells";

const ROUNDS: Record<string, AiStoryDef[]> = { round7: CLOUD_ROUND7_STORIES, "round7-azure": CLOUD_ROUND7_AZURE, "round7-k8s": CLOUD_ROUND7_K8S, "round7-gcp": CLOUD_ROUND7_GCP, "round7-ai": AI_ROUND7_STORIES };

/**
 * Differences that are allowed to stand, each with its reason. Nothing is listed because it was inconvenient: a field
 * that marks the attack row is fixed in the story or in the engine, and one that cannot be fixed here is "owed".
 */
const ALLOW: TellAllow[] = [
  { source: "AWS CloudTrail", layer: "native", field: /^error(Code|Message)$/, kind: "by design", reason: "A refused call is behavior the trainee is meant to read (the key was low-privileged); CloudTrail writes both fields on every refused call and on no other.", url: "https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html" },
  { source: "AWS CloudTrail", layer: "native", field: "userIdentity.userName", kind: "by design", reason: "CloudTrail's shape per identity type: an IAM user's record has userName, a role session's has none. Where the company's own feed shows role sessions only (globallogis), a long-term key in use is itself what the trainee should notice.", url: "https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html" },
  { source: "AWS CloudTrail", layer: "native", field: "userIdentity.sessionContext.ec2RoleDelivery", kind: "by design", reason: "Written on calls signed with an instance profile's credentials and on no other: the instance's role acting is the attack step, in CloudTrail's own shape.", url: "https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html" },
  { source: "AWS CloudTrail", layer: "console", field: "it_check", kind: "by design", reason: "The Verify with IT button: the engine offers it by event type (an administrative change), on story rows and pool rows alike (itVerifyApplies). Attack rows and look-alike rows carry it equally; a seed with no administrative change in the background shows it on story rows only.", url: "engine: src/lib/sim/itVerify.ts (itVerifyApplies)" },
  { source: "AWS GuardDuty", layer: "console", field: /^mitre_(technique|tactic)$/, kind: "by design", reason: "The platform shows a technique on alert rows only, attack alerts and false-positive alerts alike (mitreVisible); the engine's own false-positive finding carries the technique and no tactic.", url: "engine: src/lib/sim/mitreVisible.ts" },
  { source: "AWS GuardDuty", layer: "native", field: /^service\.action\.awsApiCallAction\.affectedResources(\.|$)/, kind: "by design", reason: "Present on findings about S3 calls only: it follows the finding type, not the story.", url: "https://docs.aws.amazon.com/guardduty/latest/APIReference/API_AwsApiCallAction.html" },
  { source: "AWS GuardDuty", layer: "native", field: "service.action.awsApiCallAction.userAgent", kind: "owed", reason: "A real mark. The engine's own false-positive finding (fpAlerts cloud_perm_aws) is written without the call's user agent, so on a feed that draws it the story's findings are the only ones with one. Owed by the false-positive generator, not by the stories (QA 2026-11-30: engine and pool rows were out of scope).", url: "engine: src/lib/team/fpAlerts.ts (cloud_perm_aws)" },
  { source: "Azure Blob Storage", layer: "native", field: /^(Requester(AppId|Audience|ObjectId|TenantId|TokenIssuer)|AuthorizationDetails(\[\])?(\.|$).*)$/, kind: "by design", reason: "StorageBlobLogs fills the requester columns and the authorization details for a request authorized with an Entra (OAuth) token and for no other: a request signed with the account key, a SAS or made anonymously has no OAuth identity. How a request was authenticated is what the trainee is meant to read (AuthenticationType).", url: "https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/storagebloblogs" },
  { source: "ServiceNow ITSM", layer: "native", field: /^result\./, kind: "owed", reason: "A real mark since 2026-12-06: Tal took ServiceNow tickets out of the feed (not logs a SOC receives), so a story's own help-desk incident has no ordinary incident left to blend with. Owed: move a story's own tickets behind Verify with IT too, once Tal decides.", url: "engine: src/lib/team/buildTimeline.ts (ITSM_ROWS_IN_FEED)" },
  { source: "Microsoft Sentinel", layer: "console", field: /^(user_email|src_ip)$/, kind: "by design", reason: "The account and the address a console shows for a Sentinel alert are the alert's entities, and an alert carries the entities its rule maps: an alert about a virtual machine or an AI account has no account entity, an alert about a mailbox rule has no address. The engine's benign alerts come in both forms (fpAlerts.ts).", url: "https://learn.microsoft.com/en-us/azure/sentinel/security-alert-schema" },
];

const diffOf = (s: AiStoryDef) => (s.complexity === "foundation" ? "easy" : s.complexity === "core" ? "medium" : "hard") as "easy" | "medium" | "hard";
const line = (f: TellFinding) => `${f.source} | ${f.layer} | ${f.field} | ${f.rule} | attack ${f.counts.attack.join("/")}, twin ${f.counts.twin.join("/")}, background ${f.counts.background.join("/")}${f.detail ? ` | ${f.detail}` : ""}`;

// One report for every round: TELL_REPORT holds all of them, keyed by story and company.
const report: Record<string, unknown> = {};

for (const [round, stories] of Object.entries(ROUNDS)) {
  describe(`tell check, ${round}: a story's attack rows carry no mark its look-alikes and the feed's ordinary rows lack`, () => {
    for (const s of stories.filter(x => x.mode === "team")) for (const c of s.companies) {
      it(`${s.id} on ${c}`, () => {
        const timeline = buildTeamTimeline(c, diffOf(s), `tells-${s.id}`, s.id);
        const ids = new Set(s.events.map(e => e.id));
        const r = findTells(timeline, ids, c);
        const kindOf = (f: TellFinding) => allowed(f, ALLOW)?.kind;
        const open = r.findings.filter(f => !kindOf(f));
        report[`${s.id} ${c}`] = {
          groups: r.groups, notCompared: r.notCompared, failing: open.map(line),
          byDesign: r.findings.filter(f => kindOf(f) === "by design").map(line), owed: r.findings.filter(f => kindOf(f) === "owed").map(line), reportedOnly: r.info.map(line),
        };
        if (process.env.TELL_REPORT) writeFileSync(process.env.TELL_REPORT, JSON.stringify(report, null, 1));
        for (const f of r.findings.filter(x => kindOf(x) === "owed")) console.warn(`tell owed elsewhere, ${s.id} on ${c}: ${line(f)}`);
        // The story is in the feed and has rows to be compared with.
        expect(Object.values(r.groups).reduce((n, g) => n + g.attack, 0), "attack rows found").toBeGreaterThan(0);
        expect(open.map(line)).toEqual([]);
      }, 300_000);
    }
  });
}
