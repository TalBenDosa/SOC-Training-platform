// The Statement Run case, checked end to end on the workstation itself:
//  - the evidence is realistic and self-consistent: every CloudTrail record passes the AWS fidelity
//    checks used for the live feed (awsChecks.ts), files are named and placed as CloudTrail delivers
//    them, the S3 server access log lines have the documented fields, the CLI output agrees with
//    the trail;
//  - the commands a learner would run (zcat, jq, awk) produce exactly the answers the missions
//    accept, and the traps are what you get when you skip a filter or a folder;
//  - the image is fictional (documentation IPs, .example domains, EXAMPLE key ids) and has no em dashes.
import { describe, it, expect } from "vitest";
import { buildStatementRun, STATEMENT_RUN_INTERNAL as I } from "./statementRun";
import { getMachine, machineIds } from "./index";
import { createShell, run } from "@/lib/machine/shell";
import type { ShellState } from "@/lib/machine/types";
import { checkCloudTrail, type AwsFinding } from "@/lib/logs/native/testing/awsChecks";
import { STATEMENT_RUN_M1, STATEMENT_RUN_M2, STATEMENT_RUN_M3, STATEMENT_RUN_M4 } from "../rooms/statementRun";
import type { MissionField, MissionTask } from "../types";
import { gradeMissionStep } from "../grade";

const image = buildStatementRun();
const BASE = "/cases/statement-run";
const CT = "cloudtrail/AWSLogs/208340629191/CloudTrail";
const ALL = `zcat ${CT}/*/2026/11/*/*.json.gz`;
const LOG = "s3-access-logs/qb-client-statements-prod/*";
let state: ShellState = createShell(image);
const sh = (line: string) => { const r = run(line, state); state = r.state; return r.output; };
const field = (task: MissionTask, step: string, id: string): MissionField => {
  const s = task.steps.find(x => x.id === step)!;
  return (s as { fields: MissionField[] }).fields.find(f => f.id === id)!;
};
const ctFiles = Object.keys(image.files).filter(f => f.endsWith(".json.gz"));
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const records: any[] = ctFiles.flatMap(f => JSON.parse(image.files[f].content).Records);

describe("statement-run image: realism and consistency", () => {
  it("is registered, deterministic and opts into jq", () => {
    expect(machineIds()).toContain("statement-run");
    expect(JSON.stringify(getMachine("statement-run"))).toBe(JSON.stringify(buildStatementRun()));
    expect(image.tools).toEqual(["jq"]);
  });

  it("delivery files are named and filed the way CloudTrail writes them", () => {
    const NAME = /^\/cases\/statement-run\/cloudtrail\/AWSLogs\/208340629191\/CloudTrail\/(eu-central-2|us-east-1)\/2026\/11\/(18|19)\/208340629191_CloudTrail_(eu-central-2|us-east-1)_202611(18|19)T\d{4}Z_[A-Za-z0-9]{16}\.json\.gz$/;
    expect(ctFiles.filter(f => !NAME.test(f))).toEqual([]);
    for (const f of ctFiles) {
      const m = NAME.exec(f)!;
      expect(m[1]).toBe(m[3]);
      expect(m[2]).toBe(m[4]);
      const recs = JSON.parse(image.files[f].content).Records;
      expect(recs.every((r: { awsRegion: string }) => r.awsRegion === m[1])).toBe(true);
      expect(Object.keys(JSON.parse(image.files[f].content))).toEqual(["Records"]);
    }
    expect(ctFiles.length).toBeGreaterThan(120);
    expect(records.length).toBeGreaterThan(500);
  });

  it("every record passes the AWS fidelity checks", () => {
    const out: AwsFinding[] = [];
    records.forEach((r, i) => checkCloudTrail(r, String(i), out));
    // CloudTrail logs STS AssumeRole as readOnly true (IAM User Guide, "Logging IAM and AWS STS API calls
    // with AWS CloudTrail"); this branch's shared checker still expects false, so that one finding is set aside here.
    expect(out.filter(f => !(f.kind === "CT_READONLY" && f.detail === "AssumeRole readOnly=true"))).toEqual([]);
    expect(new Set(records.map(r => r.eventID)).size).toBe(records.length);
    expect(new Set(records.map(r => r.recipientAccountId))).toEqual(new Set([I.ACCT]));
    // IAM is global: every IAM call is in us-east-1
    expect(records.filter(r => r.eventSource === "iam.amazonaws.com" && r.awsRegion !== "us-east-1")).toEqual([]);
    // management events only: no S3 object-level call in the trail
    expect(records.filter(r => /Object/.test(r.eventName) || r.eventCategory !== "Management")).toEqual([]);
    // AssumeRole is logged read-only with its response kept (IAM User Guide, CloudTrail integration)
    expect(records.filter(r => r.eventName === "AssumeRole" && (r.readOnly !== true || !r.responseElements?.credentials?.accessKeyId))).toEqual([]);
    // AWS CLI v2 sends us-east-1 S3 calls to the regional endpoint, never the legacy global one
    expect(records.filter(r => JSON.stringify(r).includes("\"s3.amazonaws.com\"") && r.requestParameters?.Host === "s3.amazonaws.com")).toEqual([]);
    // console calls carry sessionCredentialFromConsole and no tlsDetails (the console proxy made them)
    const consoleCalls = records.filter(r => /Mozilla/.test(r.userAgent));
    expect(consoleCalls.length).toBeGreaterThan(0);
    expect(consoleCalls.filter(r => r.sessionCredentialFromConsole !== "true" || r.tlsDetails)).toEqual([]);
    // the role's ListBuckets is the same aws s3 ls that assumed the role: credentials first, then the call
    const lb = records.filter(r => r.eventName === "ListBuckets" && r.userIdentity.type === "AssumedRole" && /botocore-session/.test(r.userIdentity.arn));
    expect(lb.map(r => r.eventTime)).toEqual(expect.arrayContaining(["2026-11-18T21:52:32Z", "2026-11-19T06:13:21Z"]));
  });

  it("the S3 server access log has the documented fields and a requester that matches the trail", () => {
    const lines = Object.keys(image.files).filter(f => f.includes("/s3-access-logs/")).flatMap(f => image.files[f].content.split("\n").filter(Boolean));
    expect(lines.length).toBeGreaterThan(2500);
    const LINE = /^[0-9a-f]{64} qb-client-statements-prod \[\d\d\/Nov\/2026:\d\d:\d\d:\d\d \+0000\] \S+ (arn:aws:(iam|sts)::208340629191:\S+) [0-9A-F]{16} (REST\.GET\.OBJECT|REST\.GET\.BUCKET|REST\.PUT\.OBJECT) \S+ "(GET|PUT) \S+ HTTP\/1\.1" (200|403) (-|AccessDenied) (-|\d+) (-|\d+) \d+ \d+ "-" "[^"]+" - \S+= SigV4 TLS_AES_128_GCM_SHA256 AuthHeader qb-client-statements-prod\.s3\.eu-central-2\.amazonaws\.com TLSv1\.3 - - -$/;
    expect(lines.filter(l => !LINE.test(l)).slice(0, 2)).toEqual([]);
    const names = Object.keys(image.files).filter(f => f.includes("/s3-access-logs/")).map(f => f.split("/").pop()!);
    expect(names.every(n => /^\d{4}-\d\d-\d\d-\d\d-\d\d-\d\d-[0-9A-F]{16}$/.test(n))).toBe(true);
    // every role session in the bucket log was opened by an AssumeRole in the trail
    const sessions = new Set(lines.map(l => /assumed-role\/qb-statements-publisher\/(\S+)/.exec(l)?.[1]).filter(Boolean));
    const opened = new Set(records.filter(r => r.eventName === "AssumeRole" && r.requestParameters.roleArn.endsWith("/qb-statements-publisher")).map(r => r.requestParameters.roleSessionName));
    for (const s of sessions) expect(opened.has(s)).toBe(true);
  });

  it("the CLI output agrees with the trail", () => {
    const keys = JSON.parse(image.files[`${BASE}/aws/iam-list-access-keys_svc-statements-ci.json`].content).AccessKeyMetadata;
    expect(keys.map((k: { AccessKeyId: string; Status: string }) => `${k.AccessKeyId}:${k.Status}`)).toEqual([`${I.KEY1}:Inactive`, `${I.KEY2}:Active`]);
    const created = records.find(r => r.eventName === "CreateAccessKey");
    expect(created.responseElements.accessKey.accessKeyId).toBe(I.KEY2);
    const deact = records.find(r => r.eventName === "UpdateAccessKey");
    expect(deact.requestParameters).toEqual({ userName: "svc-statements-ci", accessKeyId: I.KEY1, status: "Inactive" });
    expect(JSON.parse(image.files[`${BASE}/aws/cloudtrail-get-event-selectors.json`].content).EventSelectors[0].DataResources).toEqual([]);
  });

  it("is fictional: documentation and private addresses, .example domains, EXAMPLE key ids, no em dashes", () => {
    const blob = JSON.stringify(image);
    const ips = [...new Set([...blob.matchAll(/(?<![\w./#-])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])/g)].map(m => m[1]))];
    const ok = (ip: string) => /^(10\.|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.)/.test(ip);
    expect(ips.filter(ip => !ok(ip))).toEqual([]);
    const domains = [...new Set([...blob.matchAll(/\b([a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|net|org|io|co|uk|ru|cn|info|biz|xyz|top))\b/gi)].map(m => m[1].toLowerCase()))];
    expect(domains.filter(d => !/(^|\.)amazonaws\.com$/.test(d))).toEqual([]);
    const keys = [...new Set([...blob.matchAll(/\b(AKIA|ASIA)[A-Z0-9]{16}\b/g)].map(m => m[0]))];
    expect(keys.filter(k => !k.endsWith("EXAMPLE"))).toEqual([]);
    expect(blob.includes(String.fromCharCode(0x2014))).toBe(false);
    expect(blob).not.toMatch(/SecretAccessKey"?\s*[:=]\s*"?[A-Za-z0-9/+]{40}/);
  });

  it("the evidence never names an answer in a label", () => {
    expect(Object.keys(image.files).join("\n")).not.toMatch(/attacker|malicious|exfil|stolen|rogue|backdoor/i);
  });
});

describe("statement-run: the learner's commands give the missions' answers", () => {
  it("m1: the key's first foreign call is GetCallerIdentity in us-east-1 from 203.0.113.57", () => {
    const tl = sh(`${ALL} | jq -r '.Records[] | select(.userIdentity.accessKeyId=="${I.KEY1}") | [.eventTime, .awsRegion, .eventName, .sourceIPAddress, (.errorCode // "-")] | @tsv' | sort`).split("\n");
    expect(tl[0]).toBe("2026-11-18T20:30:12Z\teu-central-2\tAssumeRole\t192.0.2.44\t-");
    expect(tl[1]).toBe("2026-11-18T21:44:07Z\tus-east-1\tGetCallerIdentity\t203.0.113.57\t-");
    expect(sh(`${ALL} | jq -r '.Records[] | select(.userIdentity.accessKeyId=="${I.KEY1}") | .userIdentity.userName' | sort -u`)).toBe("svc-statements-ci");
    // reading only the home region starts the story at the AssumeRole (the trap)
    const home = sh(`zcat ${CT}/eu-central-2/2026/11/*/*.json.gz | jq -r '.Records[] | select(.userIdentity.accessKeyId=="${I.KEY1}" and .sourceIPAddress=="203.0.113.57") | .eventTime' | sort | head -1`);
    expect(home).toBe("2026-11-18T21:52:31Z");
    expect(field(STATEMENT_RUN_M1, "first-call", "time").accept[0]).toBe("2026-11-18 21:44:07");
    expect(field(STATEMENT_RUN_M1, "first-call", "region").accept).toEqual(["us-east-1"]);
  });

  it("m1: five refused calls (four AccessDenied, one EC2), ListBuckets, ListAccessKeys allowed, AWS CLI", () => {
    const refused = sh(`${ALL} | jq -r '.Records[] | select(.sourceIPAddress=="203.0.113.57" and .errorCode) | .errorCode' | sort | uniq -c`);
    expect(refused.split("\n").map(s => s.trim())).toEqual(["4 AccessDenied", "1 Client.UnauthorizedOperation"]);
    expect(sh(`${ALL} | jq -r '.Records[] | select(.sourceIPAddress=="203.0.113.57" and .eventSource=="iam.amazonaws.com" and (.errorCode | not) and .eventTime < "2026-11-18T21:50") | .eventName'`)).toBe("ListAccessKeys");
    expect(sh(`${ALL} | jq -r '.Records[] | select(.sourceIPAddress=="203.0.113.57") | .userAgent' | cut -d' ' -f1 | sort -u`)).toBe("aws-cli/2.33.7");
    expect(field(STATEMENT_RUN_M1, "discovery", "denied").accept).toEqual(["5"]);
  });

  it("m2: the night session, its ASIA key, the second key, its Sid and first uses", () => {
    const ar = sh(`${ALL} | jq -c '.Records[] | select(.eventName=="AssumeRole" and .userIdentity.type=="IAMUser" and .sourceIPAddress=="203.0.113.57") | {eventTime, session: .requestParameters.roleSessionName, tmp: .responseElements.credentials.accessKeyId}'`);
    expect(ar).toBe(`{"eventTime":"2026-11-18T21:52:31Z","session":"${I.SESSION_1}","tmp":"${I.ASIA_1}"}`);
    expect(field(STATEMENT_RUN_M2, "role", "session").accept).toEqual([I.SESSION_1]);
    expect(field(STATEMENT_RUN_M2, "role", "asia").accept).toEqual([I.ASIA_1]);
    expect(I.SESSION_1).toBe(`botocore-session-${Math.floor(I.T_ASSUME_1 / 1000) - 1}`);
    expect(sh(`${ALL} | jq -r '.Records[] | select(.eventName=="CreateAccessKey") | .responseElements.accessKey.accessKeyId'`)).toBe(I.KEY2);
    expect(field(STATEMENT_RUN_M2, "spare", "key").accept).toEqual([I.KEY2]);
    expect(sh(`jq -r '.PolicyDocument.Statement[] | select(.Action | tostring | test("CreateAccessKey")) | .Sid' aws/iam-get-user-policy_svc-statements-ci.json`)).toBe("SelfServiceKeyRotation");
    const uses = sh(`${ALL} | jq -r '.Records[] | select(.userIdentity.accessKeyId=="${I.KEY2}") | [.eventTime, .eventName, .sourceIPAddress] | @tsv' | sort`).split("\n");
    expect(uses).toEqual([
      "2026-11-18T22:33:02Z\tGetCallerIdentity\t203.0.113.57",
      "2026-11-19T06:12:44Z\tGetCallerIdentity\t198.51.100.23",
      "2026-11-19T06:13:20Z\tAssumeRole\t198.51.100.23",
      "2026-11-19T07:46:30Z\tGetCallerIdentity\t198.51.100.23",
    ]);
  });

  it("m3: the trail has no data events; the key's own listing got 403; the night session took 1,412 objects", () => {
    expect(sh(`jq -c '.EventSelectors[0].DataResources' aws/cloudtrail-get-event-selectors.json`)).toBe("[]");
    const refused = sh(`cat ${LOG} | grep 'user/svc-statements-ci' | awk '{print $3, $8, $13, $14}'`);
    expect(refused).toBe("[18/Nov/2026:21:51:58 REST.GET.BUCKET 403 AccessDenied");
    expect(sh(`cat ${LOG} | grep ${I.SESSION_1} | awk '$8=="REST.GET.OBJECT" {n++; b+=$15} END {print n, b}'`)).toBe(`${I.OCT_COUNT} 346157511`);
    expect(field(STATEMENT_RUN_M3, "night", "bytes").accept).toEqual(["346157511"]);
    expect(sh(`cat ${LOG} | grep ${I.SESSION_1} | awk '$8=="REST.GET.BUCKET" {print $11}' | head -1`)).toBe("/?list-type=2&prefix=statements%2F2026-10%2F&encoding-type=url");
    expect(Number(sh(`cat ${LOG} | grep -c ${I.SESSION_1}`))).toBe(1414);
    // the grep ' 403 ' trap: it also matches a total time of 403 ms
    expect(Number(sh(`cat ${LOG} | grep -c ' 403 '`))).toBeGreaterThan(Number(sh(`cat ${LOG} | awk '$13 == 403' | wc -l`)));
  });

  it("m3: the morning session took 640 tax documents", () => {
    expect(sh(`${ALL} | jq -r '.Records[] | select(.userIdentity.accessKeyId=="${I.KEY2}" and .eventName=="AssumeRole") | .requestParameters.roleSessionName'`)).toBe(I.SESSION_2);
    expect(sh(`cat ${LOG} | grep ${I.SESSION_2} | awk '$8=="REST.GET.OBJECT" {n++} END {print n}'`)).toBe(String(I.TAX_COUNT));
    expect(sh(`cat ${LOG} | grep ${I.SESSION_2} | awk '$8=="REST.GET.OBJECT" {print $9}' | cut -d/ -f1,2 | sort -u`)).toBe("tax-documents/2025");
    expect(field(STATEMENT_RUN_M3, "morning", "count").accept).toEqual(["640"]);
  });

  it("m4: the second key is still active and was used after the deactivation", () => {
    expect(sh(`jq -r '.AccessKeyMetadata[] | select(.Status=="Active") | .AccessKeyId' aws/iam-list-access-keys_svc-statements-ci.json`)).toBe(I.KEY2);
    expect(sh(`${ALL} | jq -r '.Records[] | select(.userIdentity.accessKeyId=="${I.KEY2}") | .eventTime' | sort | tail -1`)).toBe("2026-11-19T07:46:30Z");
    expect(sh(`${ALL} | jq -r '.Records[] | select(.eventName=="UpdateAccessKey") | .eventTime'`)).toBe("2026-11-19T07:31:15Z");
  });

  it("grading: traps coach, formats forgive, the report solution passes", () => {
    const trap = gradeMissionStep(STATEMENT_RUN_M1, 0, { values: { user: "svc-statements-ci", time: "21:52:31", event: "AssumeRole", region: "eu-central-2", ip: "203.0.113.57" } }, 1, 0);
    expect(trap.ok && !trap.correct).toBe(true);
    const ok = gradeMissionStep(STATEMENT_RUN_M1, 0, { values: { user: "svc-statements-ci", time: "21:44:07 UTC", event: "sts:GetCallerIdentity", region: "us-east-1", ip: "203.0.113[.]57" } }, 1, 0);
    expect(ok.ok && ok.correct).toBe(true);
    const bytes = gradeMissionStep(STATEMENT_RUN_M3, 1, { values: { count: "1,412", prefix: "statements/2026-10/", bytes: "346 MB" } }, 1, 0);
    expect(bytes.ok && bytes.correct).toBe(true);
  });
});
