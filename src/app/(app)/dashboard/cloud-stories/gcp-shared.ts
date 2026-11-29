/**
 * Shared authoring helpers for the Google Cloud stories (round6-gcp.ts, round7-gcp.ts, round7-k8s.ts).
 *
 * Google Cloud has no emitter: g() builds one Cloud Audit Logs entry through the gcp.audit.* inputs the gcp_audit
 * native module renders as the Cloud Logging LogEntry (card docs/log-schemas/cloud-gcp-audit.md). Stories are authored
 * on RocketStack, the one built-in company on Google Cloud; a named organization reaches them through its Environment
 * (platform gcp) and instantiateStory re-homes people, project id and addresses.
 */
import type { Severity, TelemetryEvent } from "@/lib/sim/types";

export const CO = "rocketstack";
export const PROJ = "rocketstack-platform-prod";
export const OFFICE = "198.51.100.220";
export const CI_EGRESS = "192.0.2.139";       // the CI runners' NAT address (benign rows only)
export const at = (base: string) => { const b = Date.parse(base); return (min: number) => new Date(b + min * 60_000).toISOString(); };
export const gcloud = (cmd: string, inv: string, os = "LINUX") =>
  `google-cloud-sdk gcloud/501.0.0 command/gcloud.${cmd} invocation-id/${inv} environment/None environment-version/None client-os/${os} interactive/True from-script/False python/3.12.4,gzip(gfe)`;
export const UA_TF = "Terraform/1.9.8 (+https://www.terraform.io) Terraform-Plugin-SDK/2.33.0 terraform-provider-google/6.10.0,gzip(gfe)";
export const UA_BQ = "google-cloud-bigquery/3.26.0 gl-python/3.12.4 grpc/1.66.2 gax/2.21.0 gapic/3.26.0,gzip(gfe)";
export const UA_PY = "google-api-python-client/2.149.0 (gzip),gzip(gfe)";
export const UA_CHROME = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36,gzip(gfe)";
export const sa = (name: string) => `${name}@${PROJ}.iam.gserviceaccount.com`;

/** One Cloud Audit Logs entry, authored through the inputs the gcp_audit module renders. */
export function g(o: {
  id: string; ts: string; principal: string; ip: string; service: string; method: string; resource: string; resourceType?: string;
  permission: string; log?: "activity" | "data_access"; granted?: boolean; ua: string; items?: number; keyName?: string;
  /** The OAuth client acting for a user (authenticationInfo.oauthInfo.oauthClientId). */
  oauthClient?: string;
  person?: boolean; extra?: Record<string, string | number>; severity: Severity; mitre?: string; tactic?: string; description: string;
  /** A SIEM rule on the audit stream fires on this entry (the row the SOC is paged on). */
  detect?: boolean;
}): TelemetryEvent {
  return {
    id: o.id, ts: o.ts, source: "cloud_gcp", vendor: "GCP Cloud Audit Logs", event_type: "cloud_api_call", severity: o.severity,
    ...(o.person !== false && !o.principal.endsWith(".gserviceaccount.com") ? { user_email: o.principal } : {}),
    src_ip: o.ip, ...(o.mitre ? { mitre_technique: o.mitre } : {}), ...(o.tactic ? { mitre_tactic: o.tactic } : {}),
    ...(o.detect ? { is_detection: true } : {}),
    description: o.description,
    raw: {
      "gcp.audit.type": "type.googleapis.com/google.cloud.audit.AuditLog",
      "gcp.audit.log_name": `projects/${PROJ}/logs/cloudaudit.googleapis.com%2F${o.log ?? "activity"}`,
      "gcp.audit.service_name": o.service,
      "gcp.audit.method_name": o.method,
      "gcp.audit.resource_name": o.resource,
      ...(o.resourceType ? { "gcp.audit.resource_type": o.resourceType } : {}),
      "gcp.audit.authentication_info.principal_email": o.principal,
      ...(o.keyName ? { "gcp.audit.authentication_info.service_account_key_name": o.keyName } : {}),
      ...(o.oauthClient ? { "gcp.audit.authentication_info.oauth_client_id": o.oauthClient } : {}),
      "gcp.audit.request_metadata.caller_ip": o.ip,
      "gcp.audit.request_metadata.caller_supplied_user_agent": o.ua,
      "gcp.audit.authorization_info.permission": o.permission,
      "gcp.audit.authorization_info.granted": o.granted === false ? "false" : "true",
      ...(o.items !== undefined ? { "gcp.audit.num_response_items": String(o.items) } : {}),
      "gcp.project.id": PROJ,
      ...(o.extra ?? {}),
    },
  };
}
/** The binding change a SetIamPolicy carries (serviceData.policyDelta in the native entry). */
export const delta = (action: "ADD" | "REMOVE", role: string, member: string) => ({
  "gcp.audit.service_data.policy_delta.binding_deltas[0].action": action,
  "gcp.audit.service_data.policy_delta.binding_deltas[0].role": role,
  "gcp.audit.service_data.policy_delta.binding_deltas[0].member": member,
});
export const keyOf = (account: string, hex: string) => `//iam.googleapis.com/projects/${PROJ}/serviceAccounts/${account}/keys/${hex}`;
export const newKey = (account: string, hex: string) => ({
  "gcp.audit.request.private_key_type": "TYPE_GOOGLE_CREDENTIALS_FILE",
  "gcp.audit.response.name": `projects/${PROJ}/serviceAccounts/${account}/keys/${hex}`,
  "gcp.audit.response.key_type": "USER_MANAGED",
  "gcp.audit.response.key_algorithm": "KEY_ALG_RSA_2048",
});
