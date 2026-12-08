/**
 * Microsoft Entra ID (Azure AD) sign-in log EMITTER.
 *
 * The Microsoft identity plane - the Entra sign-in log an analyst reads for
 * impossible-travel, token-replay, MFA, conditional-access and password-spray
 * cases on a Microsoft-stack tenant. Same contract as the other emitters: a
 * typed call renders a complete TelemetryEvent whose raw block uses only
 * registry-valid Entra fields (the azure.signinlogs. prefix + GeoLocation.*),
 * with the user drawn from the company fabric and the sign-in geography resolved
 * DETERMINISTICALLY from the source IP (@/lib/geo/resolveGeo) so one IP always
 * reads as one place - the same rule the feed and the threat-intel pivot use.
 *
 * Entra sign-ins are surfaced under source:"o365" (the tenant's unified log),
 * carry no process, and match the shape the existing packs author by hand.
 */
import type { TelemetryEvent, Severity } from "../types";
import { resolve, type Ctx } from "./_core";
import { hashString } from "../rng";
import { knownGeoForIp } from "@/lib/geo/resolveGeo";

const VENDOR = "Microsoft Entra ID";

interface EntraGeo { country?: string; city?: string; latitude?: number; longitude?: number; countryCode?: string }

// Entra sign-in failure result codes (resultType) → resultDescription, worded as the native
// renderer's status.failureReason (src/lib/logs/native/sources/entra.ts STATUS) so the SIEM row and
// the record it came from read the same.
const ERROR_DESC: Record<string, string> = {
  "50126": "Error validating credentials due to invalid username or password.",
  "50074": "Strong Authentication is required.",
  "50076": "Due to a configuration change made by your administrator, or because you moved to a new location, you must use multi-factor authentication to access the resource.",
  "50072": "User needs to enroll for second factor authentication (interrupt)",
  "500121": "Authentication failed during strong authentication request.",
  "50053": "Account is locked because user tried to sign in too many times with an incorrect user ID or password.",
  "50055": "The password is expired.",
  "50057": "User account is disabled.",
  "50034": "The user account does not exist in the directory.",
  "53003": "Access has been blocked by Conditional Access policies. The access policy does not allow token issuance.",
  "50158": "External security challenge was not satisfied.",
};

/** Deterministic version-4-shaped GUID for a seed: every id a sign-in carries looks like the real one. */
function guidOf(seed: string): string {
  let h = "";
  for (let i = 0; h.length < 32; i++) h += hashString(`${i}|${seed}`).toString(16).padStart(8, "0");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-${"89ab"[parseInt(h[16], 16) & 3]}${h.slice(17, 20)}-${h.slice(20, 32)}`;
}

// Rough ISO-2 for the countries the fabric/KNOWN_GEO use (display only).
const ISO2: Record<string, string> = {
  "United Kingdom": "GB", "United States": "US", "Israel": "IL", "Netherlands": "NL",
  "Germany": "DE", "Switzerland": "CH", "Russia": "RU", "China": "CN", "Ukraine": "UA",
  "France": "FR", "Nigeria": "NG", "India": "IN", "Brazil": "BR", "Hong Kong": "HK",
  "Romania": "RO", "Bulgaria": "BG", "Iceland": "IS", "Singapore": "SG",
};

export interface EntraSignInOpts extends Ctx {
  srcIp: string;
  displayName?: string;             // userDisplayName
  userTitle?: string;
  result?: "success" | "failure";   // default success
  errorCode?: string;               // resultType on failure (default 50126)
  app?: string;                     // appDisplayName (default "Office 365 Exchange Online")
  appId?: string;
  resource?: string;                // resourceDisplayName
  mfa?: boolean;                    // authenticationRequirement multiFactor vs singleFactor
  isInteractive?: boolean;          // default true
  managed?: boolean;                // deviceDetail.isManaged
  compliant?: boolean;              // deviceDetail.isCompliant
  deviceId?: string;
  os?: string;                      // deviceDetail.operatingSystem
  browser?: string;                 // deviceDetail.browser
  trustType?: string;               // deviceDetail.trustType (e.g. "Azure AD joined")
  userAgent?: string;
  asn?: number | string;            // autonomousSystemNumber
  riskLevel?: "none" | "low" | "medium" | "high";
  riskDetail?: string;
  riskEventTypes?: string[];        // riskEventTypes_v2 (e.g. unfamiliarFeatures, anonymizedIPAddress)
  conditionalAccess?: "success" | "failure" | "notApplicable";
  sessionId?: string;
  deviceName?: string;              // deviceDetail.displayName
  incomingTokenType?: string;       // e.g. "primaryRefreshToken" - the token-replay tell
  tokenIssuerType?: string;         // e.g. "AzureAD" | "ADFederationServices"
  tokenIssuerName?: string;         // federation issuer URI (ADFederationServices sign-ins)
  federatedTokenId?: string;        // pairs a cloud sign-in with an on-prem AD FS issuance
  authenticationProtocol?: string;  // e.g. "saml20"
  authStepResultDetail?: string;    // authenticationDetails step detail (e.g. MFA-by-claim)
  correlationId?: string;           // pin the correlationId (else deterministic)
  extra?: Record<string, unknown>;  // rich nested fields (authenticationDetails[], appliedConditionalAccessPolicies[], …)
  userId?: string;
  geo?: EntraGeo;                   // else resolved deterministically from srcIp
  severity?: Severity;
  mitre?: string;
  tactic?: string;
  description?: string;
}

function geoOf(o: EntraSignInOpts): EntraGeo | undefined {
  if (o.geo) return o.geo;
  const k = knownGeoForIp(o.srcIp);
  return k ? { country: k.country, city: k.city, latitude: k.lat, longitude: k.lon } : undefined;
}

export function entraSignIn(o: EntraSignInOpts): TelemetryEvent {
  const r = resolve(o);
  const email = r.email ?? `${r.bareUser}@example.com`;
  const success = (o.result ?? "success") === "success";
  const geo = geoOf(o);
  const iso2 = geo?.countryCode ?? (geo?.country ? ISO2[geo.country] ?? "" : "");
  const errorCode = success ? "0" : (o.errorCode ?? "50126");
  const app = o.app ?? "Office 365 Exchange Online";
  const authReq = o.mfa ? "multiFactorAuthentication" : "singleFactorAuthentication";
  // Real-shaped ids (review 2026-11-08: every sign-in id used to end -1111-2222-3333-444455556666).
  const corr = o.correlationId ?? guidOf(`entra:corr:${o.id}`);
  const signInId = guidOf(`entra:signin:${o.id}`);
  const ecsOutcome = success ? "success" : "failure";
  return {
    id: o.id, ts: o.ts, source: "o365", vendor: VENDOR,
    event_type: success ? "auth_success" : "auth_failure",
    severity: o.severity ?? (success ? "medium" : "low"),
    src_ip: o.srcIp, user_email: email, user_title: o.userTitle, mitre_technique: o.mitre, mitre_tactic: o.tactic,
    incident_id: o.incidentId, geo,
    authentication: { method: o.mfa ? "MFA" : "Password", result: ecsOutcome, ...(o.mfa ? { mfa_type: "Authenticator" } : {}) },
    description: o.description ?? `Entra sign-in ${success ? "success" : `failure (${errorCode})`} for ${email} from ${o.srcIp}`,
    raw: {
      "azure.signinlogs.operationName": "Sign-in activity",
      "azure.signinlogs.category": "SignInLogs",
      "azure.signinlogs.resultType": errorCode,
      "azure.signinlogs.resultDescription": success ? "" : (ERROR_DESC[errorCode] ?? "Sign-in failed."),
      "azure.signinlogs.properties.id": signInId,
      "azure.signinlogs.properties.correlationId": corr,
      "azure.signinlogs.properties.createdDateTime": o.ts,
      "azure.signinlogs.properties.userPrincipalName": email,
      // The display name is the person's name; with none authored the renderer derives it from the UPN
      // (the same name the audit records give), never the bare login.
      ...(o.displayName ? { "azure.signinlogs.properties.userDisplayName": o.displayName } : {}),
      ...(o.userId ? { "azure.signinlogs.properties.userId": o.userId } : {}),
      "azure.signinlogs.properties.appDisplayName": app,
      ...(o.appId ? { "azure.signinlogs.properties.appId": o.appId } : {}),
      ...(o.resource ? { "azure.signinlogs.properties.resourceDisplayName": o.resource } : {}),
      "azure.signinlogs.properties.clientAppUsed": "Browser",
      "azure.signinlogs.properties.ipAddress": o.srcIp,
      "azure.signinlogs.properties.isInteractive": String(o.isInteractive ?? true),
      ...(o.asn !== undefined ? { "azure.signinlogs.properties.autonomousSystemNumber": String(o.asn) } : {}),
      ...(geo?.city ? { "azure.signinlogs.properties.location.city": geo.city } : {}),
      ...(iso2 ? { "azure.signinlogs.properties.location.countryOrRegion": iso2 } : {}),
      ...(geo?.latitude != null ? { "azure.signinlogs.properties.location.geoCoordinates.latitude": geo.latitude } : {}),
      ...(geo?.longitude != null ? { "azure.signinlogs.properties.location.geoCoordinates.longitude": geo.longitude } : {}),
      ...(o.userAgent ? { "azure.signinlogs.properties.userAgent": o.userAgent } : {}),
      "azure.signinlogs.properties.authenticationRequirement": authReq,
      "azure.signinlogs.properties.conditionalAccessStatus": o.conditionalAccess ?? (success ? "success" : "notApplicable"),
      "azure.signinlogs.properties.deviceDetail.deviceId": o.deviceId ?? "",
      ...(o.deviceName ? { "azure.signinlogs.properties.deviceDetail.displayName": o.deviceName } : {}),
      "azure.signinlogs.properties.deviceDetail.isManaged": String(o.managed ?? false),
      "azure.signinlogs.properties.deviceDetail.isCompliant": String(o.compliant ?? false),
      ...(o.os ? { "azure.signinlogs.properties.deviceDetail.operatingSystem": o.os } : {}),
      ...(o.browser ? { "azure.signinlogs.properties.deviceDetail.browser": o.browser } : {}),
      ...(o.trustType ? { "azure.signinlogs.properties.deviceDetail.trustType": o.trustType } : {}),
      "azure.signinlogs.properties.riskLevelDuringSignIn": o.riskLevel ?? "none",
      ...(o.riskDetail ? { "azure.signinlogs.properties.riskDetail": o.riskDetail } : {}),
      ...(o.riskEventTypes ? { "azure.signinlogs.properties.riskEventTypes_v2": o.riskEventTypes } : {}),
      "azure.signinlogs.properties.riskState": (o.riskLevel && o.riskLevel !== "none") ? "atRisk" : "none",
      ...(o.sessionId ? { "azure.signinlogs.properties.sessionId": o.sessionId } : {}),
      ...(o.incomingTokenType ? { "azure.signinlogs.properties.incomingTokenType": o.incomingTokenType } : {}),
      "azure.signinlogs.properties.tokenIssuerType": o.tokenIssuerType ?? "AzureAD",
      ...(o.tokenIssuerName ? { "azure.signinlogs.properties.tokenIssuerName": o.tokenIssuerName } : {}),
      ...(o.federatedTokenId ? { "azure.signinlogs.properties.federatedTokenId": o.federatedTokenId } : {}),
      ...(o.authenticationProtocol ? { "azure.signinlogs.properties.authenticationProtocol": o.authenticationProtocol } : {}),
      ...(o.authStepResultDetail ? { "azure.signinlogs.properties.authenticationDetails.authenticationStepResultDetail": o.authStepResultDetail } : {}),
      "azure.signinlogs.properties.status.errorCode": errorCode,
      // Shared geo (what the feed enrichment + threat-intel pivot read).
      ...(geo?.country ? { "GeoLocation.country_name": geo.country } : {}),
      ...(geo?.city ? { "GeoLocation.city_name": geo.city } : {}),
      ...(geo?.latitude != null ? { "GeoLocation.latitude": geo.latitude } : {}),
      ...(geo?.longitude != null ? { "GeoLocation.longitude": geo.longitude } : {}),
      // event.outcome / user.email are NOT valid Entra fields (the vendor carries
      // outcome in resultType and identity in userPrincipalName); source.ip is a
      // shared common field, kept so cross-source IP pivots still resolve.
      "source.ip": o.srcIp,
      ...((o.extra ?? {}) as Record<string, string>),
    },
  };
}

// ── Entra ID audit log (directory change) ────────────────────────────────────────────
// The Entra AuditLogs stream (distinct from SignInLogs): a directory change an analyst
// reads for account takeover and persistence - an admin resetting MFA methods, a user
// registering new security info, a role assignment. Uses the azure.auditlogs.* schema.
export interface EntraAuditOpts extends Ctx {
  operationName: string;            // e.g. "Update user", "User registered security info"
  activityDisplayName?: string;     // default = operationName
  category?: string;                // properties.category (default "UserManagement")
  loggedByService?: string;         // e.g. "Core Directory", "Authentication Methods"
  operationType?: string;           // default "Update"
  result?: "success" | "failure";
  resultReason?: string;
  correlationId?: string;
  initiatedByUpn: string;           // initiatedBy.user.userPrincipalName
  initiatedById?: string;
  initiatedByIp?: string;           // initiatedBy.user.ipAddress (also src_ip)
  initiatedByRoles?: string[];
  targetUpn?: string;               // targetResources[0].userPrincipalName
  targetId?: string;
  eventType?: import("../types").EventType; // default "account_modify"
  geo?: EntraGeo;
  /** targetResources[0].modifiedProperties[*] and any other azure.auditlogs.* fields */
  extra?: Record<string, unknown>;
  mitre?: string;
  tactic?: string;
  severity?: Severity;
  description?: string;
}
export function entraAudit(o: EntraAuditOpts): TelemetryEvent {
  const result = o.result ?? "success";
  return {
    id: o.id, ts: o.ts, source: "o365", vendor: VENDOR, event_type: o.eventType ?? "account_modify",
    severity: o.severity ?? "medium", src_ip: o.initiatedByIp, user_email: o.targetUpn ?? o.initiatedByUpn,
    mitre_technique: o.mitre, mitre_tactic: o.tactic, incident_id: o.incidentId, geo: o.geo,
    description: o.description ?? `${o.initiatedByUpn} performed ${o.operationName}${o.targetUpn ? ` on ${o.targetUpn}` : ""}`,
    raw: {
      "azure.auditlogs.category": "AuditLogs",
      "azure.auditlogs.operationName": o.operationName,
      "azure.auditlogs.properties.activityDisplayName": o.activityDisplayName ?? o.operationName,
      "azure.auditlogs.properties.activityDateTime": o.ts,
      "azure.auditlogs.properties.category": o.category ?? "UserManagement",
      ...(o.loggedByService ? { "azure.auditlogs.properties.loggedByService": o.loggedByService } : {}),
      "azure.auditlogs.properties.operationType": o.operationType ?? "Update",
      "azure.auditlogs.properties.result": result,
      ...(o.resultReason ? { "azure.auditlogs.properties.resultReason": o.resultReason } : {}),
      ...(o.correlationId ? { "azure.auditlogs.properties.correlationId": o.correlationId } : {}),
      "azure.auditlogs.properties.initiatedBy.user.userPrincipalName": o.initiatedByUpn,
      ...(o.initiatedById ? { "azure.auditlogs.properties.initiatedBy.user.id": o.initiatedById } : {}),
      ...(o.initiatedByIp ? { "azure.auditlogs.properties.initiatedBy.user.ipAddress": o.initiatedByIp } : {}),
      ...(o.initiatedByRoles ? { "azure.auditlogs.properties.initiatedBy.user.roles": o.initiatedByRoles } : {}),
      ...(o.targetUpn ? { "azure.auditlogs.properties.targetResources[0].type": "User", "azure.auditlogs.properties.targetResources[0].userPrincipalName": o.targetUpn } : {}),
      ...(o.targetId ? { "azure.auditlogs.properties.targetResources[0].id": o.targetId } : {}),
      ...((o.extra ?? {}) as Record<string, string>),
      ...(o.initiatedByIp ? { "source.ip": o.initiatedByIp } : {}),
    },
  };
}
