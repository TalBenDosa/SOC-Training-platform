/**
 * Microsoft Entra ID workload identity sign-ins: a service principal proving itself with its own credential
 * (ServicePrincipalSignInLogs) and a managed identity asking for a token (ManagedIdentitySignInLogs).
 *
 * They are their own log categories, not user sign-ins: no user, no device, no user agent and no MFA step. A managed
 * identity sign-in is issued inside Azure and carries no caller address.
 * https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-sign-ins
 * https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadserviceprincipalsigninlogs
 * https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/aadmanagedidentitysigninlogs
 *
 * Used by the stories and by the companies' ordinary traffic (benignCloud.ts), so one kind of record has one shape.
 */
import type { Severity, TelemetryEvent } from "../types";

export interface WorkloadIdentity { name: string; objectId: string; appId: string }

export interface ServicePrincipalSignInOpts {
  id: string; ts: string; by: WorkloadIdentity; ip: string; correlationId: string;
  /** The resource the token is for, as Entra names it ("Azure Key Vault", "Windows Azure Service Management API"). */
  resource: string; resourceId?: string;
  /** The key id of the client secret that was used. */
  keyId: string;
  severity: Severity; description: string; mitre?: string; tactic?: string;
}

export function servicePrincipalSignIn(o: ServicePrincipalSignInOpts): TelemetryEvent {
  return {
    id: o.id, ts: o.ts, source: "o365", vendor: "Microsoft Entra ID", event_type: "auth_success", src_ip: o.ip, severity: o.severity,
    ...(o.mitre ? { mitre_technique: o.mitre } : {}), ...(o.tactic ? { mitre_tactic: o.tactic } : {}),
    authentication: { method: "clientSecret", result: "success" },
    description: o.description,
    raw: {
      "azure.signinlogs.category": "ServicePrincipalSignInLogs",
      "azure.signinlogs.operationName": "Sign-in activity",
      "azure.signinlogs.resultType": "0",
      "azure.signinlogs.correlation_id": o.correlationId,
      "azure.signinlogs.service_principal_id": o.by.objectId,
      "azure.signinlogs.service_principal_name": o.by.name,
      "azure.signinlogs.app_id": o.by.appId,
      "azure.signinlogs.resource_display_name": o.resource,
      ...(o.resourceId ? { "azure.signinlogs.resource_identity": o.resourceId } : {}),
      "azure.signinlogs.token_issuer_type": "AzureAD",
      "azure.signinlogs.credential_type": "ClientSecret",
      "azure.signinlogs.service_principal_credential_key_id": o.keyId,
      "azure.signinlogs.is_interactive": "false",
      "azure.signinlogs.conditional_access_status": "notApplied",
      "azure.signinlogs.ip_address": o.ip,
      "source.ip": o.ip,
    },
  };
}

export interface ManagedIdentitySignInOpts {
  id: string; ts: string; identity: WorkloadIdentity; correlationId: string;
  /** The Azure resource the identity belongs to (a virtual machine's resource id for a system-assigned identity). */
  associatedResourceId: string;
  resource: string;
  severity: Severity; description: string; mitre?: string; tactic?: string;
}

export function managedIdentitySignIn(o: ManagedIdentitySignInOpts): TelemetryEvent {
  return {
    id: o.id, ts: o.ts, source: "o365", vendor: "Microsoft Entra ID", event_type: "auth_success", severity: o.severity,
    ...(o.mitre ? { mitre_technique: o.mitre } : {}), ...(o.tactic ? { mitre_tactic: o.tactic } : {}),
    authentication: { method: "managedIdentity", result: "success" },
    description: o.description,
    raw: {
      "azure.signinlogs.category": "ManagedIdentitySignInLogs",
      "azure.signinlogs.operationName": "Sign-in activity",
      "azure.signinlogs.resultType": "0",
      "azure.signinlogs.correlation_id": o.correlationId,
      "azure.signinlogs.service_principal_id": o.identity.objectId,
      "azure.signinlogs.service_principal_name": o.identity.name,
      "azure.signinlogs.app_id": o.identity.appId,
      "azure.signinlogs.resource_display_name": o.resource,
      "azure.signinlogs.token_issuer_type": "AzureAD",
      "azure.signinlogs.is_interactive": "false",
      "azure.signinlogs.conditional_access_status": "notApplied",
      "azure.signinlogs.properties.managedServiceIdentity.msiType": "systemAssigned",
      "azure.signinlogs.properties.managedServiceIdentity.associatedResourceId": o.associatedResourceId,
    },
  };
}
