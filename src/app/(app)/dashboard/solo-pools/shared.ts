/**
 * Helpers shared by the solo pools stories. Okta events beyond sign-in and MFA are written the way the Okta
 * native module reads them (src/lib/logs/native/sources/okta.ts): an authored okta.eventType, plus the target
 * the event is about in okta.target.alternateId / okta.target.displayName. The module then renders the
 * LogEvent with its own target array, request URI and legacy type (card docs/log-schemas/idp-okta.md).
 */
import type { EventType, Severity, TelemetryEvent } from "@/lib/sim/types";
import { oktaSignIn } from "@/lib/sim/emitters/okta";

type OktaBase = Omit<Parameters<typeof oktaSignIn>[0], "mfaUsed" | "factor" | "authStep">;

/** One Okta System Log event of a type other than sign-in or MFA, by `o.user` from `o.srcIp`. */
export function oktaEvent(o: OktaBase & {
  eventType: string; displayMessage: string; event_type: EventType;
  targetAlternateId?: string; targetDisplayName?: string; severity: Severity; description: string;
}): TelemetryEvent {
  const { eventType, displayMessage, event_type, targetAlternateId, targetDisplayName, ...base } = o;
  const e = oktaSignIn({ ...base, mfaUsed: true });
  const { "authentication.mfa": _m, "authentication.factor": _f, "okta.debugContext.debugData.factor": _d, "okta.authenticationContext.credentialType": _c, ...raw } = e.raw ?? {};
  return {
    ...e, event_type, authentication: undefined,
    raw: {
      ...raw,
      "okta.eventType": eventType, "okta.displayMessage": displayMessage, "event.action": eventType,
      ...(targetAlternateId ? { "okta.target.alternateId": targetAlternateId } : {}),
      ...(targetDisplayName ? { "okta.target.displayName": targetDisplayName } : {}),
    },
  };
}

/** user.authentication.sso: the session signs in to an Okta app (the app name is the target). */
export function oktaAppSso(o: OktaBase & { app: string; severity: Severity; description: string }): TelemetryEvent {
  const { app, ...base } = o;
  return oktaEvent({ ...base, eventType: "user.authentication.sso", displayMessage: "User single sign on to app", event_type: "auth_success", targetDisplayName: app });
}
