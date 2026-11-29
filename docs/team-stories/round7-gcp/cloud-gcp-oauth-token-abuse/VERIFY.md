# Verification: cloud-gcp-oauth-token-abuse

Rendered with the team story pinned in a named organization's timeline (`buildTeamTimeline`, medium, environment
azure + linux + gcp + k8s, default products) and the solo twin through `instantiateStory` on rocketstack; every story
row read as its native record.

## Level 1: each log on its own

| Row(s) | Check | Result |
|---|---|---|
| Cloud Audit rows | `google.iam.admin.v1.ListServiceAccounts` and `CreateServiceAccountKey` spelled as the IAM audit page lists them; log type Data Access (ADMIN_READ) for the list, Admin Activity for the key | match |
| key creation | request `@type` and `name`, `private_key_type`; response `name` with the key id; resource type `service_account` | matches card GC2 and the IAM examples page |
| key use | `authenticationInfo.serviceAccountKeyName` in the full `//iam.googleapis.com/...` form, on a Cloud Storage call | matches the IAM examples page (the key name is logged by most services, not by Compute Engine or App Engine; none is used here) |
| storage rows | Data Access log, `authorizationInfo.resource`, `permissionType` DATA_READ for object reads and lists, ADMIN_READ for the bucket list | matches the Cloud Storage audit page |
| endpoint rows | rendered by the session's EDR module (Defender for Endpoint in the read render): `DeviceProcessEvents` ProcessCreated and `DeviceNetworkEvents` ConnectionSuccess, one process id on both | valid, zero violations |
| Workspace rows (solo) | application `token`, type `auth`, name `authorize`, parameters `app_name`, `client_id`, `client_type` (`WEB`), `scope` as a multi-value | match the Reports API token page |
| scopes (solo) | `https://www.googleapis.com/auth/cloud-platform`, `.../cloud-platform.read-only`, `.../userinfo.email`, `openid` | all on Google's OAuth scopes page |
| `oauthInfo.oauthClientId` (solo) | a documented `AuthenticationInfo` field | present in the AuditLog reference; rendering added to the `gcp_audit` module |

Removed during verification:

- A sign-in row for the work-from-home colleague. In a named organization it rendered with the authored person's
  display name beside the re-homed user principal name (an engine gap, see the GKE family's VERIFY.md). The look-alike
  now stands on the audit row alone.
- The sentence "the identity provider shows no sign-in for this user from that address" in a row description: no row
  can show an absence.

## Level 2: the logs as a story

- **First sign without the answer; is the look-alike a trap?** Yes. Two `ListServiceAccounts` alerts from non-office
  addresses with the same field set. Only the client string, the surrounding rows and the addresses separate them.
- **Every step provable, pivots matching?** Yes. In the read render the endpoint's `RemoteIP` and the `callerIp` of
  all seven outside Cloud Audit rows are the same value; the key id in the creation response equals the id in
  `serviceAccountKeyName` five minutes later; the developer's principal is one value in ten rows.
- **Order possible?** Script (0), call-out (0.2), first outside use (34), reads (39), key (44), key used (49). The
  developer's own call at minute 35 sits between two outside calls, which is the point.
- **Contradictions?** None found. One address and one client per actor. No `serviceAccountKeyName` on user rows.
- **Claims with no row?** The theft of the credential file is not claimed by any row; STORY.md lists it as not logged.
- **Would the product raise this alert?** Security Command Center has findings for a new user agent or a new
  geography for a principal, but they are not audit-log records and the platform has no native module for them. The
  alert is the SOC's own rule on the audit stream (a user principal calling from outside the office ranges).

Open points are in `evidence.json` under `unverified`.
