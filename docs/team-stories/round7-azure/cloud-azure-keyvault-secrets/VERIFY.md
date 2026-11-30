# Verification: cloud-azure-keyvault-secrets

Read from the rendered team timeline (`buildTeamTimeline` with the story pinned, company nexacorp, medium), each
story row printed as its native record. Not from source text.

## Level 1: each log on its own

| Rows | Source | Operation as printed | Real name and spelling | Would this source record it | Fields checked against |
|---|---|---|---|---|---|
| r7azkv00 | ServiceNow | change_request | table name | yes | `itsm-servicenow.md` |
| r7azkv01, 05 | Azure Activity Log | `MICROSOFT.KEYVAULT/VAULTS/ACCESSPOLICIES/WRITE` | `Microsoft.KeyVault/vaults/accessPolicies/write` in the RBAC permissions reference (S6); upper case is how Event Hub output prints it (card) | yes, a control-plane write | `cloud-azure-activity.md` |
| r7azkv02, 04, 06, 14 | Entra sign-in | signIn, `signInEventTypes` servicePrincipal | Graph `signIn` (card) | yes, ServicePrincipalSignInLogs | `idp-entra-id.md` |
| r7azkv03, 07 to 12, r7azku01, 02, 04 to 07 | Key Vault resource log | `SecretGet`, `SecretList` | operation names table (S1) | yes, category AuditEvent, when a diagnostic setting exists | `cloud-azure-keyvault.md`, S1 |
| r7azkv13 | Defender for Cloud | `KV_PutGetAnomaly`, "Suspicious policy change and secret query in a key vault", Medium, Credential Access | verbatim from S3 | yes, with Defender for Key Vault on | `cloud-azure-activity.md` |
| r7azku03, 09 | Entra sign-in | signIn nonInteractiveUser, errorCode 53003 | Graph `signIn`; 53003 text is the module's | yes | `idp-entra-id.md` |
| r7azku08 | Sentinel | SecurityAlert, scheduled rule | the organisation's own analytic (not a Microsoft rule name) | yes | `siem-sentinel-securityalert.md` |

Checked on the rendered records:

- Key Vault record: `time` has 7 fractional digits, `resourceId` is upper case and on the rendering company's
  subscription, `durationMs` is a string, `identity.claim` carries object id and appid for the application and
  object id, UPN and appid for the user, `properties` carries clientInfo, requestUri, id, httpStatusCode. Nothing
  else is present. No secret value anywhere.
- Activity record of the application: no UPN claim, `appid` and object id claims, `evidence.principalType`
  ServicePrincipal. Of the person: UPN and name claims.
- All 25 rows have a native record and zero `validateNative` violations on both companies (round test).

## Level 2: the logs as a story

**Can a Tier-1 find the first sign without knowing the answer, and is the look-alike a real trap?**
Yes. Two ways in: the Medium Defender alert, or a service principal sign-in whose `ipAddress` is not the office.
The trap holds: `r7azkv03` (benign) and `r7azkv08` (attack) are the same application reading the same secret
`webshop-db-connection` with the same operation and the same field set. Address, `clientInfo` and the
preceding `SecretList` are the only differences. The benign policy write is the same operation on the same
vault.

**Can every kill chain step be proven from the rows, and do the pivots match?**
Yes. Checked on the render: the object id `94057dfb-...` appears as `servicePrincipalId` (3 sign-ins), as the
object id claim and `evidence.principalId` of the Activity row, and as the object id claim of 7 Key Vault rows.
The application id `40f4848a-...` is `appId`, `claims.appid` and `identity.claim.appid` on the same rows. One
credential key id on all three sign-ins of the application. The outside address is re-drawn per render by the
engine and is one value on all 11 attack rows and in the alert's IP entity.

**Is the order physically possible?**
Sign-in to Resource Manager, then the policy write, then a Key Vault token, then list, then five gets a few
seconds apart, then the alert, then the second application's sign-in. A credential is used only after it
could have been read (svc-orders-api signs in after `orders-api-client-secret` is read). The gets are
script-paced, which matches `python-requests`.

**Does any row contradict another?**
Found and fixed during verification:
1. The service principal sign-in rows carried a `hostname`, which the engine re-homed to a workstation name, so
   the application was printed as `WS-HR-1182`. The field was removed; the name is now `sp-webshop-deploy` on
   every sign-in.
2. In the solo twin the user's object id in the Key Vault record differed from `userId` in her sign-in. The
   Key Vault module now derives a user's object id the way the Entra module does (one id per UPN per company).
3. The Azure CLI application id was a seeded value in the sign-in and the real one in the Key Vault claim. The
   Entra module now keeps an application id the story states.
4. The Defender alert's `startTimeUtc` was in another time format than `timeGeneratedUtc`. The story no longer
   authors those two fields; the module stamps them.

**Is there a claim no row shows?**
Two were removed: "its sign-ins come from the application's own subnet" (no baseline row for svc-orders-api) and
"no change is open for this vault tonight". Clock times were taken out of descriptions because the engine
re-times the story. The alert's count in the solo twin (`SecretsRead` 4) equals the four `SecretGet` rows.

**Would the real product raise this alert on this activity, and with this wording?**
`KV_PutGetAnomaly` is described by Microsoft as "an anomalous Vault Put policy change operation followed by one
or more Secret Get operations" by a principal that does not normally do so. That is this activity. Name, type,
severity and tactic are Microsoft's. The alert description is the first two sentences of Microsoft's text.
Whether Defender would choose this alert over `KV_ListGetAnomaly` for the same activity is not knowable from
documentation; either would be defensible.

## Changes made for the gates

- The change record is a context row (`is_baseline`), as the web stories' change records are.
- A benign Activity Log row called by the application was added (`r7azkv03b`): the realism gate (R2) found
  application-caller fields on attack rows only.
- The emitter's vendor is `Azure Key Vault logs`: with `Azure Key Vault` the new registry entry also matched an
  older lesson row (`src/data/rooms-batch-16-r1.ts`, vendor "Azure Key Vault diagnostic logs") whose
  `azure.keyvault.*` field names are not Microsoft's. That row is unchanged and reported.

## Residual weaknesses (stated, not hidden)

- The feed has no ordinary Key Vault traffic outside the story (7 Key Vault rows in a 180-row feed, all the
  story's own, two of them benign). A trainee who filters on the source finds the story. Background noise for
  this source belongs in the shared benign pools, which this batch did not touch.
- The team feed shows neutral one-line descriptions; the authored descriptions are in the answer key only.

## Tell check (2026-11-30)

The tell check (`src/lib/qa/teamStoryTells.ts`) was run on this family's Team Training variant on 2026-11-30. Classification of every finding: `docs/team-stories/_qa/round7-tells.md`.

Result for this family's Team Training variant: no open finding on any company it lists (seed `tells-<story id>`). What the check compares and what it cannot see is in its file header. The two things it cannot see were read on the built timelines: no look-alike's explanation cites a ticket in the form the engine turns into a second ticket, and each of the story's ticket rows appears once.
