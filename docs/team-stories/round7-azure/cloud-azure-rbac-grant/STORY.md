# Family cloud-azure-rbac-grant: Azure RBAC abuse

Use case: Azure RBAC Abuse (ATT&CK T1098.003 Account Manipulation: Additional Cloud Roles). Two variants that
share the technique and nothing else.

| | Team | Solo |
|---|---|---|
| Story id | `cloud-az-rbac-wider-than-ticket` | `cloud-az-rbac-access-admin` |
| Complexity | foundation | core |
| Companies | nexacorp, medcore | nexacorp, medcore |
| Rows | 12 | 12 |

## Team variant: `cloud-az-rbac-wider-than-ticket`

### 1. Premise

A change is open to give a vendor's monitoring application, `ext-uptime-monitor`, the Reader role on one
resource group. The service desk engineer who owns the change has his account used from an outside address.
The role assignment that is written names the right application, so it reads like the change being
implemented, but the role is Owner and the scope is the whole subscription. The application then signs in
from the same address and does two things a Reader cannot do.

### 2. Kill chain

| # | Step | ATT&CK | Data source | Operation | Actor as the log prints it | Source address | What this row alone tells the analyst |
|---|---|---|---|---|---|---|---|
| 1 | Sign in as the service desk engineer | T1078.004 | Entra sign-in | Azure Portal | UPN, `userId` | outside address | Risk medium, a new address, MFA satisfied |
| 2 | Write the role assignment | T1098.003 | Azure Activity Log | `MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE` | UPN claim | outside address | `properties.requestbody`: PrincipalId, RoleDefinitionId (Owner), Scope (the subscription) |
| 3 | Sign in as the vendor application | T1078.004 | Entra sign-in (service principal) | Sign-in activity, Windows Azure Service Management API | `servicePrincipalName`, `servicePrincipalId` | outside address | The principal that was just granted is in use, from the granter's address |
| 4 | List the keys of four storage accounts in three resource groups | T1552 | Azure Activity Log | `MICROSOFT.STORAGE/STORAGEACCOUNTS/LISTKEYS/ACTION` x4 | appid and object id claims, evidence role Owner | outside address | An action Reader does not allow, on resource groups the change never named: the reach is the subscription |
| 5 | Write a second role assignment | T1098.003 | Azure Activity Log | `MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE` | appid and object id claims | outside address | The application grants User Access Administrator to a principal nobody has seen |
| 6 | Analytic | T1098.003 | Sentinel | scheduled rule | account and IP entities | outside address | Owner at subscription scope, to an application |

### 3. What is deliberately not logged

- **Reads.** The Activity Log records write, delete and action operations only. Whatever the application looked
  at with its new role (resource lists, configurations) left no record. The story stays investigable through
  the two operations that are not reads.
- **The role's name.** The request body carries the role definition's GUID, not "Owner". The analyst has to
  know or look up `8e3af657-a8ff-443c-a75c-2fe8c4bcb635`. The Reader GUID in the benign row is
  `acdd72a7-3385-48ef-bd42-f606fba81ae7`.
- **How the engineer's session was obtained.** No row claims it.
- **What the storage keys were used for.** Key use is a data-plane record (StorageBlobLogs) and none is in the
  story: the scope question "was data taken" stays open on purpose and is the Tier-3's to raise.

### 4. The benign look-alike

`r7azrb01`: the same operation, by the same engineer, in the same field shape and with a request body of the
same form, one day earlier from the office: the Reader role definition on one resource group for another
vendor application. The attack row differs in three values inside one JSON string (role GUID, scope, and the
address), never in shape. The open change for the vendor (`r7azrb02`) makes the attack row look expected.

`r7azrb01b`: `listKeys` on `stclaimsdocs` by the backup application from the office egress, the night before.
The same operation on the same account as the attack's first `listKeys`, called by an application in the same
field shape. (An earlier draft carried a second change record for the benign assignment; it was removed
because the feed's ticket share went over the realism gate's limit.)

### 5. Pivots

| Value | Rows |
|---|---|
| Object id of ext-uptime-monitor | r7azrb04 (`requestbody` PrincipalId), r7azrb05 (`servicePrincipalId`), r7azrb06, 06b, 06c, 06d, r7azrb07 (Activity object id claim and `evidence.principalId`) |
| Application id of ext-uptime-monitor | r7azrb05 (`appId`), r7azrb06 to 06d, r7azrb07 (`claims.appid`) |
| Outside address | r7azrb03 to r7azrb08 |
| The engineer's UPN | r7azrb01 to r7azrb04 |
| Role definition GUID (Owner) | r7azrb04 (`requestbody`), r7azrb08 (alert custom details) |
| Subscription scope | r7azrb04 (`requestbody` Scope and `resourceId`) |

### 6. Roles in the team

- **Tier-1** should notice the Sentinel alert, or a role assignment whose request body says Owner. Should not
  close it on "there is an approved change for this application".
- **Tier-2** should establish the difference between the change (Reader, one resource group) and the
  assignment (Owner, subscription), and that the engineer's session came from an address that is not the office.
- **Tier-3** should confirm scope: the keys of four storage accounts in three resource groups are exposed, and a
  second principal now holds User Access Administrator.
- **SOC Manager** is asked to approve: removing both role assignments, revoking the engineer's sessions,
  disabling the vendor application's credential, and regenerating the storage keys. The hard call: the vendor
  application is a live monitoring integration with an approved change; disabling it stops the vendor's
  monitoring and breaks the change's due date, while leaving it enabled leaves a credential the attacker used.

## Solo twin: `cloud-az-rbac-access-admin`

### Premise

The DevOps lead's account, used from an outside address, assigns the role Role Based Access Control
Administrator on the data platform's resource group to an application named `ops-inventory-sync`. That role
cannot touch resources, which is why it looks harmless; it can assign roles. The application then gives itself
Storage Blob Data Reader on a storage account and reads from it. The analyst has to follow a grant that grants.

### Kill chain

| # | Step | ATT&CK | Data source | Operation | Actor | Address | Learned from the row |
|---|---|---|---|---|---|---|---|
| 1 | Sign in as the DevOps lead | T1078.004 | Entra sign-in | Microsoft Azure CLI, non-interactive | UPN | outside E | Risk high (anomalousToken) |
| 2 | Assign RBAC Administrator on a resource group | T1098.003 | Azure Activity Log | `ROLEASSIGNMENTS/WRITE` | UPN claim | E | Role GUID `f58310d9-...`, a role whose only power is to assign roles |
| 3 | Sign in as the application | T1078.004 | Entra sign-in (service principal) | Sign-in activity | SP name and id | outside F | The grantee is in use |
| 4 | The application assigns itself a data role | T1098.003 | Azure Activity Log | `ROLEASSIGNMENTS/WRITE` | appid and object id claims | F | PrincipalId equals the caller: self-grant of Storage Blob Data Reader |
| 5 | List and read blobs | T1619, T1530 | StorageBlobLogs | `ListBlobs`, `GetBlob` x3, OAuth | `RequesterObjectId`, `AuthorizationDetails` | F | The role assignment id that allowed each read |
| 6 | Analytic | T1098.003 | Sentinel | scheduled rule | entities | F | A principal assigned a role to itself |

Not logged: reads through Resource Manager; how the lead's token was obtained; the application's credential
being created (it existed before the story).

Benign look-alike: `r7azra01`, the lead assigning Contributor on the development resource group to the build
application from the office under change CHG0064610 (`r7azra00`): the same operation and request body form.

Pivots: the application's object id (request body PrincipalId in steps 2 and 4, `servicePrincipalId`, the
Activity object id claim, `RequesterObjectId` and `AuthorizationDetails[].principals[].id` in StorageBlobLogs);
the role assignment id written in step 4 and printed as `roleAssignmentId` in the blob rows; address E and F.

The twin shares no person, no outside address and no resource with the team variant.

## Changes after the tell check (2026-11-30)

The tell check (`src/lib/qa/teamStoryTells.ts`) was run on this family's Team Training variant on 2026-11-30. Classification of every finding: `docs/team-stories/_qa/round7-tells.md`.

- New look-alike `r7azrb01a`: the nightly backup application signs in to the Azure management API from the office egress before it reads the account key (the benign twin of the vendor application's sign-in `r7azrb05`).
- One call, one level: `listKeys` and the role assignment write show their look-alike's level.
- The engine's benign Sentinel alerts now carry a rule description, as the story's alert does.
- Team variant rows: 12 before, 13 now.
