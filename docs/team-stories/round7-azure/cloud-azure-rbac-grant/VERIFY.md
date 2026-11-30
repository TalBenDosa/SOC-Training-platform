# Verification: cloud-azure-rbac-grant

Read from the rendered team timeline (`buildTeamTimeline`, story pinned, nexacorp, easy; rows found by
`answer.original_id`, records printed with `nativeView`). The round test renders both variants on nexacorp and
medcore with zero `validateNative` violations.

## The team variant as rendered (one line per row)

```
r7azrb01 benign ROLEASSIGNMENTS/WRITE  caller t.brooks@...  192.0.2.150    resourceId .../RESOURCEGROUPS/RG-PORTAL-WEB/.../ROLEASSIGNMENTS/A708C240-...
                requestbody RoleDefinitionId .../acdd72a7-3385-48ef-bd42-f606fba81ae7  Scope /subscriptions/<sub>/resourceGroups/rg-portal-web
r7azrb01b benign STORAGEACCOUNTS/LISTKEYS/ACTION  claims appid/object id of sp-backup-jobs  192.0.2.150  .../RG-CLAIMS-DATA/.../STCLAIMSDOCS
r7azrb02 ServiceNow change_request CHG0064518 (Reader on rg-claims-app, ext-uptime-monitor)
r7azrb03 tp  Entra sign-in  t.brooks@...  203.0.113.148  Azure Portal, risk medium
r7azrb04 tp  ROLEASSIGNMENTS/WRITE  caller t.brooks@...  203.0.113.148  resourceId /SUBSCRIPTIONS/<sub>/PROVIDERS/MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/2B1A386E-...
                requestbody PrincipalId 2432b558-...  RoleDefinitionId .../8e3af657-a8ff-443c-a75c-2fe8c4bcb635  Scope /subscriptions/<sub>
r7azrb05 tp  Entra sign-in (servicePrincipal)  ext-uptime-monitor  servicePrincipalId 2432b558-...  203.0.113.148
r7azrb06 tp  STORAGEACCOUNTS/LISTKEYS/ACTION  claims appid 492bfbbf-..., object id 2432b558-...  203.0.113.148  .../RG-CLAIMS-DATA/.../STCLAIMSDOCS
r7azrb06b, 06c, 06d tp  the same operation and caller on STCLAIMSINTAKE, STHRDOCUMENTS (RG-HR-DATA), STFINANCELEDGER (RG-FINANCE-DATA)
r7azrb07 tp  ROLEASSIGNMENTS/WRITE  claims appid 492bfbbf-..., object id 2432b558-...  203.0.113.148  subscription scope, role 18d7d88d-...
r7azrb08 tp  Sentinel  "Owner assigned at subscription scope to an application"
```

(The person is whoever the engine draws for the story on the company's roster; the outside address is
re-drawn per render. Both stay one value across their rows.)

## Level 1: each log on its own

- `Microsoft.Authorization/roleAssignments/write` and its `properties.requestbody` (`Id`, `Properties.PrincipalId`,
  `PrincipalType`, `RoleDefinitionId` as `/providers/Microsoft.Authorization/roleDefinitions/<guid>`, `Scope`) are
  as Microsoft documents them for RBAC changes. The body is a JSON string, as documented.
- Role definition ids are read from the built-in roles pages: Owner `8e3af657-...`, Contributor `b24988ac-...`,
  Reader `acdd72a7-...`, User Access Administrator `18d7d88d-...`, Role Based Access Control Administrator
  `f58310d9-...`. Storage Blob Data Reader `2a2b9908-...` is read from the Storage built-in roles page.
- `Microsoft.Storage/storageAccounts/listKeys/action` is an action, so the Activity Log records it.
- A person's row carries UPN and name claims; an application's row carries `appid` and the object id claim and
  `evidence.principalType` ServicePrincipal, no UPN.
- In the solo twin the blob rows are OAuth requests: Requester columns and `AuthorizationDetails` with
  `roleAssignmentId` and `roleDefinitionId`, the fields Microsoft documents for an authorised request.

## Level 2: the logs as a story

**First sign; is the look-alike a trap?** The Sentinel alert, or the role assignment itself. The trap is the
strongest of the batch: the attack row is the same operation by the same person for an application that has an
open, approved change, in a row of identical shape to the benign one. The difference is two values inside a
JSON string and the address. A Tier-1 who checks "is there a change for this" gets the answer yes.

**Every step proven, pivots match?** Yes. `PrincipalId` in the body of `r7azrb04` is the `servicePrincipalId` of
`r7azrb05` and the object id claim of `r7azrb06` and `07`. The address is one value on rows 03 to 08. The
subscription scope shows twice in row 04: in `Scope` of the body and in a `resourceId` with no resource group.

**Order possible?** Sign-in, assignment, the application's sign-in seven minutes later (assignments take
minutes to take effect), then two actions that need the new role, then the alert.

**Contradictions?** None found. The benign row's evidence role (User Access Administrator) is the role the
engineer needs to write assignments; the application's evidence role on rows 06 and 07 is Owner, the role
row 04 gave it.

**Claims no row shows?** Row 04's text compares the assignment with change CHG0064518; the change is row 02.
Row 06's text says Reader does not allow listKeys; that is Microsoft's definition of Reader (`*/read` only).
Role names were taken out of the descriptions of the team variant so the benign and the attack row read
alike; the GUID is the evidence.

**Would the product raise this alert?** The alert is the organisation's own scheduled analytic, not a Microsoft
alert name. Its logic (Owner definition id, subscription scope, a service principal as assignee) reads only
fields the Activity row has. No Defender for Resource Manager alert is used: Microsoft's catalogue page no
longer lists individual alert names, so none could be verified in this run.

## Solo twin

Rendered and read the same way. The self-grant is visible in one row (`r7azra05`: the caller's object id equals
`PrincipalId`). The role assignment id written there (`4e036d7a-...` in the render) is the `roleAssignmentId`
inside `AuthorizationDetails` of all four blob rows: the data access is tied to the grant by an id, not by
timing. The application's object id is one value on the two sign-ins, both assignment bodies, the Activity
claims and `RequesterObjectId`.

## Changes made for the gates

- The realism gate's own team feed (nexacorp, medium, fixed seed) now draws this story. It found: a ticket
  share over 10% of the feed, no low-severity attack row, change-record fields on benign rows only, and
  application-caller fields on attack rows only. Fixes: one change record instead of two, kept as a context
  row; the sign-in is severity low; a benign application `listKeys` row; three more `listKeys` rows, which
  also give the Tier-3 a real scope to establish. The ticket share now stands at 7 of 72 rows (9.7%), close
  to the gate's 10% limit: another ticket in that draw would trip it again.

## Residual weaknesses

- "A custom role definition that grants more than the change says" was in the brief and is not built: no
  documented request body for `roleDefinitions/write` was found, so the permissions of a custom role could not
  be shown in a log without inventing a field. Both variants are role assignments.
- The first render above predates the added rows; the added rows were re-rendered and validated by the round
  test on both companies.
- The team story stops at key listing: no data-plane row shows the keys in use. That is deliberate (scope is the
  Tier-3's open question) but it means "was data taken" has no answer in the logs.

## Tell check (2026-11-30)

The tell check (`src/lib/qa/teamStoryTells.ts`) was run on this family's Team Training variant on 2026-11-30. Classification of every finding: `docs/team-stories/_qa/round7-tells.md`.

Result for this family's Team Training variant: no open finding on any company it lists (seed `tells-<story id>`). What the check compares and what it cannot see is in its file header. The two things it cannot see were read on the built timelines: no look-alike's explanation cites a ticket in the form the engine turns into a second ticket, and each of the story's ticket rows appears once.
