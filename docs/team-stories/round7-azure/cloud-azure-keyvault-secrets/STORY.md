# Family cloud-azure-keyvault-secrets: Key Vault secret theft

Use case: Azure Key Vault Secret Theft (ATT&CK T1555.006, Credentials from Password Stores: Cloud Secrets
Management Stores). Two variants that share the technique and nothing else.

| | Team | Solo |
|---|---|---|
| Story id | `cloud-az-keyvault-policy-sweep` | `cloud-az-keyvault-user-backup` |
| Complexity | core | core |
| Companies | nexacorp, medcore | nexacorp, medcore |
| Rows | 16 | 9 |

## Team variant: `cloud-az-keyvault-policy-sweep`

### 1. Premise

The web shop's deployment pipeline signs in every night as the application `sp-webshop-deploy` with a client
secret, from a build agent behind the office egress, and reads one secret from the vault `kv-webshop-prod`.
Someone outside now holds that client secret. The application has Contributor on the vault's resource group,
and the vault still uses the access policy model, so Contributor is enough to hand oneself data access. The
attacker writes an access policy, lists the vault, reads all five secrets, and then signs in as a second
application whose client secret was one of them.

### 2. Kill chain

| # | Step | ATT&CK | Data source | Operation | Actor as the log prints it | Source address | What this row alone tells the analyst |
|---|---|---|---|---|---|---|---|
| 1 | Sign in to Resource Manager with the pipeline's client secret | T1078.004 | Entra sign-in (service principal) | Sign-in activity, resource Windows Azure Service Management API | `servicePrincipalName` sp-webshop-deploy, `servicePrincipalId`, `servicePrincipalCredentialKeyId` | outside address | The same credential key as the nightly sign-in, from an address the application never used |
| 2 | Write an access policy on the vault | T1098.003 | Azure Activity Log | `MICROSOFT.KEYVAULT/VAULTS/ACCESSPOLICIES/WRITE` | `identity.claims.appid` and object id, evidence role Contributor, principalType ServicePrincipal | outside address | The vault's access changed, by an application, outside any change |
| 3 | Sign in to Key Vault | T1078.004 | Entra sign-in (service principal) | Sign-in activity, resource Azure Key Vault | as step 1 | outside address | A data-plane token one minute after the policy write |
| 4 | List the vault's secrets | T1555.006 | Key Vault resource log | `SecretList` | `identity.claim` object id and appid, no UPN | outside address | The caller did not know what the vault holds |
| 5 | Read each secret (5 rows) | T1555.006 | Key Vault resource log | `SecretGet` | as step 4 | outside address | `properties.id` names each secret that must be rotated |
| 6 | Defender for Key Vault alert | T1555.006 | Defender for Cloud | `KV_PutGetAnomaly` | compromised entity kv-webshop-prod | outside address | Microsoft's own detection of policy change followed by Secret Get |
| 7 | Sign in as the application whose secret was read | T1078.004 | Entra sign-in (service principal) | Sign-in activity, resource Azure Storage | `servicePrincipalName` svc-orders-api | outside address | The theft was used: a second identity is now in play |

### 3. What is deliberately not logged

- **How the client secret left the company.** No log records a secret being copied out of a pipeline variable.
  The story stays investigable because the credential key id is the same on the legitimate and the outside
  sign-in: the question is "who else has this key", and the answer is the address.
- **The content of the access policy.** The Activity Log row says the policy was written and by whom; this
  platform does not print a request body for that operation (unverified, left out). The proof of what the
  policy allowed is what the application could do one minute later: list and get.
- **The secret values.** Key Vault never logs them. The log proves which secrets were read, not what was done
  with them. Step 7 is the only evidence of use.
- **Nothing at all, if the vault had no diagnostic setting.** The story assumes category `AuditEvent` is sent to
  the SIEM. STORY and card say so; a vault without it would show steps 1, 2, 3 and 7 only.

### 4. The benign look-alikes

- `r7azkv01`: the same operation (`ACCESSPOLICIES/WRITE`) on the same vault, in the same field shape, two days
  earlier, by the service desk from the office under change CHG0064120 (`r7azkv00`).
- `r7azkv02` and `r7azkv03`: the pipeline's nightly sign-in and its `SecretGet` of `webshop-db-connection`, the
  same application, the same credential key, the same operation and the same secret name the attacker also reads.
- `r7azkv03b`: the pipeline restarting the web app it deployed, an Activity Log row called by the application
  itself, so an application caller in the Activity Log is not a tell of the attack row.

The trap is real: the first attack row a Tier-1 meets is the same application doing what it does every night.
Only the address, the client (`python-requests` against the pipeline's Azure CLI) and the `SecretList` differ.

### 5. Pivots

| Value | Rows |
|---|---|
| Service principal object id of sp-webshop-deploy | r7azkv02, 04, 06 (sign-in `servicePrincipalId`), r7azkv05 (Activity `identity.claims` object id and `evidence.principalId`), r7azkv03, 07 to 12 (Key Vault `identity.claim` object id) |
| Application id of sp-webshop-deploy | the same rows (`appId`, `claims.appid`, `identity.claim.appid`), and the alert's `Application ID` |
| Credential key id | r7azkv02, r7azkv04, r7azkv06 (`servicePrincipalCredentialKeyId`) |
| Outside address | r7azkv04 to r7azkv14 |
| Vault resource id | r7azkv01, r7azkv05 (Activity `resourceId`), r7azkv03, 07 to 12 (Key Vault `resourceId`), r7azkv13 (alert `azureResourceId`) |
| Secret `orders-api-client-secret` | r7azkv10 (`properties.id`), and the application it belongs to in r7azkv14 |

### 6. Roles in the team

- **Tier-1** should notice the Medium Defender alert, or the service principal sign-in from an address that is
  not the office. Should not close it on "the pipeline reads this vault every night".
- **Tier-2** should establish the order: outside sign-in, policy write, list, five gets, all one object id and
  one address, and that the approved policy change is a different caller on a different day.
- **Tier-3** should confirm scope: five secrets by name, one of them already used (svc-orders-api from the same
  address), and whether anything else signed in from that address.
- **SOC Manager** is asked to approve: revoking the credential of sp-webshop-deploy (stops deployments),
  removing the access policy, and rotating five secrets. The hard call is `payment-gateway-api-key`: rotating it
  means a coordinated change with the payment provider and a possible checkout outage, and nothing in the logs
  shows it was used yet.

## Solo twin: `cloud-az-keyvault-user-backup`

### Premise

A finance analyst holds Key Vault Secrets User on `kv-finance-reports` because her morning reporting script
reads an SFTP password. In the evening her account signs in to the Azure CLI from an address she has never
used, on Linux, and reads four secrets by name over twenty minutes. There is no policy change and no list
call: the reader already knew the names. The analyst has to decide on context alone, because every operation
is one the user is allowed to perform.

### Kill chain

| # | Step | ATT&CK | Data source | Operation | Actor | Address | Learned from the row |
|---|---|---|---|---|---|---|---|
| 1 | Non-interactive sign-in with the user's token | T1078.004 | Entra sign-in | Microsoft Azure CLI, resource Azure Key Vault | UPN, `userId` | outside | Risk medium (unfamiliarFeatures), a Linux client for a Windows user |
| 2 | Read four secrets | T1555.006 | Key Vault resource log | `SecretGet` x4 | UPN claim, object id, appid of the Azure CLI | outside | Four names, three of them never read by this user |
| 3 | Analytic | T1555.006 | Sentinel | scheduled rule | account and IP entities | outside | Count of secrets against the user's own baseline |
| 4 | Further sign-in blocked | T1078.004 | Entra sign-in | resultType 53003 | UPN | outside | The session is still trying |

Not logged: how the token was obtained (no row claims it), and the secret values.

Benign look-alikes: `r7azku01` (the same user, the same operation, the same secret, from the office on
Windows) and `r7azku02` (a colleague reading another of the four secrets from the office).

Pivots: the user's object id (sign-in `userId`, Key Vault object id claim, the alert's account entity), the
Azure CLI application id (sign-in `appId`, Key Vault `appid` claim), the outside address (rows 03 to 09).

The twin shares no person (team: service desk and DevOps lead; solo: a finance analyst and the operations
lead), no outside address and no resource with the team variant.

## Changes after the tell check (2026-11-30)

The tell check (`src/lib/qa/teamStoryTells.ts`) was run on this family's Team Training variant on 2026-11-30. Classification of every finding: `docs/team-stories/_qa/round7-tells.md`.

- No row was added to the story. The findings were all about its service principal sign-ins and its Key Vault rows being the only ones of their kind in the feed: the company's ordinary traffic now has service principal and managed identity sign-ins and Key Vault reads of its own applications (`src/lib/sim/benignCloud.ts`), and the timeline carries at least two ordinary rows of every kind of record the story shows.
- One call, one level: `SecretGet` is low on every row; the access policy write shows its look-alike's level.
- Open: the Defender for Cloud alert `r7azkv13` has no benign alert of the same product beside it (not compared by the check).
- Team variant rows: 16.
