# Round 7, Azure: build plan (Team Training)

Batch: four Azure use cases for the exercise admin's storyline list. Branch `feat/team-cloud-round7-azure`,
worktree `C:/dev/soc-cloud-azure`. Nothing is pushed.

## 1. Catalog check (team pool only)

Read: `attackStories.ts` (registry), `core-stories/`, `cloud-stories/`, `ai-stories/`, `web-stories/`.
204 stories in the registry, 85 of them `teamOnly`.

| Use case | Team pool today | Verdict |
|---|---|---|
| Azure Key Vault secret theft | none. `nexacorp-chain-a` (solo) ends in Key Vault; `core-azure-cloud-extortion` (team) only creates a vault | missing |
| Azure Storage exposure | only inside `core-azure-cloud-extortion` (network rule opened, keys listed, one Defender alert); `cloud-az-devicecode-azcli` lists keys | partly: no story of its own, no data-plane rows |
| Managed identity abuse | `cloud-az-function-basic-auth` (a Function identity writes a role assignment) | partly: one plot; none where an identity is hosted on a resource the attacker made |
| Azure RBAC abuse | only inside `core-azure-cloud-extortion` (elevateAccess, then Owner to self) | partly: no story of its own |

## 2. Families to build

Every family has one `mode: "team"` variant and one `mode: "solo"` twin. The twins share the technique and
nothing else (no person, no outside address, no resource). Hosting companies: `nexacorp`, `medcore` (the two
Azure estates).

### cloud-azure-keyvault-secrets
- **Team, `cloud-az-keyvault-policy-sweep`, core.** A deployment service principal's secret is used from an
  outside address. The principal holds Contributor on the resource group, and the vault still uses access
  policies, so it writes itself an access policy, lists the vault's secrets and reads each one. One of the
  secrets read is another application's client secret, and that application then signs in from the same
  address. The analyst has to separate the pipeline's own nightly secret read from the sweep and name every
  secret that must be rotated.
- **Solo, `cloud-az-keyvault-user-backup`, core.** A finance analyst's account, signed in from outside, reads
  four secrets of a vault she has a legitimate role on, by name, with no list call.
- Sources: Key Vault resource log (new native module), Azure Activity Log, Entra sign-in logs, Defender for
  Cloud alert, ServiceNow.

### cloud-azure-storage-exposure
- **Team, `cloud-az-storage-container-public`, foundation.** An account key is used from an outside address to
  list containers and then to change the ACL of a private container. A second address then lists and downloads
  the container's blobs with no authentication. The account already serves a public assets container, so
  anonymous reads are ordinary on this account.
- **Solo, `cloud-az-storage-sas-pull`, core.** A user session from outside asks Resource Manager for an account
  SAS, and blobs are then read with SAS authentication from a second address.
- Sources: StorageBlobLogs (new native module), Azure Activity Log, Entra sign-in logs (solo), Defender for
  Cloud alert, ServiceNow.

### cloud-azure-managed-identity-host
- **Team, `cloud-az-identity-token-offhost`, advanced.** On a web VM the web server's worker process asks the
  instance metadata endpoint for the VM's managed identity token. The token is then used from a public address
  on a vault and on a storage account the application never reads. Managed identity sign-ins carry no address,
  so the address has to be found in the two data-plane logs. (The first premise, a user-assigned identity
  attached to a newly created container group, was dropped during research: no source shows how that
  attachment is logged, see the family's evidence ledger.)
- **Solo, `cloud-az-identity-vm-reach`, advanced.** A person's interactive session on a batch VM asks for the
  VM's identity token and reads three vault secrets from the VM's own private address: the right place, the
  wrong resource.
- Sources: endpoint process and network telemetry, Entra managed identity sign-in logs (small additive change
  to the Entra native module), Key Vault resource log, StorageBlobLogs, Sentinel analytic. No Activity Log row.

### cloud-azure-rbac-grant
- **Team, `cloud-az-rbac-wider-than-ticket`, foundation.** A change ticket asks for Reader on one resource
  group for a vendor's service principal. The role assignment that is written grants Owner at subscription
  scope to that principal, and the principal then uses it.
- **Solo, `cloud-az-rbac-access-admin`, core.** A service desk account, signed in from outside, assigns Role
  Based Access Control Administrator on a resource group to an application nobody recognises, which then
  assigns itself a data role.
- Sources: Azure Activity Log (`properties.requestbody`), Entra sign-in logs, ServiceNow, Sentinel analytic.

Complexity across the batch (team variants): foundation 2 (storage, RBAC), core 1 (Key Vault), advanced 1
(managed identity).

## 3. Data sources

| Source | Emitter | Native module | Schema card |
|---|---|---|---|
| Azure Activity Log | `azureActivity` / `azureOp` | `azure_activity` | `cloud-azure-activity.md` |
| Defender for Cloud alert | raw `azure.alert.*` (local helper) | `azure_activity` (DefenderAlert) | `cloud-azure-activity.md` |
| Entra sign-in, user and service principal | `entraSignIn`, raw `azure.signinlogs.*` | `entra` | `idp-entra-id.md` |
| Entra sign-in, managed identity | none | `entra` renders service principals only: **small additive change** | `idp-entra-id.md` |
| Key Vault resource log (AuditEvent) | none | **none: build `azure_keyvault` first** | **new `cloud-azure-keyvault.md`** |
| Storage blob resource log (StorageBlobLogs) | local helper in `wave3-b.ts` | **none (legacy raw block): build `azure_storage` first** | `cloud-azure-ai-storage.md` documents the columns; **new `cloud-azure-storage.md`** |
| Sentinel analytic | `sentinelAlert` | `sentinel_alert` | `siem-sentinel-securityalert.md` |
| ServiceNow | `serviceNowRecord` | `servicenow` | `itsm-servicenow.md` |

Both missing modules are built as their own commits before the stories that use them (option (a) of the
agent instructions). The existing `Azure Blob Storage` rows of `ai-rag-chatbot-document-injection` start
rendering natively as a side effect; the module's test covers them.

## 4. How a team reaches these stories

All eight rows are Azure only (`cloud_azure`, Entra, Sentinel, ServiceNow), so:

- **Live-SOC company session:** company `nexacorp` or `medcore`.
- **Named organisation:** Environment with **Azure subscriptions** ticked, which is the default Environment
  (`DEFAULT_ENV` = Azure + Linux). No other platform is needed.
- Difficulty: Easy draws the two foundation stories, Medium draws foundation and core (three stories), Hard
  draws the advanced one.
- Console: the stories stay inside an XDR session's products. Key Vault rows land in `AzureDiagnostics` and
  storage rows in `StorageBlobLogs`.

## 5. Order

1. `azure_keyvault` native module (card, module, test, registry entry): commit.
2. Key Vault family: commit.
3. `azure_storage` native module: commit.
4. Storage family: commit.
5. Managed identity family (with the Entra module change): commit.
6. RBAC family: commit.
7. Full gate list once at the end.
