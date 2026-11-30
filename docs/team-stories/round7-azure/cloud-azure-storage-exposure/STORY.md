# Family cloud-azure-storage-exposure: Azure Storage exposure

Use case: Azure Storage Exposure (ATT&CK T1530 Data from Cloud Storage, T1619 Cloud Storage Object Discovery).
Two variants that share the technique area and nothing else.

| | Team | Solo |
|---|---|---|
| Story id | `cloud-az-storage-container-public` | `cloud-az-storage-sas-pull` |
| Complexity | foundation | core |
| Companies | nexacorp, medcore | nexacorp, medcore |
| Rows | 12 | 12 |

## Team variant: `cloud-az-storage-container-public`

### 1. Premise

The customer portal keeps two containers in one storage account, `stportalfiles`: `public-assets`, which is
published on purpose and read by every visitor with no authentication, and `statements`, which holds customer
statement batches and is private. Someone outside holds the account's `key1`. With it they list the
account's containers, list `statements`, and write that container's ACL. A second outside address then lists
and downloads `statements` with no authentication at all.

### 2. Kill chain

| # | Step | ATT&CK | Data source | Operation | Actor as the log prints it | Source address | What this row alone tells the analyst |
|---|---|---|---|---|---|---|---|
| 1 | List the account's containers with the account key | T1619 | StorageBlobLogs | `ListContainers` | none: `AuthenticationType` AccountKey, `AuthenticationHash` key1(...) | outside address A | Someone outside the company holds key1 |
| 2 | List the private container | T1619 | StorageBlobLogs | `ListBlobs` | as step 1 | A | The interest is `statements` |
| 3 | Write the container's ACL | (none tagged) | StorageBlobLogs | `SetContainerACL` | as step 1 | A | The ACL of a private container changed; the log does not say to what |
| 4 | List the container with no credential | T1619 | StorageBlobLogs | `ListBlobs`, `AnonymousSuccess` | none: `AuthenticationType` Anonymous | outside address B | The container is now public at Container level |
| 5 | Download three blobs with no credential | T1530 | StorageBlobLogs | `GetBlob` x3, `AnonymousSuccess` | none | B | Which blobs left and how many bytes (`ResponseBodySize`) |
| 6 | Defender for Storage alert | T1530 | Defender for Cloud | `Storage.Blob_AnonymousAccessAnomaly` | compromised entity stportalfiles | B | Microsoft's detection, at severity Informational |

### 3. What is deliberately not logged

- **How key1 left the company.** A key names nobody and its theft leaves no record. If it had been listed through
  Resource Manager there would be a `listKeys/action` in the Activity Log; the story has none, which is itself a
  finding (the key came from somewhere else: a config file, a script, a laptop).
- **The access level that was set.** `SetContainerACL` carries the level in a request header that is not
  logged. The proof is step 4: an anonymous `ListBlobs` succeeds, which only level Container allows.
- **Who the anonymous reader is.** No identity, no hash. Only the address, the port and the user agent.
- **Anything at all, without a diagnostic setting.** StorageRead is the category most often left off. The story
  assumes all three categories are collected.
- **The account-level setting.** The account already allows anonymous access because of `public-assets`, so no
  `storageAccounts/write` was needed and the Activity Log is silent throughout. That silence is deliberate: a
  team that searches only the Activity Log finds nothing.

### 4. The benign look-alikes

- `r7azst01`: `SetContainerACL` on `public-assets`, with the same key1, from the office, by the service desk in a
  browser, under change CHG0064377 (`r7azst00`). The same operation, the same authentication, the same hash.
- `r7azst02`, `r7azst03`: anonymous `GetBlob` successes on `public-assets` from two visitors. The same operation,
  the same `AuthenticationType` and `StatusText` as the attack's downloads.

The trap is real: "anonymous reads on this account" and "an ACL change with key1" are both normal here. Only
the container in `ObjectKey`, and the address behind the key, tell them apart.

### 5. Pivots

| Value | Rows |
|---|---|
| `AuthenticationHash` key1(...) | r7azst01 (benign), r7azst04, 05, 06 (attack): one key, two holders |
| Outside address A | r7azst04, 05, 06 |
| Outside address B | r7azst07, 08, 09, 10, 11 (alert entity) |
| Container `statements` in `ObjectKey` | r7azst05 to r7azst10 |
| Storage account resource id | every StorageBlobLogs row (`_ResourceId`), the alert (`azureResourceId`) |
| User agent python-requests | r7azst04 to r7azst10 |

### 6. Roles in the team

- **Tier-1** should notice an Informational Defender alert about unauthenticated access, or an anonymous
  `ListBlobs` success. Should not close it on "this account serves public assets".
- **Tier-2** should establish that the container read anonymously is `statements`, that its ACL was written
  minutes earlier with key1 from an address that is not the office, and that the approved ACL change is another
  container on another day.
- **Tier-3** should confirm scope: three blobs and their sizes, whether key1 was used from address A for
  anything else, and that the Activity Log shows no `listKeys` (so the key was not taken through Azure).
- **SOC Manager** is asked to approve: setting `statements` back to private (easy), regenerating key1, and
  disallowing anonymous access on the account. The hard calls: regenerating key1 breaks everything that still
  uses it, the service desk's own tooling included; disallowing anonymous access account-wide takes the
  public website assets down with it.

## Solo twin: `cloud-az-storage-sas-pull`

### Premise

A risk analyst holds Storage Account Contributor on `stauditevidence` because she issues the yearly download
link for the external auditor. Her account signs in from an address she has never used, asks Resource Manager
for an account SAS, and a second address then lists and downloads the evidence container with that SAS. The
auditor's own nightly pull, with the SAS issued for them, runs on the same account in the same shape.

### Kill chain

| # | Step | ATT&CK | Data source | Operation | Actor | Address | Learned from the row |
|---|---|---|---|---|---|---|---|
| 1 | Sign in to the portal | T1078.004 | Entra sign-in | Azure Portal | UPN | outside C | Risk medium, a new address |
| 2 | Ask for an account SAS | (none tagged) | Azure Activity Log | `MICROSOFT.STORAGE/STORAGEACCOUNTS/LISTACCOUNTSAS/ACTION` | UPN claim | C | A token for the whole account was issued |
| 3 | List the container with the SAS | T1619 | StorageBlobLogs | `ListBlobs`, `SASSuccess` | none: `AuthenticationHash` key1(...),SasSignature(...) | outside D | A SAS nobody has seen before |
| 4 | Download four blobs | T1530 | StorageBlobLogs | `GetBlob` x4 | as step 3 | D | Names, sizes, one signature hash |
| 5 | Analytic | T1530 | Sentinel | scheduled rule | account and IP entities | D | Count of blobs, the SAS hash |

Not logged: the SAS token itself and its permissions or expiry; any SAS signed locally with the key (no
issuance record at all, which is the usual case and is stated on the card); who is behind address D.

Benign look-alikes: `r7azss01` (the analyst issuing the auditor's SAS from the office, the same Resource
Manager operation, under a request ticket) and `r7azss02`, `r7azss03` (the auditor's pull: the same `GetBlob`
with SAS authentication, another signature hash, the auditor's address).

Pivots: the `SasSignature(...)` hash (rows 06 to 10, and the alert), which differs from the auditor's (rows
02, 03); the `key1(...)` part, which is the same on both and names the key to regenerate; the user's object id
and UPN (sign-in, Activity); address C (rows 04, 05) and address D (rows 06 to 11).

The twin shares no person, no outside address and no resource with the team variant.

## Changes after the tell check (2026-11-30)

The tell check (`src/lib/qa/teamStoryTells.ts`) was run on this family's Team Training variant on 2026-11-30. Classification of every finding: `docs/team-stories/_qa/round7-tells.md`.

- No row was added to the story. The company's ordinary traffic now has blob reads, listings and a nightly backup write on its own storage accounts, with OAuth, anonymous and account key authentication.
- One call, one level: `GetBlob`, `ListBlobs` and `ListContainers` are informational on every row, `SetContainerACL` shows its look-alike's level. What separates the rows is the container, the address and the authentication type.
- Open: the Defender for Cloud alert `r7azst11` has no benign alert of the same product beside it (not compared by the check).
- Team variant rows: 12.
