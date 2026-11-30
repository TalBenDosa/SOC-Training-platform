# Family cloud-azure-managed-identity-host: managed identity abuse

Use case: Managed Identity Abuse (ATT&CK T1552.005 Unsecured Credentials: Cloud Instance Metadata API, then
T1555.006 and T1530 with the token). Two variants that share the technique and nothing else. Both differ from
`cloud-az-function-basic-auth` (a Function App identity writes a role assignment) and from
`cloud-az-function-publishxml` (a Function App identity lists storage keys through Resource Manager): here the
identity is a virtual machine's, it never touches the control plane, and the evidence is in two data-plane
logs and in sign-in records that carry no address.

| | Team | Solo |
|---|---|---|
| Story id | `cloud-az-identity-token-offhost` | `cloud-az-identity-vm-reach` |
| Complexity | advanced | advanced |
| Companies | nexacorp, medcore | nexacorp, medcore |
| Rows | 17 | 9 |

## Team variant: `cloud-az-identity-token-offhost`

### 1. Premise

The claims web application runs on the VM `app-claims-vm01`. Its system-assigned managed identity has one
job: read document templates from a storage container, which it does every night from the VM's private
address. On the VM, the web server's worker process starts a command that asks the instance metadata endpoint
for tokens. Those tokens are then used from a public address that is not the VM, on a vault and on a storage
account the application never reads. The identity had been granted more than its job.

### 2. Kill chain

| # | Step | ATT&CK | Data source | Operation | Actor as the log prints it | Source address | What this row alone tells the analyst |
|---|---|---|---|---|---|---|---|
| 1 | The web worker process asks the metadata endpoint for a token (twice: for Key Vault, later for Storage) | T1552.005 | EDR process | process create, `curl.exe` child of `w3wp.exe` | NETWORK SERVICE on the VM | the VM | A web server process requesting a managed identity token by hand |
| 2 | Connection to the metadata endpoint | T1552.005 | EDR network | outbound to 169.254.169.254:80 | `curl.exe` | the VM | The request reached the endpoint |
| 3 | The identity is issued a Key Vault token | T1552.005 | Entra sign-in (managed identity) | Sign-in activity, resource Azure Key Vault | `servicePrincipalName` = the VM, `managedServiceIdentity` | none: the record has no address | A resource this identity never asked for before |
| 4 | List and read vault secrets | T1555.006 | Key Vault resource log | `SecretList`, `SecretGet` x3 | `identity.claim` object id and appid, no UPN | outside address | The identity's token used from an address that is not the VM |
| 5 | The identity is issued a Storage token | T1552.005 | Entra sign-in (managed identity) | Sign-in activity, resource Azure Storage | as step 3 | none | Ordinary on its own: the VM asks for this every night |
| 6 | List containers, list and read the archive | T1619, T1530 | StorageBlobLogs | `ListContainers`, `ListBlobs`, `GetBlob` x2, OAuth | `RequesterObjectId`, `AuthorizationDetails` | outside address | A different account from the one the application reads, from the same outside address |
| 7 | Analytic | T1552.005 | Sentinel | scheduled rule | host and IP entities | outside address | One identity, two addresses |

### 3. What is deliberately not logged

- **The address of a managed identity sign-in.** Microsoft excludes it: the request originates inside Azure. So
  the sign-in log cannot say where a token went, only that one was issued and for which resource. The address
  is in the data-plane logs.
- **The token leaving the VM.** No row shows it. The EDR rows show the request on the VM; the data-plane rows
  show use from elsewhere. The gap between them is the theft.
- **Resource Manager reads.** If the token holder enumerated what the identity could reach, the Activity Log
  did not record it: it records writes, deletes and actions only. The story has no Activity Log row at all.
- **Identity Protection.** Microsoft's workload identity risk detections do not cover managed identities, so no
  risk event exists for this.
- **How the web application was made to run the command.** No web log row is in the story; the entry is
  stated as unknown and is the Tier-3's question.

### 4. The benign look-alikes

- `r7azmi01`: the same managed identity sign-in to Azure Storage, the night before.
- `r7azmi02`: `GetBlob` with the identity's OAuth token on the templates container, from the VM's private
  address. The same operation, authentication type, requester object id and field set as the attack's reads.

The trap is real: step 5 (a Storage token for this identity) is identical to the nightly one, and a `GetBlob`
by this identity is the application's whole purpose. The account in `ObjectKey` and the caller address decide.

### 5. Pivots

| Value | Rows |
|---|---|
| The identity's object id | r7azmi01, 05, 12 (sign-in `servicePrincipalId`), r7azmi06 to 09 (Key Vault object id claim), r7azmi02, 13 to 16 (`RequesterObjectId` and `AuthorizationDetails` principal) |
| The VM's resource id | r7azmi01, 05, 12 (`managedServiceIdentity.associatedResourceId`), and the host of r7azmi03, 03n, 10, 10n |
| Outside address | r7azmi06 to 09 (Key Vault), r7azmi13 to 16 (Storage), r7azmi17 (alert) |
| The VM's private address | r7azmi02 (benign blob read), r7azmi03n, 10n (EDR network rows, local address) |
| Process tree | r7azmi03 and 03n (one `curl.exe` process id under `w3wp.exe`), r7azmi10 and 10n (the second) |

### 6. Roles in the team

- **Tier-1** should notice the endpoint row (a web worker process calling the metadata endpoint) or the
  Sentinel alert. Should not close the sign-in rows as "the application's nightly token".
- **Tier-2** should establish that one identity appears from two addresses, the VM's private one and a public
  one, and that the public one touched a vault and a storage account outside the application's job.
- **Tier-3** should confirm scope: three secrets, two blobs, the role assignments that allowed them
  (`AuthorizationDetails`), and state that the entry into the web application is not shown.
- **SOC Manager** is asked to approve: isolating the VM, removing the identity's role assignments on the vault
  and the archive, rotating three secrets. The hard call: a system-assigned identity's tokens cannot be
  revoked individually and stay valid until they expire, so isolating the VM does not stop the use from
  outside; only removing the role assignments does, and that also takes the claims application offline.

## Solo twin: `cloud-az-identity-vm-reach`

### Premise

A batch VM's identity exists to write nightly backups to one container. A contractor's interactive session on
that VM runs a script that asks the metadata endpoint for a Key Vault token and reads three secrets. Every
address is the VM's own. Nothing is "from where it should not be"; the identity is used for something that is
not its job, by a person who has no access to that vault under their own name.

### Kill chain

| # | Step | ATT&CK | Data source | Operation | Actor | Address | Learned from the row |
|---|---|---|---|---|---|---|---|
| 1 | A logged-on user runs PowerShell that calls the metadata endpoint | T1552.005 | EDR process and network | process create, outbound 169.254.169.254:80 | the contractor's account | the VM | A person, not the backup service, asked for the token |
| 2 | The identity is issued a Key Vault token | T1552.005 | Entra sign-in (managed identity) | resource Azure Key Vault | the VM's identity | none | First Key Vault token for this identity |
| 3 | Three secrets read | T1555.006 | Key Vault resource log | `SecretGet` x3 | object id of the identity | the VM's private address | The right address, the wrong resource |
| 4 | Analytic | T1555.006 | Sentinel | scheduled rule | host entity | VM | New resource for a managed identity |

Not logged: the sign-in's address (as above); which person was behind the identity, in any Azure log. Only the
endpoint row ties a person to the token request.

Benign look-alikes: `r7azmv01` (the identity's nightly Storage token) and `r7azmv02` (its `PutBlob` of the
backup from the VM's private address).

Pivots: the identity's object id (sign-ins, Key Vault claim, `RequesterObjectId`), the VM (host of the EDR
rows, `associatedResourceId`, and the private caller address of the Key Vault rows).

The twin shares no person, no outside address and no resource with the team variant.

## Changes after the tell check (2026-11-30)

The tell check (`src/lib/qa/teamStoryTells.ts`) was run on this family's Team Training variant on 2026-11-30. Classification of every finding: `docs/team-stories/_qa/round7-tells.md`.

- New look-alikes `r7azmi00` and `r7azmi00s`: the IIS worker process itself (w3wp.exe, process 5128, the parent of the two curl.exe processes) connects to the instance metadata endpoint, and the managed identity signs in to Azure Storage. This is how the application normally gets its token: the Azure SDK asks from inside the worker process, and no other program is started.
- New look-alikes `r7azmi02a` and `r7azmi02b`: the application's own vault token and its read of claims-db-connection from the VM's private address with the Azure SDK for .NET (the benign twin of the outside reads `r7azmi07` to `r7azmi09`).
- One call, one level: `SecretGet` low, `GetBlob`, `ListBlobs` and `ListContainers` informational.
- The Sentinel alert is about the virtual machine and names no account: allowed in the check as the product's own behaviour (entities follow the rule's mapping).
- Team variant rows: 17 before, 21 now.
