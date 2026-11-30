# Verification: cloud-azure-managed-identity-host

Read from the rendered team timeline (`buildTeamTimeline`, story pinned, nexacorp, hard; rows found by
`answer.original_id`, records printed with `nativeView`). The round test renders both variants on nexacorp and
medcore with zero `validateNative` violations.

## The team variant as rendered (one line per row)

```
r7azmi01  benign Entra sign-in  signInEventTypes [managedIdentity]  app-claims-vm01  servicePrincipalId e1acae2f-...  ipAddress ""  Azure Storage
                 managedServiceIdentity {msiType systemAssigned, associatedResourceId /subscriptions/<sub>/resourceGroups/rg-claims-prod/providers/Microsoft.Compute/virtualMachines/app-claims-vm01}
r7azmi02  benign GetBlob  OAuth  RequesterObjectId e1acae2f-...  10.10.20.190:58736  stclaimstemplates
r7azmi03  tp  process  curl.exe (parent w3wp.exe)  NT AUTHORITY\NETWORK SERVICE  app-claims-vm01
                 curl.exe -s -H Metadata:true "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https%3A%2F%2Fvault.azure.net"
r7azmi03n tp  network  curl.exe  10.10.20.190 -> 169.254.169.254:80
r7azmi05  tp  Entra sign-in  [managedIdentity]  app-claims-vm01  ipAddress ""  Azure Key Vault
r7azmi06  tp  SecretList  203.0.113.150  object id e1acae2f-...  kv-claims-shared
r7azmi07  tp  SecretGet   203.0.113.150  .../secrets/claims-db-connection/...
r7azmi08  tp  SecretGet   203.0.113.150  .../secrets/docusign-integration-key/...
r7azmi09  tp  SecretGet   203.0.113.150  .../secrets/archive-encryption-passphrase/...
r7azmi10  tp  process  curl.exe (parent w3wp.exe)  ...resource=https%3A%2F%2Fstorage.azure.com%2F
r7azmi10n tp  network  curl.exe  10.10.20.190 -> 169.254.169.254:80
r7azmi12  tp  Entra sign-in  [managedIdentity]  app-claims-vm01  ipAddress ""  Azure Storage
r7azmi13  tp  ListContainers  OAuth  RequesterObjectId e1acae2f-...  203.0.113.150:59292  stclaimsarchive
r7azmi14  tp  ListBlobs       OAuth  RequesterObjectId e1acae2f-...  203.0.113.150:50329  stclaimsarchive
r7azmi15  tp  GetBlob         OAuth  RequesterObjectId e1acae2f-...  203.0.113.150:52268  stclaimsarchive
r7azmi16  tp  GetBlob         OAuth  RequesterObjectId e1acae2f-...  203.0.113.150:63442  stclaimsarchive
r7azmi17  tp  Sentinel  "Managed identity of a VM used on Key Vault and Storage from a public address"
```

(The VM's private address is re-homed into the company's subnet and is the same value in the benign blob row
and in the endpoint rows' local address. The outside address is re-drawn per render.)

## Level 1: each log on its own

- Managed identity sign-in: `signInEventTypes` managedIdentity and `managedServiceIdentity` (msiType,
  associatedResourceId, federatedTokenId, federatedTokenIssuer) are Graph beta `signIn` fields. `ipAddress` is
  empty and there is no location or ASN: Microsoft states the address is excluded from these records.
  `clientCredentialType` is not printed (unverified for this record type).
- The endpoint rows show the request Microsoft documents for the instance metadata token endpoint: address,
  path, api-version and the `Metadata: true` header. It is the documented, legitimate way a workload gets its
  token; what makes it evidence is which process ran it.
- Key Vault and StorageBlobLogs rows: as verified for their own families. A managed identity is printed as an
  application: object id and appid, no UPN; `AuthorizationDetails` principal type ServicePrincipal.
- No Activity Log row exists, and none should: every operation in the story is a read on a data plane.

## Level 2: the logs as a story

**First sign; is the look-alike a trap?** The endpoint row (a web server worker starting `curl.exe` against the
metadata endpoint) or the Sentinel alert. The sign-in rows are a real trap: `r7azmi12` (attack) is identical to
`r7azmi01` (benign) apart from its id and time, and a blob read by this identity is what the application does
all day. Nothing in a sign-in row can separate them, which is the point the story teaches.

**Every step proven, pivots match?** Yes. One object id (`e1acae2f-...` in the render) is `servicePrincipalId`
on three sign-ins, the object id claim on four Key Vault rows, and `RequesterObjectId` plus the
`AuthorizationDetails` principal on five blob rows. `associatedResourceId` names the VM that is the host of the
endpoint rows. The public address is one value on the eight data-plane attack rows and the alert; the private
address is one value on the benign read and the endpoint network rows.

**Order possible?** Token request on the VM, sign-in record seconds later, use from outside three minutes
later; again for Storage. A token is used only after it is issued. 1.2 GB in four minutes is plausible from a
hosting provider.

**Contradictions?** Found and fixed during verification:
1. The process account was authored as an application pool identity, which the endpoint module printed as
   domain "iis nexacorp". It is now NT AUTHORITY\NETWORK SERVICE, which renders correctly.
2. The Key Vault and storage modules took the caller address from the authored raw block, so a private address
   stayed in the authoring subnet. Both now take the row's own address, which the engine re-homes.
3. An older scenario row authors an address on a managed identity sign-in. The Entra module leaves the address
   empty only where the row states none, so that row is unchanged (reported as unverified).

4. Two rows of the story read alike for the technical integrity gate (the two metadata connections, and the
   benign and the later Storage sign-in). Each sign-in's text now carries its correlation id and each connection
   its process id. The records themselves were already distinct.
5. The investigability gate read the `resource=` value of the token request as a host the command fetches from.
   The value is now URL-encoded, which is also how a query value is properly written.

## Solo twin how the web application was reached, and STORY says so. The alert's text
("while the same identity's requests otherwise come from the VM's private address") is shown by `r7azmi02`.

**Would the product raise this alert?** It is the organisation's own analytic. A Microsoft alert was not used:
ID Protection's workload identity detections do not cover managed identities (Microsoft's statement), and the
Key Vault alert `KV_UnusualAccessSuspiciousIP` could fit the vault part but not the whole.

## Solo twin

Rendered and read the same way. Every address is the VM's own private one (`10.10.20.2` in the render) on the
benign `PutBlob`, the endpoint network row and the three `SecretGet` rows. The only thing that ties a person to
the identity is the endpoint row's account (`k.ops`). The alert's `SecretsRead` 3 equals the three rows.

## Residual weaknesses

- The story needs endpoint telemetry on the VM. In an XDR session it renders as Defender for Endpoint rows.
- The command line on the endpoint rows is Microsoft's published sample request. It is shown as a trace, and it
  is also what every legitimate workload does through its SDK; the tell is the parent process.
- The first plan for this family (a user-assigned identity attached to a newly created container group) was
  dropped: no source shows the attachment as an Activity Log record, nor what `associatedResourceId` names for a
  user-assigned identity.

## Tell check (2026-11-30)

The tell check (`src/lib/qa/teamStoryTells.ts`) was run on this family's Team Training variant on 2026-11-30. Classification of every finding: `docs/team-stories/_qa/round7-tells.md`.

Result for this family's Team Training variant: no open finding on any company it lists (seed `tells-<story id>`). What the check compares and what it cannot see is in its file header. The two things it cannot see were read on the built timelines: no look-alike's explanation cites a ticket in the form the engine turns into a second ticket, and each of the story's ticket rows appears once.
