# Verification: cloud-azure-storage-exposure

Read from the rendered team timeline (`buildTeamTimeline`, story pinned, nexacorp, easy; rows found by
`answer.original_id`, records printed with `nativeView`). The round test renders both variants on nexacorp and
medcore with zero `validateNative` violations.

## The team variant as rendered (one line per row)

```
r7azst00 ServiceNow change_request CHG0064377
r7azst01 benign SetContainerACL  AccountKey key1(2D29BA38..)  Success           192.0.2.150:58307     "/stportalfiles/public-assets"
r7azst02 benign GetBlob          Anonymous                     AnonymousSuccess  192.0.2.30:64172      "/stportalfiles/public-assets/img/hero-banner.jpg"  284112
r7azst03 benign GetBlob          Anonymous                     AnonymousSuccess  192.0.2.31:53860      "/stportalfiles/public-assets/css/portal.css"      41208
r7azst04 tp     ListContainers   AccountKey key1(2D29BA38..)  Success           203.0.113.124:58890   "/stportalfiles"
r7azst05 tp     ListBlobs        AccountKey key1(2D29BA38..)  Success           203.0.113.124:52877   "/stportalfiles/statements"
r7azst06 tp     SetContainerACL  AccountKey key1(2D29BA38..)  Success           203.0.113.124:53530   "/stportalfiles/statements"
r7azst07 tp     ListBlobs        Anonymous                     AnonymousSuccess  198.51.100.244:51489  "/stportalfiles/statements"
r7azst08 tp     GetBlob          Anonymous                     AnonymousSuccess  198.51.100.244:60378  ".../statements/2026-10/index.csv"                 96412
r7azst09 tp     GetBlob          Anonymous                     AnonymousSuccess  198.51.100.244:51075  ".../statements/2026-10/statements-batch-01.zip"   18442880
r7azst10 tp     GetBlob          Anonymous                     AnonymousSuccess  198.51.100.244:58406  ".../statements/2026-10/statements-batch-02.zip"   17906112
r7azst11 tp     Defender for Cloud  Storage.Blob_AnonymousAccessAnomaly  severity Informational
```

(The two outside addresses are re-drawn per render by the engine; each stays one value across its rows.)

## Level 1: each log on its own

- Operation names `ListContainers`, `ListBlobs`, `GetBlob`, `SetContainerACL` and status messages `Success`,
  `AnonymousSuccess`, `SASSuccess` are Microsoft's (logged operations and status messages reference).
- Would the source record it: yes, all are blob service requests; StorageRead for the reads and lists,
  StorageWrite for `SetContainerACL`. Only with a diagnostic setting on the blob service.
- Fields: every key is a column of the StorageBlobLogs reference. An anonymous row has no `AuthenticationHash`
  and no Requester columns; an account key row has `key1(<64 hex>)`; a SAS row has
  `key1(...),SasSignature(...)`, the format Microsoft documents for `identity / tokenHash`. `CallerIpAddress`
  carries the port, `StatusCode` is a string, `ObjectKey` and `UserAgentHeader` are quoted.
- Activity rows of the solo twin: `listAccountSas/action` and `listServiceSas/action` are the action strings of
  the Storage permissions reference, printed upper case as Event Hub output does.
- The Defender alert's name, type, severity and tactic are Microsoft's, and its description is Microsoft's text.

## Level 2: the logs as a story

**First sign without knowing the answer; is the look-alike a trap?** The alert is Informational, so a Tier-1
who sorts by severity will not start there; the other way in is an anonymous `ListBlobs`. The trap holds on
both sides: `r7azst01` is the same `SetContainerACL` with the same key hash as `r7azst06`, and `r7azst02/03` are
the same anonymous `GetBlob` successes as `r7azst08` to `10`. Container name and address are the only tells.

**Every step proven, pivots match?** Yes. One `key1(...)` hash on rows 01, 04, 05, 06. One address on 04 to 06,
another on 07 to 11 (the alert's IP entity). `statements` in `ObjectKey` on 05 to 10. The claim "the container
became public at Container level" is proven by row 07 (an anonymous list succeeds), not by row 06.

**Order possible?** Key use, ACL write, then anonymous list seven minutes later, then three downloads, then the
alert. An anonymous read succeeds only after the ACL write. The alert comes after the reads.

**Contradictions?** None found in the render. Checked that the benign rows' addresses are not re-drawn into the
attacker's.

**Claims no row shows?** The row text of `r7azst06` says the record does not state the level, which is true of
the record. No description says "public" before row 07 shows it.

**Would the product raise this alert, with this wording?** `Storage.Blob_AnonymousAccessAnomaly`: "This storage
account was accessed without authentication, which is a change in the common access pattern. Read access to
this container is usually authenticated." That is the activity on `statements`. `Storage.Blob_OpenACL` was not
used because Microsoft's text says the change was made through the Azure portal, and here it was a script
with the key. Open point: the account already serves anonymous reads on another container; whether Defender's
baseline is per container (as the text "this container" suggests) cannot be confirmed from documentation.

## Solo twin

Rendered and read the same way. The auditor's SAS rows and the outside SAS rows carry the same `key1(...)` part
and two different `SasSignature(...)` hashes, which is the pivot the story is built on. The alert's `BlobsRead`
4 equals the four `GetBlob` rows from the second address. The user's UPN is one value on the sign-in and both
Activity rows.

## Residual weaknesses

- The benign `SetContainerACL` assumes the portal authenticates that call with the account key from the
  browser. Microsoft's two pages disagree on whether Entra authorisation is supported for this operation; key
  authentication is valid either way.
- No ordinary StorageBlobLogs traffic exists in the feed outside the story (and the one older story that uses
  this source). The story carries three benign rows of its own; background noise for the source belongs in the
  shared benign pools, which this batch did not touch.
- `SetContainerACL` and the SAS issuance carry no ATT&CK tag: no technique fits them precisely.

## Tell check (2026-11-30)

The tell check (`src/lib/qa/teamStoryTells.ts`) was run on this family's Team Training variant on 2026-11-30. Classification of every finding: `docs/team-stories/_qa/round7-tells.md`.

Result for this family's Team Training variant: no open finding on any company it lists (seed `tells-<story id>`). What the check compares and what it cannot see is in its file header. The two things it cannot see were read on the built timelines: no look-alike's explanation cites a ticket in the form the engine turns into a second ticket, and each of the story's ticket rows appears once.
