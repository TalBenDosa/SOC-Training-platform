# Azure Blob Storage resource log (StorageBlobLogs): log schema card

The data plane of a storage account: every request to the Blob service, how it was authenticated and from
which address. JSON-native. Checked 2026-11-29 against the sources below. (The older card
`cloud-azure-ai-storage.md` documents the same table for the RAG upload story; this card is the reference for
the `azure_storage` native module.)

## 1. Official sources

- StorageBlobLogs table reference (every column, type and description):
  https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/storagebloblogs
- Azure Blob Storage monitoring data reference (categories StorageRead / StorageWrite / StorageDelete, the
  resource log fields, `identity / type`, `identity / tokenHash`, the `Authentication` values AccountKey, SAS,
  DelegationSas, OAuth, Anonymous): https://learn.microsoft.com/en-us/azure/storage/blobs/monitor-blob-storage-reference
- Storage Analytics logged operations and status messages (operation names such as `GetBlob`, `ListBlobs`,
  `ListContainers`, `SetContainerACL`; status messages `Success`, `AnonymousSuccess`, `SASSuccess`):
  https://learn.microsoft.com/en-us/rest/api/storageservices/storage-analytics-logged-operations-and-status-messages
- Configure anonymous read access (account setting AllowBlobPublicAccess, container levels Private / Blob /
  Container): https://learn.microsoft.com/en-us/azure/storage/blobs/anonymous-read-access-configure
- Set Container ACL (request URI `?restype=container&comp=acl`, the level travels in the
  `x-ms-blob-public-access` header): https://learn.microsoft.com/en-us/rest/api/storageservices/set-container-acl
- Shared access signatures overview (user delegation, service and account SAS; which key secures each):
  https://learn.microsoft.com/en-us/azure/storage/common/storage-sas-overview
- Defender for Storage alert catalogue (`Storage.Blob_*` alert types):
  https://learn.microsoft.com/en-us/azure/defender-for-cloud/alerts-azure-storage

## 2. Native format and delivery

- A storage account writes nothing about its data plane until a **diagnostic setting on the blob service**
  sends StorageRead, StorageWrite and StorageDelete somewhere. Reads are the noisiest and the one most often
  left off; without StorageRead a download leaves no record.
- To a Log Analytics workspace the record is a row of **StorageBlobLogs**, the shape shown here and the XDR
  console's table. To an Event Hub or a storage account the same record is nested JSON with camel-case names
  (`operationName`, `identity.type`, `identity.tokenHash`, `properties.accountName` ...). Microsoft notes the
  field names differ between the two; this platform shows the table's names.
- The **Activity Log** holds the control plane only: `Microsoft.Storage/storageAccounts/write` (which is how
  AllowBlobPublicAccess or the firewall changes), `.../listKeys/action`, `.../listAccountSas/action`,
  `.../listServiceSas/action`, `.../regenerateKey/action`. A blob read or a container ACL change made on the
  data plane is never an Activity Log record.

## 3. Field reference (the columns that carry an investigation)

| Column | Type | Notes |
|---|---|---|
| `TimeGenerated` | datetime | When storage received the request. |
| `AccountName` | string | Storage account. |
| `Category` | string | `StorageRead`, `StorageWrite`, `StorageDelete`. |
| `OperationName` | string | REST operation: `ListContainers`, `ListBlobs`, `GetBlob`, `GetBlobProperties`, `GetContainerACL`, `SetContainerACL`, `PutBlob`, `DeleteBlob`, `GetUserDelegationKey` and the rest of Microsoft's list. |
| `StatusCode` | string | HTTP status, as a string. |
| `StatusText` | string | `Success`, `AnonymousSuccess`, `SASSuccess`, or an error code. |
| `CallerIpAddress` | string | Address **and port**: `203.0.113.47:52114`. |
| `AuthenticationType` | string | `Anonymous`, `AccountKey`, `SAS`, `DelegationSas`, `OAuth`. |
| `AuthenticationHash` | string | Account key: `key1(<SHA-256 of the key>)`. SAS: `key1(<hash of the key>),SasSignature(<hash of the token>)`. OAuth: the hash of the token. Absent on an anonymous request. |
| `RequesterObjectId`, `RequesterTenantId`, `RequesterAppId`, `RequesterAudience`, `RequesterTokenIssuer`, `RequesterUpn` | string | OAuth requests only. `RequesterUpn` only for a person. |
| `AuthorizationDetails` | dynamic | OAuth: the RBAC action, role definition, role assignment and principal that allowed the request. |
| `Uri` | string | The request URI. |
| `ObjectKey` | string | The object, in quotes: `"/account/container/blob"`. |
| `UserAgentHeader` | string | The User-Agent, in quotes. |
| `RequestBodySize`, `ResponseBodySize`, `RequestHeaderSize`, `ResponseHeaderSize`, `ContentLengthHeader` | long | Bytes. `ResponseBodySize` of a `GetBlob` is what left the account. |
| `DurationMs`, `ServerLatencyMs` | real | Milliseconds. |
| `ServiceType`, `Protocol`, `TlsVersion`, `Location`, `SchemaVersion`, `CorrelationId` | string | `blob`, `HTTPS`, `TLS 1.3`, the region, `1.0`, a GUID per request. |
| `Type` | string | `StorageBlobLogs`. |
| `_ResourceId` | string | `/subscriptions/.../storageaccounts/<account>/blobservices/default`. |

## 4. Samples (fictional values)

### ST1. Anonymous download from a public container
```json
{"TimeGenerated":"2026-11-21T02:31:44.118Z","AccountName":"stwebshopmedia","Category":"StorageRead","OperationName":"GetBlob","StatusCode":"200","StatusText":"AnonymousSuccess","CallerIpAddress":"198.51.100.61:50844","AuthenticationType":"Anonymous","Uri":"https://stwebshopmedia.blob.core.windows.net/order-exports/2026-10-orders.csv","Type":"StorageBlobLogs","OperationVersion":"2022-11-02","DurationMs":212,"ServerLatencyMs":18,"ObjectKey":"\"/stwebshopmedia/order-exports/2026-10-orders.csv\"","UserAgentHeader":"\"python-requests/2.32.3\"","RequestBodySize":0,"ResponseBodySize":8421776,"ServiceType":"blob","Protocol":"HTTPS","TlsVersion":"TLS 1.3","CorrelationId":"3f1c0a52-6b7e-4d19-9c2a-51e0b7d4a863","Location":"westeurope","SchemaVersion":"1.0","SourceSystem":"Azure","_ResourceId":"/subscriptions/11112222-3333-4444-5555-666677778888/resourcegroups/rg-webshop-data/providers/microsoft.storage/storageaccounts/stwebshopmedia/blobservices/default"}
```

### ST2. Container ACL set with the account key
```json
{"TimeGenerated":"2026-11-21T02:24:09.502Z","AccountName":"stwebshopmedia","Category":"StorageWrite","OperationName":"SetContainerACL","StatusCode":"200","StatusText":"Success","CallerIpAddress":"203.0.113.47:52114","AuthenticationType":"AccountKey","AuthenticationHash":"key1(5F2C0D1B9A7E4C3D8B6A1F0E9D8C7B6A5F4E3D2C1B0A9F8E7D6C5B4A39281706)","Uri":"https://stwebshopmedia.blob.core.windows.net/order-exports?restype=container&comp=acl","Type":"StorageBlobLogs","OperationVersion":"2022-11-02","DurationMs":31,"ServerLatencyMs":22,"ObjectKey":"\"/stwebshopmedia/order-exports\"","UserAgentHeader":"\"python-requests/2.32.3\"","RequestBodySize":0,"ResponseBodySize":0,"ServiceType":"blob","Protocol":"HTTPS","TlsVersion":"TLS 1.3","CorrelationId":"8a4e7c10-2d35-4b9f-a1c6-0e7d93b52f48","Location":"westeurope","SchemaVersion":"1.0","SourceSystem":"Azure","_ResourceId":"/subscriptions/11112222-3333-4444-5555-666677778888/resourcegroups/rg-webshop-data/providers/microsoft.storage/storageaccounts/stwebshopmedia/blobservices/default"}
```

### ST3. A person reads a blob with an Entra token (OAuth)
```json
{"TimeGenerated":"2026-11-21T09:12:30.004Z","AccountName":"stfinanceexports","Category":"StorageRead","OperationName":"GetBlob","StatusCode":"200","StatusText":"Success","CallerIpAddress":"192.0.2.150:61022","AuthenticationType":"OAuth","Uri":"https://stfinanceexports.blob.core.windows.net/month-end/2026-10-ledger.xlsx","Type":"StorageBlobLogs","OperationVersion":"2022-11-02","DurationMs":96,"ServerLatencyMs":14,"RequesterObjectId":"d9da5048-2737-4770-bd64-0f3c1a2b4e55","RequesterTenantId":"aaaabbbb-0000-cccc-1111-dddd2222eeee","RequesterAppId":"04b07795-8ddb-461a-bbee-02f9e1bf7b46","RequesterAudience":"https://storage.azure.com/","RequesterTokenIssuer":"https://sts.windows.net/aaaabbbb-0000-cccc-1111-dddd2222eeee/","RequesterUpn":"dana.levy@example.com","AuthorizationDetails":[{"action":"Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read","roleAssignmentId":"00aa00aa-bb11-cc22-dd33-44ee44ee44ee","roleDefinitionId":"2a2b9908-6ea1-4ae2-8e65-a410df84e7d1","principals":[{"id":"d9da5048-2737-4770-bd64-0f3c1a2b4e55","type":"User"}],"type":"RBAC","result":"Granted","reason":"Policy"}],"ObjectKey":"\"/stfinanceexports/month-end/2026-10-ledger.xlsx\"","UserAgentHeader":"\"python/3.12.7 (Windows-10-10.0.22631-SP0) AZURECLI/2.67.0 (MSI)\"","RequestBodySize":0,"ResponseBodySize":412880,"ServiceType":"blob","Protocol":"HTTPS","TlsVersion":"TLS 1.3","CorrelationId":"c05b7e21-94a3-4f6d-8b1e-7a2d40c9e316","Location":"westeurope","SchemaVersion":"1.0","SourceSystem":"Azure","_ResourceId":"/subscriptions/11112222-3333-4444-5555-666677778888/resourcegroups/rg-finance-data/providers/microsoft.storage/storageaccounts/stfinanceexports/blobservices/default"}
```

### ST4. A blob read with a shared access signature
```json
{"TimeGenerated":"2026-11-21T22:05:17.730Z","AccountName":"stfinanceexports","Category":"StorageRead","OperationName":"GetBlob","StatusCode":"200","StatusText":"SASSuccess","CallerIpAddress":"198.51.100.62:44310","AuthenticationType":"SAS","AuthenticationHash":"key1(0A0BE8AADA354F19722ED12342443F0DC8FAF3E6CF8C8AD805DE6D563E0E5F8A),SasSignature(04D64C2B3A704145C9F1664F201123467A74D72DA72751A9137DDAA732FA03CF)","Uri":"https://stfinanceexports.blob.core.windows.net/month-end/2026-10-ledger.xlsx","Type":"StorageBlobLogs","OperationVersion":"2022-11-02","DurationMs":140,"ServerLatencyMs":16,"ObjectKey":"\"/stfinanceexports/month-end/2026-10-ledger.xlsx\"","UserAgentHeader":"\"python-requests/2.32.3\"","RequestBodySize":0,"ResponseBodySize":412880,"ServiceType":"blob","Protocol":"HTTPS","TlsVersion":"TLS 1.3","CorrelationId":"71d0a9c4-3e58-4b27-9f60-2c8b15e7d094","Location":"westeurope","SchemaVersion":"1.0","SourceSystem":"Azure","_ResourceId":"/subscriptions/11112222-3333-4444-5555-666677778888/resourcegroups/rg-finance-data/providers/microsoft.storage/storageaccounts/stfinanceexports/blobservices/default"}
```

## 5. Investigation notes

- **Anonymous means public.** `AuthenticationType` Anonymous with `StatusText` AnonymousSuccess is only possible
  on a container whose access level allows it. An anonymous `ListBlobs` success means level Container.
- **The level is not in the log.** `SetContainerACL` carries the level in a request header that is not logged.
  The record proves the ACL was written, by whom or with which key, and from where. What it was set to is
  proven by the requests that follow.
- **A key names nobody.** `AuthenticationType` AccountKey has no requester at all. The pivots are the address,
  the user agent and `AuthenticationHash`: `key1(...)` or `key2(...)` says which key, and its hash is the same
  for every holder of that key. Who obtained the key is an **Activity Log** question (`listKeys/action`).
- **A SAS names nobody either, but it names itself.** Every request made with one token carries the same
  `SasSignature(...)` hash. `key1(...)` in front of it says which account key signed the token: regenerating
  that key kills the token.
- **Volume:** sum `ResponseBodySize` of `GetBlob` per address for what left the account.
- **The port is part of `CallerIpAddress`:** split on `:` before comparing with other logs.
- Defender for Storage alerts that sit on this log: `Storage.Blob_AnonymousAccessAnomaly` (Unusual
  unauthenticated access to a storage container, Informational), `Storage.Blob_OpenACL` (access level changed
  to allow unauthenticated public access, Medium; Microsoft's text says the change was made through the Azure
  portal), `Storage.Blob_OpenContainersScanning.SuccessfulDiscovery`, `Storage.Blob_AccountSas.UnusualExternalAccess`
  (Informational), `Storage.Blob_DataExfiltration.AmountOfDataAnomaly`.

## 6. Fields that do NOT exist

- No blob content, no key, no SAS token, no container access level.
- No `RequesterUpn`, `RequesterObjectId` or `AuthorizationDetails` on an Anonymous, AccountKey or SAS request.
- No `ClientIp` column: the address is inside `CallerIpAddress` with its port.
- No verdict, no `IsPublic`, no `Sensitivity` column (sensitivity context is in a Defender alert, never here).
- `RequesterTenantId` is the Entra tenant, never the subscription id.
- UNVERIFIED and therefore not emitted: how a SAS query string is printed in `Uri` (the rows print the URI
  without its query); the `StatusText` and `StatusCode` of a denied anonymous request; values of
  `TrafficClassification` and `SasExpiryStatus`.
