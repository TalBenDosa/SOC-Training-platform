# Azure Key Vault resource log (AuditEvent): log schema card

The data plane of a vault: who read, listed, wrote or deleted which secret, key or certificate, and from which
address. JSON-native. Checked 2026-11-29 against the sources below.

## 1. Official sources

- Azure Key Vault logging ("Interpret your Key Vault logs": the sample record, the field table and the
  operation names table): https://learn.microsoft.com/en-us/azure/key-vault/general/logging
- Monitoring data reference for Azure Key Vault (category `AuditEvent`, tables `AzureDiagnostics` and
  `AZKVAuditLogs`, the `AzureDiagnostics` columns that matter):
  https://learn.microsoft.com/en-us/azure/key-vault/general/monitor-key-vault-reference
- Monitor Azure Key Vault (sample KQL: `httpStatusCode_d`, `requestUri_s`, `clientInfo_s`, `CallerIPAddress`,
  operation `Authentication` with 401): https://learn.microsoft.com/en-us/azure/key-vault/general/monitor-key-vault
- Get Secret and Get Secrets REST operations (request URIs, the `id` of a secret, api-version `2025-07-01`):
  https://learn.microsoft.com/en-us/rest/api/keyvault/secrets/get-secret/get-secret and
  https://learn.microsoft.com/en-us/rest/api/keyvault/secrets/get-secrets/get-secrets
- Microsoft Sentinel analytic "Mass secret retrieval from Azure Key Vault" (the `AzureDiagnostics` identity
  columns): https://github.com/Azure/Azure-Sentinel (Solutions/Azure Key Vault/Analytic Rules/KeyvaultMassSecretRetrieval.yaml)
- Defender for Key Vault alert catalogue (`KV_*` alert types):
  https://learn.microsoft.com/en-us/azure/defender-for-cloud/alerts-azure-key-vault

## 2. Native format and delivery

- A vault writes nothing until a **diagnostic setting** sends category `AuditEvent` somewhere. Without one, a
  secret read leaves no record anywhere.
- To a storage account (container `insights-logs-auditevent`) or an Event Hub the record is the JSON below,
  wrapped as `{"records":[ ... ]}`. This is the shape the feed shows.
- To a Log Analytics workspace the same record lands in `AzureDiagnostics` (the XDR console's table), where
  nested fields become suffixed columns: `properties.requestUri` is `requestUri_s`, `properties.id` is `id_s`,
  `properties.clientInfo` is `clientInfo_s`, `properties.httpStatusCode` is `httpStatusCode_d`,
  `identity.claim.appid` is `identity_claim_appid_g`, the object id claim is
  `identity_claim_http_schemas_microsoft_com_identity_claims_objectidentifier_g` and the UPN claim is
  `identity_claim_http_schemas_xmlsoap_org_ws_2005_05_identity_claims_upn_s`. `callerIpAddress` is
  `CallerIPAddress`.
- Microsoft states the log is available at most 10 minutes after the operation.
- The **Activity Log** holds the vault's control plane only (`Microsoft.KeyVault/vaults/write`,
  `.../accessPolicies/write`, `.../delete`). `SecretGet` and `SecretList` are never Activity Log records.

## 3. Field reference

| Field | Type | Notes |
|---|---|---|
| `time` | string | UTC, 7 fractional digits. |
| `resourceId` | string | Always the vault's ARM id, upper case. |
| `operationName` | string | ObjectVerb. Vault: `Authentication`, `VaultGet`, `VaultPut`, `VaultDelete`, `VaultPatch`, `VaultRecover`. Secrets: `SecretSet`, `SecretGet`, `SecretUpdate`, `SecretDelete`, `SecretList`, `SecretListVersions`, `SecretPurge`, `SecretBackup`, `SecretRestore`, `SecretRecover`, `SecretGetDeleted`, `SecretListDeleted`. Keys: `KeyCreate`, `KeyGet`, `KeyList`, `KeySign`, `KeyDecrypt`, `KeyUnwrap` and the rest of Microsoft's table. Certificates: `CertificateGet`, `CertificateList` and the rest. |
| `operationVersion` | string | REST API version the client asked for (`2025-07-01` on the data plane today). |
| `category` | string | Always `AuditEvent`. |
| `resultType` | string | Result of the request (`Success`). |
| `resultSignature` | string | HTTP status text (`OK`, `Forbidden`). |
| `resultDescription` | string | Often empty. |
| `durationMs` | string | Service time in milliseconds. A string in Microsoft's sample. |
| `callerIpAddress` | string | The client's address. A caller that comes through a private endpoint shows its private address. |
| `correlationId` | string | Optional GUID the client passes; often empty. |
| `identity.claim` | object | Claims of the token presented. A user: object id, UPN and `appid` (the client application). A service principal or managed identity: object id and `appid`, no UPN. |
| `properties.clientInfo` | string | The client's user agent. |
| `properties.requestUri` | string | The exact request URI. |
| `properties.id` | string | The object returned: the secret, key or vault URI. On a `SecretGet` this is the secret and its version. |
| `properties.httpStatusCode` | number | 200, 403 and so on. |

## 4. Samples (fictional values)

### KV1. A service principal lists the vault's secrets
```json
{"time":"2026-11-20T02:14:07.3381204Z","resourceId":"/SUBSCRIPTIONS/11112222-3333-4444-5555-666677778888/RESOURCEGROUPS/RG-PAYMENTS-PROD/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/KV-PAYMENTS-PROD","operationName":"SecretList","operationVersion":"2025-07-01","category":"AuditEvent","resultType":"Success","resultSignature":"OK","resultDescription":"","durationMs":"41","callerIpAddress":"203.0.113.77","correlationId":"","identity":{"claim":{"http://schemas.microsoft.com/identity/claims/objectidentifier":"7d0c1e52-9a34-4b6f-8e21-5c40d3a9f718","appid":"2b8e6f04-51c7-4d9a-b3e0-9f61a7c4d825"}},"properties":{"clientInfo":"python-requests/2.32.3","requestUri":"https://kv-payments-prod.vault.azure.net/secrets?api-version=2025-07-01","id":"https://kv-payments-prod.vault.azure.net/","httpStatusCode":200}}
```

### KV2. The same principal reads one secret
```json
{"time":"2026-11-20T02:14:09.8120457Z","resourceId":"/SUBSCRIPTIONS/11112222-3333-4444-5555-666677778888/RESOURCEGROUPS/RG-PAYMENTS-PROD/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/KV-PAYMENTS-PROD","operationName":"SecretGet","operationVersion":"2025-07-01","category":"AuditEvent","resultType":"Success","resultSignature":"OK","resultDescription":"","durationMs":"23","callerIpAddress":"203.0.113.77","correlationId":"","identity":{"claim":{"http://schemas.microsoft.com/identity/claims/objectidentifier":"7d0c1e52-9a34-4b6f-8e21-5c40d3a9f718","appid":"2b8e6f04-51c7-4d9a-b3e0-9f61a7c4d825"}},"properties":{"clientInfo":"python-requests/2.32.3","requestUri":"https://kv-payments-prod.vault.azure.net/secrets/gateway-api-key/?api-version=2025-07-01","id":"https://kv-payments-prod.vault.azure.net/secrets/gateway-api-key/4387e9f3d6e14c459867679a90fd0f79","httpStatusCode":200}}
```

### KV3. A user reads the vault's properties through Resource Manager (Microsoft's own sample shape)
```json
{"time":"2026-11-20T09:32:01.2691226Z","resourceId":"/SUBSCRIPTIONS/11112222-3333-4444-5555-666677778888/RESOURCEGROUPS/RG-PAYMENTS-PROD/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/KV-PAYMENTS-PROD","operationName":"VaultGet","operationVersion":"2026-02-01","category":"AuditEvent","resultType":"Success","resultSignature":"OK","resultDescription":"","durationMs":"78","callerIpAddress":"192.0.2.150","correlationId":"","identity":{"claim":{"http://schemas.microsoft.com/identity/claims/objectidentifier":"d9da5048-2737-4770-bd64-0f3c1a2b4e55","http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn":"dana.levy@example.com","appid":"00001111-aaaa-2222-bbbb-3333cccc4444"}},"properties":{"clientInfo":"azure-resource-manager/2.0","requestUri":"https://management.azure.com/subscriptions/11112222-3333-4444-5555-666677778888/resourcegroups/rg-payments-prod/providers/Microsoft.KeyVault/vaults/kv-payments-prod?api-version=2026-02-01","id":"https://kv-payments-prod.vault.azure.net/","httpStatusCode":200}}
```

## 5. Investigation notes

- **Who:** `identity.claim` object id is the pivot to Entra (a user's id, a service principal's id). A UPN claim
  means a person's token; none means an application or a managed identity. `appid` is the client application.
- **Where from:** `callerIpAddress`. An application behind a private endpoint always shows the same private
  addresses, so the same identity from a public address is the thing to explain.
- **What was taken:** every `properties.id` of a successful `SecretGet` is a secret to rotate. The value is
  never logged, so the log proves a read, never what the reader did with it.
- **List then get:** `SecretList` followed by `SecretGet` on each name is how a whole vault is taken. An
  application that knows its secret's name has no need to list.
- **How access was gained:** on a vault that uses access policies, look in the **Activity Log** for
  `Microsoft.KeyVault/vaults/accessPolicies/write` or `vaults/write` shortly before. Contributor on the vault is
  enough to write a policy for oneself (Microsoft's own warning for the access policy model).
- Defender for Key Vault alerts that sit on this log: `KV_ListGetAnomaly` (Suspicious secret listing and query
  in a key vault), `KV_PutGetAnomaly` (Suspicious policy change and secret query in a key vault), `KV_AppAnomaly`,
  `KV_UserAnomaly`, `KV_OperationVolumeAnomaly`, `KV_UnusualAccessSuspiciousIP`. All Medium.

## 6. Fields that do NOT exist

- No secret value, no `secretValue`, no size of the value.
- No user display name and no group membership: only the token's claims.
- No `callerType`, `riskScore` or verdict of any kind.
- No `location` and no `level` on this record (the Activity Log has them; this log does not).
- `Microsoft.KeyVault/vaults/secrets/read` as an **Activity Log** record of a data-plane read is wrong: the
  older sample AZ1 of `cloud-azure-activity.md` shows one and should not be copied for a secret read.
- UNVERIFIED and therefore not emitted: `properties.isAccessPolicyMatch`, `properties.tlsVersion` and
  `properties.sku` (the `AzureDiagnostics` columns `isAccessPolicyMatch_b` and `tlsVersion_s` exist, the JSON
  spelling was not confirmed); the `resultType` string of a denied request; the record shape of
  `VaultAccessPolicyChangedEventGridNotification`.
