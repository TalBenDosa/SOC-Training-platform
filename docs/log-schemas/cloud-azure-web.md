# Azure web tier resource logs (Front Door, API Management, App Service): log schema card

Requests that reach a company's web front end on Azure. JSON-native. Checked 2026-12-12 against the sources below.
Modules: `azure_frontdoor`, `azure_apim`, `azure_appservice` (src/lib/logs/native/sources/azure_web.ts). The row's
product (vendor) or the table it names picks the module.

## 1. Official sources

- Front Door access log properties: https://learn.microsoft.com/en-us/azure/frontdoor/monitor-front-door#access-log
- Front Door resource log categories and their table (AzureDiagnostics): https://learn.microsoft.com/en-us/azure/frontdoor/monitor-front-door-reference#resource-logs
- ApiManagementGatewayLogs columns: https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/apimanagementgatewaylogs
- AppServiceHTTPLogs columns: https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/appservicehttplogs

## 2. Native format and delivery

- None of the three writes a request anywhere until a diagnostic setting sends its resource log category
  (FrontDoorAccessLog, GatewayLogs, AppServiceHTTPLogs) to a destination.
- The **Activity Log** records only their control plane (a profile, an API or a site created, changed or deleted).
  A request through them is never an Activity Log record: before this card the platform rendered these rows with
  the Activity Log module, which had no record for them.
- Front Door (Standard / Premium) has no resource-specific table: in Log Analytics its access log lands in
  AzureDiagnostics with suffixed columns (`clientIp_s`, `requestUri_s` ...). The platform shows the record as the
  diagnostic setting exports it (`time`, `resourceId`, `category`, `operationName`, `properties`), whose property
  names are the documented ones in camel case. Every property value is a string, sizes and seconds included.
- API Management and App Service write resource-specific tables: the row is shown with the table's own columns.

## 3. Fields

| Service | Fields an investigation reads |
|---|---|
| Front Door | `properties.clientIp` (from X-Forwarded-For when present), `socketIp`, `clientPort`, `httpMethod`, `requestUri` (scheme, host, port, path and query), `hostName`, `userAgent`, `httpStatusCode`, `requestBytes`, `responseBytes`, `timeTaken` (seconds), `trackingReference` (also the X-Azure-Ref header), `pop`, `routeName`, `originName`, `cacheStatus`, `errorInfo` |
| API Management | `CallerIpAddress`, `Method`, `Url`, `ApimSubscriptionId` (the key the call was made with), `ApiId`, `OperationId`, `ResponseCode`, `BackendResponseCode`, `IsRequestSuccess`, `RequestSize`, `ResponseSize`, `TotalTime`, `BackendTime` (ms), `BackendUrl`, `LastErrorReason`, `CorrelationId`, `Region`; bodies (`RequestBody`, `BackendResponseBody`) only when the diagnostic setting logs them |
| App Service | `CIp`, `CsHost`, `CsMethod`, `CsUriStem`, `CsUriQuery`, `ScStatus`, `CsBytes`, `ScBytes`, `TimeTaken` (ms), `UserAgent`, `Result`, `SPort`, `CsUsername` |

Not in these records: the request body (except API Management when configured), the authenticated person (except
App Service `CsUsername` with built-in authentication), and anything the backend did afterwards.

## 4. Samples

### 4.1 FrontDoorAccessLog

```json
{
  "time": "2026-10-28T03:13:02.4170000Z",
  "resourceId": "/SUBSCRIPTIONS/6520FE69-D6C6-4E52-8176-65C603017A8A/RESOURCEGROUPS/RG-PORTAL-WEB/PROVIDERS/MICROSOFT.CDN/PROFILES/AFD-PORTAL",
  "category": "FrontDoorAccessLog",
  "operationName": "Microsoft.Cdn/Profiles/AccessLog/Write",
  "properties": {
    "trackingReference": "20261028T031302Z-02295246948336266d24",
    "httpMethod": "POST",
    "httpVersion": "1.1.0.0",
    "requestUri": "https://api.nexacorp.com:443/v1/risk-score/explain",
    "hostName": "api.nexacorp.com",
    "requestBytes": "1415",
    "responseBytes": "2207",
    "userAgent": "aiohttp/3.10.5 Python/3.12",
    "clientIp": "198.51.100.162",
    "clientPort": "64696",
    "socketIp": "198.51.100.162",
    "timeTaken": "0.920",
    "requestProtocol": "HTTPS",
    "securityProtocol": "TLSv1.2",
    "endpoint": "afd-portal-e7f2.z01.azurefd.net",
    "httpStatusCode": "200",
    "pop": "AMS",
    "cacheStatus": "CACHE_NOCONFIG",
    "errorInfo": "NoError",
    "originName": "app-portal-weu.azurewebsites.net",
    "routeName": "route-api"
  }
}
```

### 4.2 ApiManagementGatewayLogs

```json
{
  "TimeGenerated": "2026-10-28T03:13:02.865Z",
  "Type": "ApiManagementGatewayLogs",
  "_ResourceId": "/subscriptions/6520fe69-d6c6-4e52-8176-65c603017a8a/resourcegroups/rg-portal-web/providers/microsoft.apimanagement/service/apim-partner-weu",
  "Category": "GatewayLogs",
  "OperationName": "Microsoft.ApiManagement/GatewayLogs",
  "Method": "POST",
  "Url": "https://api.nexacorp.com/v1/risk-score/explain",
  "CallerIpAddress": "198.51.100.162",
  "ResponseCode": 200,
  "IsRequestSuccess": true,
  "CorrelationId": "49a3e72f571838e245c5714fe8cdf517",
  "ApimSubscriptionId": "partner-meridian",
  "ApiId": "risk-score-v1",
  "OperationId": "explain",
  "BackendResponseCode": 200,
  "RequestSize": 1415,
  "ResponseSize": 2207,
  "TotalTime": 880,
  "Region": "West Europe",
  "SourceSystem": "Azure"
}
```

### 4.3 AppServiceHTTPLogs

```json
{
  "TimeGenerated": "2026-10-26T09:08:40.520Z",
  "Type": "AppServiceHTTPLogs",
  "_ResourceId": "/subscriptions/6520fe69-d6c6-4e52-8176-65c603017a8a/resourcegroups/rg-portal-web/providers/microsoft.web/sites/app-portal-weu",
  "CsHost": "app-portal-weu.azurewebsites.net",
  "CsMethod": "GET",
  "CsUriStem": "/internal/records",
  "CIp": "203.0.113.48",
  "ScStatus": 200,
  "Result": "Success",
  "CsUriQuery": "accountId=*&limit=500",
  "SPort": "443",
  "CsBytes": 412,
  "ScBytes": 884120,
  "TimeTaken": 1840,
  "UserAgent": "assistant-tools/1.8",
  "SourceSystem": "Azure"
}
```
