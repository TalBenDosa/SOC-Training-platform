/**
 * Azure web tier resource logs: Front Door, API Management and App Service (card: docs/log-schemas/cloud-azure-web.md).
 *
 * The Activity Log records only the control plane of these services (a profile, an API or a site created, changed or
 * deleted). A request a client sends through them is recorded in the service's own resource log, which a diagnostic
 * setting sends to Log Analytics. Each service is its own module here, picked by the row's product (vendor) or by the
 * table it names:
 *
 *  - Azure Front Door (Standard / Premium): category FrontDoorAccessLog. It lands in AzureDiagnostics (there is no
 *    resource-specific table), and it is shown as the resource log record a diagnostic setting exports:
 *    `time`, `resourceId`, `category`, `operationName` and the access log properties under `properties`.
 *    Property list: https://learn.microsoft.com/en-us/azure/frontdoor/monitor-front-door#access-log
 *    Table: https://learn.microsoft.com/en-us/azure/frontdoor/monitor-front-door-reference#resource-logs
 *  - API Management: the ApiManagementGatewayLogs table (resource-specific mode), one row per gateway request.
 *    Columns: https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/apimanagementgatewaylogs
 *  - App Service: the AppServiceHTTPLogs table, one row per HTTP request the site's front end received.
 *    Columns: https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/appservicehttplogs
 *
 * Not in these records: who the caller is beyond an address (Front Door and App Service), the request body (API
 * Management logs bodies only when the diagnostic setting asks for them), and anything the backend did afterwards.
 */
import type { TelemetryEvent } from "@/lib/sim/types";
import type { KindSchema, NativeCtx, NativeLog, NativeSource, UseCase } from "../types";
import { COMPANY_PROFILES } from "@/lib/sim/companyProfilesMeta";

type Rec = Record<string, unknown>;
export type AzureWebService = "azure_frontdoor" | "azure_apim" | "azure_appservice";

const str = (v: unknown) => (typeof v === "string" && v !== "" ? v : typeof v === "number" ? String(v) : undefined);
const num = (v: unknown) => { const n = typeof v === "number" ? v : typeof v === "string" && v.trim() !== "" ? Number(v) : NaN; return Number.isFinite(n) ? n : undefined; };

/** Which web tier service wrote this row, by its product name or by the table / category it names. */
export function azureWebServiceOf(ev: TelemetryEvent): AzureWebService | null {
  if ((ev.source as string) !== "cloud_azure") return null;
  const v = (ev.vendor ?? "").toLowerCase();
  const r = (ev.raw ?? {}) as Rec;
  if (/azure front door/.test(v) || r.category === "FrontDoorAccessLog") return "azure_frontdoor";
  if (/azure api management/.test(v) || r.Type === "ApiManagementGatewayLogs") return "azure_apim";
  if (/azure app service/.test(v) || r.Type === "AppServiceHTTPLogs") return "azure_appservice";
  return null;
}

/** The authored resource id with the rendering tenant's subscription (the casing kept as authored). */
function resourceIdFor(authored: string | undefined, ctx: NativeCtx, fallback: string): string {
  const id = authored && /\/subscriptions\//i.test(authored) ? authored : fallback;
  return id.replace(/(\/subscriptions\/)([^/]+)/i, (_m, p: string, s: string) => `${p}${s === s.toUpperCase() ? ctx.tenant.azureSubscriptionId.toUpperCase() : ctx.tenant.azureSubscriptionId}`);
}

function urlParts(ev: TelemetryEvent): { host?: string; path?: string; query?: string; url?: string } {
  const u = ev.network?.url;
  if (!u) return {};
  try { const p = new URL(u); return { host: p.hostname, path: p.pathname, query: p.search.replace(/^\?/, ""), url: u }; } catch { return { url: u }; }
}

// ── Azure Front Door: FrontDoorAccessLog ─────────────────────────────────────

const FD_PROPS = ["trackingReference", "httpMethod", "httpVersion", "requestUri", "hostName", "requestBytes", "responseBytes", "userAgent", "clientIp", "clientPort",
  "socketIp", "timeTaken", "requestProtocol", "securityProtocol", "securityCipher", "endpoint", "httpStatusCode", "pop", "cacheStatus", "matchedRulesSetName", "routeName",
  "referer", "timeToFirstByte", "errorInfo", "originUrl", "originIp", "originName", "result", "sni"];
const FD_REQUIRED = ["time", "resourceId", "category", "operationName", ...["trackingReference", "httpMethod", "requestUri", "hostName", "clientIp", "httpStatusCode", "pop", "endpoint"].map(p => `properties.${p}`)];
const FD_KIND: KindSchema = { required: FD_REQUIRED, optional: FD_PROPS.map(p => `properties.${p}`).filter(p => !FD_REQUIRED.includes(p)) };

export function frontDoorKindOf(r: Rec): string | null {
  return r.category === "FrontDoorAccessLog" && r.properties && typeof r.properties === "object" ? "FrontDoorAccessLog" : null;
}

/**
 * The Front Door edge (`pop`) that served a client: the PoP nearest to it. The site's users sit around the company's
 * head office, so the PoP comes from the edge sites of that region (real Front Door PoP codes), picked once per
 * client address so one client always lands on the same edge. Keyed on the head office city, else the server zone.
 */
const FD_POPS: Record<string, string[]> = {
  London: ["LON", "LON", "DUB"], Amsterdam: ["AMS", "AMS", "FRA"], Frankfurt: ["FRA", "FRA", "AMS"], Berlin: ["BER", "FRA", "FRA"],
  Zurich: ["ZRH", "ZRH", "FRA"], "Tel Aviv": ["TLV", "TLV", "MRS"],
};
function frontDoorPop(ctx: NativeCtx, clientIp: string): string {
  const hq = COMPANY_PROFILES.find(c => c.id === ctx.companyId)?.hq?.split(",")[0]?.trim();
  const zoneCity = ctx.timeZone.split("/")[1]?.replace(/_/g, " ");
  const pops = (hq && FD_POPS[hq]) || (zoneCity && FD_POPS[zoneCity]) || ["AMS", "FRA", "LON"];
  return pops[ctx.int(`afdpop:${clientIp}`, 0, pops.length - 1)];
}

function frontDoor(ev: TelemetryEvent, ctx: NativeCtx): NativeLog | null {
  if (azureWebServiceOf(ev) !== "azure_frontdoor") return null;
  const timeMs = Date.parse(ev.ts);
  if (!Number.isFinite(timeMs)) return null;
  const r = (ev.raw ?? {}) as Rec;
  const p = (k: string) => r[`properties.${k}`] ?? (r.properties as Rec | undefined)?.[k];
  const u = urlParts(ev);
  const host = str(p("hostName")) ?? u.host;
  const uri = str(p("requestUri")) ?? (u.host ? `https://${u.host}:443${u.path ?? "/"}${u.query ? `?${u.query}` : ""}` : undefined);
  const ip = ev.src_ip ?? str(p("clientIp"));
  const method = str(p("httpMethod")) ?? ev.network?.method;
  const status = str(p("httpStatusCode")) ?? (ev.network?.status !== undefined ? String(ev.network.status) : undefined);
  if (!host || !uri || !ip || !method || !status) return null;
  const props: Rec = {};
  for (const k of FD_PROPS) { const v = str(p(k)); if (v !== undefined) props[k] = v; }
  // The access log's values are strings (sizes and seconds too), as the export writes them.
  Object.assign(props, {
    trackingReference: props.trackingReference ?? `${new Date(timeMs).toISOString().replace(/[-:]/g, "").slice(0, 15)}Z-${ctx.hex(`${ev.id}:afdref`, 20)}`,
    httpMethod: method, requestUri: uri, hostName: host, clientIp: ip, httpStatusCode: status,
    socketIp: ev.src_ip ?? props.socketIp ?? ip,
    pop: props.pop ?? frontDoorPop(ctx, ip),
    endpoint: props.endpoint ?? `afd-${ctx.org}-${ctx.hex(`${ctx.companyId}:afd`, 4)}.z01.azurefd.net`,
  });
  if (ev.network?.user_agent && !props.userAgent) props.userAgent = ev.network.user_agent;
  const record: Rec = {
    time: new Date(timeMs).toISOString(),
    resourceId: resourceIdFor(str(r.resourceId), ctx, `/SUBSCRIPTIONS/${ctx.tenant.azureSubscriptionId}/RESOURCEGROUPS/RG-WEB/PROVIDERS/MICROSOFT.CDN/PROFILES/AFD-${ctx.org.toUpperCase()}`),
    category: "FrontDoorAccessLog",
    operationName: "Microsoft.Cdn/Profiles/AccessLog/Write",
    properties: props,
  };
  return { sourceId: "azure_frontdoor", kind: "FrontDoorAccessLog", format: "json", record, timeMs };
}

// ── API Management: ApiManagementGatewayLogs ─────────────────────────────────

const APIM_REQUIRED = ["TimeGenerated", "Type", "_ResourceId", "Category", "OperationName", "Method", "Url", "CallerIpAddress", "ResponseCode", "IsRequestSuccess", "CorrelationId"];
const APIM_OPTIONAL = ["ApiId", "ApimSubscriptionId", "ApiRevision", "BackendId", "BackendMethod", "BackendProtocol", "BackendRequestBody", "BackendRequestHeaders", "BackendResponseBody",
  "BackendResponseCode", "BackendResponseHeaders", "BackendTime", "BackendUrl", "Cache", "CacheTime", "ClientProtocol", "ClientTime", "ClientTlsVersion", "Errors",
  "LastErrorElapsed", "LastErrorMessage", "LastErrorReason", "LastErrorScope", "LastErrorSection", "LastErrorSource", "OperationId", "ProductId", "Region", "RequestBody",
  "RequestHeaders", "RequestSize", "ResponseBody", "ResponseHeaders", "ResponseSize", "SourceSystem", "TotalTime", "UserId"];
const APIM_INT = new Set(["ResponseCode", "BackendResponseCode", "RequestSize", "ResponseSize", "BackendTime", "CacheTime", "ClientTime", "TotalTime", "LastErrorElapsed"]);
const APIM_DYNAMIC = new Set(["BackendRequestHeaders", "BackendResponseHeaders", "Errors", "RequestHeaders", "ResponseHeaders"]);
const APIM_KIND: KindSchema = { required: APIM_REQUIRED, optional: APIM_OPTIONAL, openPrefixes: [...APIM_DYNAMIC] };

export function apimKindOf(r: Rec): string | null { return r.Type === "ApiManagementGatewayLogs" ? "ApiManagementGatewayLogs" : null; }

function apim(ev: TelemetryEvent, ctx: NativeCtx): NativeLog | null {
  if (azureWebServiceOf(ev) !== "azure_apim") return null;
  const timeMs = Date.parse(ev.ts);
  if (!Number.isFinite(timeMs)) return null;
  const r = (ev.raw ?? {}) as Rec;
  const url = str(r.Url) ?? ev.network?.url;
  const method = str(r.Method) ?? ev.network?.method;
  const ip = ev.src_ip ?? str(r.CallerIpAddress);
  const code = num(r.ResponseCode) ?? num(ev.network?.status);
  if (!url || !method || !ip || code === undefined) return null;
  const record: Rec = {
    TimeGenerated: new Date(timeMs).toISOString(),
    Type: "ApiManagementGatewayLogs",
    _ResourceId: resourceIdFor(str(r._ResourceId), ctx, `/subscriptions/${ctx.tenant.azureSubscriptionId}/resourcegroups/rg-web/providers/microsoft.apimanagement/service/apim-${ctx.org}`),
    Category: "GatewayLogs",
    OperationName: "Microsoft.ApiManagement/GatewayLogs",
    Method: method, Url: url, CallerIpAddress: ip, ResponseCode: code,
    IsRequestSuccess: typeof r.IsRequestSuccess === "boolean" ? r.IsRequestSuccess : code < 400,
    CorrelationId: str(r.CorrelationId) ?? ctx.hex(`${ev.id}:apimcorr`, 32),
  };
  for (const k of APIM_OPTIONAL) {
    const v = r[k];
    if (v === undefined || v === null || v === "") continue;
    if (APIM_INT.has(k)) { const n = num(v); if (n !== undefined) record[k] = n; continue; }
    record[k] = APIM_DYNAMIC.has(k) ? v : String(v);
  }
  record.SourceSystem = "Azure";
  return { sourceId: "azure_apim", kind: "ApiManagementGatewayLogs", format: "json", record, timeMs };
}

// ── App Service: AppServiceHTTPLogs ──────────────────────────────────────────

const APP_REQUIRED = ["TimeGenerated", "Type", "_ResourceId", "CsHost", "CsMethod", "CsUriStem", "CIp", "ScStatus", "Result"];
const APP_OPTIONAL = ["ComputerName", "Cookie", "CsBytes", "CsUriQuery", "CsUsername", "Referer", "ScBytes", "ScSubStatus", "ScWin32Status", "SourceSystem", "SPort", "TimeTaken", "UserAgent"];
const APP_INT = new Set(["CsBytes", "ScBytes", "ScStatus", "TimeTaken"]);
const APP_KIND: KindSchema = { required: APP_REQUIRED, optional: APP_OPTIONAL };

export function appServiceKindOf(r: Rec): string | null { return r.Type === "AppServiceHTTPLogs" ? "AppServiceHTTPLogs" : null; }

function appService(ev: TelemetryEvent, ctx: NativeCtx): NativeLog | null {
  if (azureWebServiceOf(ev) !== "azure_appservice") return null;
  const timeMs = Date.parse(ev.ts);
  if (!Number.isFinite(timeMs)) return null;
  const r = (ev.raw ?? {}) as Rec;
  const u = urlParts(ev);
  const site = /\/sites\/([^/]+)/i.exec(str(r._ResourceId) ?? "")?.[1];
  const host = str(r.CsHost) ?? u.host ?? (site ? `${site}.azurewebsites.net` : undefined);
  const stem = str(r.CsUriStem) ?? u.path;
  const method = str(r.CsMethod) ?? ev.network?.method;
  const ip = ev.src_ip ?? str(r.CIp);
  const status = num(r.ScStatus) ?? num(ev.network?.status);
  if (!host || !stem || !method || !ip || status === undefined) return null;
  const record: Rec = {
    TimeGenerated: new Date(timeMs).toISOString(),
    Type: "AppServiceHTTPLogs",
    _ResourceId: resourceIdFor(str(r._ResourceId), ctx, `/subscriptions/${ctx.tenant.azureSubscriptionId}/resourcegroups/rg-web/providers/microsoft.web/sites/app-${ctx.org}`),
    CsHost: host, CsMethod: method, CsUriStem: stem, CIp: ip, ScStatus: status,
    Result: str(r.Result) ?? (status < 400 ? "Success" : "Failure"),
  };
  for (const k of APP_OPTIONAL) {
    const v = r[k];
    if (v === undefined || v === null || v === "") continue;
    if (APP_INT.has(k)) { const n = num(v); if (n !== undefined) record[k] = n; continue; }
    record[k] = String(v);
  }
  if (record.CsUriQuery === undefined && u.query) record.CsUriQuery = u.query;
  if (record.UserAgent === undefined && ev.network?.user_agent) record.UserAgent = ev.network.user_agent;
  record.SourceSystem = "Azure";
  return { sourceId: "azure_appservice", kind: "AppServiceHTTPLogs", format: "json", record, timeMs };
}

// ── Use cases ────────────────────────────────────────────────────────────────

const fdUseCases: UseCase[] = [
  {
    id: "azure_frontdoor.scripted-client-api", title: "Scripted HTTP client calling an API route through Front Door",
    sourceId: "azure_frontdoor", severity: "low", mitre: ["T1595", "T1190"],
    description: "A request through Front Door whose user agent is a programming library (python-requests, aiohttp, curl, Go-http-client) rather than a browser. Normal for partners and monitoring that were given the API; from an unknown address it is often automated scraping or probing. Pivot on clientIp and count the requests per minute.",
    logic: "// KQL (AzureDiagnostics)\nAzureDiagnostics\n| where Category == \"FrontDoorAccessLog\"\n| where userAgent_s matches regex @\"(?i)python|aiohttp|curl|go-http-client|okhttp\"\n| summarize requests = count() by clientIp_s, hostName_s, userAgent_s, bin(TimeGenerated, 5m)",
    match: { field: "properties.userAgent", op: "regex", value: "python|aiohttp|curl|go-http-client|okhttp" },
    falsePositives: ["A partner integration or an uptime monitor that calls the API from known addresses"],
  },
  {
    id: "azure_frontdoor.request-burst", title: "Many requests from one client address in minutes",
    sourceId: "azure_frontdoor", severity: "medium", mitre: ["T1595.002", "T1499"],
    description: "One clientIp sending a large number of requests to the same host within five minutes. Front Door logs every request, so a scraper, a brute-force run or a model-extraction loop shows as a dense block of rows from one address.",
    logic: "// KQL (AzureDiagnostics)\nAzureDiagnostics\n| where Category == \"FrontDoorAccessLog\"\n| summarize requests = count(), paths = dcount(requestUri_s) by clientIp_s, hostName_s, bin(TimeGenerated, 5m)\n| where requests >= 50",
    match: { field: "category", op: "eq", value: "FrontDoorAccessLog" },
    threshold: { groupBy: ["properties.clientIp"], count: 50, windowSec: 300 },
    falsePositives: ["A load test announced by the application team", "A corporate egress address shared by many users"],
  },
];

const apimUseCases: UseCase[] = [
  {
    id: "azure_apim.subscription-volume", title: "One API subscription key calling far more than usual",
    sourceId: "azure_apim", severity: "medium", mitre: ["T1078", "T1530"],
    description: "API Management names the subscription (ApimSubscriptionId) every request was made with. A key given to one partner that suddenly calls an operation hundreds of times, or from a new address, is the first sign it leaked or is being abused.",
    logic: "// KQL (ApiManagementGatewayLogs)\nApiManagementGatewayLogs\n| summarize calls = count(), callers = dcount(CallerIpAddress) by ApimSubscriptionId, ApiId, OperationId, bin(TimeGenerated, 10m)\n| where calls >= 100",
    match: { field: "ApimSubscriptionId", op: "exists" },
    threshold: { groupBy: ["ApimSubscriptionId"], count: 100, windowSec: 600 },
    falsePositives: ["A partner's batch job at its scheduled hour"],
  },
  {
    id: "azure_apim.backend-error-burst", title: "Requests failing at the gateway or the backend",
    sourceId: "azure_apim", severity: "low", mitre: ["T1190"],
    description: "Rows where IsRequestSuccess is false: the gateway refused the call (a policy, a rate limit, a missing key) or the backend answered with an error. A run of them from one address is probing; LastErrorReason says which policy stopped it.",
    logic: "// KQL (ApiManagementGatewayLogs)\nApiManagementGatewayLogs\n| where IsRequestSuccess == false\n| summarize failures = count() by CallerIpAddress, ApiId, ResponseCode, LastErrorReason, bin(TimeGenerated, 5m)",
    match: { field: "IsRequestSuccess", op: "eq", value: false },
    falsePositives: ["A backend outage (every caller fails at once)"],
  },
];

const appUseCases: UseCase[] = [
  {
    id: "azure_appservice.internal-route-external", title: "Internal route of a site answered to a public address",
    sourceId: "azure_appservice", severity: "high", mitre: ["T1190", "T1213"],
    description: "A request to a path meant for internal callers (/internal, /admin, /api/internal) that the site answered with success to an address outside the company. On a site behind Front Door the client address is normally Front Door's, so a public client address also means the request bypassed the front end.",
    logic: "// KQL (AppServiceHTTPLogs)\nAppServiceHTTPLogs\n| where CsUriStem matches regex @\"(?i)^/(internal|admin|api/internal)\" and ScStatus < 400\n| where not(ipv4_is_private(CIp))\n| project TimeGenerated, CsHost, CsMethod, CsUriStem, CsUriQuery, CIp, ScStatus, ScBytes, UserAgent",
    match: { all: [{ field: "CsUriStem", op: "regex", value: "^/(internal|admin|api/internal)" }, { field: "ScStatus", op: "lt", value: 400 }] },
    falsePositives: ["An administrator using the route from home through an approved path"],
  },
  {
    id: "azure_appservice.large-response", title: "Unusually large response from a site",
    sourceId: "azure_appservice", severity: "medium", mitre: ["T1530", "T1213"],
    description: "A single response of several hundred kilobytes or more (ScBytes) to an API path. Record lists and exports are large; a chat or form endpoint that suddenly returns a large body may be leaking data.",
    logic: "// KQL (AppServiceHTTPLogs)\nAppServiceHTTPLogs\n| where ScBytes > 500000 and CsUriStem !endswith \".js\" and CsUriStem !endswith \".png\"\n| project TimeGenerated, CsHost, CsUriStem, CsUriQuery, CIp, ScBytes, UserAgent",
    match: { field: "ScBytes", op: "gt", value: 500000 },
    falsePositives: ["A report download or a static asset served by the site"],
  },
];

export const frontDoorSource: NativeSource = {
  schema: { sourceId: "azure_frontdoor", category: "cloud", card: "cloud-azure-web.md", product: "Azure Front Door", format: "json",
    vendorMatch: ["azure front door"], telemetrySources: ["cloud_azure"], kinds: { FrontDoorAccessLog: FD_KIND } },
  fromTelemetry: frontDoor, useCases: fdUseCases,
};
export const apimSource: NativeSource = {
  schema: { sourceId: "azure_apim", category: "cloud", card: "cloud-azure-web.md", product: "Azure API Management", format: "json",
    vendorMatch: ["azure api management"], telemetrySources: ["cloud_azure"], kinds: { ApiManagementGatewayLogs: APIM_KIND } },
  fromTelemetry: apim, useCases: apimUseCases,
};
export const appServiceSource: NativeSource = {
  schema: { sourceId: "azure_appservice", category: "cloud", card: "cloud-azure-web.md", product: "Azure App Service", format: "json",
    vendorMatch: ["azure app service"], telemetrySources: ["cloud_azure"], kinds: { AppServiceHTTPLogs: APP_KIND } },
  fromTelemetry: appService, useCases: appUseCases,
};
