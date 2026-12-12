# Node.js service request log (pino-http): log schema card

One JSON line per HTTP request a Node.js service handled, written by pino with the pino-http middleware.
JSON-native (NDJSON). Checked 2026-12-12. Module: `pino_http` (src/lib/logs/native/sources/pino_http.ts).

## 1. Official sources

- pino-http README (request / response serializers, `responseTime`, default message "request completed",
  `customProps`): https://github.com/pinojs/pino-http
- pino API (`level`, `time`, `pid`, `hostname`, `msg`; the `timestamp` option): https://getpino.io/#/docs/api

## 2. Fields

pino's own keys: `level` (30 info, 40 warn, 50 error), `time` (epoch ms by default; an ISO string with
`timestamp: pino.stdTimeFunctions.isoTime`), `pid`, `hostname`, `msg`. pino-http adds `req` (`id`, `method`, `url`,
`query`, `params`, `headers`, `remoteAddress`, `remotePort`), `res` (`statusCode`, `headers`) and `responseTime` (ms).
Properties the service adds per request through `customProps` sit at the top level under the service's own names
(the GraphQL service here adds `graphql.operationName`, `graphql.aliasCount`, `graphql.errors`). Behind a proxy
`req.remoteAddress` is the proxy (127.0.0.1); the client is in `req.headers.x-forwarded-for`.

## 3. Sample

```json
{
  "level": 40,
  "time": "2026-11-02T08:07:22.263Z",
  "pid": 41,
  "hostname": "web-graph-01",
  "req": {
    "id": 22904,
    "method": "POST",
    "url": "/graphql",
    "remoteAddress": "127.0.0.1",
    "headers": {
      "x-forwarded-for": "203.0.113.148",
      "user-agent": "Mozilla/5.0 (X11; Ubuntu; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"
    }
  },
  "res": {
    "statusCode": 200
  },
  "responseTime": 2210,
  "graphql": {
    "operationName": "SignIn",
    "aliasCount": 250,
    "errors": {
      "UNAUTHENTICATED": 250
    }
  },
  "msg": "request completed"
}
```
