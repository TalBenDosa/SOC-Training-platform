import type { PhishCase } from "../types";

const HOST = "login.pakkasranta-games.com";
const PAGE = `https://${HOST}/signin/verify?login_hint=t.salmi%40pakkasranta.com`;
const FIRST = `https://${HOST}/signin?login_hint=t.salmi%40pakkasranta.com`;
const REDIRECTOR =
  "https://go.meetro.io/r?u=https%3A%2F%2Flogin.pakkasranta-games.com%2Fsignin%3Flogin_hint%3Dt.salmi%2540pakkasranta.com&cid=wbn-58213";
const FORM_ACTION = `https://${HOST}/idp/idx/identify`;
const FORGOT = `https://${HOST}/signin/forgot-password`;
const HELP = "https://www.pakkasranta.com/help/sign-in";
const HOME = "https://www.pakkasranta.com/";
const FIRST_MK = `https://${HOST}/signin?login_hint=m.korhonen%40pakkasranta.com`;
const PAGE_MK = `https://${HOST}/signin/verify?login_hint=m.korhonen%40pakkasranta.com`;
const REDIRECTOR_MK =
  "https://go.meetro.io/r?u=https%3A%2F%2Flogin.pakkasranta-games.com%2Fsignin%3Flogin_hint%3Dm.korhonen%2540pakkasranta.com&cid=wbn-58213";
const WIN_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36";
const ATT_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36";
const MAC_UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36";

// AWS CloudTrail (organization trail): IAM Identity Center in the management account, the role
// session in pakkasranta-prod. Field names as AWS documents them; eventTime is UTC (the time column shows EET).
const MGMT = "418306275591";
const PROD = "731958402617";
const ROLE = "AWSReservedSSO_DevOpsEngineer_6f0c1e2a9b47d3c5";
const ROLE_ID = "AROA2XKQ7W3N5P4L6M8RT";
const IC_USER = "3448b4d8-a0e1-70c4-5f2e-9c1d7b6a0e42";
// R7: the access portal sign-in through Okta (external IdP), as signin.amazonaws.com logs it (AWS IAM Identity Center
// User Guide, "Understanding IAM Identity Center sign-in events" and "Example events for IAM Identity Center sign-in scenarios").
const IC_STORE = `arn:aws:identitystore::${MGMT}:identitystore/d-c367a1f2b9`;
const IC_CRED = "b0f7c2e4-6d81-4a3f-9e25-71c8d04a6b13";
const IC_FLOW = "e2a9c4f1-6b37-4d08-9f15-3c7a0d82b6e9";
const IC_IDP = "7c41e0b9-25d3-4f6a-8e17-b90c3a6d2f58";
const IC_LOGIN_TO = "https://d-c367a1f2b9.awsapps.com/start/?state=1o0TfqYNdHI%2BkfmpVnH9r3vJucwKMmk54zBWxRP8DtyyBpId12TuAeyAHdzn9Z8AVYsE9G%2FIZwOHgGLVLxpsdwHqi6Ww9FzX4%2BoGsDSW%2ByhmB0AdNQ%2Fp34psFwiP1%2BydTMuVppCujHA00mbY1b3ObSTQZN%2BVTW06BaT2yPldQzNCV4yPENiZNlHZ7ALhiRgAQGTdapvaMjheibsJCs7bwoHuViaRQfoI%2Bvx9qHaA1ntAa1qkDqUl03Utz7nNUi34gYSXW0vfsOvdi05jagzFRTLz2WcYLGBgbGlzuG5MDu17YR1DtSsZkr5KY4ajAbco&auth_code=11GZOBRimWV0mGU1ffeL5ybj4Yz4Uy7OrheK3JPsaiq0mE48gbTzpx8G-ppsyCFPh8x88qVheulWpw8pq44reKBS8bwLE8MId50gxiizV45EhXiyB2vK3AISaz_SGtHmGfta6vH5ytvDPMDXHJvm-0V5&wdc_csrf_token=UlV6V6IVv8rAUiFbZiar9b8fGh6bTuuAA0m4jcwacczdOT2f3MqEMSvOfshF8kbQn3R4EcOEqGco80i8FXnGywOgopM6CqbQ2azgrxz7jlZRZBXyilLUXprgTeO0eyYO&organization=d-c367a1f2b9&region=eu-north-1";
function signin(o: { time: string; name: string; known: boolean; extra: Record<string, unknown>; reqId: string; evId: string }): string {
  return JSON.stringify({
    eventVersion: "1.10",
    userIdentity: o.known
      ? { type: "IdentityCenterUser", arn: "", accountId: MGMT, accessKeyId: "", onBehalfOf: { userId: IC_USER, identityStoreArn: IC_STORE }, credentialId: IC_CRED }
      : { type: "Unknown", arn: "", accountId: MGMT, accessKeyId: "", credentialId: IC_CRED },
    eventTime: o.time, eventSource: "signin.amazonaws.com", eventName: o.name, awsRegion: "eu-north-1",
    sourceIPAddress: "203.0.113.160", userAgent: ATT_UA, requestParameters: null, responseElements: null,
    additionalEventData: { AuthWorkflowID: IC_FLOW, ...o.extra },
    requestID: o.reqId, eventID: o.evId, readOnly: false, eventType: "AwsServiceEvent", managementEvent: true, eventCategory: "Management",
    recipientAccountId: MGMT, serviceEventDetails: { [o.name]: "Success" },
  });
}
const CLI_UA = "aws-cli/2.31.4 md/awscrt#0.27.6 ua/2.1 os/linux#6.8.0-71-generic md/arch#x86_64 lang/python#3.13.7 md/pyimpl#CPython cfg/retry-mode#standard md/installer#exe md/distrib#ubuntu.24 md/prompt#off";
const roleSession = {
  type: "AssumedRole",
  principalId: `${ROLE_ID}:t.salmi@pakkasranta.com`,
  arn: `arn:aws:sts::${PROD}:assumed-role/${ROLE}/t.salmi@pakkasranta.com`,
  accountId: PROD,
  // R6: a temporary key id of the real shape (ASIA + 16 base32 characters), joined at run time so the
  // source never holds a contiguous key-shaped literal (secret scanning / push protection). Gate G39.
  accessKeyId: ["ASIA", "Q4XN7DKR2WB6TLM3"].join(""),
  sessionContext: {
    sessionIssuer: { type: "Role", principalId: ROLE_ID, arn: `arn:aws:iam::${PROD}:role/aws-reserved/sso.amazonaws.com/eu-north-1/${ROLE}`, accountId: PROD, userName: ROLE },
    attributes: { creationDate: "2026-12-08T08:57:39Z", mfaAuthenticated: "false" },
  },
};
function trail(o: { time: string; source: string; name: string; command?: string; req: unknown; resources?: unknown[]; reqId: string; evId: string; readOnly: boolean; region?: string; host?: string; extra?: Record<string, unknown> }): string {
  return JSON.stringify({
    eventVersion: "1.11", userIdentity: roleSession, eventTime: o.time, eventSource: o.source, eventName: o.name,
    awsRegion: o.region ?? "eu-north-1", sourceIPAddress: "203.0.113.160", userAgent: `${CLI_UA} md/command#${o.command}`,
    requestParameters: o.req, responseElements: null, ...(o.extra && { additionalEventData: o.extra }), requestID: o.reqId, eventID: o.evId, readOnly: o.readOnly,
    ...(o.resources && { resources: o.resources }),
    eventType: "AwsApiCall", managementEvent: true, recipientAccountId: PROD, eventCategory: "Management",
    tlsDetails: { tlsVersion: "TLSv1.3", cipherSuite: "TLS_AES_128_GCM_SHA256", clientProvidedHostHeader: o.host ?? `${o.source.split(".")[0]}.eu-north-1.amazonaws.com` },
  });
}
// GitHub Enterprise Cloud audit log (streamed JSON). @timestamp and created_at in epoch milliseconds.
const GH_BIZ = { business: "pakkasranta", business_id: 48213 };
const GH_ORG = { org: "pakkasranta-games", org_id: 91846207 };
const gh = (o: Record<string, unknown>) => JSON.stringify(o);
const ms = (iso: string) => Date.parse(iso);

export const case_: PhishCase = {
  id: "sso-session-page",
  title: "Sign-in page from a session email",
  channel: "web",
  level: "expert",
  org: { name: "Pakkasranta Games", sector: "Games studio", country: "Finland", size: "about 140 staff", mailPlatform: "Google Workspace with Okta single sign-on", domain: "pakkasranta.com" },
  brief:
    "t.salmi (DevOps) asked in the SOC channel at 11:02 whether an email about his Pakkasranta session was the usual IT notice, and attached the page its link opened. " +
    "He saved it from his browser ('Save page as'); that copy is shown below. The sandbox has also opened the link from the email, and the web proxy log is attached. " +
    "Decide, mark what supports your decision and choose the response.",
  artifact: {
    kind: "web",
    url: PAGE,
    urlSpot: "s1",
    secure: true,
    tabTitle: "Pakkasranta - Sign In",
    favicon: "P",
    arrivedFrom:
      "Saved by t.salmi from his own browser ('Save page as') after the link in an email 'Your Pakkasranta session expires today' sent to him at 10:51. " +
      "Sandbox replay of the same link at 11:09.",
    body: [
      { t: "logo", spot: "s2", brand: "Pakkasranta", color: "#2b6cb0", sub: "Single sign-on" },
      { t: "h", inl: [{ t: "spot", spot: "s3", text: "Sign in" }] },
      { t: "p", inl: [{ t: "spot", spot: "s4", text: "Your session has ended. Sign in again to continue to your apps." }] },
      {
        t: "form", spot: "s5", action: FORM_ACTION, submit: "Sign in",
        fields: [
          { label: "Username", type: "email", value: "t.salmi@pakkasranta.com", spot: "s6" },
          { label: "Password", type: "password", spot: "s7" },
        ],
      },
      { t: "p", inl: [{ t: "spot", spot: "s8", text: "Keep me signed in" }] },
      { t: "small", inl: [
        { t: "link", spot: "s9", text: "Forgot password?", href: FORGOT }, " | ",
        { t: "link", spot: "s10", text: "Help", href: HELP },
      ] },
      { t: "hr" },
      { t: "small", inl: [{ t: "spot", spot: "s11", text: "Protected by Pakkasranta Identity. Use of this system is limited to authorised Pakkasranta staff." }] },
      { t: "small", inl: [{ t: "spot", spot: "s12", text: "© 2026 Pakkasranta Games Oy, Oulu" }] },
    ],
    source: `<!-- Excerpt of the file t.salmi saved at 11:00 ("Webpage, Complete"); the browser rewrote resource links to the local folder -->
<title>Pakkasranta - Sign In</title>
<link rel="icon" href="./Pakkasranta - Sign In_files/favicon.ico">
<div class="auth-container">
  <img class="auth-org-logo" src="./Pakkasranta - Sign In_files/fs0pk7a2LqWm8PkGa417" alt="Pakkasranta">
  <h2>Sign in</h2>
  <form id="form19" method="POST" action="/idp/idx/identify">
    <input type="text" name="identifier" value="t.salmi@pakkasranta.com" autocomplete="username">
    <input type="password" name="credentials.passcode" autocomplete="current-password">
    <input type="checkbox" name="rememberMe"> Keep me signed in
    <input type="submit" value="Sign in">
  </form>
  <a href="/signin/forgot-password">Forgot password?</a> | <a href="${HELP}">Help</a>
</div>
<!-- 14 resources referenced (logo, CSS, two scripts, fonts), saved to ./Pakkasranta - Sign In_files/ -->`,
  },
  tools: {
    people: [
      { user: "t.salmi", role: "DevOps engineer (asked in the SOC channel)" },
      { user: "m.korhonen", role: "Gameplay programmer" },
      { user: "j.nieminen", role: "Build engineer" },
      { user: "s.lahtinen", role: "Technical artist" },
      { user: "o.vuorela", role: "QA lead" },
      { user: "k.hamalainen", role: "Backend engineer" },
      { user: "p.anttila", role: "Producer" },
      { user: "a.koskinen", role: "Former animator (left the studio in October; mailbox removed)" },
      { user: "l.ruotsalainen", role: "Release manager" },
    ],
    urls: [
      {
        url: REDIRECTOR,
        redirects: [
          { url: REDIRECTOR, status: 302 },
          { url: FIRST, status: 302 },
          { url: HOME, status: 200 },
        ],
        finalUrl: HOME,
        finalTitle: "Pakkasranta Games | Winter worlds, made in Oulu",
        httpRequests: [
          { method: "GET", url: REDIRECTOR, status: 302, note: "Location is the value of the u= parameter; no interstitial page" },
          { method: "GET", url: FIRST, status: 302, note: "From the sandbox egress (hosting provider ASN). 0 bytes, no Set-Cookie; Location: https://www.pakkasranta.com/" },
          { method: "GET", url: HOME, status: 200, note: "text/html, 112 KB, Pakkasranta public website" },
        ],
        screenshotNote: "The public Pakkasranta homepage on www.pakkasranta.com: product overview, 'Our games' and 'Careers' sections. Password fields: 0. Requests after the 302: www.pakkasranta.com only.",
      },
      {
        url: FIRST,
        redirects: [
          { url: FIRST, status: 302 },
          { url: HOME, status: 200 },
        ],
        finalUrl: HOME,
        finalTitle: "Pakkasranta Games | Winter worlds, made in Oulu",
        httpRequests: [
          { method: "GET", url: FIRST, status: 302, note: "From the sandbox egress (hosting provider ASN): Location: https://www.pakkasranta.com/" },
          { method: "GET", url: FIRST, status: 200, note: "Repeated from the sandbox's residential egress in Finland: text/html, 3.1 KB, title 'Checking your browser', one CAPTCHA widget; the sandbox did not get past it" },
        ],
        screenshotNote: "From the hosting egress: the public Pakkasranta homepage. From the residential exit: a page 'Checking your browser' with a CAPTCHA box and no other content.",
      },
      {
        url: PAGE,
        redirects: [
          { url: PAGE, status: 302 },
          { url: HOME, status: 200 },
        ],
        finalUrl: HOME,
        finalTitle: "Pakkasranta Games | Winter worlds, made in Oulu",
        httpRequests: [
          { method: "GET", url: PAGE, status: 302, note: "No sid cookie; Location: https://www.pakkasranta.com/" },
          { method: "GET", url: HOME, status: 200, note: "text/html, 112 KB" },
        ],
        screenshotNote: "Opened directly, the address sends the sandbox to the public Pakkasranta homepage.",
      },
      {
        url: FORM_ACTION,
        redirects: [
          { url: FORM_ACTION, status: 302 },
          { url: HOME, status: 200 },
        ],
        finalUrl: HOME,
        finalTitle: "Pakkasranta Games | Winter worlds, made in Oulu",
        httpRequests: [
          { method: "GET", url: FORM_ACTION, status: 302, note: "Location: https://www.pakkasranta.com/" },
        ],
        screenshotNote: "A GET to the form address also lands on the public Pakkasranta homepage.",
      },
      {
        url: FORGOT,
        redirects: [
          { url: FORGOT, status: 302 },
          { url: HOME, status: 200 },
        ],
        finalUrl: HOME,
        finalTitle: "Pakkasranta Games | Winter worlds, made in Oulu",
        httpRequests: [
          { method: "GET", url: FORGOT, status: 302, note: "Location: https://www.pakkasranta.com/" },
        ],
        screenshotNote: "Lands on the public Pakkasranta homepage.",
      },
      {
        url: HELP,
        finalUrl: HELP,
        finalTitle: "Signing in to Pakkasranta apps | Pakkasranta Help",
        httpRequests: [{ method: "GET", url: HELP, status: 200, note: "text/html, 36 KB" }],
        screenshotNote:
          "Help article on www.pakkasranta.com, 'Signing in to Pakkasranta apps' (updated 2026-09-29): 'Your apps are on the Okta dashboard at login.pakkasranta.com, or in the Okta Verify app on your phone. " +
          "A session lasts 12 hours; when it ends, the app you open sends you to sign in again and asks for an Okta Verify push. Player accounts and the store use account.pakkasrantagames.com, which has its own sign-in. Questions: #it-help.'",
      },
    ],
    domains: [
      {
        domain: "pakkasranta-games.com",
        registered: "2026-12-07",
        registrar: "NiceNIC International Group Co., Limited",
        registrant: "REDACTED FOR PRIVACY",
        nameServers: ["ns1.dravonhost.net", "ns2.dravonhost.net"],
        mx: ["10 mail.pakkasranta-games.com"],
        spf: "v=spf1 ip4:203.0.113.160 -all",
        dmarc: "v=DMARC1; p=none",
        dkim: [{ selector: "mail", record: "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA37C8apsAhE3P6ClMwJGwhyi67XQmot22IibK92YVpXpuHUhnbzFSd0nJm/c9MsGhqDJzdzJVQxYo4or9zmYkTDFozQA/E99OK9qe85ITUGnfnsRUyE+pIUlrJqlxh6Clh5rTgjzZdM2rtepsGoENjuI5yacgmTrw5pVbRCQzf7vsV2XyENfN0Rl7va2msjSBeHk80tbZP/zLFCQdKQXmGfNTlS9T1IKMyKX0oKkAc8wqVD82xETi3BtPORDqWcjjFA8fxaONWLK0wLOC38Vkm63npPIfghvE6f3YMryJoOT8pOu2xuqip+gvBac8rwb1ouXDUcMybfExdpJW4ZZ+TgIDAQAB" }],
        a: ["203.0.113.160"],
        asn: "AS64543 (Dravon Hosting B.V., NL)",
        lastSeen: "2026-12-08", reputation: [
          { engine: "Arclight" },
          { engine: "Vigilo" },
          { engine: "Northwatch" },
          { engine: "Kestrel" },
          { engine: "Bastion" },
        ],
        categories: ["Business software", "Newly Registered Domain"],
        firstSeen: "2026-12-07",
      },
      {
        domain: "meetro.io",
        registered: "2015-09-03",
        registrar: "GoDaddy.com, LLC",
        registrant: "Meetro Inc.",
        nameServers: ["ns-77.awsdns-09.com", "ns-1630.awsdns-11.co.uk"],
        a: ["192.0.2.80"],
        asn: "AS64546 (Meetro Inc.)",
        firstSeen: "2015-09-06", lastSeen: "2026-12-08", reputation: [
          { engine: "Arclight" },
          { engine: "Vigilo" },
          { engine: "Northwatch" },
          { engine: "Kestrel" },
          { engine: "Bastion" },
        ],
        categories: ["Business", "Webinars and online meetings"],
        cert: {
          issuer: "Amazon RSA 2048 M02",
          subject: "CN=*.meetro.io",
          san: ["*.meetro.io", "meetro.io"],
          notBefore: "2026-08-19",
          notAfter: "2027-03-06",
          ctFirstSeen: "2026-08-19",
        },
      },
      {
        domain: "pakkasrantagames.com",
        registered: "2016-05-18",
        registrar: "Gandi SAS",
        registrant: "Pakkasranta Games Oy",
        nameServers: ["ns-cloud-c1.googledomains.com", "ns-cloud-c2.googledomains.com"],
        a: ["198.51.100.241"],
        asn: "AS64808 (Kuuranet Oy, FI)",
        firstSeen: "2016-05-21", lastSeen: "2026-12-08", reputation: [
          { engine: "Arclight" },
          { engine: "Vigilo" },
          { engine: "Northwatch" },
          { engine: "Kestrel" },
          { engine: "Bastion" },
        ],
        categories: ["Games"],
      },
      {
        domain: "pakkasranta.com",
        registered: "2014-03-27",
        a: ["198.51.100.247"],
        asn: "AS64808 (Kuuranet Oy, FI)",
        registrar: "Gandi SAS",
        registrant: "Pakkasranta Games Oy",
        nameServers: ["ns-cloud-c1.googledomains.com", "ns-cloud-c2.googledomains.com"],
        mx: ["1 aspmx.l.google.com", "5 alt1.aspmx.l.google.com"],
        spf: "v=spf1 include:_spf.google.com -all",
        dmarc: "v=DMARC1; p=reject; rua=mailto:dmarc@pakkasranta.com",
        firstSeen: "2014-03-30", lastSeen: "2026-12-08", reputation: [
          { engine: "Arclight" },
          { engine: "Vigilo" },
          { engine: "Northwatch" },
          { engine: "Kestrel" },
          { engine: "Bastion" },
        ],
        categories: ["Games"],
      },
      {
        domain: "login.pakkasranta-games.com",
        a: ["203.0.113.160"],
        asn: "AS64543 (Dravon Hosting B.V., NL)",
        firstSeen: "2026-12-07",
        lastSeen: "2026-12-08",
        categories: ["Business software", "Newly Registered Domain"],
        cert: {
          issuer: "Let's Encrypt YE2",
          subject: "CN=login.pakkasranta-games.com",
          san: ["login.pakkasranta-games.com"],
          notBefore: "2026-12-07",
          notAfter: "2027-03-07",
          ctFirstSeen: "2026-12-07",
        },
        reputation: [
          { engine: "Arclight" },
          { engine: "Vigilo" },
          { engine: "Northwatch" },
          { engine: "Kestrel" },
          { engine: "Bastion" },
        ],
      },
      {
        domain: "login.pakkasranta.com",
        a: ["198.51.100.247"],
        asn: "AS64808 (Kuuranet Oy, FI)",
        firstSeen: "2014-03-30",
        lastSeen: "2026-12-08",
        categories: ["Games"],
        cert: {
          issuer: "DigiCert Global G2 TLS RSA SHA256 2020 CA1",
          subject: "CN=login.pakkasranta.com",
          san: ["login.pakkasranta.com"],
          notBefore: "2026-09-29",
          notAfter: "2027-04-16",
          ctFirstSeen: "2026-09-29",
        },
        reputation: [
          { engine: "Arclight" },
          { engine: "Vigilo" },
          { engine: "Northwatch" },
          { engine: "Kestrel" },
          { engine: "Bastion" },
        ],
      },
    ],
    ips: [
      {
        ip: "203.0.113.160",
        asn: "AS64543 (Dravon Hosting B.V.)",
        country: "Netherlands",
        category: "Hosting", sharedDomains: 7, reputation: [
          { engine: "Arclight" },
          { engine: "Vigilo" },
          { engine: "Northwatch", note: "Passive DNS: 7 domains resolve here, all first seen 2026-12-06 to 2026-12-07" },
          { engine: "Kestrel" },
          { engine: "Bastion" },
        ],
      },
    ],
    proxyTz: "EET (UTC+2)",
    proxyLogs: [
      { spot: "e11", time: "2026-12-08 08:41:09", user: "t.salmi", clientIp: "10.40.12.37", method: "GET", url: "https://login.pakkasranta.com/app/UserHome", status: 200, bytes: 38214, action: "allowed", userAgent: MAC_UA, category: "Games" },
      { spot: "e41", time: "2026-12-08 08:43:20", user: "t.salmi", clientIp: "10.40.12.37", method: "POST", url: "https://github.com/enterprises/pakkasranta/saml/consume", status: 302, bytes: 348, requestBytes: 9816, location: "https://github.com/pakkasranta-games", referer: "https://login.pakkasranta.com/", action: "allowed", userAgent: MAC_UA, category: "Information Technology" },
      { spot: "e31", time: "2026-12-08 09:02:15", user: "t.salmi", clientIp: "10.40.12.37", method: "GET", url: "https://wiki.pakkasranta.com/ops/release-checklist", status: 200, bytes: 46120, action: "allowed", userAgent: MAC_UA, category: "Games" },
      { spot: "e32", time: "2026-12-08 09:40:33", user: "t.salmi", clientIp: "10.40.12.37", method: "GET", url: "https://build.pakkasranta.com/job/client-nightly/", status: 200, bytes: 88341, action: "allowed", userAgent: MAC_UA, category: "Games" },
      { spot: "e33", time: "2026-12-08 10:14:08", user: "t.salmi", clientIp: "10.40.12.37", method: "POST", url: "https://build.pakkasranta.com/job/client-nightly/build", status: 201, bytes: 512, requestBytes: 214, action: "allowed", userAgent: MAC_UA, category: "Games" },
      { spot: "e34", time: "2026-12-08 10:31:52", user: "t.salmi", clientIp: "10.40.12.37", method: "GET", url: "https://www.pakkasranta.com/news/", status: 200, bytes: 61877, action: "allowed", userAgent: MAC_UA, category: "Games" },
      { spot: "e35", time: "2026-12-08 10:48:20", user: "t.salmi", clientIp: "10.40.12.37", method: "GET", url: "https://wiki.pakkasranta.com/ops/on-call", status: 200, bytes: 39950, action: "allowed", userAgent: MAC_UA, category: "Games" },
      { spot: "e1", time: "2026-12-08 10:55:31", user: "t.salmi", clientIp: "10.40.12.37", method: "GET", url: REDIRECTOR, status: 302, bytes: 315, location: FIRST, action: "allowed", userAgent: MAC_UA, category: "Business" },
      { spot: "e12", time: "2026-12-08 10:55:31", user: "t.salmi", clientIp: "10.40.12.37", method: "GET", url: FIRST, status: 302, bytes: 296, location: PAGE, action: "allowed", userAgent: MAC_UA, category: "Newly Registered Domain" },
      { spot: "e13", time: "2026-12-08 10:55:32", user: "t.salmi", clientIp: "10.40.12.37", method: "GET", url: PAGE, status: 200, bytes: 14822, action: "allowed", userAgent: MAC_UA, category: "Newly Registered Domain" },
      { spot: "e14", time: "2026-12-08 10:55:32", user: "t.salmi", clientIp: "10.40.12.37", method: "GET", url: `https://${HOST}/fs/bco/1/fs0pk7a2LqWm8PkGa417`, status: 200, bytes: 7408, action: "allowed", userAgent: MAC_UA, category: "Newly Registered Domain" },
      { spot: "e2", time: "2026-12-08 10:56:04", user: "t.salmi", clientIp: "10.40.12.37", method: "POST", url: FORM_ACTION, status: 200, bytes: 1204, requestBytes: 486, action: "allowed", userAgent: MAC_UA, category: "Newly Registered Domain" },
      { spot: "e15", time: "2026-12-08 10:56:05", user: "t.salmi", clientIp: "10.40.12.37", method: "POST", url: `https://${HOST}/idp/idx/challenge`, status: 200, bytes: 611, requestBytes: 142, action: "allowed", userAgent: MAC_UA, category: "Newly Registered Domain" },
      { spot: "e16", time: "2026-12-08 10:56:09", user: "t.salmi", clientIp: "10.40.12.37", method: "POST", url: `https://${HOST}/idp/idx/authenticators/poll`, status: 200, bytes: 611, requestBytes: 118, action: "allowed", userAgent: MAC_UA, category: "Newly Registered Domain" },
      { spot: "e3", time: "2026-12-08 10:56:13", user: "t.salmi", clientIp: "10.40.12.37", method: "POST", url: `https://${HOST}/idp/idx/authenticators/poll`, status: 200, bytes: 1890, requestBytes: 118, action: "allowed", userAgent: MAC_UA, category: "Newly Registered Domain" },
      { spot: "e17", time: "2026-12-08 10:56:14", user: "t.salmi", clientIp: "10.40.12.37", method: "GET", url: PAGE, status: 200, bytes: 14822, action: "allowed", userAgent: MAC_UA, category: "Newly Registered Domain" },
      { spot: "e18", time: "2026-12-08 10:58:07", user: "m.korhonen", clientIp: "10.40.14.112", method: "GET", url: REDIRECTOR_MK, status: 302, bytes: 271, location: FIRST_MK, action: "allowed", userAgent: WIN_UA, category: "Business" },
      { spot: "e19", time: "2026-12-08 10:58:07", user: "m.korhonen", clientIp: "10.40.14.112", method: "GET", url: FIRST_MK, status: 302, bytes: 299, location: PAGE_MK, action: "allowed", userAgent: WIN_UA, category: "Newly Registered Domain" },
      { spot: "e20", time: "2026-12-08 10:58:08", user: "m.korhonen", clientIp: "10.40.14.112", method: "GET", url: PAGE_MK, status: 200, bytes: 14785, action: "allowed", userAgent: WIN_UA, category: "Newly Registered Domain" },
      { spot: "e42", time: "2026-12-08 10:58:46", user: "m.korhonen", clientIp: "10.40.14.112", method: "GET", url: "https://login.pakkasranta.com/app/UserHome", status: 200, bytes: 38237, action: "allowed", userAgent: WIN_UA, category: "Games" },
      { spot: "e43", time: "2026-12-08 10:59:02", user: "m.korhonen", clientIp: "10.40.14.112", method: "GET", url: "https://login.pakkasranta.com/app/googleworkspace/exk5f2m9QpLr8xYz4417/sso/saml", status: 200, bytes: 9921, referer: "https://login.pakkasranta.com/app/UserHome", action: "allowed", userAgent: WIN_UA, category: "Games" },
    ],
    messageTrace: { recipients: 10, delivered: 9 },
    mailboxSearch: {
      tz: "EET (UTC+2)",
      rows: [
        { spot: "e4", time: "2026-12-08 10:51:12", recipient: "t.salmi@pakkasranta.com", sender: "noreply@pakkasranta-games.com", subject: "Your Pakkasranta session expires today", status: "Delivered (Inbox)", messageId: "<eee65f53e9421ce50211670e@pakkasranta-games.com>", open: "m1" },
        { spot: "e22", time: "2026-12-08 10:51:14", recipient: "m.korhonen@pakkasranta.com", sender: "noreply@pakkasranta-games.com", subject: "Your Pakkasranta session expires today", status: "Delivered (Inbox)", messageId: "<ae679f02e8d28a79023c39c2@pakkasranta-games.com>" },
        { spot: "e23", time: "2026-12-08 10:51:16", recipient: "j.nieminen@pakkasranta.com", sender: "noreply@pakkasranta-games.com", subject: "Your Pakkasranta session expires today", status: "Delivered (Inbox)", messageId: "<00661fccd268a29a0d347301@pakkasranta-games.com>" },
        { spot: "e24", time: "2026-12-08 10:51:18", recipient: "s.lahtinen@pakkasranta.com", sender: "noreply@pakkasranta-games.com", subject: "Your Pakkasranta session expires today", status: "Delivered (Inbox)", messageId: "<ef56e64dc3cd6089065c3146@pakkasranta-games.com>" },
        { spot: "e25", time: "2026-12-08 10:51:20", recipient: "o.vuorela@pakkasranta.com", sender: "noreply@pakkasranta-games.com", subject: "Your Pakkasranta session expires today", status: "Delivered (Inbox)", messageId: "<e80a9c222670bbe4f4c54977@pakkasranta-games.com>" },
        { spot: "e26", time: "2026-12-08 10:51:22", recipient: "k.hamalainen@pakkasranta.com", sender: "noreply@pakkasranta-games.com", subject: "Your Pakkasranta session expires today", status: "Delivered (Inbox)", messageId: "<656cf2d133187c8df95247f2@pakkasranta-games.com>" },
        { spot: "e27", time: "2026-12-08 10:51:24", recipient: "p.anttila@pakkasranta.com", sender: "noreply@pakkasranta-games.com", subject: "Your Pakkasranta session expires today", status: "Delivered (Inbox)", messageId: "<866028de71159b42b4ea410f@pakkasranta-games.com>" },
        { spot: "e28", time: "2026-12-08 10:51:26", recipient: "sre-oncall@pakkasranta.com", sender: "noreply@pakkasranta-games.com", subject: "Your Pakkasranta session expires today", status: "Delivered (Inbox)", messageId: "<b9102f29a422eb14ab2f2d0f@pakkasranta-games.com>" },
        { spot: "e29", time: "2026-12-08 10:51:27", recipient: "a.koskinen@pakkasranta.com", sender: "noreply@pakkasranta-games.com", subject: "Your Pakkasranta session expires today", status: "Bounced (550 5.1.1 The email account that you tried to reach does not exist)", messageId: "<5b2d90e4c17f38a6e01d9c43@pakkasranta-games.com>" },
        { spot: "e30", time: "2026-12-08 10:51:28", recipient: "l.ruotsalainen@pakkasranta.com", sender: "noreply@pakkasranta-games.com", subject: "Your Pakkasranta session expires today", status: "Delivered (Inbox)", messageId: "<0cc022238daceee2092f073f@pakkasranta-games.com>" },
      ],
      messages: [
        {
          id: "m1",
          from: "Pakkasranta IT <noreply@pakkasranta-games.com>",
          to: "t.salmi@pakkasranta.com",
          date: "Tue, 08 Dec 2026 08:51:10 +0000",
          subject: "Your Pakkasranta session expires today",
          rawHeaders: `Delivered-To: t.salmi@pakkasranta.com
Received: by 2002:a05:7208:4c91:b0:c41:2e07:9b13 with SMTP id k17csp1840632rbc;
        Tue, 8 Dec 2026 00:51:12 -0800 (PST)
X-Received: by 2002:a05:6512:3b8e:b0:5a1:7c22:40fd with SMTP id 2adb3069b0e04-5a1e2c7b1e4mr4417921e87.18.1796719872031;
        Tue, 08 Dec 2026 00:51:12 -0800 (PST)
ARC-Seal: i=1; a=rsa-sha256; t=1796719872; cv=none;
        d=google.com; s=arc-20240605;
        b=0v8/0/UqcgyNEnFzFnZklIfRQV63sp7DZUcNdb9WLmJ/owpcvHFB
	 pQPAHZzSlCUHUDaShOKc2/3b/mGHrCFrS3h8jpYu1Ma7GjkFJH8yUiD+TWnzFpWVkw
	 +IRFkAi84YXvV8AAKhXFcTPJuwvIfFBE0IgK6jitGIl50U/kjL+Rz3n+LTCOgS4TAw
	 O4ZOzmf3o+ICQZgeNmL++F3UspdsqjWe1njG6KdB930NKXdBs+oEfVRcqITTPZDVXa
	 IYXAy9JE268WMmYvnot5veTzunzrb+MWeq62g+cHdDZbvqN6hSB8wbwcP//7SPZWZs
	 Aejcyo2KVUirSfqmCoXmdkzwBg==
ARC-Message-Signature: i=1; a=rsa-sha256; c=relaxed/relaxed; d=google.com; s=arc-20240605;
        h=content-transfer-encoding:mime-version:message-id:date:subject:to
         :from:dkim-signature;
        bh=T7jNI6s6Rvw0MKW2ctCINxRmgwNxGe+D9GlWn/6AfC4=;
        fh=2tZfOR+4EUJFxxrwjTxtTIxwcWX2uw+UUgRssAQM7oU=;
        b=ruN0VICOiwMY7WgaytInhApEj6ZlEKpUNPROt2UTaTEbSXHX2Ywz
	 5NhLduS+ulEZ1cueMnduwzoize/piUYuUbizwKleZHOefIygJCU8d6/S769NzQG3la
	 0VHmFoKE/alV+vann9Rz2szkl4Z31qfjf5lxvDnpifoLdAEhS8Iz4dfgsWB95RqhTu
	 Inady/kQcw9KH+aQWO8dlU9BXB5yqWi/gnIrKWKMJtsnp9W5AcEvw4uHSzAzhYtWEk
	 ZHSUBmImIK3Hq6XW3b4LP9sUz5ZZnjTi5t3S0iyFphDa/rjqp0xWl0JWsDOiBIVV1B
	 HtYLG6yxufs628l1+KHgHtKdRA==
ARC-Authentication-Results: i=1; mx.google.com;
       dkim=pass header.i=@pakkasranta-games.com header.s=mail header.b=iBK0kql9;
       spf=pass (google.com: domain of noreply@pakkasranta-games.com designates 203.0.113.160 as permitted sender) smtp.mailfrom=noreply@pakkasranta-games.com;
       dmarc=pass (p=NONE sp=NONE dis=NONE) header.from=pakkasranta-games.com
Return-Path: <noreply@pakkasranta-games.com>
Received: from mail.pakkasranta-games.com (mail.pakkasranta-games.com. [203.0.113.160])
        by mx.google.com with ESMTPS id 2adb3069b0e04-5a1e2b9d0c7si2208156e87.402.2026.12.08.00.51.11
        for <t.salmi@pakkasranta.com>
        (version=TLS1_3 cipher=TLS_AES_256_GCM_SHA384 bits=256/256);
        Tue, 08 Dec 2026 00:51:12 -0800 (PST)
Received-SPF: pass (google.com: domain of noreply@pakkasranta-games.com designates 203.0.113.160 as permitted sender) client-ip=203.0.113.160;
Authentication-Results: mx.google.com;
       dkim=pass header.i=@pakkasranta-games.com header.s=mail header.b=iBK0kql9;
       spf=pass (google.com: domain of noreply@pakkasranta-games.com designates 203.0.113.160 as permitted sender) smtp.mailfrom=noreply@pakkasranta-games.com;
       dmarc=pass (p=NONE sp=NONE dis=NONE) header.from=pakkasranta-games.com
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=pakkasranta-games.com;
\ts=mail; t=1796719870;
\tbh=T7jNI6s6Rvw0MKW2ctCINxRmgwNxGe+D9GlWn/6AfC4=;
\th=From:To:Subject:Date:Message-ID:MIME-Version:Content-Type:
\t Content-Transfer-Encoding;
\tb=iBK0kql9yAIhM24umq05Q2CeTgb9SKNnmIUXGBI5K6boBYt
	 yUZE2lMp+2lP1ky6WiPMdQlMJS5wgjMdiwckbgsNEddd+4/8RU1unuBEw7dh5BjF32
	 aCSDD267aLz3ZJxIONqu1UFriSVVcN2gJ3SeY2/918t6tlHDQyL2OcTdBF7S8W7Ret
	 c5aV4HWvnvet4GP/RAQp4aieLycWtls94AFU7CtgaMeBrW85X2fxK1RS3qykgPncju
	 lu7qrMeIpeJockvkeRzA3W54dDc6p/+DURyBzhdsU1BRk4FfgJTNx6RLMixyNGQNNp
	 pahRyyEWs/LPzjyWl/q7N4TQRZD+yWw==
Received: from localhost (localhost [127.0.0.1])
\tby mail.pakkasranta-games.com (Postfix) with ESMTP id 4jkCPB1RTKzKwl2
\tfor <t.salmi@pakkasranta.com>; Tue,  8 Dec 2026 08:51:10 +0000 (UTC)
From: Pakkasranta IT <noreply@pakkasranta-games.com>
To: t.salmi@pakkasranta.com
Subject: Your Pakkasranta session expires today
Date: Tue, 08 Dec 2026 08:51:10 +0000
Message-ID: <eee65f53e9421ce50211670e@pakkasranta-games.com>
MIME-Version: 1.0
Content-Type: text/html; charset=UTF-8
Content-Transfer-Encoding: quoted-printable`,
          body:
            "Hello Tuomas,\n\n" +
            "Your Pakkasranta single sign-on session expires today at 12:00. To keep access to the developer tools, sign in once to renew it:\n\n" +
            "Renew my session (link: https://go.meetro.io/r?u=https%3A%2F%2Flogin.pakkasranta-games.com%2Fsignin%3Flogin_hint%3Dt.salmi%2540pakkasranta.com&cid=wbn-58213)\n\n" +
            "If you do not renew, you will be asked to sign in again on every app.\n\n" +
            "Pakkasranta IT",
        },
      ],
    },
    signInLog: {
      source: "Okta System Log: MFA and app sign-in events today, and every event for t.salmi since 10:50",
      tz: "EET (UTC+2)",
      rows: [
        { spot: "e5", time: "2026-12-08 08:41:02", user: "t.salmi@pakkasranta.com", app: "Okta Verify", eventType: "user.authentication.auth_via_mfa (Okta Verify push)", outcome: "SUCCESS", clientIp: "192.0.2.58", userAgent: MAC_UA, sessionId: "102b7Yq3nTfR8kWmnDVLoGwxw", asn: "AS64584 (Arktinen Kuitu Oy)", location: "Oulu, FI", details: "debugContext.debugData: behaviors={New Geo-Location=NEGATIVE, New Device=NEGATIVE, New IP=NEGATIVE, New State=NEGATIVE, New Country=NEGATIVE, Velocity=NEGATIVE, New City=NEGATIVE}; risk={level=LOW}; threatSuspected=false" },
        { spot: "e44", time: "2026-12-08 08:43:19", user: "t.salmi@pakkasranta.com", app: "GitHub Enterprise Cloud", eventType: "user.authentication.sso", outcome: "SUCCESS", clientIp: "192.0.2.58", userAgent: MAC_UA, sessionId: "102b7Yq3nTfR8kWmnDVLoGwxw", asn: "AS64584 (Arktinen Kuitu Oy)", location: "Oulu, FI" },
        { spot: "e36", time: "2026-12-08 08:52:17", user: "j.nieminen@pakkasranta.com", app: "Okta Verify", eventType: "user.authentication.auth_via_mfa (Okta Verify push)", outcome: "SUCCESS", clientIp: "192.0.2.58", userAgent: MAC_UA, sessionId: "1028lSliBx5hoUiwlB1gQ9JNM", asn: "AS64584 (Arktinen Kuitu Oy)", location: "Oulu, FI" },
        { spot: "e21", time: "2026-12-08 09:12:44", user: "m.korhonen@pakkasranta.com", app: "Okta Verify", eventType: "user.authentication.auth_via_mfa (Okta Verify push)", outcome: "SUCCESS", clientIp: "192.0.2.58", userAgent: WIN_UA, sessionId: "102Hc4pVd9sLq2ZeUJrfueqde", asn: "AS64584 (Arktinen Kuitu Oy)", location: "Oulu, FI" },
        { spot: "e37", time: "2026-12-08 09:31:05", user: "s.lahtinen@pakkasranta.com", app: "Okta Verify", eventType: "user.authentication.auth_via_mfa (Okta Verify push)", outcome: "SUCCESS", clientIp: "192.0.2.58", userAgent: WIN_UA, sessionId: "1024wHiEeTPNOirtjBHAy14GL", asn: "AS64584 (Arktinen Kuitu Oy)", location: "Oulu, FI" },
        { spot: "e38", time: "2026-12-08 09:47:50", user: "o.vuorela@pakkasranta.com", app: "Okta Verify", eventType: "user.authentication.auth_via_mfa (Okta Verify push)", outcome: "SUCCESS", clientIp: "192.0.2.58", userAgent: WIN_UA, sessionId: "102LM0usJUsV1I5V7UbiBaqDS", asn: "AS64584 (Arktinen Kuitu Oy)", location: "Oulu, FI" },
        { spot: "e39", time: "2026-12-08 10:12:26", user: "k.hamalainen@pakkasranta.com", app: "Okta Verify", eventType: "user.authentication.auth_via_mfa (Okta Verify push)", outcome: "SUCCESS", clientIp: "192.0.2.58", userAgent: MAC_UA, sessionId: "10290a4xrux7Iy639LE0kETji", asn: "AS64584 (Arktinen Kuitu Oy)", location: "Oulu, FI" },
        { spot: "e40", time: "2026-12-08 10:31:44", user: "p.anttila@pakkasranta.com", app: "Okta Verify", eventType: "user.authentication.auth_via_mfa (Okta Verify push)", outcome: "SUCCESS", clientIp: "192.0.2.58", userAgent: WIN_UA, sessionId: "102fFsljpQUzuaEsrMi6cyJHK", asn: "AS64584 (Arktinen Kuitu Oy)", location: "Oulu, FI" },
        { spot: "e10", time: "2026-12-08 10:56:04", user: "t.salmi@pakkasranta.com", app: "-", eventType: "user.session.start", outcome: "SUCCESS", clientIp: "203.0.113.160", userAgent: MAC_UA, sessionId: "102Rk8wXe5JmN0aBbX37kaBed", asn: "AS64543 (Dravon Hosting B.V.)", location: "Amsterdam, NL", details: "debugContext.debugData: behaviors={New Geo-Location=POSITIVE, New Device=POSITIVE, New IP=POSITIVE, New State=POSITIVE, New Country=POSITIVE, Velocity=NEGATIVE, New City=POSITIVE}; risk={reasons=Anomalous Location, New Device, New IP, level=HIGH}; threatSuspected=false" },
        { spot: "e58", time: "2026-12-08 10:56:04", user: "t.salmi@pakkasranta.com", app: "-", eventType: "policy.evaluate_sign_on", outcome: "CHALLENGE", clientIp: "203.0.113.160", userAgent: MAC_UA, sessionId: "102Rk8wXe5JmN0aBbX37kaBed", asn: "AS64543 (Dravon Hosting B.V.)", location: "Amsterdam, NL" },
        { spot: "e59", time: "2026-12-08 10:56:05", user: "t.salmi@pakkasranta.com", app: "Okta Verify", eventType: "system.push.send_factor_verify_push", outcome: "SUCCESS", clientIp: "203.0.113.160", userAgent: MAC_UA, sessionId: "102Rk8wXe5JmN0aBbX37kaBed", asn: "AS64543 (Dravon Hosting B.V.)", location: "Amsterdam, NL" },
        { spot: "e6", time: "2026-12-08 10:56:12", user: "t.salmi@pakkasranta.com", app: "Okta Verify", eventType: "user.authentication.auth_via_mfa (Okta Verify push)", outcome: "SUCCESS", clientIp: "203.0.113.160", userAgent: MAC_UA, sessionId: "102Rk8wXe5JmN0aBbX37kaBed", asn: "AS64543 (Dravon Hosting B.V.)", location: "Amsterdam, NL" },
        { spot: "e60", time: "2026-12-08 10:56:12", user: "t.salmi@pakkasranta.com", app: "Okta Verify", eventType: "user.authentication.verify (Okta Verify)", outcome: "SUCCESS", clientIp: "203.0.113.160", userAgent: MAC_UA, sessionId: "102Rk8wXe5JmN0aBbX37kaBed", asn: "AS64543 (Dravon Hosting B.V.)", location: "Amsterdam, NL" },
        { spot: "e7", time: "2026-12-08 10:57:01", user: "t.salmi@pakkasranta.com", app: "AWS IAM Identity Center", eventType: "policy.evaluate_sign_on", outcome: "ALLOW", clientIp: "203.0.113.160", userAgent: ATT_UA, sessionId: "102Rk8wXe5JmN0aBbX37kaBed", asn: "AS64543 (Dravon Hosting B.V.)", location: "Amsterdam, NL", details: "debugContext.debugData: behaviors={New Geo-Location=POSITIVE, New Device=POSITIVE, New IP=POSITIVE, New State=POSITIVE, New Country=POSITIVE, Velocity=NEGATIVE, New City=POSITIVE}; risk={reasons=Anomalous Location, New Device, New IP, level=HIGH}; threatSuspected=false" },
        { spot: "e8", time: "2026-12-08 10:57:02", user: "t.salmi@pakkasranta.com", app: "AWS IAM Identity Center", eventType: "user.authentication.sso", outcome: "SUCCESS", clientIp: "203.0.113.160", userAgent: ATT_UA, sessionId: "102Rk8wXe5JmN0aBbX37kaBed", asn: "AS64543 (Dravon Hosting B.V.)", location: "Amsterdam, NL", details: "target: AppInstance 'AWS IAM Identity Center' (0oa6t2wq9mHk4Rb8C417), AppUser t.salmi@pakkasranta.com; debugContext.debugData: signOnMode=SAML 2.0, initiationType=SP_INITIATED, requestUri=/app/amazon_aws_sso/exk6t2wq9nRv3Lc1D417/sso/saml" },
        { spot: "e61", time: "2026-12-08 10:58:30", user: "t.salmi@pakkasranta.com", app: "GitHub Enterprise Cloud", eventType: "policy.evaluate_sign_on", outcome: "ALLOW", clientIp: "203.0.113.160", userAgent: ATT_UA, sessionId: "102Rk8wXe5JmN0aBbX37kaBed", asn: "AS64543 (Dravon Hosting B.V.)", location: "Amsterdam, NL" },
        { spot: "e9", time: "2026-12-08 10:58:31", user: "t.salmi@pakkasranta.com", app: "GitHub Enterprise Cloud", eventType: "user.authentication.sso", outcome: "SUCCESS", clientIp: "203.0.113.160", userAgent: ATT_UA, sessionId: "102Rk8wXe5JmN0aBbX37kaBed", asn: "AS64543 (Dravon Hosting B.V.)", location: "Amsterdam, NL" },
        { spot: "e45", time: "2026-12-08 10:59:02", user: "m.korhonen@pakkasranta.com", app: "Google Workspace", eventType: "user.authentication.sso", outcome: "SUCCESS", clientIp: "192.0.2.58", userAgent: WIN_UA, sessionId: "102Hc4pVd9sLq2ZeUJrfueqde", asn: "AS64584 (Arktinen Kuitu Oy)", location: "Oulu, FI" },
      ],
    },
    businessRecords: [
      {
        spot: "e69", system: "Okta Admin Console, Customizations > Domain (read by the SOC at 11:18)",
        title: "Custom URL domain of the Pakkasranta Okta org",
        fields: [
          { k: "Okta org", v: "pakkasranta.okta.com" },
          { k: "Custom URL domain", v: "login.pakkasranta.com (CNAME to pakkasranta.customdomains.okta.com; verified 2023-04-12)" },
          { k: "Certificate", v: "Uploaded by Pakkasranta IT: DigiCert Global G2, CN=login.pakkasranta.com, valid 2026-09-29 to 2027-04-16" },
          { k: "Email sender for Okta notifications", v: "noreply@pakkasranta.com (custom email domain, verified 2023-04-12)" },
        ],
      },
      {
        spot: "e70", system: "Okta Admin Console, Applications > AWS IAM Identity Center > Sign On (read by the SOC at 11:19)",
        title: "AWS IAM Identity Center (SAML 2.0)",
        fields: [
          { k: "Sign-on method", v: "SAML 2.0, SP-initiated from the AWS access portal d-c367a1f2b9.awsapps.com" },
          { k: "Assertion Consumer Service URL", v: "https://eu-north-1.signin.aws/platform/saml/acs/a3e8d17c-0b52-4c96-9f41-6d2b8e05c7a9" },
          { k: "Audience URI", v: "https://eu-north-1.signin.aws/platform/saml/d-c367a1f2b9" },
          { k: "Name ID format", v: "EmailAddress" },
          { k: "Application username format", v: "Email (user.email)" },
          { k: "Provisioning", v: "SCIM to the identity store d-c367a1f2b9, users matched on userName" },
        ],
      },
      {
        spot: "e68", system: "AWS IAM Identity Center, identity store d-c367a1f2b9 (aws identitystore describe-user, run by the SOC at 11:20)",
        title: "User 3448b4d8-a0e1-70c4-5f2e-9c1d7b6a0e42",
        fields: [
          { k: "IdentityStoreId", v: "d-c367a1f2b9" },
          { k: "UserId", v: "3448b4d8-a0e1-70c4-5f2e-9c1d7b6a0e42" },
          { k: "UserArn", v: "arn:aws:identitystore:::user/3448b4d8-a0e1-70c4-5f2e-9c1d7b6a0e42" },
          { k: "UserName", v: "t.salmi@pakkasranta.com" },
          { k: "DisplayName", v: "T. Salmi" },
          { k: "Emails", v: "[{ Value: t.salmi@pakkasranta.com, Type: work, Primary: true }]" },
          { k: "Title", v: "DevOps Engineer" },
          { k: "UserStatus", v: "ENABLED" },
          { k: "Revision", v: "1764311402000" },
        ],
      },
      {
        // Wave S (R12 playtest, tier3): persistence hunts the SOC ran, so "not shown" and "none found" differ.
        spot: "e71", system: "GitHub Enterprise Cloud audit log search, enterprise pakkasranta (run by the SOC at 11:22)",
        title: "Persistence by tsalmi_pakkasranta, 2026-12-08 since 10:50 EET",
        fields: [
          { k: "actor:tsalmi_pakkasranta action:public_key.create (SSH keys and deploy keys)", v: "0 rows" },
          { k: "actor:tsalmi_pakkasranta action:oauth_access.create (tokens issued to OAuth apps)", v: "0 rows" },
          { k: "actor:tsalmi_pakkasranta action:personal_access_token (fine-grained token requests and grants)", v: "0 rows" },
          { k: "actor:tsalmi_pakkasranta action:repo.download_zip", v: "3 rows (10:59:05, 10:59:21, 10:59:40)" },
        ],
      },
      {
        spot: "e72", system: "AWS CloudTrail Lake, organization event data store (query run by the SOC at 11:24)",
        title: "IAM and Identity Center changes in both accounts since 10:50 EET",
        fields: [
          { k: "eventName IN (CreateAccessKey, CreateUser, CreateLoginProfile, UpdateLoginProfile, AttachUserPolicy, PutUserPolicy, CreateRole, UpdateAssumeRolePolicy, CreatePolicyVersion)", v: "0 rows" },
          { k: "eventSource = sso.amazonaws.com AND readOnly = false (permission set and assignment changes)", v: "0 rows" },
          { k: "Permission set DevOpsEngineer, session duration", v: "PT1H (role credentials from the portal expire one hour after issue)" },
        ],
      },
    ],
    auditLogs: [
      {
        source: "AWS CloudTrail, organization trail (CloudTrail Lake): AWS sign-in and IAM Identity Center in the management account 418306275591 and account 731958402617 (pakkasranta-prod), sourceIPAddress 203.0.113.160, 2026-12-08",
        tz: "EET (UTC+2)",
        format: "json",
        rows: [
          {
            spot: "e65", time: "2026-12-08 10:57:00", ip: "203.0.113.160", event: "signin.amazonaws.com CredentialChallenge",
            raw: signin({ time: "2026-12-08T08:57:00Z", name: "CredentialChallenge", known: false, extra: { CredentialType: "EXTERNAL_IDP", IdentityProviderId: IC_IDP }, reqId: "8b3e5f20-71ca-4d96-a2e8-0f4c9d6b13a7", evId: "c6f02a95-3d18-4b7e-91c4-e85a07d2f3b1" }),
          },
          {
            spot: "e66", time: "2026-12-08 10:57:02", user: IC_USER, ip: "203.0.113.160", event: "signin.amazonaws.com CredentialVerification",
            raw: signin({ time: "2026-12-08T08:57:02Z", name: "CredentialVerification", known: true, extra: { CredentialType: "EXTERNAL_IDP", IdentityProviderId: IC_IDP }, reqId: "2f7a9c41-6e05-4b38-bd17-93c0e5a8f264", evId: "5a19d7e3-c82b-4f60-a3d5-1e7b04c9f826" }),
          },
          {
            spot: "e67", time: "2026-12-08 10:57:02", user: IC_USER, ip: "203.0.113.160", event: "signin.amazonaws.com UserAuthentication",
            raw: signin({ time: "2026-12-08T08:57:02Z", name: "UserAuthentication", known: true, extra: { LoginTo: IC_LOGIN_TO, CredentialType: "EXTERNAL_IDP", UserName: "t.salmi@pakkasranta.com" }, reqId: "2f7a9c41-6e05-4b38-bd17-93c0e5a8f264", evId: "e03b8f6c-49a1-4d27-8c5e-b6d21f7a0943" }),
          },
          {
            spot: "e62", time: "2026-12-08 10:57:03", user: IC_USER, ip: "203.0.113.160", event: "sso.amazonaws.com Authenticate",
            raw: JSON.stringify({
              eventVersion: "1.10",
              userIdentity: { type: "IdentityCenterUser", accountId: MGMT, onBehalfOf: { userId: IC_USER, identityStoreArn: `arn:aws:identitystore::${MGMT}:identitystore/d-c367a1f2b9` }, credentialId: "b0f7c2e4-6d81-4a3f-9e25-71c8d04a6b13" },
              eventTime: "2026-12-08T08:57:03Z", eventSource: "sso.amazonaws.com", eventName: "Authenticate", awsRegion: "eu-north-1",
              sourceIPAddress: "203.0.113.160", userAgent: ATT_UA,
              requestParameters: null, responseElements: null,
              requestID: "5c0e8b17-3a94-4d26-b7f1-e2d9068a4c35", eventID: "0a7d3f92-6e15-4b8c-9d40-37c1e5b28f06", readOnly: false,
              eventType: "AwsApiCall", managementEvent: true, recipientAccountId: MGMT, eventCategory: "Management",
            }),
          },
          {
            spot: "e63", time: "2026-12-08 10:57:05", user: IC_USER, ip: "203.0.113.160", event: "sso.amazonaws.com ListAccounts",
            raw: JSON.stringify({
              eventVersion: "1.10",
              userIdentity: { type: "IdentityCenterUser", accountId: MGMT, onBehalfOf: { userId: IC_USER, identityStoreArn: `arn:aws:identitystore::${MGMT}:identitystore/d-c367a1f2b9` }, credentialId: "b0f7c2e4-6d81-4a3f-9e25-71c8d04a6b13" },
              eventTime: "2026-12-08T08:57:05Z", eventSource: "sso.amazonaws.com", eventName: "ListAccounts", awsRegion: "eu-north-1",
              sourceIPAddress: "203.0.113.160", userAgent: ATT_UA,
              requestParameters: { maxResult: 100 }, responseElements: null,
              requestID: "a19f4c06-7d2e-4b53-8e91-c4075b3d2e68", eventID: "e6b25d81-0f37-4c9a-a2d4-81f0c7395b1e", readOnly: true,
              eventType: "AwsApiCall", managementEvent: true, recipientAccountId: MGMT, eventCategory: "Management",
            }),
          },
          {
            spot: "e64", time: "2026-12-08 10:57:31", user: IC_USER, ip: "203.0.113.160", event: "sso.amazonaws.com ListAccountRoles",
            raw: JSON.stringify({
              eventVersion: "1.10",
              userIdentity: { type: "IdentityCenterUser", accountId: MGMT, onBehalfOf: { userId: IC_USER, identityStoreArn: `arn:aws:identitystore::${MGMT}:identitystore/d-c367a1f2b9` }, credentialId: "b0f7c2e4-6d81-4a3f-9e25-71c8d04a6b13" },
              eventTime: "2026-12-08T08:57:31Z", eventSource: "sso.amazonaws.com", eventName: "ListAccountRoles", awsRegion: "eu-north-1",
              sourceIPAddress: "203.0.113.160", userAgent: ATT_UA,
              requestParameters: { accountId: PROD, maxResult: 100 }, responseElements: null,
              requestID: "3d82a6e9-15c4-4f07-b6a3-9e0d27c4f815", eventID: "7f4c1b30-9a68-4e2d-85b7-d02e6a91c3f4", readOnly: true,
              eventType: "AwsApiCall", managementEvent: true, recipientAccountId: MGMT, eventCategory: "Management",
            }),
          },
          {
            spot: "e46", time: "2026-12-08 10:57:39", user: IC_USER, ip: "203.0.113.160", event: "sso.amazonaws.com GetRoleCredentials",
            raw: JSON.stringify({
              eventVersion: "1.10",
              userIdentity: { type: "IdentityCenterUser", accountId: MGMT, onBehalfOf: { userId: IC_USER, identityStoreArn: `arn:aws:identitystore::${MGMT}:identitystore/d-c367a1f2b9` }, credentialId: "b0f7c2e4-6d81-4a3f-9e25-71c8d04a6b13" },
              eventTime: "2026-12-08T08:57:39Z", eventSource: "sso.amazonaws.com", eventName: "GetRoleCredentials", awsRegion: "eu-north-1",
              sourceIPAddress: "203.0.113.160", userAgent: ATT_UA,
              requestParameters: { roleName: "DevOpsEngineer", accountId: PROD }, responseElements: null,
              requestID: "4e1c7a90-2b38-4f6d-a5e2-91d0c3b78f46", eventID: "d82f6b15-0c94-4a7e-b3d1-5e27a9c08f63", readOnly: true,
              eventType: "AwsApiCall", managementEvent: true, recipientAccountId: MGMT, eventCategory: "Management",
            }),
          },
          {
            spot: "e47", time: "2026-12-08 10:57:52", user: "t.salmi@pakkasranta.com", ip: "203.0.113.160", event: "sts.amazonaws.com GetCallerIdentity",
            raw: trail({ time: "2026-12-08T08:57:52Z", source: "sts.amazonaws.com", name: "GetCallerIdentity", command: "sts.get-caller-identity", req: null, reqId: "7a3d1e58-6f02-4b9c-8e47-c15b0a92d6f3", evId: "1f6c9b24-e7a3-4d05-92b8-6a0e4c71d3b9", readOnly: true }),
          },
          {
            spot: "e48", time: "2026-12-08 10:58:01", user: "t.salmi@pakkasranta.com", ip: "203.0.113.160", event: "s3.amazonaws.com ListBuckets",
            raw: trail({ time: "2026-12-08T08:58:01Z", source: "s3.amazonaws.com", name: "ListBuckets", command: "s3.ls", req: { Host: "s3.eu-north-1.amazonaws.com" }, extra: { SignatureVersion: "SigV4", CipherSuite: "TLS_AES_128_GCM_SHA256", bytesTransferredIn: 0, AuthenticationMethod: "AuthHeader", "x-amz-id-2": "r7Kd2QxW9pN4/tVb8LmZ1cYh6Fj3SgA0uE5oI2rT7nV+bX4cM9wK1qZ6yH3jD8fS5aG0lP7eU2iO4tRw=", bytesTransferredOut: 1342 }, reqId: "Q8K2M7VD4XN1RZ3B", evId: "a40e7d61-93c5-4f28-b16a-d7e2c08f5b94", readOnly: true, host: "s3.eu-north-1.amazonaws.com" }),
          },
          {
            spot: "e49", time: "2026-12-08 10:58:09", user: "t.salmi@pakkasranta.com", ip: "203.0.113.160", event: "secretsmanager.amazonaws.com ListSecrets",
            raw: trail({ time: "2026-12-08T08:58:09Z", source: "secretsmanager.amazonaws.com", name: "ListSecrets", command: "secretsmanager.list-secrets", req: null, reqId: "c9b47e02-5d1a-4f83-a6e9-20f7d3c81b5e", evId: "6e28d0f9-41b7-4c3a-8d95-b03f7a6e1c42", readOnly: true }),
          },
          {
            spot: "e50", time: "2026-12-08 10:58:17", user: "t.salmi@pakkasranta.com", ip: "203.0.113.160", event: "secretsmanager.amazonaws.com GetSecretValue",
            raw: trail({ time: "2026-12-08T08:58:17Z", source: "secretsmanager.amazonaws.com", name: "GetSecretValue", command: "secretsmanager.get-secret-value", req: { secretId: "prod/build/store-publish-key" }, resources: [{ accountId: PROD, type: "AWS::SecretsManager::Secret", ARN: `arn:aws:secretsmanager:eu-north-1:${PROD}:secret:prod/build/store-publish-key-Xk3P9q` }], reqId: "2d8f5a17-c63e-4b90-9e14-7a5c0b2d86f1", evId: "b5c13e8a-7f20-4d69-a4b7-0c9e2f51d837", readOnly: true }),
          },
          {
            spot: "e51", time: "2026-12-08 10:58:24", user: "t.salmi@pakkasranta.com", ip: "203.0.113.160", event: "secretsmanager.amazonaws.com GetSecretValue",
            raw: trail({ time: "2026-12-08T08:58:24Z", source: "secretsmanager.amazonaws.com", name: "GetSecretValue", command: "secretsmanager.get-secret-value", req: { secretId: "prod/build/code-signing-passphrase" }, resources: [{ accountId: PROD, type: "AWS::SecretsManager::Secret", ARN: `arn:aws:secretsmanager:eu-north-1:${PROD}:secret:prod/build/code-signing-passphrase-T7mQ2w` }], reqId: "e7a90c34-1b5f-4d28-83c6-f4d12e9b70a5", evId: "39f4b8d2-a06e-4c15-b7d3-8e61f0c2a94b", readOnly: true }),
          },
        ],
      },
      {
        source: "GitHub Enterprise Cloud audit log, enterprise pakkasranta (Enterprise Managed Users, accounts provisioned from Okta; streamed events, IP disclosure on), 2026-12-08",
        tz: "EET (UTC+2)",
        format: "json",
        rows: [
          {
            spot: "e52", time: "2026-12-08 08:43:20", user: "tsalmi_pakkasranta", ip: "192.0.2.58", event: "business.sso_response",
            raw: gh({ "@timestamp": ms("2026-12-08T06:43:20.418Z"), _document_id: "q7Lm2Xc9RtV4bN8kWz1aEg", action: "business.sso_response", actor: "tsalmi_pakkasranta", actor_id: 70423918, actor_ip: "192.0.2.58", actor_is_agent: false, actor_is_bot: false, actor_location: { country_code: "FI" }, ...GH_BIZ, created_at: ms("2026-12-08T06:43:20.418Z"), issuer: "http://www.okta.com/exk8m3q1VbT6sPd2r417", name: "t.salmi@pakkasranta.com", operation_type: "authentication", user_agent: MAC_UA }),
          },
          {
            spot: "e53", time: "2026-12-08 10:14:12", user: "buildbot_pakkasranta", ip: "192.0.2.58", event: "git.clone",
            raw: gh({ "@timestamp": ms("2026-12-08T08:14:12.071Z"), _document_id: "Hc3pT8vQ1mZ6xR2nY9bKfA", action: "git.clone", actor: "buildbot_pakkasranta", actor_id: 88130457, actor_ip: "192.0.2.58", actor_is_agent: false, actor_is_bot: false, actor_location: { country_code: "FI" }, ...GH_BIZ, created_at: ms("2026-12-08T08:14:12.071Z"), ...GH_ORG, programmatic_access_type: "Fine-grained personal access token", repo: "pakkasranta-games/client-core", repository: "pakkasranta-games/client-core", repository_id: 512830476, repository_public: false, transport_protocol: 1, transport_protocol_name: "http", user_agent: "git/2.47.1" }),
          },
          {
            spot: "e54", time: "2026-12-08 10:58:32", user: "tsalmi_pakkasranta", ip: "203.0.113.160", event: "business.sso_response",
            raw: gh({ "@timestamp": ms("2026-12-08T08:58:32.207Z"), _document_id: "Vw5nK2rB8yQ3tL7mXc0dHs", action: "business.sso_response", actor: "tsalmi_pakkasranta", actor_id: 70423918, actor_ip: "203.0.113.160", actor_is_agent: false, actor_is_bot: false, actor_location: { country_code: "NL" }, ...GH_BIZ, created_at: ms("2026-12-08T08:58:32.207Z"), issuer: "http://www.okta.com/exk8m3q1VbT6sPd2r417", name: "t.salmi@pakkasranta.com", operation_type: "authentication", user_agent: ATT_UA }),
          },
          {
            spot: "e55", time: "2026-12-08 10:59:05", user: "tsalmi_pakkasranta", ip: "203.0.113.160", event: "repo.download_zip",
            raw: gh({ "@timestamp": ms("2026-12-08T08:59:05.664Z"), _document_id: "Bn9tR4kX1vM7qZ3cW8pLsa", action: "repo.download_zip", actor: "tsalmi_pakkasranta", actor_id: 70423918, actor_ip: "203.0.113.160", actor_is_agent: false, actor_is_bot: false, actor_location: { country_code: "NL" }, ...GH_BIZ, created_at: ms("2026-12-08T08:59:05.664Z"), operation_type: "access", ...GH_ORG, public_repo: false, repo: "pakkasranta-games/infra-live", repo_id: 498213650, user_agent: ATT_UA, visibility: "private" }),
          },
          {
            spot: "e56", time: "2026-12-08 10:59:21", user: "tsalmi_pakkasranta", ip: "203.0.113.160", event: "repo.download_zip",
            raw: gh({ "@timestamp": ms("2026-12-08T08:59:21.093Z"), _document_id: "Kp2wX7nT5rL9bQ4vZ1mCye", action: "repo.download_zip", actor: "tsalmi_pakkasranta", actor_id: 70423918, actor_ip: "203.0.113.160", actor_is_agent: false, actor_is_bot: false, actor_location: { country_code: "NL" }, ...GH_BIZ, created_at: ms("2026-12-08T08:59:21.093Z"), operation_type: "access", ...GH_ORG, public_repo: false, repo: "pakkasranta-games/build-pipelines", repo_id: 503771284, user_agent: ATT_UA, visibility: "private" }),
          },
          {
            spot: "e57", time: "2026-12-08 10:59:40", user: "tsalmi_pakkasranta", ip: "203.0.113.160", event: "repo.download_zip",
            raw: gh({ "@timestamp": ms("2026-12-08T08:59:40.512Z"), _document_id: "Zt6mQ1vN8xK3rB5wL9cJpd", action: "repo.download_zip", actor: "tsalmi_pakkasranta", actor_id: 70423918, actor_ip: "203.0.113.160", actor_is_agent: false, actor_is_bot: false, actor_location: { country_code: "NL" }, ...GH_BIZ, created_at: ms("2026-12-08T08:59:40.512Z"), operation_type: "access", ...GH_ORG, public_repo: false, repo: "pakkasranta-games/client-core", repo_id: 512830476, user_agent: ATT_UA, visibility: "private" }),
          },
        ],
      },
    ],
  },
};
