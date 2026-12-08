/**
 * tls-encrypted-traffic, signature exercise (room review wave 2): "Fingerprint Sweep".
 * After pivoting on WKS-MKT09's client fingerprint (tls-f1), the learner sweeps an hour of Zeek
 * ssl.log and x509.log for every host with the same JA3, lists the server names it reached,
 * finds the certificate issued in the last 48 hours, and separates the build server whose
 * Python updater shares the JA3 (same TLS library) by its JA3S, SNI and issuer.
 * Replaces tls-o1 (handshake order), tls-m1 (term matching) and tls-qf1 (a beacon-threshold
 * fill, the same detector as tunneling-c2-channels and firewall-masterclass).
 *
 * Sources: Zeek documentation (ssl.log, x509.log fields, cert_chain_fps); Salesforce JA3/JA3S
 * (a JA3 identifies the client TLS library and settings, so collisions with common libraries are
 * expected); FoxIO JA4+ notes on JA3 collisions; MITRE ATT&CK T1071.001 and T1573.002.
 */
import type { MissionTask } from "../types";

const JA3_BAD = "3f1c9a77d2b04e58a61e0c4d9b27f805";
const JA3S_BAD = "7e7558f4374aed341ef2d452af381db7";
const JA3_EDGE = "2d42c292fffa1be65e4a10cd44209abb";
const JA3S_DASH = "4ea467c044b569150101d1ff2b9ae89c";
const JA3S_PYPI = "77c05d165a1e40e76f38e8334ce5ab25";
const FP_CDN = "be596928a91dbac2e4e2b525f68d761060d376df47fca617634045b6f2f69a3d";
const FP_IMG = "a68a6eb4ecdba91f913cc6336b8e5a6b15d8feccd76654013b8a9f8907c0755d";
const FP_PYPI = "b978e5c374c344c6490e8f112317b22156b2b011d33dd001b663c9b40c500140";
const FP_DASH = "307b185a002d59946171bf78ca3ee00b04c159032810b1095d8c070a1e6558d3";

const SSL = [
  "#separator \\x09",
  "#path\tssl",
  "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tversion\tcipher\tserver_name\testablished\tcert_chain_fps\tvalidation_status\tja3\tja3s",
  `1775159921.402\tCz1mZyg7Xfh3fO7a\t10.40.8.44\t50122\t198.51.100.201\t443\tTLSv12\tTLS_RSA_WITH_AES_128_CBC_SHA\tcdn-assets-static.example\tT\t${FP_CDN}\tself signed certificate\t${JA3_BAD}\t${JA3S_BAD}`,
  `1775160192.118\tC2axNveaoDyPZdRg\t10.40.8.12\t61833\t203.0.113.30\t443\tTLSv13\tTLS_AES_128_GCM_SHA256\tapp.salesdash.example\tT\t${FP_DASH}\tok\t${JA3_EDGE}\t${JA3S_DASH}`,
  `1775160475.731\tCxMuMpBkJ5ii5id5\t10.40.12.19\t49870\t198.51.100.201\t443\tTLSv12\tTLS_RSA_WITH_AES_128_CBC_SHA\tcdn-assets-static.example\tT\t${FP_CDN}\tself signed certificate\t${JA3_BAD}\t${JA3S_BAD}`,
  `1775160663.009\tCkT3a21WqzLr0Fh9\t10.40.8.44\t50131\t198.51.100.201\t443\tTLSv12\tTLS_RSA_WITH_AES_128_CBC_SHA\tcdn-assets-static.example\tT\t${FP_CDN}\tself signed certificate\t${JA3_BAD}\t${JA3S_BAD}`,
  `1775160867.550\tCV7xcn25prKlqhWc\t10.40.30.5\t38214\t10.40.1.60\t443\tTLSv12\tTLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256\tpypi-mirror.solvix.example\tT\t${FP_PYPI}\tok\t${JA3_BAD}\t${JA3S_PYPI}`,
  `1775161089.276\tCFuRuujXbxnN6nMI\t10.40.8.71\t52406\t198.51.100.214\t443\tTLSv12\tTLS_RSA_WITH_AES_128_CBC_SHA\timg-cache-static.example\tT\t${FP_IMG}\tself signed certificate\t${JA3_BAD}\t${JA3S_BAD}`,
  `1775161360.664\tCKluqLAPywLEX7Ea\t10.40.8.12\t61902\t203.0.113.30\t443\tTLSv13\tTLS_AES_128_GCM_SHA256\tapp.salesdash.example\tT\t${FP_DASH}\tok\t${JA3_EDGE}\t${JA3S_DASH}`,
  `1775161516.903\tCdfbDxng7tyvr7k2\t10.40.12.19\t49911\t198.51.100.214\t443\tTLSv12\tTLS_RSA_WITH_AES_128_CBC_SHA\timg-cache-static.example\tT\t${FP_IMG}\tself signed certificate\t${JA3_BAD}\t${JA3S_BAD}`,
  `1775161862.145\tCposM1dyKxLdzm80\t10.40.30.5\t38297\t10.40.1.60\t443\tTLSv12\tTLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256\tpypi-mirror.solvix.example\tT\t${FP_PYPI}\tok\t${JA3_BAD}\t${JA3S_PYPI}`,
].join("\n");

const X509 = [
  "#separator \\x09",
  "#path\tx509",
  "#fields\tts\tfingerprint\tcertificate.version\tcertificate.serial\tcertificate.subject\tcertificate.issuer\tcertificate.not_valid_before\tcertificate.not_valid_after\tcertificate.key_alg\tcertificate.key_length",
  `1775159921.402\t${FP_CDN}\t3\t5A1C09E2\tCN=cdn-assets-static.example\tCN=cdn-assets-static.example\t1763596800.000000\t1795132800.000000\trsaEncryption\t2048`,
  `1775160192.118\t${FP_DASH}\t3\t04D1E7A9C3B2\tCN=*.salesdash.example\tCN=Example Public CA G2,O=Example Trust Services\t1768003200.000000\t1775779200.000000\tid-ecPublicKey\t256`,
  `1775160867.550\t${FP_PYPI}\t3\t1F00A3\tCN=pypi-mirror.solvix.example\tCN=Solvix Internal CA 2025,O=Solvix\t1748854800.000000\t1811926800.000000\trsaEncryption\t3072`,
  `1775161089.276\t${FP_IMG}\t3\t7B22E415\tCN=img-cache-static.example\tCN=img-cache-static.example\t1775056329.000000\t1777648329.000000\trsaEncryption\t2048`,
].join("\n");

export const TLS_FINGERPRINT_SWEEP: MissionTask = {
  type: "mission",
  id: "tls-sweep1",
  heading: "Fingerprint Sweep: Who Else Runs WKS-MKT09's TLS Stack?",
  mentor: "Ruaridh Banerjee",
  story: "You have the client fingerprint from WKS-MKT09's beacon. Ruaridh pulls the last hour of Zeek ssl.log and x509.log from the core sensor (the evening of 2 April 2026, all times UTC). \"A JA3 names a TLS library, not a program. Sweep for it, then prove which hits are the implant and which are just the same library doing honest work.\"",
  objective: "Find every host with the beacon's client fingerprint, the server names they reached and the newest certificate, and clear the host that shares the fingerprint for an honest reason.",
  artifacts: [
    { id: "tls-sweep1-ssl", title: "ssl.log, core sensor, 2026-04-02 19:58 to 20:31 UTC", format: "mono", body: SSL },
    { id: "tls-sweep1-x509", title: "x509.log for the same hour (joined to ssl.log by cert_chain_fps = fingerprint)", format: "mono", body: X509 },
    {
      id: "tls-sweep1-assets", title: "Asset list for the hosts in the sweep", format: "mono",
      body: [
        "10.40.8.12   WKS-SAL03     Sales laptop",
        "10.40.8.44   WKS-MKT09     Marketing laptop",
        "10.40.8.71   WKS-MKT14     Marketing laptop",
        "10.40.12.19  WKS-FIN07     Finance desktop",
        "10.40.30.5   SRV-BUILD02   CI build server (Python toolchain, pip updates nightly and on demand)",
        "10.40.1.60   SRV-PYPI01    Internal Python package mirror",
      ].join("\n"),
    },
  ],
  steps: [
    {
      kind: "fields", id: "sweep", xp: 30,
      prompt: "1. In ssl.log, keep only the rows whose ja3 equals WKS-MKT09's client fingerprint.\n2. For each of those rows compare ja3s, server_name and validation_status: the beacon's sessions all share one server fingerprint.\n3. List the internal hosts that look like the beacon, the server names they reached, and the one host that shares the JA3 but nothing else.",
      artifactIds: ["tls-sweep1-ssl", "tls-sweep1-assets"],
      fields: [
        {
          id: "hosts", label: "Internal hosts running the beacon (IP addresses, comma separated)", format: "set", item: "ip", placeholder: "10.40.x.x, ...",
          accept: ["10.40.8.44", "10.40.8.71", "10.40.12.19"],
          coach: "Same ja3 AND the beacon's ja3s, self-signed, to the beacon's servers. A host with the same ja3 but another ja3s is talking to something else.",
          traps: [{ value: "10.40.30.5", say: "SRV-BUILD02 has the same ja3, but a different ja3s, a valid certificate and an internal server name. Check it on its own before you list it.", item: true }],
        },
        { id: "sni", label: "Server names the beacon reached (comma separated)", format: "set", item: "domain", placeholder: "name, name", accept: ["cdn-assets-static.example", "img-cache-static.example"], coach: "server_name on the beacon rows only." },
        { id: "benign", label: "The host that shares the JA3 for an honest reason (IP)", format: "ip", placeholder: "IP", accept: ["10.40.30.5"], coach: "Look for the same ja3 with a different ja3s, validation_status ok and an internal server name." },
      ],
      hint: "Five rows carry the JA3 you pivoted on. Two of them answer with a different server fingerprint.",
      where: "Filter ssl.log on ja3, then read ja3s, server_name and validation_status side by side; map IPs with the asset list.",
      worked: "Beacon rows (ja3 3f1c9a77..., ja3s 7e7558f4..., self-signed): 10.40.8.44 (WKS-MKT09), 10.40.8.71 (WKS-MKT14) and 10.40.12.19 (WKS-FIN07), to cdn-assets-static.example and img-cache-static.example. 10.40.30.5, SRV-BUILD02, has the same ja3 but ja3s 77c05d16..., a valid certificate and pypi-mirror.solvix.example.",
      debrief: "Pivoting on a JA3 finds every host using the same TLS library and settings: here, the beacon's sessions and a Python updater. The pair JA3 plus JA3S, with the server name and certificate, is what tells the implant from the library. Two more infected hosts came out of one fingerprint.",
    },
    {
      kind: "fields", id: "certs", xp: 30,
      prompt: "1. Join each beacon row to x509.log through cert_chain_fps and fingerprint.\n2. Convert not_valid_before (epoch seconds) to a UTC date and time, and compare it with the session times.\n3. Name the certificate issued less than 48 hours before the sessions, and decide what the build server's match means.",
      artifactIds: ["tls-sweep1-x509", "tls-sweep1-ssl"],
      fields: [
        { id: "young", label: "Server name whose certificate is less than 48 hours old", format: "domain", placeholder: "server name", accept: ["img-cache-static.example"], coach: "Convert each not_valid_before. The sessions run on 2 April 2026 around 20:00 UTC.", traps: [{ value: "cdn-assets-static.example", say: "That certificate dates from 20 November 2025. Old does not mean safe, but it is not the young one." }] },
        { id: "issued", label: "When that certificate became valid (UTC)", format: "utc", placeholder: "YYYY-MM-DD hh:mm", accept: ["2026-04-01 15:12"], tolerance: 1, coach: "not_valid_before 1775056329, in epoch seconds." },
        {
          id: "meaning", label: "What does SRV-BUILD02's match mean?", format: "choice",
          options: [
            "Nothing malicious: the implant uses the same Python TLS library as pip, so the JA3 collides; the different JA3S, internal CA certificate and internal mirror clear it",
            "SRV-BUILD02 is infected too, because the JA3 is identical",
            "The JA3 is useless and the sweep must be thrown away",
            "The internal mirror was compromised, because it answers a malicious JA3",
          ],
          accept: ["Nothing malicious: the implant uses the same Python TLS library as pip, so the JA3 collides; the different JA3S, internal CA certificate and internal mirror clear it"],
          coach: "A JA3 hashes the ClientHello, which depends on the TLS library and its settings. Many programs share a library.",
        },
      ],
      hint: "One certificate has a 30-day validity that started the day before.",
      where: "x509.log certificate.not_valid_before for each beacon fingerprint.",
      worked: "img-cache-static.example: self-signed, valid from 1775056329 = 2026-04-01 15:12 UTC, about 29 hours before the sessions, for 30 days. The build server's match is a library collision: pip and the implant share Python's TLS stack; its JA3S, internal-CA certificate and internal mirror clear it.",
      debrief: "Certificate age is free evidence in x509.log: a self-signed certificate created the day before, valid for 30 days, on a name nobody has visited before, is fresh attacker infrastructure. JA3 collisions with common libraries are why JA3 is a pivot, not a verdict: confirm each hit with JA3S, server name, certificate and asset context.",
    },
  ],
};
