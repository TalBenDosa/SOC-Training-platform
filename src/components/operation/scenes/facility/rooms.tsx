"use client";
import React from "react";
import type { WorldProps } from "../common";
import { CampusWorld, type CampusConfig } from "./CampusWorld";
import { HallWorld, type HallConfig } from "./HallWorld";

// One entry per room on the new theme. Two layouts only: the island campus and the
// card hall. Signs and cards may name a station, never a graded answer or a lab answer.

const MAIL: HallConfig = {
  title: "Mail Hall",
  sub: "Thistledown Seed Co-op mail security",
  books: ["Mail Flow", "Incident Response", "SOC"],
  cards: [
    { icon: "mail", name: ["The", "Mailbox"], color: "#34d399", art: "loot" },
    { icon: "shield", name: ["The", "Seal"], color: "#fbbf24", art: "lock" },
    { icon: "filter", name: ["The Silent", "Rule"], color: "#38bdf8", art: "tree" },
    { icon: "wire", name: ["The", "Wire"], color: "#f87171", art: "pulse" },
  ],
};

const TRIAGE: HallConfig = {
  title: "Night Queue",
  sub: "Harbourline Ferries night shift",
  core: "matrix",
  books: ["Triage", "Incident Response", "SOC"],
  cards: [
    { icon: "target", name: ["The", "Queue"], color: "#f59e0b", art: "loot" },
    { icon: "filter", name: ["Five", "Steps"], color: "#38bdf8", art: "tree" },
    { icon: "users", name: ["Benign", "or Not"], color: "#34d399", art: "axes" },
    { icon: "shield", name: ["347", "Failures"], color: "#f87171", art: "pulse" },
    { icon: "mail", name: ["Write", "It Up"], color: "#a78bfa", art: "ghost" },
  ],
};

const TUNNEL: HallConfig = {
  title: "Tunnel Hall",
  sub: "Northsea Wind remote access",
  books: ["Remote Access", "Threat Hunting", "SOC"],
  cards: [
    { icon: "wire", name: ["The", "Tunnel"], color: "#22d3ee", art: "tree" },
    { icon: "users", name: ["Who's", "Knocking?"], color: "#a3e635", art: "loot" },
    { icon: "compass", name: ["Baseline and", "Response"], color: "#fbbf24", art: "axes" },
    { icon: "target", name: ["Two", "Logins"], color: "#fb7185", art: "pulse" },
    { icon: "eye", name: ["Traveler", "or Thief"], color: "#c084fc", art: "ghost" },
  ],
};

const SOC: CampusConfig = {
  seed: 4411,
  hub: { title: "GlobalBank", sub: "SOC HUB" },
  buildings: [
    { icon: "users", sign: ["The", "Floor"], color: "#22d3ee", x: -17, z: -10, rot: 0.34 },
    { icon: "target", sign: ["Tier", "Ladder"], color: "#a78bfa", x: -12, z: 7.5, rot: 0.24 },
    { icon: "monitor", sign: ["Tool", "Stack"], color: "#fbbf24", x: 9.5, z: 8.5, rot: -0.14 },
    { icon: "siren", sign: ["Night", "Desk"], color: "#fb7185", x: 18, z: -6, rot: -0.36 },
  ],
};

const NET: CampusConfig = {
  seed: 6029,
  hub: { title: "Meridale Clinics", sub: "NETWORK SECURITY HUB" },
  buildings: [
    { icon: "shield", sign: ["Rule", "Gate"], color: "#f97316", x: -18, z: -6, rot: 0.38 },
    { icon: "target", sign: ["Sensor", "Yard"], color: "#22d3ee", x: -8, z: 8, rot: 0.14 },
    { icon: "siren", sign: ["Hold", "Point"], color: "#f43f5e", x: 16, z: -9.5, rot: -0.32 },
    { icon: "wire", sign: ["Wire", "Room"], color: "#a3e635", x: 15, z: 6, rot: -0.3 },
  ],
};

const PACKET: CampusConfig = {
  seed: 3187,
  hub: { title: "Harbor Freight Logistics", sub: "NETWORK HUB" },
  buildings: [
    { icon: "mail", sign: ["Packet", "Works"], color: "#38bdf8", x: -13, z: -10, rot: 0.3 },
    { icon: "users", sign: ["Handshake", "Hall"], color: "#a78bfa", x: -14, z: 3.5, rot: 0.34 },
    { icon: "shield", sign: ["Border", "Post"], color: "#f97316", x: -5, z: 9.5, rot: 0.08 },
    { icon: "monitor", sign: ["Signal", "Lab"], color: "#2dd4bf", x: 10, z: 8, rot: -0.16 },
    { icon: "siren", sign: ["Night", "Desk"], color: "#fb7185", x: 18, z: -6, rot: -0.36 },
  ],
};

const ENTRA: CampusConfig = {
  seed: 2203,
  hub: { title: "Compass Rose Tours", sub: "IDENTITY HUB" },
  buildings: [
    { icon: "users", sign: ["Tenant", "House"], color: "#60a5fa", x: -17, z: -8, rot: 0.34 },
    { icon: "shield", sign: ["Access", "Checkpoint"], color: "#c084fc", x: -11, z: 7, rot: 0.24 },
    { icon: "target", sign: ["Role", "Vault"], color: "#fbbf24", x: 16, z: -8, rot: -0.32 },
    { icon: "siren", sign: ["Sign-in", "Desk"], color: "#fb7185", x: 12, z: 7.5, rot: -0.22 },
  ],
};

const DIRECTORY: CampusConfig = {
  seed: 9127,
  hub: { title: "Rookwood County Council", sub: "DIRECTORY HUB" },
  buildings: [
    { icon: "users", sign: ["Directory", "Hall"], color: "#22d3ee", x: -19, z: 2, rot: 0.42 },
    { icon: "wire", sign: ["Ticket", "Office"], color: "#a3e635", x: -15, z: -9, rot: 0.34 },
    { icon: "target", sign: ["Service", "Yard"], color: "#fbbf24", x: -8.5, z: 8.5, rot: 0.14 },
    { icon: "shield", sign: ["Crown", "Vault"], color: "#c084fc", x: 18, z: -8, rot: -0.36 },
    { icon: "siren", sign: ["Relay", "Station"], color: "#fb7185", x: 12.5, z: 6.5, rot: -0.2 },
  ],
};

const CAMPUS: CampusConfig = {
  hub: { title: "Fairhaven College", sub: "M365 SECURITY HUB" },
  buildings: [
    { icon: "shield", sign: ["Defender", "Center"], color: "#38bdf8", x: -18, z: -10, rot: 0.36 },
    { icon: "mail", sign: ["Mail", "Gateway"], color: "#a78bfa", x: -12, z: 6.5, rot: 0.26 },
    { icon: "filter", sign: ["Audit", "Library"], color: "#fbbf24", x: 15.5, z: -9, rot: -0.34 },
    { icon: "wire", sign: ["Mailbox", "Rules"], color: "#2dd4bf", x: 19.5, z: 3, rot: -0.42 },
    { icon: "siren", sign: ["Incident", "Command"], color: "#f43f5e", x: 8.5, z: 9, rot: -0.14 },
  ],
};

const LASTWORD: CampusConfig = {
  seed: 7351,
  hub: { title: "Fenwick & Ash Publishers", sub: "XDR HUB" },
  buildings: [
    { icon: "siren", sign: ["The", "Incident"], color: "#fbbf24", x: -17.5, z: -8.5, rot: 0.34 },
    { icon: "monitor", sign: ["The", "Timeline"], color: "#2dd4bf", x: -10.5, z: 7.5, rot: 0.2 },
    { icon: "target", sign: ["The", "Hunt"], color: "#a78bfa", x: 8.5, z: 8.5, rot: -0.14 },
    { icon: "shield", sign: ["Last", "Word"], color: "#fb7185", x: 18, z: -5.5, rot: -0.38 },
  ],
};

const BREADCRUMB: HallConfig = {
  title: "Pivot Hall",
  sub: "Kestrel Vale Insurance threat intel",
  core: "globe",
  books: ["Threat Intel", "Threat Hunting", "SOC"],
  cards: [
    { icon: "target", name: ["The", "Hash"], color: "#fdba74", art: "axes" },
    { icon: "eye", name: ["The", "Sources"], color: "#67e8f9", art: "ghost" },
    { icon: "compass", name: ["The Pivot", "Board"], color: "#a3e635", art: "tree" },
    { icon: "siren", name: ["The Last", "Crumb"], color: "#f43f5e", art: "pulse" },
  ],
};

const TABLETOP: CampusConfig = {
  seed: 5183,
  hub: { title: "Oakhollow Water Trust", sub: "INCIDENT RESPONSE HUB" },
  buildings: [
    { icon: "siren", sign: ["The First", "Call"], color: "#22b8cf", x: -18.5, z: -7, rot: 0.36 },
    { icon: "wire", sign: ["Stop the", "Spread"], color: "#facc15", x: -12, z: 7.5, rot: 0.24 },
    { icon: "filter", sign: ["Clear Them", "Out"], color: "#f97316", x: -1.5, z: 9.5, rot: 0.02 },
    { icon: "monitor", sign: ["Restart,", "Review"], color: "#60a5fa", x: 10.5, z: 8, rot: -0.18 },
    { icon: "shield", sign: ["Not a", "Drill"], color: "#f43f5e", x: 18.5, z: -6.5, rot: -0.36 },
  ],
};

const LOOSETHREAD: HallConfig = {
  title: "Thread Hall",
  sub: "St Aldric's Hospice Group investigation",
  core: "chain",
  books: ["Investigation", "Incident Response", "SOC"],
  cards: [
    { icon: "compass", name: ["The First", "Question"], color: "#fb7185", art: "axes" },
    { icon: "wire", name: ["Pivot and", "Timeline"], color: "#7dd3fc", art: "tree" },
    { icon: "filter", name: ["SIEM and", "Case File"], color: "#fde047", art: "loot" },
    { icon: "target", name: ["Tie It", "Off"], color: "#f472b6", art: "pulse" },
  ],
};

const WHOGOES: CampusConfig = {
  seed: 5483,
  hub: { title: "Silverpine Credit Union", sub: "IDENTITY WATCH HUB" },
  buildings: [
    { icon: "monitor", sign: ["Logon", "Book"], color: "#5eead4", x: -18.5, z: -3.5, rot: 0.4 },
    { icon: "filter", sign: ["Read the", "Shape"], color: "#cbd5e1", x: -7, z: 8.5, rot: 0.12 },
    { icon: "target", sign: ["Set the", "Watch"], color: "#7dd3fc", x: 9, z: 7, rot: -0.16 },
    { icon: "siren", sign: ["Who Goes", "There?"], color: "#fb7185", x: 18, z: -9, rot: -0.36 },
  ],
};

const PAPERTRAIL: HallConfig = {
  title: "The Record Room",
  sub: "Brackenridge Mutual Housing SOC",
  core: "matrix",
  books: ["Reporting", "Incident Response", "SOC"],
  cards: [
    { icon: "layers", name: ["The Case", "Notes"], color: "#e9d8a6", art: "tree" },
    { icon: "users", name: ["The", "Handover"], color: "#7dd3fc", art: "loot" },
    { icon: "lock", name: ["The", "Hold"], color: "#f43f5e", art: "lock" },
    { icon: "pulse", name: ["The Three", "Clocks"], color: "#a78bfa", art: "axes" },
    { icon: "check", name: ["The", "Sign-Off"], color: "#34d399", art: "pulse" },
  ],
};

const BADNEWS: CampusConfig = {
  seed: 8263,
  hub: { title: "Lanternwatch Managed SOC", sub: "CLIENT SERVICES HUB" },
  buildings: [
    { icon: "mail", sign: ["The First", "Update"], color: "#e879f9", x: -19, z: -1.5, rot: 0.42 },
    { icon: "siren", sign: ["The", "Clock"], color: "#bef264", x: -10.5, z: 8.5, rot: 0.18 },
    { icon: "users", sign: ["The", "Apology"], color: "#67e8f9", x: 6, z: 9, rot: -0.1 },
    { icon: "shield", sign: ["Bad", "News"], color: "#f43f5e", x: 17, z: -4, rot: -0.34 },
  ],
};

const FRONTDOOR: HallConfig = {
  title: "The Front Door",
  sub: "Ravensford Academy Trust network access",
  core: "knot",
  books: ["NAC", "Identity", "SOC"],
  cards: [
    { icon: "wire", name: ["The", "Port"], color: "#bef264", art: "lock" },
    { icon: "filter", name: ["The", "Decision"], color: "#7dd3fc", art: "tree" },
    { icon: "pulse", name: ["The Health", "Check"], color: "#34d399", art: "pulse" },
    { icon: "eye", name: ["The", "Bypass"], color: "#f472b6", art: "ghost" },
    { icon: "siren", name: ["Quarantine", "Record"], color: "#f43f5e", art: "loot" },
  ],
};

const AUTOPILOT: CampusConfig = {
  seed: 6637,
  hub: { title: "Cobalt Ridge Logistics", sub: "AUTOMATION CONTROL HUB" },
  buildings: [
    { icon: "filter", sign: ["The", "Playbook"], color: "#7aa2f7", x: -19, z: -1.5, rot: 0.4 },
    { icon: "shield", sign: ["The", "Gate"], color: "#fde68a", x: -6, z: 9, rot: 0.1 },
    { icon: "target", sign: ["The", "Dial"], color: "#a5f3a0", x: 7.5, z: 9.5, rot: -0.12 },
    { icon: "siren", sign: ["Trust the", "Automation?"], color: "#fb5607", x: 17.5, z: -2.5, rot: -0.38 },
  ],
};

const CROWNJEWELS: HallConfig = {
  title: "Crown Jewel Hall",
  sub: "Thornbury Fine Foods asset context",
  core: "globe",
  books: ["Asset Context", "Triage", "SOC"],
  cards: [
    { icon: "layers", name: ["The Asset", "Register"], color: "#f4c95d", art: "loot" },
    { icon: "target", name: ["The Blast", "Map"], color: "#fb923c", art: "tree" },
    { icon: "filter", name: ["Severity or", "Priority"], color: "#b79cff", art: "axes" },
    { icon: "siren", name: ["The Night", "Pager"], color: "#67e8f9", art: "pulse" },
    { icon: "shield", name: ["Crown", "Jewels"], color: "#ff6b6b", art: "lock" },
  ],
};

const SHAREDDRIVE: CampusConfig = {
  seed: 3749,
  hub: { title: "Larkspur Studios", sub: "WORKSPACE SECURITY HUB" },
  buildings: [
    { icon: "monitor", sign: ["The Admin", "Console"], color: "#9d8cff", x: -18, z: -5, rot: 0.38 },
    { icon: "users", sign: ["The Consent", "Screen"], color: "#ffd166", x: -11, z: 8, rot: 0.2 },
    { icon: "filter", sign: ["The Shared", "Drive"], color: "#5ec8f2", x: 3.5, z: 9.5, rot: -0.06 },
    { icon: "target", sign: ["Two", "Suites"], color: "#7ee0a8", x: 11.5, z: 7.5, rot: -0.2 },
    { icon: "shield", sign: ["Final", "Cut"], color: "#ff6b6b", x: 18.5, z: -7.5, rot: -0.38 },
  ],
};

const MODELBEHAVIOUR: HallConfig = {
  title: "The Reading Room",
  sub: "Quillfeather Legal AI security",
  core: "knot",
  books: ["AI Security", "Incident Response", "SOC"],
  cards: [
    { icon: "monitor", name: ["The", "Assistant"], color: "#c4b5fd", art: "tree" },
    { icon: "wire", name: ["The Tool", "Belt"], color: "#facc15", art: "axes" },
    { icon: "pulse", name: ["The", "Meter"], color: "#34d399", art: "pulse" },
    { icon: "shield", name: ["The", "Guardrails"], color: "#7dd3fc", art: "lock" },
    { icon: "siren", name: ["Model", "Behavior"], color: "#ff6b6b", art: "ghost" },
  ],
};

const HELPINGHAND: CampusConfig = {
  seed: 3761,
  hub: { title: "Brookmere Accountants", sub: "ENDPOINT SECURITY HUB" },
  buildings: [
    { icon: "users", sign: ["The Support", "Session"], color: "#f6bd60", x: -18.5, z: -7.5, rot: 0.36 },
    { icon: "wire", sign: ["The", "Way In"], color: "#84dcc6", x: -11.5, z: 7, rot: 0.24 },
    { icon: "filter", sign: ["The Five", "Signs"], color: "#c7a6ff", x: 3, z: 9.5, rot: -0.05 },
    { icon: "target", sign: ["The", "Allowlist"], color: "#7dd3fc", x: 12, z: 7.5, rot: -0.24 },
    { icon: "siren", sign: ["Close or", "Contain"], color: "#ef476f", x: 18.5, z: -6.5, rot: -0.36 },
  ],
};

const EXITROUTE: HallConfig = {
  title: "Exit Hall",
  sub: "Ostrava Precision Bearings data protection",
  core: "chain",
  books: ["Exfiltration", "Incident Response", "SOC"],
  cards: [
    { icon: "layers", name: ["The", "Share"], color: "#5fe3a1", art: "tree" },
    { icon: "bag", name: ["The", "Archive"], color: "#ffb4a2", art: "lock" },
    { icon: "wire", name: ["The", "Exit"], color: "#7dd3fc", art: "axes" },
    { icon: "pulse", name: ["Bytes", "Out"], color: "#fde047", art: "pulse" },
    { icon: "target", name: ["Stolen or", "Scheduled"], color: "#ff5d73", art: "ghost" },
  ],
};

const LONGGAME: CampusConfig = {
  seed: 8429,
  hub: { title: "Fellside Water and Power", sub: "OT SECURITY HUB" },
  buildings: [
    { icon: "monitor", sign: ["The Plant", "Floor"], color: "#ff8c42", x: -17.5, z: -4, rot: 0.32 },
    { icon: "target", sign: ["The Case", "Files"], color: "#8fd3e8", x: -9.5, z: 8.5, rot: 0.2 },
    { icon: "wire", sign: ["The", "Write"], color: "#ffd166", x: 1.5, z: 9, rot: -0.03 },
    { icon: "shield", sign: ["Safe", "Containment"], color: "#7ee0b0", x: 11.5, z: 6, rot: -0.22 },
    { icon: "siren", sign: ["The Long", "Game"], color: "#ff4d6d", x: 18.5, z: -8.5, rot: -0.38 },
  ],
};

const FIRSTRULE: HallConfig = {
  title: "First Rule Hall",
  sub: "Merrow Dock Authority detection engineering",
  core: "matrix",
  books: ["Detection", "Threat Intel", "SOC"],
  cards: [
    { icon: "compass", name: ["The Threat", "Idea"], color: "#86e3ce", art: "axes" },
    { icon: "filter", name: ["Build the", "Rule"], color: "#ffb4a2", art: "tree" },
    { icon: "pulse", name: ["Tune the", "Rule"], color: "#fbbf24", art: "pulse" },
    { icon: "siren", name: ["The First", "Alert"], color: "#e63946", art: "ghost" },
  ],
};

const DEEPQUERY: CampusConfig = {
  seed: 7459,
  hub: { title: "Cinderhill Observatory", sub: "NETWORK FORENSICS HUB" },
  buildings: [
    { icon: "wire", sign: ["The Resolution", "Path"], color: "#8ecae6", x: -19, z: -4.5, rot: 0.36 },
    { icon: "filter", sign: ["Inside the", "Tunnel"], color: "#ffb703", x: -9.5, z: 8.5, rot: 0.2 },
    { icon: "target", sign: ["Generated", "Names"], color: "#b8c0ff", x: 2, z: 9.5, rot: -0.04 },
    { icon: "shield", sign: ["Flux and", "Sinkholes"], color: "#80ed99", x: 12.5, z: 6.5, rot: -0.26 },
    { icon: "siren", sign: ["Port", "443"], color: "#e63946", x: 19, z: -8, rot: -0.38 },
  ],
};

const LOUDNEIGHBOUR: CampusConfig = {
  seed: 5355,
  hub: { title: "GlobalLogis Frankfurt Warehouse", sub: "OFFICE SUBNET CASE BENCH" },
  buildings: [
    { icon: "mail", sign: ["The Case", "Letter"], color: "#a5b4fc", x: -19, z: -4.5, rot: 0.36 },
    { icon: "filter", sign: ["Zeek and", "tshark"], color: "#7dd3fc", x: -10, z: 8.5, rot: 0.2 },
    { icon: "target", sign: ["Who", "Answered"], color: "#fbbf24", x: 0.5, z: 10, rot: -0.02 },
    { icon: "users", sign: ["Who Took", "the Bait"], color: "#f9a8d4", x: 10.5, z: 7.5, rot: -0.22 },
    { icon: "wire", sign: ["The", "Relay"], color: "#fca5a5", x: 17.5, z: -1.5, rot: -0.36 },
    { icon: "shield", sign: ["Port", "Shut"], color: "#86efac", x: 19.5, z: -10, rot: -0.42 },
  ],
};

const SEALEDROOM: HallConfig = {
  title: "The Sealed Room",
  sub: "Tessellate Payments network security",
  core: "globe",
  books: ["Encrypted Traffic", "Network Forensics", "SOC"],
  cards: [
    { icon: "wire", name: ["The", "Handshake"], color: "#e07a5f", art: "lock" },
    { icon: "eye", name: ["The", "Fingerprint"], color: "#a8dadc", art: "axes" },
    { icon: "pulse", name: ["The", "Beacon"], color: "#ffd166", art: "pulse" },
    { icon: "shield", name: ["The", "Proxy"], color: "#81b29a", art: "tree" },
    { icon: "lock", name: ["The Sealed", "Room"], color: "#f4a896", art: "ghost" },
  ],
};

const SIDEDOOR: CampusConfig = {
  seed: 4057,
  hub: { title: "Pinehurst Mills", sub: "THREAT HUNT HUB" },
  buildings: [
    { icon: "monitor", sign: ["The", "Shares"], color: "#f4a58a", x: -19, z: -3.5, rot: 0.36 },
    { icon: "shield", sign: ["The", "Tickets"], color: "#a8dadc", x: -10.5, z: 9, rot: 0.2 },
    { icon: "wire", sign: ["Relay and", "Recon"], color: "#ffd166", x: 7.5, z: 9.5, rot: -0.1 },
    { icon: "target", sign: ["The", "Doors"], color: "#c7b8ff", x: 16, z: 7.5, rot: -0.24 },
    { icon: "siren", sign: ["Ours or", "Theirs"], color: "#e5383b", x: 17.5, z: -9.5, rot: -0.38 },
  ],
};

const RETURNPATH: HallConfig = {
  title: "Return Path Hall",
  sub: "Saffron Road Imports email forensics",
  core: "knot",
  books: ["Email Forensics", "Mail Protocols", "SOC"],
  cards: [
    { icon: "mail", name: ["The", "Envelope"], color: "#ee9b3e", art: "loot" },
    { icon: "wire", name: ["The", "Chain"], color: "#9fb8ff", art: "tree" },
    { icon: "shield", name: ["The", "Seals"], color: "#34d399", art: "lock" },
    { icon: "eye", name: ["Side", "by Side"], color: "#f472b6", art: "axes" },
    { icon: "siren", name: ["Return", "Path"], color: "#f0516e", art: "ghost" },
  ],
};

const THREEHEADS: CampusConfig = {
  seed: 5923,
  hub: { title: "Vale Regional Health", sub: "IDENTITY THREAT HUB" },
  buildings: [
    { icon: "users", sign: ["The Ticket", "Office"], color: "#ff7b72", x: -19, z: -5.5, rot: 0.38 },
    { icon: "shield", sign: ["The Cipher", "Field"], color: "#7ee8fa", x: -12.5, z: 7.5, rot: 0.24 },
    { icon: "target", sign: ["Read the", "Ticket"], color: "#c3f584", x: -5, z: 9.5, rot: 0.1 },
    { icon: "filter", sign: ["No Paper", "Trail"], color: "#b794f4", x: 7.5, z: 9, rot: -0.12 },
    { icon: "siren", sign: ["The Last", "Ticket"], color: "#ffd23f", x: 17.5, z: -3, rot: -0.38 },
  ],
};

const PAGEFILE: HallConfig = {
  title: "Pagefile Hall",
  sub: "Harrowgate Museum Trust forensics",
  core: "matrix",
  books: ["Forensics", "Incident Response", "SOC"],
  cards: [
    { icon: "layers", name: ["The", "Image"], color: "#d6b370", art: "lock" },
    { icon: "eye", name: ["Two", "Timelines"], color: "#7cc6b8", art: "axes" },
    { icon: "filter", name: ["What Stays", "Behind"], color: "#9fa8da", art: "ghost" },
    { icon: "siren", name: ["The Live", "Call"], color: "#ff5964", art: "pulse" },
    { icon: "shield", name: ["The Last", "Shadow"], color: "#b9a0e8", art: "tree" },
  ],
};

const PROCESSTREE: CampusConfig = {
  seed: 7127,
  hub: { title: "Kilnworth Ceramics", sub: "EDR RESPONSE HUB" },
  buildings: [
    { icon: "monitor", sign: ["The", "Detection"], color: "#a8d8b9", x: -19, z: -4, rot: 0.38 },
    { icon: "wire", sign: ["Up the", "Tree"], color: "#ffb86b", x: -10, z: 9.5, rot: 0.2 },
    { icon: "users", sign: ["The", "Siblings"], color: "#7da7ff", x: 7.5, z: 9.5, rot: -0.12 },
    { icon: "target", sign: ["The", "Pivot"], color: "#d6a4ff", x: 13.5, z: 5.5, rot: -0.22 },
    { icon: "siren", sign: ["The Last", "Branch"], color: "#ff6b6b", x: 19, z: -0.5, rot: -0.4 },
  ],
};

const COLDVAULT: HallConfig = {
  title: "Cold Vault",
  sub: "Marchbank Cold Storage incident review",
  core: "chain",
  books: ["Ransomware", "Incident Response", "SOC"],
  cards: [
    { icon: "wire", name: ["The", "Foothold"], color: "#b3ecff", art: "pulse" },
    { icon: "lock", name: ["The Master", "Key"], color: "#f6c177", art: "lock" },
    { icon: "layers", name: ["The Cold", "Aisle"], color: "#7dd3fc", art: "ghost" },
    { icon: "bag", name: ["The Loading", "Dock"], color: "#a7f3d0", art: "loot" },
    { icon: "siren", name: ["The", "Note"], color: "#ff4d6d", art: "tree" },
  ],
};

const DIAMOND: CampusConfig = {
  seed: 2917,
  hub: { title: "Penrose Energy", sub: "THREAT INTEL HUB" },
  buildings: [
    { icon: "users", sign: ["The", "Requirement"], color: "#9be7ff", x: -19, z: -8, rot: 0.38 },
    { icon: "wire", sign: ["The", "Collection"], color: "#f2c14e", x: -12, z: 6, rot: 0.26 },
    { icon: "target", sign: ["The", "Diamond"], color: "#b9a7ff", x: -5.5, z: 9.5, rot: 0.1 },
    { icon: "mail", sign: ["The", "Release"], color: "#7fe3b5", x: 8, z: 9, rot: -0.14 },
    { icon: "siren", sign: ["The First", "Hit"], color: "#ff5a7a", x: 18, z: -1, rot: -0.34 },
  ],
};

const HIGHCLOUD: HallConfig = {
  title: "High Cloud",
  sub: "Brightfeather Robotics cloud security",
  core: "globe",
  books: ["Cloud", "Threat Hunting", "SOC"],
  cards: [
    { icon: "wire", name: ["The Control", "Plane"], color: "#a0c4ff", art: "tree" },
    { icon: "target", name: ["Who Called", "the API?"], color: "#ffc971", art: "loot" },
    { icon: "shield", name: ["The Open", "Door"], color: "#5eead4", art: "lock" },
    { icon: "siren", name: ["The Last", "Call"], color: "#ff5c72", art: "pulse" },
  ],
};

const CHAINOFCOMMAND: CampusConfig = {
  seed: 8713,
  hub: { title: "Ashdown Rail Freight", sub: "SOC NIGHT DESK" },
  buildings: [
    { icon: "monitor", sign: ["The", "Page"], color: "#f7b267", x: -19, z: -1.5, rot: 0.4 },
    { icon: "users", sign: ["The", "Call"], color: "#7bdff2", x: -8, z: 9.5, rot: 0.14 },
    { icon: "mail", sign: ["The", "Handover"], color: "#b8c0ff", x: 8.5, z: 9, rot: -0.12 },
    { icon: "siren", sign: ["Night", "Verdict"], color: "#f25f5c", x: 18, z: -7, rot: -0.34 },
  ],
};

const SPRAYPAINT: HallConfig = {
  title: "Spray Hall",
  sub: "Mariposa Hotels Group detection",
  core: "matrix",
  books: ["Detection", "Identity", "SOC"],
  cards: [
    { icon: "target", name: ["The", "Wall"], color: "#ff5fa8", art: "pulse" },
    { icon: "filter", name: ["The", "Shape"], color: "#6ee7ff", art: "axes" },
    { icon: "eye", name: ["After the", "Burst"], color: "#ffc24b", art: "ghost" },
    { icon: "shield", name: ["The", "Detection"], color: "#a3e635", art: "lock" },
  ],
};

const RUNBOOK: CampusConfig = {
  seed: 8681,
  hub: { title: "Greenhithe Foods", sub: "INCIDENT RESPONSE HUB" },
  buildings: [
    { icon: "shield", sign: ["The", "Binder"], color: "#e6c229", x: -18.5, z: -2.5, rot: 0.38 },
    { icon: "target", sign: ["Walk the", "Page"], color: "#4fd1c5", x: -11.5, z: 8, rot: 0.24 },
    { icon: "wire", sign: ["The Other", "Way Round"], color: "#7aa7ff", x: 10.5, z: 9, rot: -0.16 },
    { icon: "siren", sign: ["The", "Call"], color: "#f25c54", x: 19, z: -6.5, rot: -0.4 },
  ],
};

const QUIETFORWARD: HallConfig = {
  title: "Forward Hall",
  sub: "Sable Point Shipping mail forensics",
  core: "knot",
  books: ["Mail Forensics", "Incident Response", "SOC"],
  cards: [
    { icon: "eye", name: ["The Mailbox", "Audit"], color: "#7dcfb6", art: "loot" },
    { icon: "filter", name: ["The Quiet", "Rule"], color: "#f79d65", art: "tree" },
    { icon: "target", name: ["One", "Session"], color: "#38bdf8", art: "pulse" },
    { icon: "users", name: ["The Cover", "Story"], color: "#c084fc", art: "axes" },
    { icon: "mail", name: ["What", "Left"], color: "#f25c78", art: "lock" },
  ],
};

const EXTRADEVICE: CampusConfig = {
  seed: 8867,
  hub: { title: "Stonehaven Credit", sub: "IDENTITY OPERATIONS HUB" },
  buildings: [
    { icon: "monitor", sign: ["The Device", "List"], color: "#c5e478", x: -19, z: -9, rot: 0.38 },
    { icon: "shield", sign: ["The", "Reset"], color: "#9ad1ff", x: -13.5, z: 6, rot: 0.26 },
    { icon: "wire", sign: ["The", "Timing"], color: "#ffc98b", x: -7, z: 9.5, rot: 0.12 },
    { icon: "filter", sign: ["Routine", "or Not"], color: "#d3b8ff", x: 10, z: 9, rot: -0.18 },
    { icon: "siren", sign: ["Close the", "Case"], color: "#ff6f59", x: 18.5, z: -4.5, rot: -0.38 },
  ],
};

const FULLSHIFT: HallConfig = {
  title: "Full Shift Hall",
  sub: "Tamarind Air alert workflow",
  core: "chain",
  books: ["Investigation", "Incident Response", "SOC"],
  cards: [
    { icon: "siren", name: ["The", "Alert"], color: "#d4a373", art: "pulse" },
    { icon: "target", name: ["How Far", "It Goes"], color: "#6ec6b8", art: "tree" },
    { icon: "bag", name: ["Before", "It Fades"], color: "#fbbf24", art: "loot" },
    { icon: "layers", name: ["The Case", "File"], color: "#38bdf8", art: "axes" },
    { icon: "shield", name: ["The", "Call"], color: "#ef5a4c", art: "lock" },
  ],
};

const FINALREPORT: CampusConfig = {
  seed: 7907,
  hub: { title: "Bellwether Schools Trust", sub: "INCIDENT REPORT HUB" },
  buildings: [
    { icon: "users", sign: ["The", "Reader"], color: "#f2a7c3", x: -19, z: -6.5, rot: 0.38 },
    { icon: "filter", sign: ["The", "Record"], color: "#8fd6c8", x: -11, z: 8.5, rot: 0.22 },
    { icon: "target", sign: ["The", "Review"], color: "#ffd08a", x: 8, z: 9, rot: -0.14 },
    { icon: "shield", sign: ["The", "Gap"], color: "#a9b8ff", x: 14.5, z: 4.5, rot: -0.24 },
    { icon: "siren", sign: ["Final", "Report"], color: "#ff5f45", x: 18.5, z: -7, rot: -0.38 },
  ],
};

const SINGLESIGNOFF: HallConfig = {
  title: "Sign-Off Hall",
  sub: "Quayside Capital identity log",
  core: "globe",
  books: ["Identity", "Incident Response", "SOC"],
  cards: [
    { icon: "eye", name: ["The System", "Log"], color: "#6fc3df", art: "axes" },
    { icon: "compass", name: ["Behind the", "Attempt"], color: "#f2cc8f", art: "pulse" },
    { icon: "filter", name: ["Two", "Policies"], color: "#b8a1e3", art: "tree" },
    { icon: "users", name: ["The Admin", "Trail"], color: "#7fd1ae", art: "loot" },
    { icon: "lock", name: ["Single", "Sign-Off"], color: "#e76f51", art: "lock" },
  ],
};

const FAMILIARVOICE: CampusConfig = {
  seed: 6151,
  hub: { title: "Tollgate Media", sub: "FRAUD DESK HUB" },
  buildings: [
    { icon: "users", sign: ["The Voice", "Note"], color: "#ffd6a5", x: -18, z: -4, rot: 0.36 },
    { icon: "mail", sign: ["The Lure", "Factory"], color: "#9bb7ff", x: -10.5, z: 7, rot: 0.22 },
    { icon: "monitor", sign: ["The Helpful", "Tab"], color: "#8fe3c0", x: 11, z: 8, rot: -0.18 },
    { icon: "siren", sign: ["Did It", "Leave?"], color: "#ff5e7e", x: 19, z: -7.5, rot: -0.4 },
  ],
};

const HOLDMUSIC: HallConfig = {
  title: "Hold Music Hall",
  sub: "Brindle Mutual Insurance service desk",
  core: "chain",
  books: ["Identity", "Incident Response", "SOC"],
  cards: [
    { icon: "users", name: ["The Call", "Script"], color: "#e5989b", art: "tree" },
    { icon: "layers", name: ["The Case", "Files"], color: "#a8dadc", art: "axes" },
    { icon: "filter", name: ["The Ticket", "Trail"], color: "#fbbf24", art: "pulse" },
    { icon: "shield", name: ["The Standing", "Order"], color: "#38bdf8", art: "lock" },
    { icon: "siren", name: ["The Second", "Call"], color: "#ff5d52", art: "loot" },
  ],
};

const LONGSHADOW: CampusConfig = {
  seed: 9497,
  hub: { title: "Alderney Semiconductors", sub: "THREAT HUNT HUB" },
  buildings: [
    { icon: "target", sign: ["The", "Hypothesis"], color: "#b4bdf9", x: -18, z: -7.5, rot: 0.38 },
    { icon: "filter", sign: ["The", "Stack"], color: "#7fe0c3", x: -10.5, z: 8.5, rot: 0.2 },
    { icon: "wire", sign: ["The", "Rhythm"], color: "#ffb07c", x: 11.5, z: 8, rot: -0.2 },
    { icon: "siren", sign: ["The Long", "Shadow"], color: "#ff4f6e", x: 18.5, z: -3.5, rot: -0.36 },
  ],
};

const MASTERKEY: HallConfig = {
  title: "Key Hall",
  sub: "Ironbridge Trust Bank privileged access",
  core: "matrix",
  books: ["Privileged Access", "Windows Events", "SOC"],
  cards: [
    { icon: "lock", name: ["The", "Vault"], color: "#cfa64b", art: "lock" },
    { icon: "layers", name: ["The", "Climb"], color: "#7fb7be", art: "tree" },
    { icon: "eye", name: ["The Unvaulted", "Key"], color: "#c38bd9", art: "ghost" },
    { icon: "target", name: ["Who Used", "the Key?"], color: "#ff5a5f", art: "pulse" },
  ],
};

const SIGNALNOISE: CampusConfig = {
  seed: 3571,
  hub: { title: "Cadenza Music", sub: "DETECTION HUB" },
  buildings: [
    { icon: "filter", sign: ["The", "Backlog"], color: "#f0abfc", x: -19, z: -1, rot: 0.4 },
    { icon: "target", sign: ["The", "Heatmap"], color: "#67e8f9", x: -9.5, z: 9, rot: 0.18 },
    { icon: "wire", sign: ["The", "Rewrite"], color: "#fbbf24", x: 12.5, z: 7, rot: -0.2 },
    { icon: "siren", sign: ["First", "Fire"], color: "#fb5607", x: 19, z: -8.5, rot: -0.36 },
  ],
};

const FINEPRINT: HallConfig = {
  title: "Fine Print Hall",
  sub: "Wexcombe Estates closed-ticket review",
  core: "knot",
  books: ["Edge Cases", "Two Stories", "SOC"],
  cards: [
    { icon: "eye", name: ["The Odd", "One"], color: "#caa8f5", art: "ghost" },
    { icon: "filter", name: ["Clean", "Logs"], color: "#f0e3c0", art: "pulse" },
    { icon: "lock", name: ["The Real", "Screen"], color: "#7dd3fc", art: "lock" },
    { icon: "layers", name: ["Same", "Shape"], color: "#a3e635", art: "tree" },
    { icon: "siren", name: ["The Fine", "Print"], color: "#ff6a4d", art: "loot" },
  ],
};

const QUIETWIRE: CampusConfig = {
  seed: 6173,
  hub: { title: "Halden Geothermal", sub: "NETWORK THREAT HUB" },
  buildings: [
    { icon: "wire", sign: ["The", "Forward"], color: "#ffa94d", x: -18.5, z: -6, rot: 0.36 },
    { icon: "filter", sign: ["The Inner", "Channel"], color: "#8fd8e8", x: -12.5, z: 5.5, rot: 0.24 },
    { icon: "shield", sign: ["The Signed", "Tool"], color: "#c9b6ff", x: -6.5, z: 9.5, rot: 0.1 },
    { icon: "monitor", sign: ["The Long", "Session"], color: "#9be3b0", x: 9, z: 9.5, rot: -0.14 },
    { icon: "siren", sign: ["The Quiet", "Wire"], color: "#ff5570", x: 18.5, z: -2.5, rot: -0.34 },
  ],
};

const SIDESTEP: HallConfig = {
  title: "Trace Hall",
  sub: "Corvid Cold Chain threat hunt",
  core: "chain",
  books: ["Lateral Movement", "Threat Hunting", "SOC"],
  cards: [
    { icon: "compass", name: ["The First", "Hop"], color: "#7bdff2", art: "tree" },
    { icon: "eye", name: ["What the", "Session Did"], color: "#f9c74f", art: "ghost" },
    { icon: "filter", name: ["Name the", "Move"], color: "#c4b5fd", art: "axes" },
    { icon: "target", name: ["Rebuild", "the Graph"], color: "#ef476f", art: "pulse" },
  ],
};

const OPENSOURCE: CampusConfig = {
  seed: 4783,
  hub: { title: "Larkhill Veterinary Group", sub: "OSINT HUB" },
  buildings: [
    { icon: "target", sign: ["The", "Footprint"], color: "#9fd356", x: -18.5, z: -4, rot: 0.36 },
    { icon: "filter", sign: ["The", "Toolkit"], color: "#ffb347", x: -8.5, z: 9, rot: 0.14 },
    { icon: "shield", sign: ["The", "Line"], color: "#7fc8f8", x: 8, z: 9.5, rot: -0.12 },
    { icon: "siren", sign: ["Read", "Only"], color: "#ff6b5e", x: 18.5, z: -5.5, rot: -0.36 },
  ],
};

const ROOTACCOUNT: HallConfig = {
  title: "Root Hall",
  sub: "Westmarch Biotech cloud response",
  core: "globe",
  books: ["AWS", "Incident Response", "SOC"],
  cards: [
    { icon: "bag", name: ["The", "Bucket"], color: "#7ee0c3", art: "loot" },
    { icon: "filter", name: ["The", "Policy"], color: "#f5b971", art: "tree" },
    { icon: "lock", name: ["The", "Credentials"], color: "#9fc5ff", art: "lock" },
    { icon: "eye", name: ["The Dark", "Trail"], color: "#c9b6ff", art: "ghost" },
    { icon: "siren", name: ["Root", "Account"], color: "#ff5b61", art: "pulse" },
  ],
};

const PROJECTID: CampusConfig = {
  seed: 6481,
  hub: { title: "Fernhollow Games Studio", sub: "GCP SECURITY HUB" },
  buildings: [
    { icon: "wire", sign: ["The Org", "Tree"], color: "#9ae66e", x: -18, z: -9, rot: 0.34 },
    { icon: "filter", sign: ["The Audit", "Trail"], color: "#ffcf70", x: -13, z: 6.5, rot: 0.26 },
    { icon: "target", sign: ["The Mod Kit", "Key"], color: "#67c8ff", x: 9, z: 8.5, rot: -0.14 },
    { icon: "users", sign: ["The Partner", "Desk"], color: "#c9a7ff", x: 18.5, z: 2.5, rot: -0.42 },
    { icon: "siren", sign: ["The Six", "Minutes"], color: "#ff5d73", x: 14.5, z: -9.5, rot: -0.32 },
  ],
};

const SUBSCRIPTION: HallConfig = {
  title: "Subscription Hall",
  sub: "Rowan Grid Energy cloud response",
  core: "globe",
  books: ["Azure", "Incident Response", "SOC"],
  cards: [
    { icon: "compass", name: ["The Tenant", "Map"], color: "#6cb8ff", art: "tree" },
    { icon: "users", name: ["Who", "Called?"], color: "#f6d06f", art: "ghost" },
    { icon: "pulse", name: ["The Overnight", "Script"], color: "#7fd8c4", art: "pulse" },
    { icon: "lock", name: ["Contain or", "Close"], color: "#c7a8ff", art: "lock" },
    { icon: "siren", name: ["Twenty-Three", "Minutes"], color: "#ff6a55", art: "loot" },
  ],
};

const WIRETRANSFER: CampusConfig = {
  seed: 7723,
  hub: { title: "Harcourt & Vane", sub: "FRAUD DESK" },
  buildings: [
    { icon: "mail", sign: ["The", "Invoice"], color: "#e0c56e", x: -19, z: -7, rot: 0.36 },
    { icon: "monitor", sign: ["The Second", "Session"], color: "#7cc4f0", x: -12.5, z: 5, rot: 0.24 },
    { icon: "filter", sign: ["The Hidden", "Rule"], color: "#c9a8f0", x: -7, z: 9.5, rot: 0.1 },
    { icon: "wire", sign: ["The", "Timeline"], color: "#6fc7a8", x: 10, z: 8.5, rot: -0.16 },
    { icon: "siren", sign: ["The Money", "Clock"], color: "#ff5a5f", x: 19, z: -2, rot: -0.34 },
  ],
};

const MAPMAKER: HallConfig = {
  title: "The Map Room",
  sub: "Selkirk Timber Cooperative detection desk",
  core: "matrix",
  books: ["Discovery", "Threat Hunting", "SOC"],
  cards: [
    { icon: "users", name: ["The", "Whoami"], color: "#c9b458", art: "loot" },
    { icon: "layers", name: ["The Domain", "Question"], color: "#7fb6d6", art: "tree" },
    { icon: "compass", name: ["The Cloud", "Census"], color: "#a1d6b2", art: "axes" },
    { icon: "filter", name: ["Ten Are", "a Map"], color: "#e3b873", art: "pulse" },
    { icon: "target", name: ["The Finished", "Map"], color: "#e8563f", art: "lock" },
  ],
};

const CONTAINERBREAK: CampusConfig = {
  seed: 4789,
  hub: { title: "Northlight Streaming", sub: "PLATFORM SECURITY HUB" },
  buildings: [
    { icon: "monitor", sign: ["The", "Cluster"], color: "#ff9f5a", x: -18.5, z: -4.5, rot: 0.36 },
    { icon: "filter", sign: ["The Audit", "Trail"], color: "#6fd3ff", x: -10.5, z: 8.5, rot: 0.2 },
    { icon: "wire", sign: ["The", "Node"], color: "#c7f27a", x: 10.5, z: 9, rot: -0.18 },
    { icon: "siren", sign: ["Container", "Break"], color: "#ff4d6d", x: 19, z: -6, rot: -0.36 },
  ],
};

const RULEANDSIGN: HallConfig = {
  title: "The Rule Bench",
  sub: "Pelham Instruments detection content",
  core: "matrix",
  books: ["Sigma", "YARA", "SOC"],
  cards: [
    { icon: "target", name: ["The", "Sample"], color: "#9ad4d6", art: "loot" },
    { icon: "filter", name: ["The Sigma", "Rule"], color: "#ffd08a", art: "tree" },
    { icon: "layers", name: ["The YARA", "Rule"], color: "#c7b8ff", art: "axes" },
    { icon: "check", name: ["The", "Sign-Off"], color: "#ff5a6e", art: "pulse" },
  ],
};

const STOLENSESSION: CampusConfig = {
  seed: 6899,
  hub: { title: "Kingsmere Private Hospital", sub: "IDENTITY HUB" },
  buildings: [
    { icon: "mail", sign: ["The", "Cookie"], color: "#e8b36a", x: -18, z: -8, rot: 0.34 },
    { icon: "monitor", sign: ["Two", "Places"], color: "#8fd3ff", x: -14, z: 4.5, rot: 0.26 },
    { icon: "users", sign: ["The", "Push"], color: "#f2c14e", x: -7.5, z: 9, rot: 0.12 },
    { icon: "filter", sign: ["Other", "Tokens"], color: "#b9a7ff", x: 11, z: 8, rot: -0.18 },
    { icon: "siren", sign: ["After MFA", "Passed"], color: "#ff4f6d", x: 18.5, z: -4, rot: -0.36 },
  ],
};

const PLAINTEXT: HallConfig = {
  title: "Plaintext Hall",
  sub: "Oakmere Regional Rail credential exposure",
  core: "knot",
  books: ["Secrets", "Telemetry", "SOC"],
  cards: [
    { icon: "filter", name: ["The", "Share"], color: "#ffe27a", art: "loot" },
    { icon: "lock", name: ["The", "Keyring"], color: "#6ee7f0", art: "lock" },
    { icon: "layers", name: ["The Cloud", "Vault"], color: "#a5b4fc", art: "tree" },
    { icon: "eye", name: ["The Locked", "File"], color: "#86efac", art: "ghost" },
    { icon: "siren", name: ["The Last", "Read"], color: "#ff4f6d", art: "pulse" },
  ],
};

const LASTCLOUD: CampusConfig = {
  seed: 5839,
  hub: { title: "Aurelia Space Systems", sub: "CLOUD THREAT HUB" },
  buildings: [
    { icon: "filter", sign: ["The", "Trail"], color: "#b8c0ff", x: -19, z: -0.5, rot: 0.36 },
    { icon: "wire", sign: ["The", "Copies"], color: "#ffd166", x: -9.5, z: 9, rot: 0.16 },
    { icon: "monitor", sign: ["Below the", "Log"], color: "#7bdcb5", x: 7.5, z: 9.5, rot: -0.12 },
    { icon: "target", sign: ["The", "Baseline"], color: "#f7a072", x: 12.5, z: 8.5, rot: -0.2 },
    { icon: "siren", sign: ["Last", "Cloud"], color: "#ff5c7a", x: 19, z: 0.5, rot: -0.36 },
  ],
};

const OTHERHALF: HallConfig = {
  title: "Other Half Hall",
  sub: "Brightwater Health Tech model traffic",
  core: "globe",
  books: ["AI Security", "Cloud Audit", "SOC"],
  cards: [
    { icon: "layers", name: ["The Audit", "Record"], color: "#c4b5fd", art: "tree" },
    { icon: "filter", name: ["The Gateway", "Row"], color: "#5eead4", art: "loot" },
    { icon: "target", name: ["Outside the", "Gateway"], color: "#fbbf24", art: "ghost" },
    { icon: "pulse", name: ["How", "Much"], color: "#7dd3fc", art: "pulse" },
    { icon: "siren", name: ["The", "Switch"], color: "#fb7185", art: "lock" },
  ],
};

const SECONDDRAFT: CampusConfig = {
  seed: 112,
  hub: { title: "Harbourline Insurance", sub: "ASSISTANT AUDIT TRAIL" },
  buildings: [
    { icon: "monitor", sign: ["The", "Slip"], color: "#d8b4fe", x: -16, z: -4, rot: 0.3 },
    { icon: "users", sign: ["Second", "Vendor"], color: "#67e8f9", x: -8, z: 6, rot: 0.15 },
    { icon: "siren", sign: ["Night", "Key"], color: "#fb7185", x: 0, z: -7, rot: 0 },
    { icon: "wire", sign: ["The", "Chain"], color: "#67e8f9", x: 8, z: 5, rot: -0.15 },
    { icon: "target", sign: ["Second", "Draft"], color: "#d8b4fe", x: 16, z: -3, rot: -0.3 },
  ],
};

const OFFTHEBOOKS: HallConfig = {
  title: "Off the Books Hall",
  sub: "Northwick Logistics AI use",
  core: "knot",
  books: ["AI Security", "Web Gateway", "SOC"],
  cards: [
    { icon: "filter", name: ["The Gateway", "Row"], color: "#67e8f9", art: "axes" },
    { icon: "users", name: ["The Pilot", "Group"], color: "#fcd34d", art: "tree" },
    { icon: "eye", name: ["Beyond the", "Gateway"], color: "#a5f3fc", art: "ghost" },
    { icon: "wire", name: ["Wide but", "Shallow"], color: "#fb923c", art: "pulse" },
    { icon: "layers", name: ["The", "Register"], color: "#f87171", art: "loot" },
  ],
};

const LATEHOURS: CampusConfig = {
  seed: 114,
  hub: { title: "Calder & Rowe", sub: "AI AUDIT HUB" },
  buildings: [
    { icon: "users", sign: ["Normal", "First"], color: "#fcd34d", x: -15, z: 4, rot: 0.3 },
    { icon: "filter", sign: ["Day", "Shift"], color: "#93c5fd", x: -5, z: -6, rot: 0.1 },
    { icon: "monitor", sign: ["Who", "Signed In"], color: "#fcd34d", x: 5, z: 5, rot: -0.1 },
    { icon: "siren", sign: ["Late", "Hours"], color: "#f43f5e", x: 15, z: -3, rot: -0.3 },
  ],
};

const OPENTAB: HallConfig = {
  title: "Open Tab Hall",
  sub: "Quillfeather Games: one leaked key, repository to bill",
  core: "chain",
  books: ["The Leak", "The Quiet Checks", "Close the Tab"],
  cards: [
    { icon: "lock", name: ["The", "Leak"], color: "#fda4af", art: "lock" },
    { icon: "eye", name: ["Quiet", "Checks"], color: "#a7f3d0", art: "ghost" },
    { icon: "siren", name: ["Nobody", "Ordered"], color: "#ef4444", art: "axes" },
    { icon: "pulse", name: ["Scope", "Key"], color: "#fda4af", art: "pulse" },
    { icon: "shield", name: ["Close", "Tab"], color: "#a7f3d0", art: "tree" },
  ],
};

const HIDDENLINE: CampusConfig = {
  seed: 116,
  hub: { title: "Fenmoor Retail", sub: "ATTEMPT, SUCCESS OR FALSE ALARM" },
  buildings: [
    { icon: "filter", sign: ["Check", "Call"], color: "#86efac", x: -18, z: -4, rot: 0.3 },
    { icon: "users", sign: ["Attempt", "Alarm"], color: "#c4b5fd", x: -9, z: 5, rot: 0.15 },
    { icon: "target", sign: ["Five", "Places"], color: "#86efac", x: 0, z: -6, rot: 0 },
    { icon: "mail", sign: ["The", "Draft"], color: "#c4b5fd", x: 9, z: 4, rot: -0.15 },
    { icon: "siren", sign: ["Hidden", "Line"], color: "#fb923c", x: 18, z: -2, rot: -0.3 },
  ],
};

const REBOOKED: HallConfig = {
  title: "Rebooked Hall",
  sub: "Read the run, find the detour",
  core: "knot",
  books: ["Spans", "CloudTrail", "Agent rules"],
  cards: [
    { icon: "layers", name: ["The", "Run"], color: "#93c5fd", art: "tree" },
    { icon: "eye", name: ["Platform", "Record"], color: "#fde68a", art: "axes" },
    { icon: "pulse", name: ["New", "Tool"], color: "#93c5fd", art: "pulse" },
    { icon: "siren", name: ["Night", "Runs"], color: "#f43f5e", art: "ghost" },
  ],
};

const WRONGPAYEE: CampusConfig = {
  seed: 5183,
  hub: { title: "Larkspur Bank", sub: "LEDGERLINE HUB" },
  buildings: [
    { icon: "monitor", sign: ["Round", "Trip"], color: "#fde68a", x: -17, z: -7, rot: 0.34 },
    { icon: "filter", sign: ["Wrong", "Call"], color: "#a5b4fc", x: -6, z: 8.5, rot: 0.12 },
    { icon: "wire", sign: ["Other", "Ledger"], color: "#67e8f9", x: 7, z: -9, rot: -0.14 },
    { icon: "siren", sign: ["Wrong", "Payee"], color: "#ef4444", x: 18, z: 5, rot: -0.36 },
  ],
};

const NEEDTOKNOW: HallConfig = {
  title: "Need to Know Hall",
  sub: "Mirefield Council AI assistant access",
  core: "knot",
  books: ["AccessedResources", "Who was asking", "Access, not discovery"],
  cards: [
    { icon: "compass", name: ["Answer", "Sources"], color: "#a5f3fc", art: "tree" },
    { icon: "users", name: ["Who", "Asked"], color: "#f0abfc", art: "axes" },
    { icon: "siren", name: ["Night", "Session"], color: "#fb7185", art: "ghost" },
    { icon: "lock", name: ["Close", "Gap"], color: "#a5f3fc", art: "lock" },
  ],
};

const COPYSHOP: CampusConfig = {
  seed: 120,
  hub: { title: "Tessaly Pharma", sub: "AI DATA LEAKAGE" },
  buildings: [
    { icon: "monitor", sign: ["The", "Paste"], color: "#f9a8d4", x: -17, z: -4, rot: 0.3 },
    { icon: "siren", sign: ["The", "Upload"], color: "#f97316", x: -8, z: 5, rot: 0.15 },
    { icon: "filter", sign: ["Three", "Guards"], color: "#93c5fd", x: 0, z: -7, rot: 0 },
    { icon: "target", sign: ["Test", "Data"], color: "#f9a8d4", x: 8, z: 5, rot: -0.15 },
    { icon: "shield", sign: ["Line", "Four"], color: "#93c5fd", x: 17, z: -3, rot: -0.3 },
  ],
};

const FOURLINKS: HallConfig = {
  title: "Four Links Hall",
  sub: "Vantor Energy AI detection roadmap",
  core: "chain",
  books: ["Detection Engineering", "AI Security", "SOC"],
  cards: [
    { icon: "compass", name: ["The Four", "Links"], color: "#bbf7d0", art: "tree" },
    { icon: "layers", name: ["The", "Matrix"], color: "#fcd34d", art: "axes" },
    { icon: "target", name: ["The", "Backlog"], color: "#86efac", art: "loot" },
    { icon: "check", name: ["The", "Card"], color: "#fde68a", art: "lock" },
    { icon: "siren", name: ["First", "Alerts"], color: "#f43f5e", art: "pulse" },
  ],
};

const STANDINGORDER: CampusConfig = {
  seed: 122,
  hub: { title: "Pellham University", sub: "DETECTION ENGINEERING" },
  buildings: [
    { icon: "filter", sign: ["One", "Rule"], color: "#c7d2fe", x: -16, z: -4, rot: 0.3 },
    { icon: "siren", sign: ["First", "Alert"], color: "#fb923c", x: -8, z: 5, rot: 0.15 },
    { icon: "target", sign: ["Counting", "Hours"], color: "#86efac", x: 0, z: -7, rot: 0 },
    { icon: "monitor", sign: ["Fired", "Benign"], color: "#c7d2fe", x: 8, z: 5, rot: -0.15 },
    { icon: "shield", sign: ["Silent", "Rule"], color: "#fb923c", x: 16, z: -3, rot: -0.3 },
  ],
};

const COMMONKEY: HallConfig = {
  title: "Common Key Hall",
  sub: "Garrowby Media: five AI feeds, one timeline",
  core: "knot",
  books: ["Source map", "Entity keys", "Feed health"],
  cards: [
    { icon: "layers", name: ["Five", "Roads"], color: "#fed7aa", art: "tree" },
    { icon: "compass", name: ["Keys", "Clocks"], color: "#67e8f9", art: "axes" },
    { icon: "eye", name: ["Two", "Records"], color: "#fdba74", art: "ghost" },
    { icon: "pulse", name: ["Keep", "Watch"], color: "#a5f3fc", art: "pulse" },
    { icon: "lock", name: ["Logging", "Switch"], color: "#ef4444", art: "lock" },
  ],
};

const THANKYOUNOTE: CampusConfig = {
  seed: 124,
  hub: { title: "Ironbridge Capital", sub: "AI INCIDENT DESK" },
  buildings: [
    { icon: "users", sign: ["Seven", "Questions"], color: "#99f6e4", x: -16, z: -4, rot: 0.3 },
    { icon: "shield", sign: ["Right", "Session"], color: "#fda4af", x: -8, z: 5, rot: 0.15 },
    { icon: "filter", sign: ["Four", "Links"], color: "#99f6e4", x: 0, z: -6, rot: 0 },
    { icon: "monitor", sign: ["One", "Timeline"], color: "#fda4af", x: 8, z: 4, rot: -0.15 },
    { icon: "siren", sign: ["The", "Finding"], color: "#f43f5e", x: 16, z: -3, rot: -0.3 },
  ],
};

const FIRSTPAGE: HallConfig = {
  title: "First Page Hall",
  sub: "Solvane Airlines AI incident response",
  core: "chain",
  books: ["Incident Response", "AI Security", "SOC"],
  cards: [
    { icon: "compass", name: ["Before the", "Page"], color: "#e9d5ff", art: "tree" },
    { icon: "lock", name: ["One First", "Move"], color: "#fcd34d", art: "lock" },
    { icon: "siren", name: ["Back", "On?"], color: "#ef4444", art: "pulse" },
    { icon: "layers", name: ["After the", "Switch"], color: "#c4b5fd", art: "axes" },
    { icon: "eye", name: ["Whose", "Hand?"], color: "#f0abfc", art: "ghost" },
  ],
};

const HALL: HallConfig = {
  title: "Specimen Hall",
  sub: "Vantor Logistics malware lab",
  books: ["Incident Response", "Threat Hunting", "SOC"],
  cards: [
    { icon: "compass", name: ["How It", "Moves"], color: "#38bdf8", art: "axes" },
    { icon: "layers", name: ["First", "Stage"], color: "#a78bfa", art: "tree" },
    { icon: "pulse", name: ["The", "Heartbeat"], color: "#fbbf24", art: "pulse" },
    { icon: "bag", name: ["Grab and", "Leave"], color: "#2dd4bf", art: "loot" },
    { icon: "lock", name: ["Lock or", "Burn"], color: "#e879f9", art: "lock" },
    { icon: "eye", name: ["Under the", "Radar"], color: "#38bdf8", art: "ghost" },
  ],
};

const CHAIN: HallConfig = {
  title: "Chain Hall",
  sub: "Brightwater Utilities threat hunt",
  core: "chain",
  books: ["Threat Hunting", "Incident Response", "SOC"],
  cards: [
    { icon: "layers", name: ["Seven", "Links"], color: "#22d3ee", art: "axes" },
    { icon: "compass", name: ["Walk the", "Chain"], color: "#a78bfa", art: "tree" },
    { icon: "target", name: ["Break the", "Chain"], color: "#f43f5e", art: "pulse" },
    { icon: "filter", name: ["The", "Debrief"], color: "#fbbf24", art: "loot" },
  ],
};

const MATRIX: HallConfig = {
  title: "Matrix Hall",
  sub: "Marlow Aerospace threat intel",
  core: "matrix",
  books: ["Threat Intel", "Detection", "SOC"],
  cards: [
    { icon: "filter", name: ["Read the", "IDs"], color: "#f87171", art: "axes" },
    { icon: "target", name: ["The 15", "Goals"], color: "#fbbf24", art: "loot" },
    { icon: "eye", name: ["Blind", "Spots"], color: "#94a3b8", art: "ghost" },
    { icon: "siren", name: ["Map the", "Alert"], color: "#fb923c", art: "tree" },
    { icon: "mail", name: ["Tag the", "Report"], color: "#2dd4bf", art: "pulse" },
  ],
};

const BAIT: HallConfig = {
  title: "The Bait Shop",
  sub: "Brennan & Lowe Architects",
  core: "knot",
  books: ["Initial Access", "Threat Hunting", "SOC"],
  cards: [
    { icon: "mail", name: ["After", "Macros"], color: "#a3e635", art: "loot" },
    { icon: "monitor", name: ["The Fake", "CAPTCHA"], color: "#f472b6", art: "tree" },
    { icon: "wire", name: ["The Lying", "Clipboard"], color: "#38bdf8", art: "axes" },
    { icon: "target", name: ["The Sponsored", "Result"], color: "#fbbf24", art: "pulse" },
    { icon: "layers", name: ["The Disc", "Image"], color: "#c084fc", art: "lock" },
    { icon: "pulse", name: ["The Mining", "Tab"], color: "#f43f5e", art: "ghost" },
  ],
};

const PHISHING_ANALYSIS_FAC: HallConfig = {
  title: "Dead Letter Office",
  sub: "Phishing analysis desk",
  core: "globe",
  books: ["Incident Response", "Threat Hunting", "SOC"],
  cards: [
    { icon: "mail", name: ["The", "Archive"], color: "#22d3ee", art: "axes" },
    { icon: "filter", name: ["Sorting", "Plant"], color: "#38bdf8", art: "tree" },
    { icon: "filter", name: ["Triage", "Office"], color: "#a78bfa", art: "pulse" },
    { icon: "wire", name: ["Evidence", "Lab"], color: "#fbbf24", art: "loot" },
    { icon: "users", name: ["Control", "Room"], color: "#2dd4bf", art: "lock" },
    { icon: "target", name: ["Close the", "Ticket"], color: "#f472b6", art: "ghost" },
  ],
};

const INTRO_CYBERSECURITY_FAC: CampusConfig = {
  seed: 1137,
  hub: { title: "Harbour City", sub: "FIRST LOOK" },
  buildings: [
    { icon: "wire", sign: ["Connections"], color: "#2dd4bf", x: -19, z: 2, rot: 0.42 },
    { icon: "shield", sign: ["The Three", "Locks"], color: "#a78bfa", x: -15, z: -9, rot: 0.34 },
    { icon: "target", sign: ["Attackers and", "Their Tricks"], color: "#fbbf24", x: -8.5, z: 8.5, rot: 0.14 },
    { icon: "siren", sign: ["The", "Alert"], color: "#f472b6", x: 12.5, z: 6.5, rot: -0.2 },
    { icon: "users", sign: ["Badge", "Day"], color: "#fb7185", x: 18, z: -8, rot: -0.36 },
  ],
};

const NETWORKING_PROTOCOLS_FAC: HallConfig = {
  title: "Port Hall",
  sub: "Kestrel Media network desk",
  core: "matrix",
  books: ["Incident Response", "Threat Hunting", "SOC"],
  cards: [
    { icon: "mail", name: ["Web Names", "Addresses"], color: "#fbbf24", art: "pulse" },
    { icon: "shield", name: ["The Remote", "Doors"], color: "#2dd4bf", art: "loot" },
    { icon: "wire", name: ["Protocols", "Under Abuse"], color: "#f472b6", art: "lock" },
    { icon: "wire", name: ["The 03:22", "Lookups"], color: "#fb7185", art: "ghost" },
  ],
};

const WINDOWS_FUNDAMENTALS_FAC: CampusConfig = {
  seed: 1411,
  hub: { title: "Corvane Logistics", sub: "WINDOWS HUB" },
  buildings: [
    { icon: "monitor", sign: ["The", "Machine"], color: "#3b9eff", x: -18, z: -10, rot: 0.36 },
    { icon: "target", sign: ["Persistence", "Hunt"], color: "#2dd4bf", x: -12, z: 6.5, rot: 0.26 },
    { icon: "filter", sign: ["Process", "Patrol"], color: "#f472b6", x: 8.5, z: 9, rot: -0.14 },
    { icon: "siren", sign: ["PowerShell", "for Defenders"], color: "#fb7185", x: 19.5, z: 3, rot: -0.42 },
    { icon: "siren", sign: ["The PowerShell", "Alert"], color: "#a3e635", x: 15.5, z: -9, rot: -0.34 },
  ],
};

const LINUX_FUNDAMENTALS_FAC: HallConfig = {
  title: "Root Hall",
  sub: "Brightwave Media Linux fleet",
  core: "globe",
  books: ["Incident Response", "Threat Hunting", "SOC"],
  cards: [
    { icon: "mail", name: ["First", "Look"], color: "#22c55e", art: "lock" },
    { icon: "eye", name: ["Who Can", "Do What"], color: "#f472b6", art: "ghost" },
    { icon: "filter", name: ["Persistence", "Sweep"], color: "#fb7185", art: "axes" },
    { icon: "pulse", name: ["The Privilege", "Alarm"], color: "#a3e635", art: "tree" },
  ],
};

const LOG_MANAGEMENT_FAC: CampusConfig = {
  seed: 1685,
  hub: { title: "Halden Retail", sub: "LOG CUSTODY HUB" },
  buildings: [
    { icon: "monitor", sign: ["Every Log", "Tells a Story"], color: "#14b8a6", x: -13, z: -10, rot: 0.3 },
    { icon: "filter", sign: ["Collect and", "Normalize"], color: "#fb7185", x: -14, z: 3.5, rot: 0.34 },
    { icon: "filter", sign: ["Store and", "Retain"], color: "#a3e635", x: -5, z: 9.5, rot: 0.08 },
    { icon: "wire", sign: ["Tamper", "Watch"], color: "#f97316", x: 10, z: 8, rot: -0.16 },
    { icon: "monitor", sign: ["The", "Cleared Log"], color: "#c084fc", x: 18, z: -6, rot: -0.36 },
  ],
};

const ENCODING_ENCRYPTION_HASHING_FAC: HallConfig = {
  title: "Cipher Hall",
  sub: "Arclight Insurance crypto desk",
  core: "matrix",
  books: ["Incident Response", "Threat Hunting", "SOC"],
  cards: [
    { icon: "mail", name: ["Three", "Jobs"], color: "#a78bfa", art: "axes" },
    { icon: "shield", name: ["The Decoder", "Bench"], color: "#a3e635", art: "tree" },
    { icon: "shield", name: ["The Hash", "Press"], color: "#f97316", art: "pulse" },
    { icon: "lock", name: ["Hashes", "on Shift"], color: "#c084fc", art: "loot" },
    { icon: "shield", name: ["Inside", "the Tunnel"], color: "#22d3ee", art: "lock" },
  ],
};

const TIMESTAMPS_AND_TIMELINES_FAC: CampusConfig = {
  seed: 1959,
  hub: { title: "Varden Shipping", sub: "TIMELINE HUB" },
  buildings: [
    { icon: "shield", sign: ["Read the", "Clock"], color: "#fbbf24", x: -19, z: 2, rot: 0.42 },
    { icon: "shield", sign: ["One Instant", "Three Zones"], color: "#f97316", x: -15, z: -9, rot: 0.34 },
    { icon: "filter", sign: ["Fix the", "Order"], color: "#c084fc", x: -8.5, z: 8.5, rot: 0.14 },
    { icon: "wire", sign: ["Same Instant", "Two Times"], color: "#22d3ee", x: 12.5, z: 6.5, rot: -0.2 },
    { icon: "users", sign: ["Zero", "Hour"], color: "#34d399", x: 18, z: -8, rot: -0.36 },
  ],
};

const LOG_ENTRY_ANATOMY_FAC: HallConfig = {
  title: "Dissection Hall",
  sub: "Halvard Energy log lab",
  core: "globe",
  books: ["Incident Response", "Threat Hunting", "SOC"],
  cards: [
    { icon: "mail", name: ["The Five", "Questions"], color: "#38bdf8", art: "pulse" },
    { icon: "lock", name: ["Syslog and", "Key=Value"], color: "#c084fc", art: "loot" },
    { icon: "filter", name: ["Nested", "JSON"], color: "#22d3ee", art: "lock" },
    { icon: "wire", name: ["Columns", "and Headers"], color: "#34d399", art: "ghost" },
    { icon: "users", name: ["Names and", "Opinions"], color: "#f87171", art: "axes" },
    { icon: "target", name: ["What Isn't", "There"], color: "#a78bfa", art: "tree" },
  ],
};

const IDENTITY_BASICS_FAC: HallConfig = {
  title: "Gate Hall",
  sub: "Caldera Health identity desk",
  core: "chain",
  books: ["Incident Response", "Threat Hunting", "SOC"],
  cards: [
    { icon: "mail", name: ["Prove It Then", "Permit It"], color: "#a78bfa", art: "loot" },
    { icon: "shield", name: ["Three Kinds", "of Proof"], color: "#22d3ee", art: "lock" },
    { icon: "filter", name: ["Credentials", "and Tokens"], color: "#34d399", art: "ghost" },
    { icon: "wire", name: ["Shut", "the Door"], color: "#f87171", art: "axes" },
    { icon: "target", name: ["The Prompt", "Storm"], color: "#38bdf8", art: "tree" },
    { icon: "eye", name: ["Accounts and", "Their Logons"], color: "#fbbf24", art: "pulse" },
  ],
};

const RISK_FUNDAMENTALS_FAC: CampusConfig = {
  seed: 2370,
  hub: { title: "Corvane Retail", sub: "RISK HUB" },
  buildings: [
    { icon: "target", sign: ["Threat", "Weakness Stakes"], color: "#fb923c", x: -19, z: 2, rot: 0.42 },
    { icon: "shield", sign: ["Score vs", "Stakes"], color: "#34d399", x: -15, z: -9, rot: 0.34 },
    { icon: "filter", sign: ["Map the", "Surface"], color: "#f87171", x: -8.5, z: 8.5, rot: 0.14 },
    { icon: "wire", sign: ["Surface", "or Vector"], color: "#38bdf8", x: 12.5, z: 6.5, rot: -0.2 },
    { icon: "users", sign: ["This Week's", "Queue"], color: "#a78bfa", x: 18, z: -8, rot: -0.36 },
  ],
};

const VULNERABILITY_MANAGEMENT_FAC: HallConfig = {
  title: "Patch Hall",
  sub: "Halden Freight vulnerability desk",
  core: "knot",
  books: ["Incident Response", "Threat Hunting", "SOC"],
  cards: [
    { icon: "mail", name: ["Name Kind", "Score"], color: "#818cf8", art: "ghost" },
    { icon: "shield", name: ["Read the", "Vector"], color: "#f87171", art: "axes" },
    { icon: "filter", name: ["Likely or Already", "Happening?"], color: "#38bdf8", art: "tree" },
    { icon: "wire", name: ["Inside and", "Outside"], color: "#a78bfa", art: "pulse" },
    { icon: "users", name: ["Close", "the Loop"], color: "#fbbf24", art: "loot" },
  ],
};

const ENDPOINT_SECURITY_FUNDAMENTALS_FAC: CampusConfig = {
  seed: 2644,
  hub: { title: "Kestrel Credit Union", sub: "ENDPOINT HUB" },
  buildings: [
    { icon: "mail", sign: ["Four", "Generations"], color: "#34d399", x: -17.5, z: -8.5, rot: 0.34 },
    { icon: "monitor", sign: ["The Flight", "Recorder"], color: "#38bdf8", x: -10.5, z: 7.5, rot: 0.2 },
    { icon: "monitor", sign: ["Read", "the Tree"], color: "#a78bfa", x: 8.5, z: 8.5, rot: -0.14 },
    { icon: "siren", sign: ["The", "Alert"], color: "#fbbf24", x: 18, z: -5.5, rot: -0.38 },
  ],
};

const ANALYST_MINDSET_FAC: HallConfig = {
  title: "Second Look Hall",
  sub: "Halcyon Insurance analyst desk",
  core: "chain",
  books: ["Incident Response", "Threat Hunting", "SOC"],
  cards: [
    { icon: "users", name: ["Two", "Stories"], color: "#c084fc", art: "tree" },
    { icon: "shield", name: ["Six", "Questions"], color: "#a78bfa", art: "pulse" },
    { icon: "filter", name: ["Know", "Normal"], color: "#fbbf24", art: "loot" },
    { icon: "eye", name: ["Your Own", "Brain"], color: "#2dd4bf", art: "lock" },
    { icon: "users", name: ["Fact or", "Assumption"], color: "#f472b6", art: "ghost" },
  ],
};

const SECURITY_PRODUCTS_BEHAVIOUR_FAC: HallConfig = {
  title: "Sightline Hall",
  sub: "Calloway Group security stack",
  core: "matrix",
  books: ["Incident Response", "Threat Hunting", "SOC"],
  cards: [
    { icon: "mail", name: ["Where", "It Sits"], color: "#fbbf24", art: "pulse" },
    { icon: "layers", name: ["On the", "Host"], color: "#2dd4bf", art: "loot" },
    { icon: "wire", name: ["On the", "Wire"], color: "#f472b6", art: "lock" },
    { icon: "wire", name: ["In Front", "of the App"], color: "#fb7185", art: "ghost" },
    { icon: "users", name: ["What Users", "Touch"], color: "#a3e635", art: "axes" },
    { icon: "target", name: ["Signals", "and Sinks"], color: "#f97316", art: "tree" },
  ],
};

const WEB_APPLICATION_SECURITY_FAC: CampusConfig = {
  seed: 3055,
  hub: { title: "Fernhill Outdoor", sub: "WEB APP HUB" },
  buildings: [
    { icon: "mail", sign: ["Anatomy of", "a Request"], color: "#f472b6", x: -18, z: -10, rot: 0.36 },
    { icon: "shield", sign: ["Trust", "Nothing"], color: "#2dd4bf", x: -12, z: 6.5, rot: 0.26 },
    { icon: "target", sign: ["Where", "Attacks Land"], color: "#fb7185", x: 8.5, z: 9, rot: -0.14 },
    { icon: "wire", sign: ["The WAF's", "View"], color: "#a3e635", x: 19.5, z: 3, rot: -0.42 },
    { icon: "users", sign: ["Forged", "Requests"], color: "#f97316", x: 15.5, z: -9, rot: -0.34 },
  ],
};

const MACOS_SECURITY_FUNDAMENTALS_FAC: HallConfig = {
  title: "Orchard Hall",
  sub: "Corva Studios Mac fleet",
  core: "globe",
  books: ["Incident Response", "Threat Hunting", "SOC"],
  cards: [
    { icon: "mail", name: ["Unix", "Underneath"], color: "#e2e8f0", art: "lock" },
    { icon: "shield", name: ["Two", "Doors In"], color: "#f472b6", art: "ghost" },
    { icon: "users", name: ["Who Vouches", "for It"], color: "#fb7185", art: "axes" },
    { icon: "wire", name: ["Scripts", "and Secrets"], color: "#a3e635", art: "tree" },
    { icon: "users", name: ["The Privacy", "Gate"], color: "#f97316", art: "pulse" },
    { icon: "target", name: ["Staying", "Power"], color: "#c084fc", art: "loot" },
  ],
};

const WINDOWS_EVENT_LOGS_FAC: CampusConfig = {
  seed: 3329,
  hub: { title: "Morrow Bank", sub: "EVENT LOG HUB" },
  buildings: [
    { icon: "mail", sign: ["The", "Black Box"], color: "#38bdf8", x: -18, z: -5, rot: 0.38 },
    { icon: "users", sign: ["Who Logged", "On and How"], color: "#fb7185", x: -8, z: 8, rot: 0.14 },
    { icon: "filter", sign: ["What", "Ran"], color: "#a3e635", x: 15, z: 6, rot: -0.3 },
    { icon: "wire", sign: ["Patterns"], color: "#f97316", x: 16, z: -9.5, rot: -0.32 },
  ],
};

const LINUX_LOG_ANALYSIS_FAC: HallConfig = {
  title: "Var Log Hall",
  sub: "Pinewood Hosting server logs",
  core: "matrix",
  books: ["Incident Response", "Threat Hunting", "SOC"],
  cards: [
    { icon: "mail", name: ["Where Linux", "Writes"], color: "#fb923c", art: "axes" },
    { icon: "layers", name: ["Ask the", "Journal"], color: "#a3e635", art: "tree" },
    { icon: "filter", name: ["Knocks at", "the Door"], color: "#f97316", art: "pulse" },
    { icon: "wire", name: ["What Stays", "Behind"], color: "#c084fc", art: "loot" },
  ],
};

const SIEM_FUNDAMENTALS_FAC: CampusConfig = {
  seed: 3603,
  hub: { title: "Northcross Airports", sub: "SIEM CONTROL HUB" },
  buildings: [
    { icon: "mail", sign: ["Air Traffic", "Control"], color: "#22d3ee", x: -19, z: 2, rot: 0.42 },
    { icon: "shield", sign: ["When Does", "It Fire?"], color: "#f97316", x: -15, z: -9, rot: 0.34 },
    { icon: "filter", sign: ["True Benign", "or False"], color: "#c084fc", x: -8.5, z: 8.5, rot: 0.14 },
    { icon: "siren", sign: ["The Spray", "Alert"], color: "#34d399", x: 12.5, z: 6.5, rot: -0.2 },
    { icon: "users", sign: ["Ask Your", "Own Question"], color: "#f87171", x: 18, z: -8, rot: -0.36 },
  ],
};

const LOG_SOURCES_INTEGRATION_FAC: HallConfig = {
  title: "Intake Hall",
  sub: "Vantage Telecom log pipeline",
  core: "globe",
  books: ["Incident Response", "Threat Hunting", "SOC"],
  cards: [
    { icon: "monitor", name: ["Where Logs", "Come From"], color: "#c084fc", art: "pulse" },
    { icon: "shield", name: ["The Silent", "Source"], color: "#22d3ee", art: "loot" },
    { icon: "filter", name: ["Parse and", "Normalize"], color: "#34d399", art: "lock" },
    { icon: "wire", name: ["Read the", "Wire Format"], color: "#f87171", art: "ghost" },
  ],
};

const EMAIL_SECURITY_FAC: CampusConfig = {
  seed: 3877,
  hub: { title: "Rivermead Construction", sub: "MAIL HUB" },
  buildings: [
    { icon: "monitor", sign: ["The", "Travel Log"], color: "#f59e0b", x: -17.5, z: -8.5, rot: 0.34 },
    { icon: "mail", sign: ["Three", "Seals"], color: "#22d3ee", x: -10.5, z: 7.5, rot: 0.2 },
    { icon: "filter", sign: ["The", "Con"], color: "#34d399", x: 8.5, z: 8.5, rot: -0.14 },
    { icon: "wire", sign: ["The Wire", "Request"], color: "#f87171", x: 18, z: -5.5, rot: -0.38 },
  ],
};

const PROTOCOLS_MASTERCLASS_FAC: HallConfig = {
  title: "Deep Water Hall",
  sub: "Quayside Shipping network lab",
  core: "matrix",
  books: ["Incident Response", "Threat Hunting", "SOC"],
  cards: [
    { icon: "mail", name: ["Layers and", "Addresses"], color: "#2dd4bf", art: "lock" },
    { icon: "wire", name: ["TCP", "and UDP"], color: "#34d399", art: "ghost" },
    { icon: "shield", name: ["Names Pages", "and Locks"], color: "#f87171", art: "axes" },
    { icon: "wire", name: ["The", "Plumbing"], color: "#38bdf8", art: "tree" },
    { icon: "users", name: ["Hiding in", "Plain Sight"], color: "#a78bfa", art: "pulse" },
  ],
};

const DLP_FUNDAMENTALS_FAC: CampusConfig = {
  seed: 4151,
  hub: { title: "Ashby & Rowe", sub: "DATA PROTECTION HUB" },
  buildings: [
    { icon: "mail", sign: ["Where DLP", "Watches"], color: "#fbbf24", x: -13, z: -10, rot: 0.3 },
    { icon: "shield", sign: ["How Sure", "Is It?"], color: "#f87171", x: -14, z: 3.5, rot: 0.34 },
    { icon: "shield", sign: ["Audit", "Warn Block"], color: "#38bdf8", x: -5, z: 9.5, rot: 0.08 },
    { icon: "siren", sign: ["Reading", "the Alert"], color: "#a78bfa", x: 10, z: 8, rot: -0.16 },
    { icon: "siren", sign: ["Slip or", "Theft?"], color: "#2dd4bf", x: 18, z: -6, rot: -0.36 },
  ],
};

const PERSISTENCE_MECHANISMS_FAC: HallConfig = {
  title: "Spare Key Hall",
  sub: "Wexley Biotech hunt desk",
  core: "globe",
  books: ["Incident Response", "Threat Hunting", "SOC"],
  cards: [
    { icon: "shield", name: ["Run", "Keys"], color: "#34d399", art: "axes" },
    { icon: "shield", name: ["Tasks", "and Cron"], color: "#38bdf8", art: "tree" },
    { icon: "filter", name: ["Hidden", "Hooks"], color: "#a78bfa", art: "pulse" },
    { icon: "wire", name: ["The SYSTEM", "Task"], color: "#fbbf24", art: "loot" },
    { icon: "users", name: ["Close", "Every Door"], color: "#2dd4bf", art: "lock" },
  ],
};

const POWERSHELL_FOR_SOC_ANALYST_FAC: CampusConfig = {
  seed: 4425,
  hub: { title: "Corrin Foods", sub: "POWERSHELL HUB" },
  buildings: [
    { icon: "mail", sign: ["Same", "Binary"], color: "#38bdf8", x: -19, z: 2, rot: 0.42 },
    { icon: "shield", sign: ["The", "Pipeline"], color: "#a78bfa", x: -15, z: -9, rot: 0.34 },
    { icon: "filter", sign: ["Seven", "Cmdlets"], color: "#fbbf24", x: -8.5, z: 8.5, rot: 0.14 },
    { icon: "wire", sign: ["Follow", "the PID"], color: "#2dd4bf", x: 12.5, z: 6.5, rot: -0.2 },
    { icon: "users", sign: ["The Task", "Nobody Knows"], color: "#f472b6", x: 18, z: -8, rot: -0.36 },
  ],
};

const WINDOWS_PRIVILEGE_ESCALATION_FAC: HallConfig = {
  title: "Climb Hall",
  sub: "Ardent Rail endpoint desk",
  core: "matrix",
  books: ["Incident Response", "Threat Hunting", "SOC"],
  cards: [
    { icon: "mail", name: ["Integrity", "Levels"], color: "#f472b6", art: "pulse" },
    { icon: "shield", name: ["Reaching", "LSASS"], color: "#fbbf24", art: "loot" },
    { icon: "filter", name: ["UAC", "Bypass"], color: "#2dd4bf", art: "lock" },
    { icon: "wire", name: ["Road to", "SYSTEM"], color: "#fb7185", art: "ghost" },
    { icon: "users", name: ["Read", "the Jump"], color: "#a3e635", art: "axes" },
  ],
};

const WAZUH_FUNDAMENTALS_FAC: CampusConfig = {
  seed: 4699,
  hub: { title: "Hexley Games", sub: "WAZUH HUB" },
  buildings: [
    { icon: "mail", sign: ["Agents and", "Manager"], color: "#3b82f6", x: -18, z: -10, rot: 0.36 },
    { icon: "filter", sign: ["Decoders", "and Rules"], color: "#2dd4bf", x: -12, z: 6.5, rot: 0.26 },
    { icon: "filter", sign: ["FIM", "and SCA"], color: "#f472b6", x: 8.5, z: 9, rot: -0.14 },
    { icon: "users", sign: ["The New", "User"], color: "#fb7185", x: 19.5, z: 3, rot: -0.42 },
    { icon: "users", sign: ["Close", "the Loop"], color: "#a3e635", x: 15.5, z: -9, rot: -0.34 },
  ],
};

const SENTINEL_FUNDAMENTALS_FAC: HallConfig = {
  title: "Clear Sky Hall",
  sub: "Ashgrove Pharmacy SIEM desk",
  core: "globe",
  books: ["Incident Response", "Threat Hunting", "SOC"],
  cards: [
    { icon: "monitor", name: ["Workspace", "and Tables"], color: "#0ea5e9", art: "lock" },
    { icon: "shield", name: ["Speak", "KQL"], color: "#f472b6", art: "ghost" },
    { icon: "filter", name: ["Rules to", "Incidents"], color: "#fb7185", art: "axes" },
    { icon: "layers", name: ["Inside", "the Event"], color: "#a3e635", art: "tree" },
    { icon: "users", name: ["Call the", "Spray"], color: "#f97316", art: "pulse" },
  ],
};

const DETECTION_RULES_TUNING_FAC: CampusConfig = {
  seed: 4973,
  hub: { title: "Glasshouse Media", sub: "DETECTION HUB" },
  buildings: [
    { icon: "monitor", sign: ["Logic", "Types"], color: "#a78bfa", x: -13, z: -10, rot: 0.3 },
    { icon: "filter", sign: ["Read the", "Sigma"], color: "#fb7185", x: -14, z: 3.5, rot: 0.34 },
    { icon: "filter", sign: ["Tune the", "Noise"], color: "#a3e635", x: -5, z: 9.5, rot: 0.08 },
    { icon: "wire", sign: ["Real or", "Benign?"], color: "#f97316", x: 10, z: 8, rot: -0.16 },
    { icon: "users", sign: ["Earn Its", "Place"], color: "#c084fc", x: 18, z: -6, rot: -0.36 },
  ],
};

const CROWDSTRIKE_FALCON_FAC: HallConfig = {
  title: "Talon Hall",
  sub: "Brightmoor Hotels EDR desk",
  core: "matrix",
  books: ["Incident Response", "Threat Hunting", "SOC"],
  cards: [
    { icon: "monitor", name: ["The Falcon", "Console"], color: "#ef4444", art: "axes" },
    { icon: "shield", name: ["Real Time", "Response"], color: "#a3e635", art: "tree" },
    { icon: "siren", name: ["Memory", "Theft"], color: "#f97316", art: "pulse" },
    { icon: "lock", name: ["Hands on", "Keyboard"], color: "#c084fc", art: "loot" },
  ],
};

const SENTINEL_ONE_FAC: CampusConfig = {
  seed: 5247,
  hub: { title: "Saltmarsh Brewing Co.", sub: "EDR HUB" },
  buildings: [
    { icon: "target", sign: ["The Threat", "Center"], color: "#8b5cf6", x: -19, z: 2, rot: 0.42 },
    { icon: "siren", sign: ["Remote", "Shell"], color: "#f97316", x: -15, z: -9, rot: 0.34 },
    { icon: "siren", sign: ["Ransomware"], color: "#c084fc", x: -8.5, z: 8.5, rot: 0.14 },
    { icon: "wire", sign: ["Monday", "09:14"], color: "#22d3ee", x: 12.5, z: 6.5, rot: -0.2 },
    { icon: "users", sign: ["The", "Rollout"], color: "#34d399", x: 18, z: -8, rot: -0.36 },
  ],
};

const MALWARE_ANALYSIS_FUNDAMENTALS_FAC: HallConfig = {
  title: "Detonation Hall",
  sub: "Larchmont Dental malware lab",
  core: "globe",
  books: ["Incident Response", "Threat Hunting", "SOC"],
  cards: [
    { icon: "mail", name: ["The", "Sandbox"], color: "#84cc16", art: "pulse" },
    { icon: "shield", name: ["The Static", "Bench"], color: "#c084fc", art: "loot" },
    { icon: "filter", name: ["Write", "the Rule"], color: "#22d3ee", art: "lock" },
    { icon: "pulse", name: ["The Defender", "Alert"], color: "#34d399", art: "ghost" },
    { icon: "users", name: ["Read the", "Behavior"], color: "#f87171", art: "axes" },
  ],
};

const DIGITAL_FORENSICS_BASICS_FAC: CampusConfig = {
  seed: 5521,
  hub: { title: "Ashcombe Auction House", sub: "FORENSICS HUB" },
  buildings: [
    { icon: "mail", sign: ["The", "Evidence Bag"], color: "#14b8a6", x: -18, z: -10, rot: 0.36 },
    { icon: "shield", sign: ["Memory"], color: "#22d3ee", x: -12, z: 6.5, rot: 0.26 },
    { icon: "monitor", sign: ["Disk and", "Timeline"], color: "#34d399", x: 8.5, z: 9, rot: -0.14 },
    { icon: "wire", sign: ["The", "Finding"], color: "#f87171", x: 19.5, z: 3, rot: -0.42 },
    { icon: "users", sign: ["Holds Up", "in Court"], color: "#38bdf8", x: 15.5, z: -9, rot: -0.34 },
  ],
};

const FIREWALL_LOG_ANALYSIS_FAC: HallConfig = {
  title: "Deny All Hall",
  sub: "Calder Steelworks firewall desk",
  core: "matrix",
  books: ["Incident Response", "Threat Hunting", "SOC"],
  cards: [
    { icon: "monitor", name: ["The", "Logbook"], color: "#f97316", art: "lock" },
    { icon: "compass", name: ["Scans and", "Beacons"], color: "#34d399", art: "ghost" },
    { icon: "filter", name: ["The", "Rulebase"], color: "#f87171", art: "axes" },
    { icon: "lock", name: ["Blocked", "Outbound"], color: "#38bdf8", art: "tree" },
    { icon: "target", name: ["Beacon", "or Update"], color: "#a78bfa", art: "pulse" },
  ],
};

const DNS_INVESTIGATION_FAC: CampusConfig = {
  seed: 5795,
  hub: { title: "Pemberton Libraries", sub: "DNS HUB" },
  buildings: [
    { icon: "wire", sign: ["The", "Resolver"], color: "#a78bfa", x: -13, z: -10, rot: 0.3 },
    { icon: "target", sign: ["Four", "Tricks"], color: "#f87171", x: -14, z: 3.5, rot: 0.34 },
    { icon: "filter", sign: ["The", "Workflow"], color: "#38bdf8", x: -5, z: 9.5, rot: 0.08 },
    { icon: "target", sign: ["The", "Storm"], color: "#fbbf24", x: 10, z: 8, rot: -0.16 },
    { icon: "shield", sign: ["Tunnel", "or CDN"], color: "#2dd4bf", x: 18, z: -6, rot: -0.36 },
  ],
};

const FIREWALL_MASTERCLASS_FAC: HallConfig = {
  title: "Generations Hall",
  sub: "Greyfield University firewall lab",
  core: "globe",
  books: ["Incident Response", "Threat Hunting", "SOC"],
  cards: [
    { icon: "mail", name: ["The First", "Wall"], color: "#f97316", art: "axes" },
    { icon: "layers", name: ["The State", "Table"], color: "#38bdf8", art: "tree" },
    { icon: "wire", name: ["Inside", "the Packet"], color: "#a78bfa", art: "pulse" },
    { icon: "lock", name: ["Zones", "and Keys"], color: "#fbbf24", art: "loot" },
    { icon: "target", name: ["The", "Beacon"], color: "#2dd4bf", art: "lock" },
  ],
};

const AV_VS_EDR_MASTERCLASS_FAC: CampusConfig = {
  seed: 6069,
  hub: { title: "Wrenfield Veterinary Group", sub: "ENDPOINT HUB" },
  buildings: [
    { icon: "mail", sign: ["The Old", "Guard"], color: "#2dd4bf", x: -19, z: 2, rot: 0.42 },
    { icon: "monitor", sign: ["Green", "Console"], color: "#a78bfa", x: -15, z: -9, rot: 0.34 },
    { icon: "filter", sign: ["Under", "the Hood"], color: "#fbbf24", x: -8.5, z: 8.5, rot: 0.14 },
    { icon: "monitor", sign: ["Three", "Consoles"], color: "#f472b6", x: 12.5, z: 6.5, rot: -0.2 },
    { icon: "users", sign: ["The Second", "Opinion"], color: "#fb7185", x: 18, z: -8, rot: -0.36 },
  ],
};

const AI_ATTACKS_SOC_DETECTION_FAC: HallConfig = {
  title: "Prompt Hall",
  sub: "Harlow Mutual AI desk",
  core: "matrix",
  books: ["Incident Response", "Threat Hunting", "SOC"],
  cards: [
    { icon: "mail", name: ["The", "Helpful Bot"], color: "#818cf8", art: "pulse" },
    { icon: "shield", name: ["The", "Gateway"], color: "#fbbf24", art: "loot" },
    { icon: "filter", name: ["Says", "Too Much"], color: "#2dd4bf", art: "lock" },
    { icon: "pulse", name: ["Poison", "and Theft"], color: "#f472b6", art: "ghost" },
    { icon: "users", name: ["The Flagged", "Prompt"], color: "#fb7185", art: "axes" },
  ],
};

const TCPIP_DEEP_DIVE_FAC: CampusConfig = {
  seed: 6343,
  hub: { title: "Kelvin Point Hosting", sub: "PACKET HUB" },
  buildings: [
    { icon: "mail", sign: ["The Three-Way", "Handshake"], color: "#fbbf24", x: -18, z: -10, rot: 0.36 },
    { icon: "target", sign: ["Scan", "Signatures"], color: "#2dd4bf", x: -12, z: 6.5, rot: 0.26 },
    { icon: "filter", sign: ["Fingerprints"], color: "#f472b6", x: 8.5, z: 9, rot: -0.14 },
    { icon: "wire", sign: ["Flow or", "Packet"], color: "#fb7185", x: 19.5, z: 3, rot: -0.42 },
    { icon: "users", sign: ["RST", "Bursts"], color: "#a3e635", x: 15.5, z: -9, rot: -0.34 },
  ],
};

const WEB_ATTACKS_PRACTICE_FAC: HallConfig = {
  title: "Open Sesame Hall",
  sub: "Sundial Tickets web desk",
  core: "globe",
  books: ["Incident Response", "Threat Hunting", "SOC"],
  cards: [
    { icon: "monitor", name: ["The", "Access Log"], color: "#fb923c", art: "lock" },
    { icon: "shield", name: ["One", "200"], color: "#f472b6", art: "ghost" },
    { icon: "monitor", name: ["Two", "Records"], color: "#fb7185", art: "axes" },
    { icon: "compass", name: ["Scan or", "Attack"], color: "#a3e635", art: "tree" },
    { icon: "siren", name: ["The Web", "Shell"], color: "#f97316", art: "pulse" },
  ],
};

const ESXI_VIRTUALIZATION_SECURITY_FAC: CampusConfig = {
  seed: 6617,
  hub: { title: "Skerry Line", sub: "VIRTUALIZATION HUB" },
  buildings: [
    { icon: "mail", sign: ["The", "Hypervisor"], color: "#22d3ee", x: -13, z: -10, rot: 0.3 },
    { icon: "shield", sign: ["The", "Grant"], color: "#fb7185", x: -14, z: 3.5, rot: 0.34 },
    { icon: "monitor", sign: ["The Host's", "Own Log"], color: "#a3e635", x: -5, z: 9.5, rot: 0.08 },
    { icon: "wire", sign: ["The Power-Off", "Loop"], color: "#f97316", x: 10, z: 8, rot: -0.16 },
    { icon: "siren", sign: ["Before", "the Damage"], color: "#c084fc", x: 18, z: -6, rot: -0.36 },
  ],
};

const HTML_SMUGGLING_AND_LOLBINS_FAC: HallConfig = {
  title: "Delivery Hall",
  sub: "Marrow & Hale LLP endpoint desk",
  core: "matrix",
  books: ["Incident Response", "Threat Hunting", "SOC"],
  cards: [
    { icon: "mail", name: ["The", "Attachment"], color: "#fbbf24", art: "axes" },
    { icon: "bag", name: ["Signed", "and Sealed"], color: "#a3e635", art: "tree" },
    { icon: "filter", name: ["Two More", "Doors"], color: "#f97316", art: "pulse" },
    { icon: "wire", name: ["What the", "Telemetry Shows"], color: "#c084fc", art: "loot" },
    { icon: "users", name: ["The", "Right Ten"], color: "#22d3ee", art: "lock" },
  ],
};

const SHAREPOINT_TEAMS_MONITORING_FAC: CampusConfig = {
  seed: 6891,
  hub: { title: "Wrenhall Architects", sub: "COLLABORATION HUB" },
  buildings: [
    { icon: "users", sign: ["The", "Site"], color: "#a78bfa", x: -17, z: -8, rot: 0.34 },
    { icon: "users", sign: ["The", "Channel"], color: "#f97316", x: -11, z: 7, rot: 0.24 },
    { icon: "filter", sign: ["The", "Override"], color: "#c084fc", x: 16, z: -8, rot: -0.32 },
    { icon: "siren", sign: ["Last", "Day"], color: "#22d3ee", x: 12, z: 7.5, rot: -0.22 },
  ],
};

const SECONDSVCHOST: HallConfig = {
  title: "Second Svchost Hall",
  sub: "QuantumBank Treasury memory forensics",
  core: "matrix",
  books: ["Volatility", "Memory", "IR"],
  cards: [
    { icon: "monitor", name: ["The", "Image"], color: "#a5b4fc", art: "axes" },
    { icon: "users", name: ["The Second", "Svchost"], color: "#67e8f9", art: "ghost" },
    { icon: "filter", name: ["The Missing", "Parent"], color: "#fbbf24", art: "tree" },
    { icon: "eye", name: ["Code With", "No File"], color: "#f0abfc", art: "lock" },
    { icon: "wire", name: ["The Five-Minute", "Beacon"], color: "#86efac", art: "pulse" },
    { icon: "siren", name: ["The", "Finding"], color: "#ff5c7a", art: "loot" },
  ],
};

export function FacilityMail(props: WorldProps) { return <HallWorld cfg={MAIL} props={props} />; }
export function FacilityTriage(props: WorldProps) { return <HallWorld cfg={TRIAGE} props={props} />; }
export function FacilityTunnel(props: WorldProps) { return <HallWorld cfg={TUNNEL} props={props} />; }
export function FacilityHall(props: WorldProps) { return <HallWorld cfg={HALL} props={props} />; }
export function FacilityChain(props: WorldProps) { return <HallWorld cfg={CHAIN} props={props} />; }
export function FacilityMatrix(props: WorldProps) { return <HallWorld cfg={MATRIX} props={props} />; }
export function FacilityBait(props: WorldProps) { return <HallWorld cfg={BAIT} props={props} />; }
export function FacilitySoc(props: WorldProps) { return <CampusWorld cfg={SOC} props={props} />; }
export function FacilityNet(props: WorldProps) { return <CampusWorld cfg={NET} props={props} />; }
export function FacilityPacket(props: WorldProps) { return <CampusWorld cfg={PACKET} props={props} />; }
export function FacilityEntra(props: WorldProps) { return <CampusWorld cfg={ENTRA} props={props} />; }
export function FacilityDirectory(props: WorldProps) { return <CampusWorld cfg={DIRECTORY} props={props} />; }
export function FacilityCampus(props: WorldProps) { return <CampusWorld cfg={CAMPUS} props={props} />; }
export function FacilityLastWord(props: WorldProps) { return <CampusWorld cfg={LASTWORD} props={props} />; }
export function FacilityBreadcrumb(props: WorldProps) { return <HallWorld cfg={BREADCRUMB} props={props} />; }
export function FacilityTabletop(props: WorldProps) { return <CampusWorld cfg={TABLETOP} props={props} />; }
export function FacilityLooseThread(props: WorldProps) { return <HallWorld cfg={LOOSETHREAD} props={props} />; }
export function FacilityWhoGoes(props: WorldProps) { return <CampusWorld cfg={WHOGOES} props={props} />; }
export function FacilityPaperTrail(props: WorldProps) { return <HallWorld cfg={PAPERTRAIL} props={props} />; }
export function FacilityBadNews(props: WorldProps) { return <CampusWorld cfg={BADNEWS} props={props} />; }
export function FacilityFrontDoor(props: WorldProps) { return <HallWorld cfg={FRONTDOOR} props={props} />; }
export function FacilityAutopilot(props: WorldProps) { return <CampusWorld cfg={AUTOPILOT} props={props} />; }
export function FacilityCrownJewels(props: WorldProps) { return <HallWorld cfg={CROWNJEWELS} props={props} />; }
export function FacilitySharedDrive(props: WorldProps) { return <CampusWorld cfg={SHAREDDRIVE} props={props} />; }
export function FacilityModelBehaviour(props: WorldProps) { return <HallWorld cfg={MODELBEHAVIOUR} props={props} />; }
export function FacilityHelpingHand(props: WorldProps) { return <CampusWorld cfg={HELPINGHAND} props={props} />; }
export function FacilityExitRoute(props: WorldProps) { return <HallWorld cfg={EXITROUTE} props={props} />; }
export function FacilityLongGame(props: WorldProps) { return <CampusWorld cfg={LONGGAME} props={props} />; }
export function FacilityFirstRule(props: WorldProps) { return <HallWorld cfg={FIRSTRULE} props={props} />; }
export function FacilityDeepQuery(props: WorldProps) { return <CampusWorld cfg={DEEPQUERY} props={props} />; }
export function FacilitySealedRoom(props: WorldProps) { return <HallWorld cfg={SEALEDROOM} props={props} />; }
export function FacilitySideDoor(props: WorldProps) { return <CampusWorld cfg={SIDEDOOR} props={props} />; }
export function FacilityReturnPath(props: WorldProps) { return <HallWorld cfg={RETURNPATH} props={props} />; }
export function FacilityThreeHeads(props: WorldProps) { return <CampusWorld cfg={THREEHEADS} props={props} />; }
export function FacilityPagefile(props: WorldProps) { return <HallWorld cfg={PAGEFILE} props={props} />; }
export function FacilityProcessTree(props: WorldProps) { return <CampusWorld cfg={PROCESSTREE} props={props} />; }
export function FacilityColdVault(props: WorldProps) { return <HallWorld cfg={COLDVAULT} props={props} />; }
export function FacilityDiamond(props: WorldProps) { return <CampusWorld cfg={DIAMOND} props={props} />; }
export function FacilityHighCloud(props: WorldProps) { return <HallWorld cfg={HIGHCLOUD} props={props} />; }
export function FacilityChainOfCommand(props: WorldProps) { return <CampusWorld cfg={CHAINOFCOMMAND} props={props} />; }
export function FacilitySprayPaint(props: WorldProps) { return <HallWorld cfg={SPRAYPAINT} props={props} />; }
export function FacilityRunbook(props: WorldProps) { return <CampusWorld cfg={RUNBOOK} props={props} />; }
export function FacilityQuietForward(props: WorldProps) { return <HallWorld cfg={QUIETFORWARD} props={props} />; }
export function FacilityExtraDevice(props: WorldProps) { return <CampusWorld cfg={EXTRADEVICE} props={props} />; }
export function FacilityFullShift(props: WorldProps) { return <HallWorld cfg={FULLSHIFT} props={props} />; }
export function FacilityFinalReport(props: WorldProps) { return <CampusWorld cfg={FINALREPORT} props={props} />; }
export function FacilitySingleSignOff(props: WorldProps) { return <HallWorld cfg={SINGLESIGNOFF} props={props} />; }
export function FacilityFamiliarVoice(props: WorldProps) { return <CampusWorld cfg={FAMILIARVOICE} props={props} />; }
export function FacilityHoldMusic(props: WorldProps) { return <HallWorld cfg={HOLDMUSIC} props={props} />; }
export function FacilityLongShadow(props: WorldProps) { return <CampusWorld cfg={LONGSHADOW} props={props} />; }
export function FacilityMasterKey(props: WorldProps) { return <HallWorld cfg={MASTERKEY} props={props} />; }
export function FacilitySignalNoise(props: WorldProps) { return <CampusWorld cfg={SIGNALNOISE} props={props} />; }
export function FacilityFinePrint(props: WorldProps) { return <HallWorld cfg={FINEPRINT} props={props} />; }
export function FacilityQuietWire(props: WorldProps) { return <CampusWorld cfg={QUIETWIRE} props={props} />; }
export function FacilitySidestep(props: WorldProps) { return <HallWorld cfg={SIDESTEP} props={props} />; }
export function FacilityOpenSource(props: WorldProps) { return <CampusWorld cfg={OPENSOURCE} props={props} />; }
export function FacilityRootAccount(props: WorldProps) { return <HallWorld cfg={ROOTACCOUNT} props={props} />; }
export function FacilityProjectId(props: WorldProps) { return <CampusWorld cfg={PROJECTID} props={props} />; }
export function FacilitySubscription(props: WorldProps) { return <HallWorld cfg={SUBSCRIPTION} props={props} />; }
export function FacilityWireTransfer(props: WorldProps) { return <CampusWorld cfg={WIRETRANSFER} props={props} />; }
export function FacilityMapMaker(props: WorldProps) { return <HallWorld cfg={MAPMAKER} props={props} />; }
export function FacilityContainerBreak(props: WorldProps) { return <CampusWorld cfg={CONTAINERBREAK} props={props} />; }
export function FacilityRuleAndSign(props: WorldProps) { return <HallWorld cfg={RULEANDSIGN} props={props} />; }
export function FacilityStolenSession(props: WorldProps) { return <CampusWorld cfg={STOLENSESSION} props={props} />; }
export function FacilityPlaintext(props: WorldProps) { return <HallWorld cfg={PLAINTEXT} props={props} />; }
export function FacilityLastCloud(props: WorldProps) { return <CampusWorld cfg={LASTCLOUD} props={props} />; }
export function FacilityOtherHalf(props: WorldProps) { return <HallWorld cfg={OTHERHALF} props={props} />; }
export function FacilityFirstPage(props: WorldProps) { return <HallWorld cfg={FIRSTPAGE} props={props} />; }
export function FacilityThankYouNote(props: WorldProps) { return <CampusWorld cfg={THANKYOUNOTE} props={props} />; }
export function FacilityCommonKey(props: WorldProps) { return <HallWorld cfg={COMMONKEY} props={props} />; }
export function FacilityStandingOrder(props: WorldProps) { return <CampusWorld cfg={STANDINGORDER} props={props} />; }
export function FacilityFourLinks(props: WorldProps) { return <HallWorld cfg={FOURLINKS} props={props} />; }
export function FacilityCopyShop(props: WorldProps) { return <CampusWorld cfg={COPYSHOP} props={props} />; }
export function FacilityNeedToKnow(props: WorldProps) { return <HallWorld cfg={NEEDTOKNOW} props={props} />; }
export function FacilityWrongPayee(props: WorldProps) { return <CampusWorld cfg={WRONGPAYEE} props={props} />; }
export function FacilityRebooked(props: WorldProps) { return <HallWorld cfg={REBOOKED} props={props} />; }
export function FacilityHiddenLine(props: WorldProps) { return <CampusWorld cfg={HIDDENLINE} props={props} />; }
export function FacilityOpenTab(props: WorldProps) { return <HallWorld cfg={OPENTAB} props={props} />; }
export function FacilityLateHours(props: WorldProps) { return <CampusWorld cfg={LATEHOURS} props={props} />; }
export function FacilityOffTheBooks(props: WorldProps) { return <HallWorld cfg={OFFTHEBOOKS} props={props} />; }
export function FacilitySecondDraft(props: WorldProps) { return <CampusWorld cfg={SECONDDRAFT} props={props} />; }
export function FacilityPhishingAnalysis(props: WorldProps) { return <HallWorld cfg={PHISHING_ANALYSIS_FAC} props={props} />; }
export function FacilityIntroCybersecurity(props: WorldProps) { return <CampusWorld cfg={INTRO_CYBERSECURITY_FAC} props={props} />; }
export function FacilityNetworkingProtocols(props: WorldProps) { return <HallWorld cfg={NETWORKING_PROTOCOLS_FAC} props={props} />; }
export function FacilityWindowsFundamentals(props: WorldProps) { return <CampusWorld cfg={WINDOWS_FUNDAMENTALS_FAC} props={props} />; }
export function FacilityLinuxFundamentals(props: WorldProps) { return <HallWorld cfg={LINUX_FUNDAMENTALS_FAC} props={props} />; }
export function FacilityLogManagement(props: WorldProps) { return <CampusWorld cfg={LOG_MANAGEMENT_FAC} props={props} />; }
export function FacilityEncodingEncryptionHashing(props: WorldProps) { return <HallWorld cfg={ENCODING_ENCRYPTION_HASHING_FAC} props={props} />; }
export function FacilityTimestampsAndTimelines(props: WorldProps) { return <CampusWorld cfg={TIMESTAMPS_AND_TIMELINES_FAC} props={props} />; }
export function FacilityLogEntryAnatomy(props: WorldProps) { return <HallWorld cfg={LOG_ENTRY_ANATOMY_FAC} props={props} />; }
export function FacilityIdentityBasics(props: WorldProps) { return <HallWorld cfg={IDENTITY_BASICS_FAC} props={props} />; }
export function FacilityRiskFundamentals(props: WorldProps) { return <CampusWorld cfg={RISK_FUNDAMENTALS_FAC} props={props} />; }
export function FacilityVulnerabilityManagement(props: WorldProps) { return <HallWorld cfg={VULNERABILITY_MANAGEMENT_FAC} props={props} />; }
export function FacilityEndpointSecurityFundamentals(props: WorldProps) { return <CampusWorld cfg={ENDPOINT_SECURITY_FUNDAMENTALS_FAC} props={props} />; }
export function FacilityAnalystMindset(props: WorldProps) { return <HallWorld cfg={ANALYST_MINDSET_FAC} props={props} />; }
export function FacilitySecurityProductsBehaviour(props: WorldProps) { return <HallWorld cfg={SECURITY_PRODUCTS_BEHAVIOUR_FAC} props={props} />; }
export function FacilityWebApplicationSecurity(props: WorldProps) { return <CampusWorld cfg={WEB_APPLICATION_SECURITY_FAC} props={props} />; }
export function FacilityMacosSecurityFundamentals(props: WorldProps) { return <HallWorld cfg={MACOS_SECURITY_FUNDAMENTALS_FAC} props={props} />; }
export function FacilityWindowsEventLogs(props: WorldProps) { return <CampusWorld cfg={WINDOWS_EVENT_LOGS_FAC} props={props} />; }
export function FacilityLinuxLogAnalysis(props: WorldProps) { return <HallWorld cfg={LINUX_LOG_ANALYSIS_FAC} props={props} />; }
export function FacilitySiemFundamentals(props: WorldProps) { return <CampusWorld cfg={SIEM_FUNDAMENTALS_FAC} props={props} />; }
export function FacilityLogSourcesIntegration(props: WorldProps) { return <HallWorld cfg={LOG_SOURCES_INTEGRATION_FAC} props={props} />; }
export function FacilityEmailSecurity(props: WorldProps) { return <CampusWorld cfg={EMAIL_SECURITY_FAC} props={props} />; }
export function FacilityProtocolsMasterclass(props: WorldProps) { return <HallWorld cfg={PROTOCOLS_MASTERCLASS_FAC} props={props} />; }
export function FacilityDlpFundamentals(props: WorldProps) { return <CampusWorld cfg={DLP_FUNDAMENTALS_FAC} props={props} />; }
export function FacilityPersistenceMechanisms(props: WorldProps) { return <HallWorld cfg={PERSISTENCE_MECHANISMS_FAC} props={props} />; }
export function FacilityPowershellForSocAnalyst(props: WorldProps) { return <CampusWorld cfg={POWERSHELL_FOR_SOC_ANALYST_FAC} props={props} />; }
export function FacilityWindowsPrivilegeEscalation(props: WorldProps) { return <HallWorld cfg={WINDOWS_PRIVILEGE_ESCALATION_FAC} props={props} />; }
export function FacilityWazuhFundamentals(props: WorldProps) { return <CampusWorld cfg={WAZUH_FUNDAMENTALS_FAC} props={props} />; }
export function FacilitySentinelFundamentals(props: WorldProps) { return <HallWorld cfg={SENTINEL_FUNDAMENTALS_FAC} props={props} />; }
export function FacilityDetectionRulesTuning(props: WorldProps) { return <CampusWorld cfg={DETECTION_RULES_TUNING_FAC} props={props} />; }
export function FacilityCrowdstrikeFalcon(props: WorldProps) { return <HallWorld cfg={CROWDSTRIKE_FALCON_FAC} props={props} />; }
export function FacilitySentinelOne(props: WorldProps) { return <CampusWorld cfg={SENTINEL_ONE_FAC} props={props} />; }
export function FacilityMalwareAnalysisFundamentals(props: WorldProps) { return <HallWorld cfg={MALWARE_ANALYSIS_FUNDAMENTALS_FAC} props={props} />; }
export function FacilityDigitalForensicsBasics(props: WorldProps) { return <CampusWorld cfg={DIGITAL_FORENSICS_BASICS_FAC} props={props} />; }
export function FacilityFirewallLogAnalysis(props: WorldProps) { return <HallWorld cfg={FIREWALL_LOG_ANALYSIS_FAC} props={props} />; }
export function FacilityDnsInvestigation(props: WorldProps) { return <CampusWorld cfg={DNS_INVESTIGATION_FAC} props={props} />; }
export function FacilityFirewallMasterclass(props: WorldProps) { return <HallWorld cfg={FIREWALL_MASTERCLASS_FAC} props={props} />; }
export function FacilityAvVsEdrMasterclass(props: WorldProps) { return <CampusWorld cfg={AV_VS_EDR_MASTERCLASS_FAC} props={props} />; }
export function FacilityAiAttacksSocDetection(props: WorldProps) { return <HallWorld cfg={AI_ATTACKS_SOC_DETECTION_FAC} props={props} />; }
export function FacilityTcpipDeepDive(props: WorldProps) { return <CampusWorld cfg={TCPIP_DEEP_DIVE_FAC} props={props} />; }
export function FacilityWebAttacksPractice(props: WorldProps) { return <HallWorld cfg={WEB_ATTACKS_PRACTICE_FAC} props={props} />; }
export function FacilityEsxiVirtualizationSecurity(props: WorldProps) { return <CampusWorld cfg={ESXI_VIRTUALIZATION_SECURITY_FAC} props={props} />; }
export function FacilityHtmlSmugglingAndLolbins(props: WorldProps) { return <HallWorld cfg={HTML_SMUGGLING_AND_LOLBINS_FAC} props={props} />; }
export function FacilitySharepointTeamsMonitoring(props: WorldProps) { return <CampusWorld cfg={SHAREPOINT_TEAMS_MONITORING_FAC} props={props} />; }

const HOSTILE_JAVASCRIPT_ANALYSIS_FAC: HallConfig = {
  title: "Onion Hall",
  sub: "Tidewater Outfitters script lab",
  core: "knot",
  books: ["Malware Analysis", "Detection Engineering", "SOC"],
  cards: [
    { icon: "compass", name: ["Six", "Habitats"], color: "#f59e0b", art: "axes" },
    { icon: "eye", name: ["The", "Disguises"], color: "#22d3ee", art: "ghost" },
    { icon: "shield", name: ["The Clean", "Room"], color: "#34d399", art: "lock" },
    { icon: "layers", name: ["The", "Peel"], color: "#f97316", art: "tree" },
    { icon: "wire", name: ["What It", "Does"], color: "#a78bfa", art: "pulse" },
    { icon: "filter", name: ["Rules That", "Outlast It"], color: "#f43f5e", art: "loot" },
  ],
};

const MALWARE_CODE_READING_DEBUGGING_FAC: HallConfig = {
  title: "Glass Box Hall",
  sub: "Halden Marine Insurance reversing bench",
  core: "matrix",
  books: ["Malware Analysis", "Incident Response", "Detection Engineering"],
  cards: [
    { icon: "layers", name: ["Registers", "and Stack"], color: "#a78bfa", art: "axes" },
    { icon: "compass", name: ["Calls and", "Imports"], color: "#38bdf8", art: "tree" },
    { icon: "monitor", name: ["Map the", "Binary"], color: "#34d399", art: "loot" },
    { icon: "target", name: ["Under the", "Debugger"], color: "#f97316", art: "pulse" },
    { icon: "pulse", name: ["Code", "Shapes"], color: "#facc15", art: "ghost" },
    { icon: "check", name: ["Rules", "from Code"], color: "#f43f5e", art: "lock" },
  ],
};

export function FacilityHostileJavascriptAnalysis(props: WorldProps) { return <HallWorld cfg={HOSTILE_JAVASCRIPT_ANALYSIS_FAC} props={props} />; }
export function FacilityMalwareCodeReadingDebugging(props: WorldProps) { return <HallWorld cfg={MALWARE_CODE_READING_DEBUGGING_FAC} props={props} />; }

// ─── Gap-content rooms (2026-11): each room gets its own world, never a generic one ───

const COLD_BASTION_FAC: CampusConfig = {
  seed: 7213,
  hub: { title: "MedCore Regional Hospital", sub: "JUMP HOST TRIAGE" },
  buildings: [
    { icon: "mail", sign: ["Case", "Letter"], color: "#38bdf8", x: -18, z: -9, rot: 0.36 },
    { icon: "target", sign: ["The", "Spray"], color: "#f97316", x: -12, z: 7, rot: 0.26 },
    { icon: "wire", sign: ["The Way", "In"], color: "#a78bfa", x: 15.5, z: -9.5, rot: -0.34 },
    { icon: "shield", sign: ["Side", "Door"], color: "#fbbf24", x: 19.5, z: 3, rot: -0.42 },
    { icon: "siren", sign: ["Every Door", "Closed"], color: "#f43f5e", x: 8.5, z: 9, rot: -0.14 },
  ],
};

const AD_WEAK_SPOTS_FAC: CampusConfig = {
  seed: 7349,
  hub: { title: "Tessaly Engineering", sub: "DIRECTORY SECURITY" },
  buildings: [
    { icon: "monitor", sign: ["Printer", "Call"], color: "#38bdf8", x: -17.5, z: -8.5, rot: 0.34 },
    { icon: "users", sign: ["Notes in the", "Directory"], color: "#fbbf24", x: -11.5, z: 7.5, rot: 0.24 },
    { icon: "filter", sign: ["One Edit", "Right"], color: "#a78bfa", x: 16, z: -8.5, rot: -0.32 },
    { icon: "siren", sign: ["Who", "Answered?"], color: "#f97316", x: 19, z: 3.5, rot: -0.4 },
    { icon: "shield", sign: ["Open", "Shares"], color: "#34d399", x: 8, z: 9.5, rot: -0.12 },
  ],
};

const PACKET_CAPTURE_CLI_FAC: CampusConfig = {
  seed: 7481,
  hub: { title: "Orrin Valley Water", sub: "NETWORK FORENSICS" },
  buildings: [
    { icon: "monitor", sign: ["The", "Sensor"], color: "#2dd4bf", x: -18, z: -10, rot: 0.36 },
    { icon: "filter", sign: ["The", "Bouncer"], color: "#fbbf24", x: -12.5, z: 6.5, rot: 0.26 },
    { icon: "wire", sign: ["The", "Shell"], color: "#38bdf8", x: 15, z: -9, rot: -0.34 },
    { icon: "shield", sign: ["Locked", "Room"], color: "#a78bfa", x: 19.5, z: 2.5, rot: -0.42 },
    { icon: "target", sign: ["Evidence", "Out"], color: "#f43f5e", x: 9, z: 9, rot: -0.14 },
  ],
};

const ELASTIC_STACK_INVESTIGATION_FAC: HallConfig = {
  title: "Clear Glass Hall",
  sub: "Brightwater Clinics SIEM floor",
  core: "globe",
  books: ["SIEM", "Threat Hunting", "Detection Engineering"],
  cards: [
    { icon: "wire", name: ["Where Data", "Comes From"], color: "#38bdf8", art: "tree" },
    { icon: "layers", name: ["One Name", "per Field"], color: "#2dd4bf", art: "axes" },
    { icon: "eye", name: ["Discover", "the Data"], color: "#a78bfa", art: "ghost" },
    { icon: "filter", name: ["The Query", "Bar"], color: "#fbbf24", art: "lock" },
    { icon: "pulse", name: ["Order and", "Numbers"], color: "#f97316", art: "pulse" },
    { icon: "monitor", name: ["Lens and", "Dashboards"], color: "#34d399", art: "loot" },
    { icon: "shield", name: ["Elastic", "Security"], color: "#f43f5e", art: "lock" },
    { icon: "target", name: ["The", "Hunt"], color: "#c084fc", art: "ghost" },
  ],
};

const NETWORK_DETECTION_SIGNATURES_FAC: HallConfig = {
  title: "Tripwire Hall",
  sub: "Larkspur Payments sensor lab",
  core: "chain",
  books: ["Network Security", "Detection Engineering", "IDS"],
  cards: [
    { icon: "layers", name: ["Rule", "Anatomy"], color: "#38bdf8", art: "axes" },
    { icon: "filter", name: ["Content and", "Buffers"], color: "#fbbf24", art: "lock" },
    { icon: "shield", name: ["Protocols and", "Encryption"], color: "#a78bfa", art: "ghost" },
    { icon: "pulse", name: ["Counting and", "Memory"], color: "#2dd4bf", art: "pulse" },
    { icon: "monitor", name: ["The Test", "Bench"], color: "#34d399", art: "loot" },
    { icon: "siren", name: ["Speed and", "Noise"], color: "#f97316", art: "tree" },
    { icon: "eye", name: ["Zeek", "Logic"], color: "#f43f5e", art: "ghost" },
  ],
};

const WINDOWS_EVENT_LOGS_AT_SCALE_FAC: HallConfig = {
  title: "Deep Archive Hall",
  sub: "Halden Pharma DFIR bench",
  core: "matrix",
  books: ["Windows", "Incident Response", "Detection Engineering"],
  cards: [
    { icon: "filter", name: ["Asking the", "Log"], color: "#38bdf8", art: "axes" },
    { icon: "pulse", name: ["Speed and", "Other Tools"], color: "#fbbf24", art: "pulse" },
    { icon: "layers", name: ["Under Every", "Log"], color: "#a78bfa", art: "tree" },
    { icon: "eye", name: ["The Quiet", "Process"], color: "#f97316", art: "ghost" },
    { icon: "monitor", name: ["Fourteen", "Files"], color: "#2dd4bf", art: "loot" },
    { icon: "check", name: ["Triage and", "Handover"], color: "#34d399", art: "lock" },
  ],
};

const NETWORK_ANOMALY_RECOGNITION_FAC: HallConfig = {
  title: "Static Hall",
  sub: "Saltmarsh University network watch",
  core: "knot",
  books: ["Network Security", "Threat Hunting", "Zeek"],
  cards: [
    { icon: "wire", name: ["Layer", "Two"], color: "#38bdf8", art: "tree" },
    { icon: "target", name: ["The", "Scan"], color: "#f97316", art: "axes" },
    { icon: "compass", name: ["The Rest of", "the Family"], color: "#a78bfa", art: "ghost" },
    { icon: "shield", name: ["Forged", "Packets"], color: "#f43f5e", art: "lock" },
    { icon: "pulse", name: ["Noisy", "Protocols"], color: "#fbbf24", art: "pulse" },
    { icon: "eye", name: ["The", "Airwaves"], color: "#2dd4bf", art: "loot" },
  ],
};

export function FacilityColdBastion(props: WorldProps) { return <CampusWorld cfg={COLD_BASTION_FAC} props={props} />; }
export function FacilityAdWeakSpots(props: WorldProps) { return <CampusWorld cfg={AD_WEAK_SPOTS_FAC} props={props} />; }
export function FacilityPacketCaptureCli(props: WorldProps) { return <CampusWorld cfg={PACKET_CAPTURE_CLI_FAC} props={props} />; }
export function FacilityElasticStackInvestigation(props: WorldProps) { return <HallWorld cfg={ELASTIC_STACK_INVESTIGATION_FAC} props={props} />; }
export function FacilityNetworkDetectionSignatures(props: WorldProps) { return <HallWorld cfg={NETWORK_DETECTION_SIGNATURES_FAC} props={props} />; }
export function FacilityWindowsEventLogsAtScale(props: WorldProps) { return <HallWorld cfg={WINDOWS_EVENT_LOGS_AT_SCALE_FAC} props={props} />; }
export function FacilityNetworkAnomalyRecognition(props: WorldProps) { return <HallWorld cfg={NETWORK_ANOMALY_RECOGNITION_FAC} props={props} />; }

// quiet-installer: RocketStack's Windows laptop case. Signs follow the chain from the download
// to the finding; none names an answer.
const QUIETINSTALLER: CampusConfig = {
  seed: 6217,
  hub: { title: "RocketStack", sub: "ENDPOINT CASE HUB" },
  buildings: [
    { icon: "mail", sign: ["Case", "Letter"], color: "#7dd3fc", x: -19, z: -4, rot: 0.38 },
    { icon: "filter", sign: ["Rules and", "Pivots"], color: "#a78bfa", x: -12, z: 7.5, rot: 0.24 },
    { icon: "target", sign: ["The", "Download"], color: "#fbbf24", x: -2.5, z: 10, rot: 0.04 },
    { icon: "shield", sign: ["Borrowed", "Signature"], color: "#34d399", x: 7.5, z: 9, rot: -0.12 },
    { icon: "monitor", sign: ["The Quiet", "Task"], color: "#f472b6", x: 15, z: 4.5, rot: -0.28 },
    { icon: "wire", sign: ["Five-Minute", "Call"], color: "#38bdf8", x: 21, z: -8, rot: -0.44 },
    { icon: "siren", sign: ["Remediated", "or Not"], color: "#fb7185", x: 10.5, z: -11.5, rot: -0.2 },
  ],
};
export function FacilityQuietInstaller(props: WorldProps) { return <CampusWorld cfg={QUIETINSTALLER} props={props} />; }
export function FacilityLoudNeighbour(props: WorldProps) { return <CampusWorld cfg={LOUDNEIGHBOUR} props={props} />; }
export function FacilitySecondSvchost(props: WorldProps) { return <HallWorld cfg={SECONDSVCHOST} props={props} />; }

// downloads-folder: NexaCorp's finance laptop, worked from NTFS metadata. Signs follow the case
// from the letter to the finding; none names an answer.
const DOWNLOADSFOLDER: CampusConfig = {
  seed: 7341,
  hub: { title: "NexaCorp Financial", sub: "NTFS CASE BENCH" },
  buildings: [
    { icon: "mail", sign: ["Case Letter", "and the MFT"], color: "#93c5fd", x: -19.5, z: -3.5, rot: 0.38 },
    { icon: "target", sign: ["The", "Download"], color: "#fbbf24", x: -11.5, z: 8, rot: 0.22 },
    { icon: "filter", sign: ["The Change", "Journal"], color: "#a78bfa", x: -1.5, z: 10.5, rot: 0.02 },
    { icon: "users", sign: ["What Came", "Out"], color: "#f9a8d4", x: 8.5, z: 8.5, rot: -0.16 },
    { icon: "monitor", sign: ["Prefetch", "Remembers"], color: "#5eead4", x: 16, z: 2, rot: -0.32 },
    { icon: "shield", sign: ["Borrowed", "Date"], color: "#fdba74", x: 20, z: -8.5, rot: -0.44 },
    { icon: "siren", sign: ["The", "Finding"], color: "#fb7185", x: 10, z: -12, rot: -0.2 },
  ],
};
export function FacilityDownloadsFolder(props: WorldProps) { return <CampusWorld cfg={DOWNLOADSFOLDER} props={props} />; }
// paste-trap: MedCore's front-desk case. Signs follow the case from the letter to the finding,
// none names an answer.
const PASTETRAP: CampusConfig = {
  seed: 7741,
  hub: { title: "MedCore", sub: "FRONT DESK CASE HUB" },
  buildings: [
    { icon: "mail", sign: ["Case", "Letter"], color: "#5eead4", x: -18.5, z: -5, rot: 0.4 },
    { icon: "target", sign: ["Page and", "Script"], color: "#a78bfa", x: -11, z: 8, rot: 0.22 },
    { icon: "filter", sign: ["Peel the", "Loader"], color: "#fbbf24", x: 0, z: 10.5, rot: 0 },
    { icon: "users", sign: ["The Run Box", "Remembers"], color: "#38bdf8", x: 11, z: 8, rot: -0.22 },
    { icon: "monitor", sign: ["Every Layer", "Logged"], color: "#f472b6", x: 19, z: -3.5, rot: -0.42 },
    { icon: "siren", sign: ["The", "Finding"], color: "#fb7185", x: 8, z: -12, rot: -0.15 },
  ],
};
export function FacilityPasteTrap(props: WorldProps) { return <CampusWorld cfg={PASTETRAP} props={props} />; }
// plugin-night: RocketStack's marketing WordPress server. Signs follow the case from the access
// log to the crontab; none names an answer.
const PLUGINNIGHT: CampusConfig = {
  seed: 2010,
  hub: { title: "RocketStack Web Edge", sub: "WEB SERVER CASE BENCH" },
  buildings: [
    { icon: "mail", sign: ["Case", "Letter"], color: "#fde68a", x: -19, z: -4.5, rot: 0.36 },
    { icon: "filter", sign: ["Logs and", "File Times"], color: "#7dd3fc", x: -10, z: 8.5, rot: 0.2 },
    { icon: "target", sign: ["The Upload", "Route"], color: "#fbbf24", x: 0.5, z: 10, rot: -0.02 },
    { icon: "monitor", sign: ["Code in", "Uploads"], color: "#f9a8d4", x: 10.5, z: 7.5, rot: -0.22 },
    { icon: "users", sign: ["The Extra", "Admin"], color: "#fca5a5", x: 17.5, z: -1.5, rot: -0.36 },
    { icon: "shield", sign: ["Cron and", "Cleanup"], color: "#86efac", x: 19.5, z: -10, rot: -0.42 },
  ],
};
export function FacilityPluginNight(props: WorldProps) { return <CampusWorld cfg={PLUGINNIGHT} props={props} />; }
const DIRECTORYNOTES: CampusConfig = {
  seed: 7429,
  hub: { title: "QuantumBank Directory", sub: "SNAPSHOT AND DC LOGS BENCH" },
  buildings: [
    { icon: "mail", sign: ["The Case", "Letter"], color: "#93c5fd", x: -19, z: -3.5, rot: 0.36 },
    { icon: "filter", sign: ["What the DC", "Remembers"], color: "#a78bfa", x: -11.5, z: 8, rot: 0.22 },
    { icon: "target", sign: ["The", "Sweep"], color: "#fcd34d", x: -1.5, z: 10.5, rot: 0.02 },
    { icon: "shield", sign: ["The", "Decoy"], color: "#f9a8d4", x: 8.5, z: 9, rot: -0.16 },
    { icon: "users", sign: ["Every", "Note"], color: "#86efac", x: 16, z: 3.5, rot: -0.3 },
    { icon: "wire", sign: ["The Password", "That Worked"], color: "#fca5a5", x: 21, z: -7.5, rot: -0.44 },
    { icon: "siren", sign: ["Close", "It"], color: "#f87171", x: 10, z: -12, rot: -0.18 },
  ],
};
export function FacilityDirectoryNotes(props: WorldProps) { return <CampusWorld cfg={DIRECTORYNOTES} props={props} />; }
