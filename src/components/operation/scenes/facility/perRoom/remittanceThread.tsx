"use client";
import type { WorldProps } from "../../common";
import { CampusWorld, type CampusConfig } from "../CampusWorld";

// remittance-thread: GlobalLogis Distribution's accounts payable in Hamburg. Signs follow the case
// from the case letter to the finding; none names an answer.
const REMITTANCETHREAD: CampusConfig = {
  seed: 4471,
  hub: { title: "GlobalLogis Accounts Payable", sub: "RAW MESSAGE AND MAILBOX BENCH" },
  buildings: [
    { icon: "mail", sign: ["The Case", "Letter"], color: "#fcd34d", x: -19, z: -4, rot: 0.36 },
    { icon: "filter", sign: ["Part by", "Part"], color: "#7dd3fc", x: -11, z: 8, rot: 0.22 },
    { icon: "target", sign: ["The Road", "In"], color: "#a78bfa", x: -1, z: 10.5, rot: 0.02 },
    { icon: "monitor", sign: ["Inside the", "Message"], color: "#f9a8d4", x: 9, z: 9, rot: -0.16 },
    { icon: "users", sign: ["The Thread", "Behind It"], color: "#86efac", x: 16.5, z: 3, rot: -0.3 },
    { icon: "wire", sign: ["The", "Click"], color: "#fca5a5", x: 21, z: -7.5, rot: -0.44 },
    { icon: "siren", sign: ["The", "Finding"], color: "#f87171", x: 10, z: -12, rot: -0.18 },
  ],
};
export function FacilityRemittanceThread(props: WorldProps) { return <CampusWorld cfg={REMITTANCETHREAD} props={props} />; }
