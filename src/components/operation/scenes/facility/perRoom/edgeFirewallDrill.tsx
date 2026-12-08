"use client";
import React from "react";
import type { WorldProps } from "../../common";
import { CampusWorld, type CampusConfig } from "../CampusWorld";

// edge-firewall-drill: GlobalLogis's edge firewall, one night's log. Signs follow the drill's
// stations from the gate to the big send; none names an answer.
const EDGE_FIREWALL_DRILL_FAC: CampusConfig = {
  seed: 7031,
  hub: { title: "GlobalLogis Edge", sub: "FIREWALL LOG FIELD DRILL" },
  buildings: [
    { icon: "mail", sign: ["The", "Brief"], color: "#fdba74", x: -19, z: -4, rot: 0.36 },
    { icon: "shield", sign: ["The", "Gate"], color: "#67e8f9", x: -10.5, z: 8.5, rot: 0.2 },
    { icon: "target", sign: ["The", "Sweep"], color: "#fcd34d", x: 0, z: 10.5, rot: 0 },
    { icon: "filter", sign: ["SMB Going", "Out"], color: "#a5b4fc", x: 10.5, z: 8, rot: -0.22 },
    { icon: "wire", sign: ["The Steady", "Caller"], color: "#86efac", x: 18, z: -1, rot: -0.38 },
    { icon: "siren", sign: ["The Big", "Send"], color: "#f87171", x: 19.5, z: -10.5, rot: -0.44 },
  ],
};
export function FacilityEdgeFirewallDrill(props: WorldProps) { return <CampusWorld cfg={EDGE_FIREWALL_DRILL_FAC} props={props} />; }
