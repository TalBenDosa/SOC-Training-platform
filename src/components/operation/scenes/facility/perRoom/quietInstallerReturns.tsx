"use client";
import React from "react";
import type { WorldProps } from "../../common";
import { CampusWorld, type CampusConfig } from "../CampusWorld";

// quiet-installer-returns: "The Day After" on RocketStack's laptop LAP-021. Signs follow Monday's
// case from the handover to the follow-up note; none names an answer.
const QUIET_INSTALLER_RETURNS_FAC: CampusConfig = {
  seed: 6231,
  hub: { title: "RocketStack", sub: "THE DAY AFTER" },
  buildings: [
    { icon: "mail", sign: ["Monday's", "Letter"], color: "#7dd3fc", x: -19, z: -4.5, rot: 0.4 },
    { icon: "filter", sign: ["Proof and", "Blind Spots"], color: "#a78bfa", x: -12.5, z: 7, rot: 0.24 },
    { icon: "shield", sign: ["Did It", "Hold?"], color: "#34d399", x: -3, z: 10.5, rot: 0.04 },
    { icon: "target", sign: ["A Name", "Nobody Knows"], color: "#fbbf24", x: 6.5, z: 9.5, rot: -0.1 },
    { icon: "monitor", sign: ["The Way", "Back In"], color: "#f472b6", x: 14.5, z: 5, rot: -0.26 },
    { icon: "wire", sign: ["Every Ten", "Minutes"], color: "#38bdf8", x: 20.5, z: -6.5, rot: -0.42 },
    { icon: "users", sign: ["Quiet", "Rules"], color: "#fdba74", x: 14, z: -12, rot: -0.3 },
    { icon: "siren", sign: ["The", "Follow-Up"], color: "#fb7185", x: 3.5, z: -13, rot: -0.12 },
  ],
};

export function FacilityQuietInstallerReturns(props: WorldProps) { return <CampusWorld cfg={QUIET_INSTALLER_RETURNS_FAC} props={props} />; }
