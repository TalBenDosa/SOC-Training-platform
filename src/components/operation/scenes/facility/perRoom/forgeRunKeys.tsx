"use client";
import React from "react";
import type { WorldProps } from "../../common";
import { CampusWorld, type CampusConfig } from "../CampusWorld";

// forge-run-keys: GlobalLogis's detection forge for Run key persistence. Signs follow the forge's
// order of work, from the brief to the sign-off; none names an answer.
const FORGERUNKEYS: CampusConfig = {
  seed: 7101,
  hub: { title: "GlobalLogis", sub: "DETECTION FORGE: RUN KEYS" },
  buildings: [
    { icon: "mail", sign: ["Forge Brief", "and Run Keys"], color: "#fdba74", x: -18.5, z: -4.5, rot: 0.4 },
    { icon: "filter", sign: ["Writing", "the Rule"], color: "#a78bfa", x: -10.5, z: 8.5, rot: 0.22 },
    { icon: "target", sign: ["Read the", "Replay"], color: "#fbbf24", x: 0, z: 10.5, rot: 0 },
    { icon: "monitor", sign: ["The", "Morning"], color: "#5eead4", x: 10.5, z: 8.5, rot: -0.22 },
    { icon: "shield", sign: ["The Whole", "Day"], color: "#38bdf8", x: 18.5, z: -3.5, rot: -0.42 },
    { icon: "siren", sign: ["Sign It", "Off"], color: "#fb7185", x: 9.5, z: -12, rot: -0.2 },
  ],
};
export function FacilityForgeRunKeys(props: WorldProps) { return <CampusWorld cfg={FORGERUNKEYS} props={props} />; }
