"use client";
import React from "react";
import type { WorldProps } from "../../common";
import { HallWorld, type HallConfig } from "../HallWorld";

// forge-spray-morning: NexaCorp's detection forge for password spraying on a reset morning.
// Cards follow the forge's order of work; none names an answer.
const FORGESPRAYMORNING: HallConfig = {
  title: "Spray Forge Hall",
  sub: "NexaCorp detection engineering, reset morning",
  core: "knot",
  books: ["KQL", "Entra ID", "Detection"],
  cards: [
    { icon: "mail", name: ["The Forge", "Brief"], color: "#fdba74", art: "loot" },
    { icon: "users", name: ["Two", "Shapes"], color: "#a78bfa", art: "axes" },
    { icon: "target", name: ["Read the", "Replay"], color: "#fbbf24", art: "ghost" },
    { icon: "filter", name: ["The Use", "Case"], color: "#5eead4", art: "tree" },
    { icon: "wire", name: ["Budget", "Zero"], color: "#38bdf8", art: "pulse" },
    { icon: "siren", name: ["Sign It", "Off"], color: "#fb7185", art: "lock" },
  ],
};
export function FacilityForgeSprayMorning(props: WorldProps) { return <HallWorld cfg={FORGESPRAYMORNING} props={props} />; }
