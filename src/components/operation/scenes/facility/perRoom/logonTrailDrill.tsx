"use client";
import React from "react";
import type { WorldProps } from "../../common";
import { HallWorld, type HallConfig } from "../HallWorld";

// logon-trail-drill: MedCore's remote desktop server and file server, one trail through both.
// Cards follow the drill's stations; none names an answer.
const LOGON_TRAIL_DRILL_FAC: HallConfig = {
  title: "Logon Trail Hall",
  sub: "MedCore remote desktop field drill",
  core: "chain",
  books: ["EvtxECmd", "4624", "4625"],
  cards: [
    { icon: "mail", name: ["The", "Brief"], color: "#c4b5fd", art: "axes" },
    { icon: "lock", name: ["The", "Failures"], color: "#fca5a5", art: "lock" },
    { icon: "users", name: ["The", "Guesser"], color: "#fcd34d", art: "ghost" },
    { icon: "eye", name: ["The Way", "In"], color: "#5eead4", art: "tree" },
    { icon: "pulse", name: ["The", "Session"], color: "#93c5fd", art: "pulse" },
    { icon: "siren", name: ["The Next", "Hop"], color: "#f87171", art: "loot" },
  ],
};
export function FacilityLogonTrailDrill(props: WorldProps) { return <HallWorld cfg={LOGON_TRAIL_DRILL_FAC} props={props} />; }
