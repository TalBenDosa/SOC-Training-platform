"use client";
import React from "react";
import type { WorldProps } from "../../common";
import { CampusWorld, type CampusConfig } from "../CampusWorld";

// "plugin-night-day-after": the morning after Plugin Night, on the same RocketStack web edge.
// Signs name the stations only, never a graded answer or a lab answer.
const PLUGINNIGHTDAYAFTER: CampusConfig = {
  seed: 2411,
  hub: { title: "RocketStack Web Edge", sub: "SECOND COLLECTION BENCH" },
  buildings: [
    { icon: "mail", sign: ["Tuesday", "Morning"], color: "#fde68a", x: -19, z: -4, rot: 0.36 },
    { icon: "filter", sign: ["Keys and", "Blind Spots"], color: "#a5b4fc", x: -10.5, z: 8.5, rot: 0.2 },
    { icon: "shield", sign: ["Did It", "Hold?"], color: "#86efac", x: 0, z: 10.5, rot: -0.02 },
    { icon: "users", sign: ["Field", "Three"], color: "#fcd34d", x: 10.5, z: 7.5, rot: -0.22 },
    { icon: "monitor", sign: ["No File", "Changed"], color: "#f9a8d4", x: 17.5, z: -1.5, rot: -0.36 },
    { icon: "siren", sign: ["The", "Follow-Up"], color: "#fca5a5", x: 19.5, z: -10, rot: -0.42 },
  ],
};

export function FacilityPluginNightDayAfter(props: WorldProps) { return <CampusWorld cfg={PLUGINNIGHTDAYAFTER} props={props} />; }
