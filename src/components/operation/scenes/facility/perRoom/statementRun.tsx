"use client";
import React from "react";
import type { WorldProps } from "../../common";
import { CampusWorld, type CampusConfig } from "../CampusWorld";

// "Operation Statement Run" (room statement-run): QuantumBank's AWS account on the island campus.
// Signs name stations, never a graded answer.
const STATEMENTRUN: CampusConfig = {
  seed: 7318,
  hub: { title: "QuantumBank Cloud Account", sub: "TRAIL AND BUCKET LOG BENCH" },
  buildings: [
    { icon: "mail", sign: ["The Case", "Letter"], color: "#c4b5fd", x: -19, z: -4, rot: 0.36 },
    { icon: "filter", sign: ["Keys, Roles", "and jq"], color: "#7dd3fc", x: -10.5, z: 8.5, rot: 0.2 },
    { icon: "target", sign: ["The First", "Call"], color: "#fcd34d", x: 0, z: 10.5, rot: 0 },
    { icon: "users", sign: ["Borrowed", "Role"], color: "#f9a8d4", x: 10.5, z: 7.5, rot: -0.22 },
    { icon: "monitor", sign: ["The", "Bucket Log"], color: "#fdba74", x: 18, z: -1.5, rot: -0.38 },
    { icon: "shield", sign: ["Half", "Closed"], color: "#86efac", x: 19.5, z: -10.5, rot: -0.44 },
  ],
};

export function FacilityStatementRun(props: WorldProps) { return <CampusWorld cfg={STATEMENTRUN} props={props} />; }
