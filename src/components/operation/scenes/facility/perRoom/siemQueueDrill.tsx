"use client";
import React from "react";
import type { WorldProps } from "../../common";
import { HallWorld, type HallConfig } from "../HallWorld";

// siem-queue-drill: NexaCorp's Sentinel queue on a Monday morning. Cards follow the drill's
// stations; none names an answer.
const SIEM_QUEUE_DRILL_FAC: HallConfig = {
  title: "Monday Queue Hall",
  sub: "NexaCorp Sentinel field drill",
  core: "matrix",
  books: ["KQL", "Incidents", "Sign-ins"],
  cards: [
    { icon: "mail", name: ["The", "Brief"], color: "#93c5fd", art: "axes" },
    { icon: "layers", name: ["The", "Queue"], color: "#fde047", art: "tree" },
    { icon: "target", name: ["First", "Pick"], color: "#fb923c", art: "lock" },
    { icon: "users", name: ["Behind the", "Incident"], color: "#f0abfc", art: "ghost" },
    { icon: "filter", name: ["How It", "Failed"], color: "#86efac", art: "pulse" },
    { icon: "siren", name: ["The", "Noise"], color: "#fb7185", art: "loot" },
  ],
};
export function FacilitySiemQueueDrill(props: WorldProps) { return <HallWorld cfg={SIEM_QUEUE_DRILL_FAC} props={props} />; }
