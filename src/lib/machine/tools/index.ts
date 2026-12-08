/**
 * Domain tools an image opts into (MachineImage.tools). Each is a pure function
 * (args, stdin, ctx) => output, so a later case adds its own without touching
 * the shell: e.g. "zeek-cut" (columns of a Zeek log by field name), "tshark"
 * (a pcap's frames from structured `records`), "vol" (Volatility plugins over a
 * memory image's structured process list), "chainsaw" (hunts over EVTX records).
 */
import type { Tool } from "../context";

export { DOMAIN_TOOLS } from "./registry";
import { DOMAIN_TOOLS } from "./registry";

export function domainTool(image: { tools?: string[] }, name: string): Tool | null {
  if (!image.tools?.includes(name)) return null;
  return Object.prototype.hasOwnProperty.call(DOMAIN_TOOLS, name) ? DOMAIN_TOOLS[name].tool : null;
}
