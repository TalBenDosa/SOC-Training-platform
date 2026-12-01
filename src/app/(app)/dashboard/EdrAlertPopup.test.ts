import { describe, expect, it } from "vitest";
import { newEdrAlertIds } from "./EdrAlertPopup";

const row = (id: string, edr_pop: "killed" | "quarantined" | "blocked" | "isolated" | "active" | null) => ({ id, edr_pop });

describe("newEdrAlertIds", () => {
  it("pops only the rows the server marked (prevention, isolation or active threat), oldest first", () => {
    const rows = [row("a", "quarantined"), row("b", null), row("c", "active"), row("d", null), row("e", "killed")];
    expect(newEdrAlertIds(rows, new Set())).toEqual(["a", "c", "e"]);
  });
  it("never pops the same row twice", () => {
    expect(newEdrAlertIds([row("a", "blocked"), row("c", "isolated")], new Set(["a"]))).toEqual(["c"]);
  });
});

import { spreadHosts } from "./EdrAlertPopup";
describe("spreadHosts", () => {
  const r = (hostname: string, sha: string | null, edr_pop: "active" | null = "active") =>
    ({ hostname, edr_pop, process: sha ? { name: "svc.exe", pid: 1, hash: { sha256: sha } } : { name: "svc.exe", pid: 1 }, file: null }) as never;
  it("lists every host a pop-up row with the same hash reached", () => {
    const rows = [r("WS-1", "aa"), r("SRV-2", "aa"), r("WS-3", "bb"), r("ws-1", "aa"), r("SRV-9", "aa", null)];
    expect(spreadHosts(rows[1], rows)).toEqual(["WS-1", "SRV-2"]);
  });
  it("without a hash it is only its own host", () => {
    expect(spreadHosts(r("WS-1", null), [r("WS-2", null)])).toEqual(["WS-1"]);
  });
});
