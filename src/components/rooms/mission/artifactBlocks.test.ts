import { describe, it, expect } from "vitest";
import { artifactBlocks } from "./artifactBlocks";

describe("artifact layout", () => {
  it("turns a pipe-delimited export into a table, skipping separator lines", () => {
    const b = artifactBlocks([
      "Change tickets (times UTC)",
      "Number      | Short description         | Vendor account | Planned window",
      "------------|---------------------------|----------------|---------------",
      "CHG0040198  | Switch upgrade phase 1    | rdalgety       | 2026-09-16 13:00 to 17:00",
      "CHG0040219  | Edge switch agent update  | mcadogan       | 2026-09-18 15:00 to 17:00",
      "",
      "Contract end 2026-09-19.",
    ].join("\n"));
    expect(b.map(x => x.kind)).toEqual(["text", "table", "text"]);
    const t = b[1] as Extract<typeof b[number], { kind: "table" }>;
    expect(t.head).toEqual(["Number", "Short description", "Vendor account", "Planned window"]);
    expect(t.rows[1]).toEqual(["CHG0040219", "Edge switch agent update", "mcadogan", "2026-09-18 15:00 to 17:00"]);
  });

  it("reads a key=value log record as labelled fields and joins its wrapped lines", () => {
    const b = artifactBlocks([
      'date=2026-09-18 time=16:42:09 tz="+0000" logid="0101039947" type="event"',
      'logdesc="SSL VPN tunnel up" action="tunnel-up" remip=198.51.100.61',
      'user="rdalgety" group="VPN-Vendors" reason="tunnel established"',
    ].join("\n"));
    expect(b).toHaveLength(1);
    const r = b[0] as Extract<typeof b[number], { kind: "record" }>;
    expect(r.pairs.find(p => p.key === "logdesc")?.value).toBe("SSL VPN tunnel up");
    expect(r.pairs.find(p => p.key === "user")?.value).toBe("rdalgety");
    expect(r.pairs).toHaveLength(11);
  });

  it("keeps two records apart when a key repeats, and keeps a syslog prefix", () => {
    const b = artifactBlocks([
      "Nov  2 01:17:44 fw01 a=1 b=2 c=3",
      "Nov  2 01:18:02 fw01 a=4 b=5 c=6",
    ].join("\n"));
    expect(b.map(x => x.kind)).toEqual(["record", "record"]);
    expect((b[0] as { prefix: string }).prefix).toBe("Nov  2 01:17:44 fw01");
  });

  it("leaves prose and single pipes alone", () => {
    const b = artifactBlocks("Run grep a | sort and set x=1 in the config.\nThen check the output.");
    expect(b).toEqual([{ kind: "text", text: "Run grep a | sort and set x=1 in the config.\nThen check the output." }]);
  });

  it("never changes a value", () => {
    const body = "Host | User | Count\nWS-01 | a.b@corp.example | 12\nWS-02 | c.d@corp.example | 3";
    const values = artifactBlocks(body).flatMap(b => b.kind === "table" ? [...b.head, ...b.rows.flat()] : []);
    for (const v of values) expect(body).toContain(v);
  });
});
