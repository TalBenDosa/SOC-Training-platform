import { describe, expect, it } from "vitest";
import { ATTACK_STORIES } from "@/app/(app)/dashboard/attackStories";
import { varyRemoteTool, recastText, REMOTE_TOOLS } from "./remoteToolVariation";
import { streamOf } from "@/lib/team/variety";

// Every value of a story outside identifiers and hashes, as one text.
const KEEP = /(^|_)(id|ids|event_id|story_id|chain|sha256|sha1|md5|hash|imphash|seq)$/i;
function visible(v: unknown, key = "", out: string[] = []): string[] {
  if (typeof v === "string") { if (!KEEP.test(key) && !/^evt_/.test(v)) out.push(v); }
  else if (Array.isArray(v)) v.forEach(x => visible(x, key, out));
  else if (v && typeof v === "object") for (const [k, x] of Object.entries(v)) visible(x, k, out);
  return out;
}
const rmmStories = ATTACK_STORIES.filter(s => /anydesk/i.test(JSON.stringify(s.events)));

describe("remote-access tool variation", () => {
  it("there are AnyDesk stories to vary", () => { expect(rmmStories.length).toBeGreaterThan(0); });

  it("over many sessions every AnyDesk story meets more than one tool", () => {
    for (const s of rmmStories) {
      const seen = new Set<string>();
      for (let i = 0; i < 40; i++) seen.add(varyRemoteTool(s, streamOf(`seed-${i}`, `rmm:${s.id}`)).tool?.key ?? "none");
      expect(seen.size, s.id).toBeGreaterThan(1);
    }
  });

  it("a re-cast story has no AnyDesk left anywhere a learner reads", () => {
    for (const s of rmmStories) for (let i = 0; i < 30; i++) {
      const { story, tool } = varyRemoteTool(s, streamOf(`seed-${i}`, `rmm:${s.id}`));
      if (!tool || tool.key === "anydesk") continue;
      const left = visible(story.events).filter(x => /anydesk/i.test(x));
      expect(left, `${s.id} as ${tool.key}`).toEqual([]);
      expect(JSON.stringify(story.events)).toContain(tool.exe);
    }
  });

  it("never draws a tool the story already uses (the sanctioned control keeps its own tool)", () => {
    const sc = REMOTE_TOOLS.find(t => t.key === "screenconnect")!;
    for (const s of rmmStories.filter(x => /screenconnect/i.test(JSON.stringify(x.events))))
      for (let i = 0; i < 30; i++) expect(varyRemoteTool(s, streamOf(`seed-${i}`, `rmm:${s.id}`)).tool?.key).not.toBe(sc.key);
  });

  it("re-casts paths, signer, hosts and detection names coherently", () => {
    const tv = REMOTE_TOOLS.find(t => t.key === "teamviewer")!;
    expect(recastText("C:\\Users\\a\\Downloads\\AnyDesk.exe signed by AnyDesk Software GmbH", tv)).toBe("C:\\Users\\a\\Downloads\\TeamViewerQS.exe signed by TeamViewer Germany GmbH");
    expect(recastText("PUA.RemoteAdmin.AnyDesk", tv)).toBe("PUA.RemoteAdmin.TeamViewer");
    expect(recastText("C:\\ProgramData\\AnyDesk\\connection_trace.txt", tv)).toBe("C:\\Program Files\\TeamViewer\\Connections_incoming.txt");
    expect(recastText("C:\\Users\\a\\AppData\\Roaming\\AnyDesk\\connection_trace.txt", tv)).toBe("C:\\Users\\a\\AppData\\Roaming\\TeamViewer\\TeamViewer15_Logfile.log");
    expect(recastText("C:\\ProgramData\\AnyDesk\\AnyDesk.exe --service", tv)).toBe("C:\\Program Files\\TeamViewer\\TeamViewer_Service.exe --service");
    const sc = REMOTE_TOOLS.find(t => t.key === "screenconnect")!;
    expect(recastText("C:\\ProgramData\\AnyDesk\\connection_trace.txt", sc)).toBe("C:\\ProgramData\\ScreenConnect Client (5a17c3e09b2d41f8)\\system.config");
    expect(recastText("relay-fra-3.net.anydesk.com", tv)).toMatch(/^router\d+\.teamviewer\.com$/);
  });
});
