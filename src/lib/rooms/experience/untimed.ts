import type { BriefingLab } from "./types";

/**
 * Expert review (2026-11-24, LAB-EXPERT-REVIEW.md): judgement labs must not run against a clock,
 * must not be letter-guessing, and must show the real artefact first. These helpers recast an
 * arcade lab's existing content as an untimed lab with a reason on every item, so a room can
 * keep its authored evidence and explanations while losing the clock, the streak and the code
 * guessing. Each takes the original lab and an optional new prompt (the old prompt often says
 * "fast", "before it lands" or "cut the wire").
 */
type Lab<K extends BriefingLab["kind"]> = Extract<BriefingLab, { kind: K }>;
type Extra = Pick<BriefingLab, "teaches" | "primer" | "fieldNote" | "hints">;
const extra = (l: Extra): Extra => ({ teaches: l.teaches, primer: l.primer, fieldNote: l.fieldNote, hints: l.hints });

/** A two-way blitz becomes a two-bin sort, one card at a time, with each card's reason. */
export function rushToSort(lab: Lab<"rush">, prompt?: string): BriefingLab {
  return {
    kind: "sort", title: lab.title, prompt: prompt ?? lab.prompt, ...extra(lab),
    buckets: [{ id: "yes", label: lab.trueLabel ?? "True" }, { id: "no", label: lab.falseLabel ?? "False" }],
    items: lab.cards.map(c => ({ id: c.id, text: c.text, bucket: c.answer ? "yes" : "no", why: c.why })),
  };
}

/** A falling-items gate becomes a two-bin sort: block or pass, each with its reason. */
export function interceptToSort(lab: Lab<"intercept">, prompt?: string): BriefingLab {
  return {
    kind: "sort", title: lab.title, prompt: prompt ?? lab.prompt, ...extra(lab),
    buckets: [{ id: "block", label: lab.blockLabel ?? "Block" }, { id: "pass", label: lab.passLabel ?? "Let through" }],
    items: lab.items.map(i => ({ id: i.id, text: i.sub ? `${i.text} · ${i.sub}` : i.text, bucket: i.bad ? "block" : "pass", why: i.why })),
  };
}

/** A conveyor of items becomes a sort into the same destinations. */
export function reactorToSort(lab: Lab<"reactor">, prompt?: string): BriefingLab {
  return {
    kind: "sort", title: lab.title, prompt: prompt ?? lab.prompt, ...extra(lab),
    buckets: lab.reactors.map(r => ({ id: r.id, label: r.sub ? `${r.label}: ${r.sub}` : r.label })),
    items: lab.items.map(i => ({ id: i.id, text: i.text, bucket: i.reactor, why: i.why })),
  };
}

/** Letter-guessing becomes matching the clue to the term, each with its reason. */
export function codebreakToMatch(lab: Lab<"codebreak">, prompt?: string): BriefingLab {
  return {
    kind: "match", title: lab.title, prompt: prompt ?? lab.prompt, ...extra(lab),
    pairs: lab.rounds.map(r => ({ id: r.id, left: r.clue, right: r.answer, why: r.why })),
  };
}

/** A timed wire-cut becomes a case walk: each module is a step and its options are rows. */
export function defuseToTrace(lab: Lab<"defuse">, prompt?: string): BriefingLab {
  return {
    kind: "trace", title: lab.title, prompt: prompt ?? lab.prompt, ...extra(lab),
    lead: lab.device,
    steps: lab.rounds.map(r => ({
      id: r.id, ask: r.state, source: "Choose the next move", columns: ["Move"],
      rows: r.wires.map(w => [w.label]), answer: Math.max(0, r.wires.findIndex(w => w.id === r.cut)),
      why: r.why, learned: r.why,
    })),
  };
}

/** A whodunit becomes one evidence table with every clue shown up front: no hidden clues,
 *  no "fewer clues is better", and the reason shown once the right row is picked. */
export function deduceToTrace(lab: Lab<"deduce">, prompt?: string): BriefingLab {
  return {
    kind: "trace", title: lab.title, prompt: prompt ?? lab.prompt, ...extra(lab),
    lead: lab.clues.join(" "),
    steps: [{
      id: "pick", ask: `Read every row against the evidence above, then pick the one to act on.`,
      source: lab.nameColumn, columns: [lab.nameColumn, ...lab.columns],
      rows: lab.suspects.map(s => [s.name, ...s.cells]),
      answer: Math.max(0, lab.suspects.findIndex(s => s.id === lab.culprit)),
      why: lab.why, learned: lab.why,
    }],
  };
}

/** Analogy cards become real behaviour first, sorted by technique; the analogy stays as the
 *  explanation. */
export function tricksToSort(lab: Lab<"tricks">, prompt?: string): BriefingLab {
  return {
    kind: "sort", title: lab.title, prompt: prompt ?? lab.prompt, ...extra(lab),
    buckets: lab.attacks.map(a => ({ id: a.id, label: a.name })),
    items: lab.cards.map(c => ({ id: c.id, text: c.real, bucket: c.attack, why: `Picture it as: ${c.analogy}` })),
  };
}
