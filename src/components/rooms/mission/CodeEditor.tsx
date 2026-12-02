"use client";
/**
 * A code box for the mission benches: a textarea over a coloured layer (KQL is
 * highlighted with the engine's own tokenizer). The browser keeps caret, undo
 * and IME; the layer only paints. Every edit the box makes itself (Tab, a
 * completion, a cleaned paste, a column from the table list) goes through the
 * browser's own insertText, so Ctrl+Z undoes it like typing.
 *
 * Keys: Ctrl/Shift+Enter runs. Tab indents (every selected line when the
 * selection spans lines), Shift+Tab outdents. Ctrl+Space opens suggestions;
 * they also open while a word is typed. Escape closes them, and Escape then Tab
 * leaves the box (keyboard users are never trapped).
 */
import { forwardRef, useCallback, useId, useImperativeHandle, useLayoutEffect, useMemo, useRef, useState } from "react";
import { kqlCompletions, tokenizeKql } from "@/lib/kql";
import type { KqlCompletion, KqlTable } from "@/lib/kql/types";
import { describeTypographyFix, normalizeTypography } from "@/lib/missions/codeTips";
import { SUPPORTED as SIGMA_MODIFIERS } from "@/lib/missions/sigma/detection";
import { indentEdit, ruleCompletions, wordBefore, type TextEdit } from "./editorOps";

export interface CodeEditorHandle { insert: (text: string) => void; focus: () => void }

const TOKEN_CLASS: Record<string, string> = {
  keyword: "text-sky-300", operator: "text-fuchsia-300", function: "text-amber-200", string: "text-emerald-300",
  number: "text-orange-300", comment: "text-slate-500 italic", table: "text-cyan-300 font-semibold",
};
const KIND_GLYPH: Record<KqlCompletion["kind"], string> = { table: "T", column: "C", operator: "|", function: "f", keyword: "K" };

const LINE = 20, PAD = 8, GUTTER = 36;

interface Ac { items: KqlCompletion[]; index: number; word: string; x: number; y: number }

export const CodeEditor = forwardRef<CodeEditorHandle, {
  value: string;
  onChange: (v: string) => void;
  onRun?: () => void;
  language: "kql" | "yara" | "sigma";
  label: string;
  rows?: number;
  tables?: Record<string, KqlTable>;
  /** The value of now() for KQL completions (dataset clock). */
  now?: string;
  /** Sigma: the test set's field names, offered as completions. */
  fields?: string[];
  errorLine?: number | null;
}>(function CodeEditor({ value, onChange, onRun, language, label, rows = 7, tables, now, fields, errorLine }, ref) {
  const input = useRef<HTMLTextAreaElement>(null);
  const layer = useRef<HTMLPreElement>(null);
  const gutter = useRef<HTMLDivElement>(null);
  const measure = useRef<HTMLSpanElement>(null);
  const escaped = useRef(false);
  const pendingSel = useRef<[number, number] | null>(null);
  /** True while the box makes its own edit: no suggestion list for text it put there itself. */
  const quiet = useRef(false);
  const [ac, setAc] = useState<Ac | null>(null);
  const [note, setNote] = useState<string | null>(null);
  const listId = useId();

  const syncScroll = useCallback(() => {
    const t = input.current;
    if (!t) return;
    if (layer.current) { layer.current.scrollTop = t.scrollTop; layer.current.scrollLeft = t.scrollLeft; }
    if (gutter.current) gutter.current.scrollTop = t.scrollTop;
  }, []);

  useLayoutEffect(() => {
    const t = input.current;
    if (t && pendingSel.current) {
      [t.selectionStart, t.selectionEnd] = pendingSel.current;
      pendingSel.current = null;
    }
    syncScroll();
  }, [value, syncScroll]);

  /**
   * Replaces a range the way typing would: through insertText, which keeps the browser's undo
   * history. Where insertText is not available, falls back to a plain state update.
   */
  const apply = useCallback((e: TextEdit) => {
    const next = value.slice(0, e.start) + e.text + value.slice(e.end);
    const t = input.current;
    if (!t) { onChange(next); return; }
    t.focus();
    t.setSelectionRange(e.start, e.end);
    let done = false;
    quiet.current = true;
    try { done = document.execCommand("insertText", false, e.text); } catch { done = false; }
    quiet.current = false;
    if (!done || t.value !== next) {
      pendingSel.current = [e.selStart, e.selEnd];
      onChange(next);
      return;
    }
    t.setSelectionRange(e.selStart, e.selEnd);
  }, [onChange, value]);

  const charWidth = () => (measure.current?.getBoundingClientRect().width ?? 0) / 20 || 7.8;

  const suggest = useCallback((text: string, at: number, force = false) => {
    const word = wordBefore(text, at);
    let items: KqlCompletion[];
    if (language === "kql") {
      const afterPipe = /\|\s*$/.test(text.slice(0, at));
      if (!force && !word && !afterPipe) { setAc(null); return; }
      items = tables ? kqlCompletions(text, at, { tables, now: new Date(now ?? 0) }) : [];
      if (word) {
        const low = word.toLowerCase();
        const starts = items.filter(i => i.label.toLowerCase().startsWith(low));
        items = starts.length ? starts : items.filter(i => i.label.toLowerCase().includes(low));
      }
      items = items.slice(0, 40);
    } else {
      items = ruleCompletions(language, text, at, fields ?? [], SIGMA_MODIFIERS);
      const afterBar = language === "sigma" && /\|$/.test(text.slice(0, at - word.length));
      if (!force && word.length < 2 && !afterBar) items = [];
    }
    // A finished word offers nothing new: do not cover the line for it.
    if (!items.length || (items.length === 1 && items[0].label === word)) { setAc(null); return; }
    const t = input.current;
    const lines = text.slice(0, at).split("\n");
    const col = lines[lines.length - 1].length - word.length;
    setAc({
      items, index: 0, word,
      x: GUTTER + PAD + col * charWidth() - (t?.scrollLeft ?? 0),
      y: PAD + lines.length * LINE - (t?.scrollTop ?? 0),
    });
  }, [language, tables, now, fields]);

  const accept = useCallback((item: KqlCompletion) => {
    const t = input.current;
    if (!t) return;
    const at = t.selectionStart;
    const start = at - (ac?.word.length ?? 0);
    setAc(null);
    apply({ start, end: at, text: item.insert, selStart: start + item.insert.length, selEnd: start + item.insert.length });
  }, [ac, apply]);

  useImperativeHandle(ref, () => ({
    insert(text: string) {
      const t = input.current;
      const a = t?.selectionStart ?? value.length, b = t?.selectionEnd ?? value.length;
      apply({ start: a, end: b, text, selStart: a + text.length, selEnd: a + text.length });
    },
    focus() { input.current?.focus(); },
  }), [value, apply]);

  const segments = useMemo(() => language === "kql"
    ? tokenizeKql(value, tables ? { tables } : undefined).map(t => ({ text: t.text, cls: TOKEN_CLASS[t.class] }))
    : [{ text: value, cls: undefined as string | undefined }], [value, language, tables]);
  const lines = value.split("\n").length;
  const height = Math.max(rows, Math.min(lines + 1, 22)) * LINE + 2 * PAD;

  const onKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if ((e.ctrlKey || e.metaKey || e.shiftKey) && e.key === "Enter") { e.preventDefault(); setAc(null); onRun?.(); return; }
    if (ac) {
      if (e.key === "ArrowDown") { e.preventDefault(); setAc({ ...ac, index: (ac.index + 1) % ac.items.length }); return; }
      if (e.key === "ArrowUp") { e.preventDefault(); setAc({ ...ac, index: (ac.index - 1 + ac.items.length) % ac.items.length }); return; }
      if ((e.key === "Enter" || e.key === "Tab") && !e.shiftKey) { e.preventDefault(); accept(ac.items[ac.index]); return; }
      if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); setAc(null); return; }
    }
    if (e.key === " " && (e.ctrlKey || e.metaKey)) { e.preventDefault(); const t = e.currentTarget; suggest(t.value, t.selectionStart, true); return; }
    if (e.key === "Escape") { escaped.current = true; return; }
    if (e.key === "Tab" && !escaped.current) {
      e.preventDefault();
      const t = e.currentTarget;
      const edit = indentEdit(value, t.selectionStart, t.selectionEnd, e.shiftKey);
      if (edit) apply(edit);
      return;
    }
    escaped.current = false;
  };

  const onPaste = (e: React.ClipboardEvent<HTMLTextAreaElement>) => {
    const raw = e.clipboardData.getData("text/plain");
    const fix = normalizeTypography(raw);
    const said = describeTypographyFix(fix);
    if (!said) { setNote(null); return; }
    e.preventDefault();
    const t = e.currentTarget;
    const a = t.selectionStart, b = t.selectionEnd;
    apply({ start: a, end: b, text: fix.text, selStart: a + fix.text.length, selEnd: a + fix.text.length });
    setNote(said);
  };

  return (
    <div>
      <div className="relative rounded-lg border border-border bg-[#0b1220] font-mono text-[13px] leading-5" style={{ height }}>
        <div ref={gutter} aria-hidden className="absolute inset-y-0 left-0 w-9 select-none overflow-hidden border-r border-border/60 text-right text-[11px] text-slate-600">
          <div style={{ paddingTop: PAD, paddingBottom: PAD + 24 }}>
            {Array.from({ length: lines }, (_, i) => (
              <div key={i} style={{ height: LINE }} className={i + 1 === errorLine ? "pr-1.5 font-semibold text-severity-high" : "pr-1.5"}>{i + 1}</div>
            ))}
          </div>
        </div>
        <pre ref={layer} aria-hidden className="pointer-events-none absolute inset-0 left-9 m-0 overflow-hidden whitespace-pre px-2 py-2 text-slate-200">
          {segments.map((s, i) => s.cls ? <span key={i} className={s.cls}>{s.text}</span> : <span key={i}>{s.text}</span>)}
          {"\n"}
        </pre>
        <textarea
          ref={input}
          aria-label={label}
          role="combobox"
          aria-autocomplete="list"
          aria-expanded={!!ac}
          aria-controls={listId}
          aria-activedescendant={ac ? `${listId}-${ac.index}` : undefined}
          aria-describedby={`${listId}-help`}
          value={value}
          spellCheck={false}
          autoCapitalize="off"
          autoCorrect="off"
          autoComplete="off"
          wrap="off"
          onChange={e => { onChange(e.target.value); if (!quiet.current) suggest(e.target.value, e.target.selectionStart); }}
          onScroll={() => { syncScroll(); setAc(null); }}
          onKeyDown={onKeyDown}
          onPaste={onPaste}
          onClick={() => setAc(null)}
          onBlur={() => setAc(null)}
          className="absolute inset-0 left-9 resize-none overflow-auto whitespace-pre bg-transparent px-2 py-2 text-transparent caret-white outline-none focus-visible:ring-2 focus-visible:ring-cyber-500/40"
        />
        <span ref={measure} aria-hidden className="pointer-events-none absolute whitespace-pre font-mono text-[13px]" style={{ visibility: "hidden" }}>{"M".repeat(20)}</span>
        <ul id={listId} role="listbox" aria-label="Suggestions"
          className="absolute z-20 max-h-56 min-w-[14rem] overflow-auto rounded-md border border-border bg-bg-elevated py-1 text-[12px] shadow-xl"
          style={ac ? { left: Math.max(0, ac.x), top: ac.y } : { display: "none" }}>
          {ac?.items.map((it, i) => (
            <li key={`${it.kind}:${it.label}`} id={`${listId}-${i}`} role="option" aria-selected={i === ac.index}
              // mousedown, not click: a click would blur the textarea and close the list first.
              onMouseDown={e => { e.preventDefault(); accept(it); }}
              className={`flex cursor-pointer items-center gap-2 px-2 py-0.5 ${i === ac.index ? "bg-cyber-500/20 text-white" : "text-slate-300"}`}>
              <span aria-hidden className="w-3 text-center text-[10px] text-slate-500">{KIND_GLYPH[it.kind]}</span>
              <span>{it.label}</span>
              {it.detail && <span className="ml-auto pl-3 text-[11px] text-slate-500">{it.detail}</span>}
            </li>
          ))}
        </ul>
      </div>
      <span id={`${listId}-help`} className="sr-only">Tab indents, Shift+Tab outdents. Ctrl+Space shows suggestions. Press Escape, then Tab, to leave the editor.</span>
      {note && <p className="mt-1 text-xs text-slate-400" aria-live="polite">{note}</p>}
    </div>
  );
});
