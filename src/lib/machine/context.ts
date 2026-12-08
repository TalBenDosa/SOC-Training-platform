/** What every command (built-in or domain tool) gets to work with. */
import type { Vfs } from "./vfs";
import type { CmdResult, MachineFile, MachineImage, ShellState } from "./types";

export type ReadResult = { ok: true; text: string; file: MachineFile; abs: string } | { ok: false; err: string };

export interface Ctx {
  image: MachineImage;
  vfs: Vfs;
  state: ShellState;
  cwd: string;
  home: string;
  /** stdout goes to the terminal (not a pipe or a file): ls prints columns. */
  tty: boolean;
  now: Date;
  resolve(p: string): string;
  /** Reads a regular file as text, with the command's GNU-style error ("cat: x: No such file or directory"). */
  read(cmd: string, operand: string): ReadResult;
  /** Writes a file (only /tmp is writable). Returns an error message or null. */
  write(abs: string, text: string, append: boolean): string | null;
  setCwd(abs: string): void;
}

/** A domain tool an image can opt into: a pure function of its arguments, stdin and the context. */
export type Tool = (args: string[], stdin: string | null, ctx: Ctx) => CmdResult;
