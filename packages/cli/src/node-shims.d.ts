/** Minimal Node ambient types (no @types/node dependency, offline build). */
declare module "node:fs" {
  export interface Stats { isDirectory(): boolean; isFile(): boolean; isSymbolicLink(): boolean; size: number }
  export interface Dirent { name: string; isDirectory(): boolean; isFile(): boolean; isSymbolicLink(): boolean }
  export function readFileSync(path: string | number, encoding: "utf8"): string;
  export function writeFileSync(path: string | number, data: string, encoding: "utf8"): void;
  export function openSync(path: string, flags: number): number;
  export function fstatSync(fd: number): Stats;
  export function ftruncateSync(fd: number, len: number): void;
  export function closeSync(fd: number): void;
  export const constants: { O_RDONLY: number; O_WRONLY: number; O_NOFOLLOW?: number };
  export function lstatSync(path: string): Stats;
  export function readdirSync(path: string, options: { withFileTypes: true }): Dirent[];
  export function realpathSync(path: string): string;
}
declare module "node:path" {
  export function join(...parts: string[]): string;
  export function resolve(...parts: string[]): string;
  export function relative(from: string, to: string): string;
  export function basename(path: string): string;
  export function dirname(path: string): string;
  export const sep: string;
}
declare module "node:url" {
  export function fileURLToPath(url: string): string;
}
declare const process: {
  argv: string[];
  env: Record<string, string | undefined>;
  cwd(): string;
  exitCode: number | undefined;
  stdout: { write(s: string): void; isTTY?: boolean };
  stderr: { write(s: string): void };
  stdin: AsyncIterable<Uint8Array>;
};
declare function fetch(url: string, init?: { method?: string; signal?: unknown }): Promise<{ status: number }>;
declare const AbortSignal: { timeout(ms: number): unknown };
declare class TextDecoder { decode(input: Uint8Array): string }
