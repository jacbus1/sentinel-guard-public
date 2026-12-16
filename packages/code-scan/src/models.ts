/**
 * Model file scanning (like PickleScan / ModelScan): pickle-based model files can run any code
 * the moment they are loaded. This reads the pickle instructions without ever loading them and
 * reports imports of things like os.system or builtins.eval. It also flags Keras Lambda layers
 * and NumPy object arrays. Formats that cannot carry code (safetensors, GGUF, ONNX) are skipped.
 */
import { closeSync, fstatSync, openSync, readSync } from "node:fs";
import { join } from "node:path";
import { inflateRawSync } from "node:zlib";
import { tr, type Severity } from "@sentinel-guard/core";
import { listFiles } from "./scanner.js";
import { codeFindingId, type CodeFinding } from "./types.js";

export const MODEL_EXTENSIONS = ["pkl", "pickle", "pt", "pth", "bin", "ckpt", "joblib", "dill", "npy", "npz", "keras", "h5", "hdf5", "mar", "sav"];

/** Imports that let a pickle run commands, code or network calls. */
const DANGEROUS: Record<string, "*" | string[]> = {
  builtins: ["eval", "exec", "compile", "open", "getattr", "setattr", "__import__", "breakpoint", "input", "globals", "locals", "vars"],
  __builtin__: ["eval", "exec", "compile", "open", "getattr", "setattr", "__import__", "execfile", "file", "input"],
  os: "*",
  posix: "*",
  nt: "*",
  subprocess: "*",
  sys: "*",
  socket: "*",
  shutil: "*",
  runpy: "*",
  pty: "*",
  webbrowser: "*",
  code: "*",
  commands: "*",
  importlib: "*",
  ctypes: "*",
  marshal: "*",
  types: ["CodeType", "FunctionType"],
  pickle: "*",
  _pickle: "*",
  cPickle: "*",
  dill: "*",
  requests: "*",
  "http.client": "*",
  httplib: "*",
  urllib: "*",
  "urllib.request": "*",
  urllib2: "*",
  aiohttp: "*",
  "asyncio.subprocess": "*",
  "numpy.testing._private.utils": ["runstring"],
  operator: ["attrgetter", "methodcaller"],
  "torch.hub": "*",
  "torch.serialization": ["load"],
  "torch._inductor.codecache": "*",
  "pip._internal": "*",
  pip: "*",
  timeit: "*",
  pdb: "*",
  bdb: "*",
  "_io": ["FileIO"],
  io: ["FileIO", "open"],
  tempfile: "*",
  glob: "*",
};

export function isDangerousImport(module: string, name: string): boolean {
  for (const [mod, names] of Object.entries(DANGEROUS)) {
    if (module === mod || module.startsWith(`${mod}.`)) {
      if (names === "*" || names.includes(name) || names.includes(name.split(".")[0]!)) return true;
    }
  }
  return false;
}

export interface PickleImports {
  imports: { module: string; name: string }[];
  /** True if the stream ended early or held an opcode this reader does not know. */
  incomplete: boolean;
}

/** Walks a pickle stream and lists every module.name it would import. Never executes anything. */
export function pickleImports(buf: Buffer, start = 0): PickleImports & { end: number } {
  const imports: { module: string; name: string }[] = [];
  const strs: string[] = [];
  const memo = new Map<number, string>();
  let memoNext = 0;
  let last: string | undefined;
  let p = start;
  const line = (): string => {
    const nl = buf.indexOf(0x0a, p);
    if (nl < 0) throw new Error("eof");
    const s = buf.toString("latin1", p, nl);
    p = nl + 1;
    return s;
  };
  const need = (n: number) => {
    if (p + n > buf.length) throw new Error("eof");
  };
  const u = (n: 1 | 2 | 4 | 8): number => {
    need(n);
    const v = n === 1 ? buf[p]! : n === 2 ? buf.readUInt16LE(p) : n === 4 ? buf.readUInt32LE(p) : Number(buf.readBigUInt64LE(p));
    p += n;
    return v;
  };
  const data = (n: number, asString: boolean) => {
    need(n);
    const s = asString ? buf.toString("utf8", p, p + n) : undefined;
    p += n;
    return s;
  };
  const pushStr = (s: string | undefined) => {
    last = s;
    if (s !== undefined) strs.push(s);
    if (strs.length > 8) strs.shift();
  };
  try {
    while (p < buf.length) {
      const op = buf[p++]!;
      switch (op) {
        case 0x2e: // STOP
          return { imports, incomplete: false, end: p };
        case 0x63: // GLOBAL
        case 0x69: { // INST
          const module = line();
          const name = line();
          imports.push({ module, name });
          last = undefined;
          break;
        }
        case 0x93: { // STACK_GLOBAL
          const name = strs[strs.length - 1];
          const module = strs[strs.length - 2];
          imports.push({ module: module ?? "?", name: name ?? "?" });
          last = undefined;
          break;
        }
        case 0x8c: pushStr(data(u(1), true)); break; // SHORT_BINUNICODE
        case 0x58: pushStr(data(u(4), true)); break; // BINUNICODE
        case 0x8d: pushStr(data(u(8), true)); break; // BINUNICODE8
        case 0x56: pushStr(line()); break; // UNICODE
        case 0x53: pushStr(line().replace(/^['"]|['"]$/g, "")); break; // STRING
        case 0x55: pushStr(data(u(1), true)); break; // SHORT_BINSTRING
        case 0x54: pushStr(data(u(4), true)); break; // BINSTRING
        case 0x94: if (last !== undefined) memo.set(memoNext, last); memoNext++; break; // MEMOIZE
        case 0x71: { const i = u(1); if (last !== undefined) memo.set(i, last); break; } // BINPUT
        case 0x72: { const i = u(4); if (last !== undefined) memo.set(i, last); break; } // LONG_BINPUT
        case 0x70: { const i = Number(line()); if (last !== undefined) memo.set(i, last); break; } // PUT
        case 0x68: pushStr(memo.get(u(1))); break; // BINGET
        case 0x6a: pushStr(memo.get(u(4))); break; // LONG_BINGET
        case 0x67: pushStr(memo.get(Number(line()))); break; // GET
        // opcodes with fixed-size arguments
        case 0x80: case 0x4b: case 0x82: u(1); last = undefined; break; // PROTO, BININT1, EXT1
        case 0x4d: case 0x83: u(2); last = undefined; break; // BININT2, EXT2
        case 0x4a: case 0x84: u(4); last = undefined; break; // BININT, EXT4
        case 0x47: case 0x95: u(8); break; // BINFLOAT, FRAME
        // length-prefixed data
        case 0x8a: case 0x43: data(u(1), false); last = undefined; break; // LONG1, SHORT_BINBYTES
        case 0x8b: case 0x42: data(u(4), false); last = undefined; break; // LONG4, BINBYTES
        case 0x8e: case 0x96: data(u(8), false); last = undefined; break; // BINBYTES8, BYTEARRAY8
        // line arguments
        case 0x46: case 0x49: case 0x4c: case 0x50: line(); last = undefined; break; // FLOAT, INT, LONG, PERSID
        // no argument
        case 0x28: case 0x30: case 0x31: case 0x32: case 0x4e: case 0x51: case 0x52: case 0x61: case 0x62:
        case 0x64: case 0x7d: case 0x65: case 0x6c: case 0x5d: case 0x6f: case 0x73: case 0x74: case 0x29:
        case 0x75: case 0x81: case 0x85: case 0x86: case 0x87: case 0x88: case 0x89: case 0x8f: case 0x90:
        case 0x91: case 0x92: case 0x97: case 0x98:
          if (op !== 0x32) last = undefined;
          break;
        default:
          return { imports, incomplete: true, end: p };
      }
    }
  } catch {
    return { imports, incomplete: true, end: p };
  }
  return { imports, incomplete: true, end: p };
}

// ---- reading files without loading huge models into memory

const MAX_PICKLE_READ = 64 * 1024 * 1024;

function readRange(fd: number, pos: number, len: number): Buffer {
  const b = Buffer.alloc(len);
  const n = readSync(fd, b, 0, len, pos);
  return n < len ? b.subarray(0, n) : b;
}

interface ZipEntry {
  name: string;
  method: number;
  compSize: number;
  size: number;
  offset: number;
}

/** Lists a zip's entries from its central directory (handles zip64 sizes and offsets). */
export function zipEntries(fd: number, size: number): ZipEntry[] {
  const tailLen = Math.min(size, 65_557 + 20);
  const tail = readRange(fd, size - tailLen, tailLen);
  const eocd = tail.lastIndexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06]));
  if (eocd < 0) return [];
  let count = tail.readUInt16LE(eocd + 10);
  let cdSize = tail.readUInt32LE(eocd + 12);
  let cdOff = tail.readUInt32LE(eocd + 16);
  if (cdOff === 0xffffffff || count === 0xffff) {
    const loc = tail.lastIndexOf(Buffer.from([0x50, 0x4b, 0x06, 0x07]), eocd);
    if (loc >= 0) {
      const z64 = Number(tail.readBigUInt64LE(loc + 8));
      const rec = readRange(fd, z64, 56);
      count = Number(rec.readBigUInt64LE(32));
      cdSize = Number(rec.readBigUInt64LE(40));
      cdOff = Number(rec.readBigUInt64LE(48));
    }
  }
  if (cdSize > 64 * 1024 * 1024) return [];
  const cd = readRange(fd, cdOff, cdSize);
  const out: ZipEntry[] = [];
  let p = 0;
  for (let i = 0; i < count && p + 46 <= cd.length; i++) {
    if (cd.readUInt32LE(p) !== 0x02014b50) break;
    const method = cd.readUInt16LE(p + 10);
    let compSize = cd.readUInt32LE(p + 20);
    let usize = cd.readUInt32LE(p + 24);
    const nameLen = cd.readUInt16LE(p + 28);
    const extraLen = cd.readUInt16LE(p + 30);
    const commentLen = cd.readUInt16LE(p + 32);
    let offset = cd.readUInt32LE(p + 42);
    const name = cd.toString("utf8", p + 46, p + 46 + nameLen);
    // zip64 extra field
    let e = p + 46 + nameLen;
    const eEnd = e + extraLen;
    while (e + 4 <= eEnd) {
      const id = cd.readUInt16LE(e);
      const len = cd.readUInt16LE(e + 2);
      if (id === 0x0001) {
        let q = e + 4;
        if (usize === 0xffffffff) { usize = Number(cd.readBigUInt64LE(q)); q += 8; }
        if (compSize === 0xffffffff) { compSize = Number(cd.readBigUInt64LE(q)); q += 8; }
        if (offset === 0xffffffff) { offset = Number(cd.readBigUInt64LE(q)); }
      }
      e += 4 + len;
    }
    out.push({ name, method, compSize, size: usize, offset });
    p += 46 + nameLen + extraLen + commentLen;
  }
  return out;
}

function readZipEntry(fd: number, e: ZipEntry, limit: number): Buffer | undefined {
  if (e.compSize > limit) return undefined;
  const lh = readRange(fd, e.offset, 30);
  if (lh.length < 30 || lh.readUInt32LE(0) !== 0x04034b50) return undefined;
  const start = e.offset + 30 + lh.readUInt16LE(26) + lh.readUInt16LE(28);
  const raw = readRange(fd, start, e.compSize);
  if (e.method === 0) return raw;
  if (e.method === 8) return inflateRawSync(raw, { maxOutputLength: limit });
  return undefined;
}

function finding(file: string, rule: string, severity: Severity, title: string, fix: string, key = ""): CodeFinding {
  return { id: codeFindingId(rule, file, key), kind: "model", rule, severity, title, file, fix, source: "builtin" };
}

const LOAD_FIX = "Do not load this file. Get the model from a source you trust, preferably as .safetensors, and check its signature or hash.";

function judgePickle(file: string, where: string, r: PickleImports): CodeFinding[] {
  const bad = r.imports.filter((i) => isDangerousImport(i.module, i.name));
  const out: CodeFinding[] = [];
  const seen = new Set<string>();
  for (const b of bad) {
    const ref = `${b.module}.${b.name}`;
    if (seen.has(ref)) continue;
    seen.add(ref);
    out.push(finding(file, "model.pickle-code-execution", "critical", tr("Model file runs code when loaded: imports {ref}{where}", { ref, where: where ? tr(" (in {where})", { where }) : "" }), tr(LOAD_FIX), ref));
  }
  return out;
}

/** Scans one model file. Returns findings; an empty list means nothing dangerous was seen. */
export function scanModelFile(full: string, rel: string): CodeFinding[] {
  const fd = openSync(full, "r");
  try {
    const size = fstatSync(fd).size;
    const head = readRange(fd, 0, Math.min(size, 16));
    const ext = rel.toLowerCase().split(".").pop() ?? "";
    // zip-based: PyTorch (.pt/.pth/.bin), .keras, .npz, TorchServe .mar
    if (head.length >= 4 && head.readUInt32LE(0) === 0x04034b50) {
      const out: CodeFinding[] = [];
      for (const e of zipEntries(fd, size)) {
        const lower = e.name.toLowerCase();
        if (lower.endsWith(".pkl") || lower.endsWith(".pickle") || (ext === "npz" && lower.endsWith(".npy"))) {
          const buf = readZipEntry(fd, e, MAX_PICKLE_READ);
          if (!buf) continue;
          if (lower.endsWith(".npy")) out.push(...judgeNpy(rel, buf, e.name));
          else out.push(...judgePickle(rel, e.name, pickleImports(buf)));
        } else if (lower.endsWith("config.json") && ext === "keras") {
          const buf = readZipEntry(fd, e, 16 * 1024 * 1024);
          if (buf && /"class_name"\s*:\s*"Lambda"/.test(buf.toString("utf8"))) {
            out.push(finding(rel, "model.keras-lambda", "high", tr("Keras model contains a Lambda layer (code that can run when loaded)"), tr("Load it only with safe_mode=True, or rebuild the layer in code you control.")));
          }
        }
      }
      return out;
    }
    // HDF5 Keras models
    if (head.subarray(0, 8).equals(Buffer.from([0x89, 0x48, 0x44, 0x46, 0x0d, 0x0a, 0x1a, 0x0a]))) {
      const buf = readRange(fd, 0, Math.min(size, MAX_PICKLE_READ));
      return /"class_name":\s*"Lambda"/.test(buf.toString("latin1"))
        ? [finding(rel, "model.keras-lambda", "high", tr("Keras HDF5 model contains a Lambda layer (code that can run when loaded)"), tr("Rebuild the layer in code you control instead of loading it from the file."))]
        : [];
    }
    const buf = readRange(fd, 0, Math.min(size, MAX_PICKLE_READ));
    if (ext === "npy" || buf.subarray(0, 6).equals(Buffer.from("\x93NUMPY", "latin1"))) return judgeNpy(rel, buf, "");
    // Plain pickle (also legacy torch files: several pickles in a row)
    if (buf[0] === 0x80 || buf[0] === 0x28 || buf[0] === 0x63 || buf[0] === 0x7d || buf[0] === 0x5d) {
      const out: CodeFinding[] = [];
      let start = 0;
      for (let k = 0; k < 6 && start < buf.length; k++) {
        if (buf[start] !== 0x80 && k > 0) break;
        const r = pickleImports(buf, start);
        out.push(...judgePickle(rel, "", r));
        if (r.incomplete) break;
        start = r.end;
      }
      return out;
    }
    return [];
  } finally {
    closeSync(fd);
  }
}

function judgeNpy(file: string, buf: Buffer, where: string): CodeFinding[] {
  if (!buf.subarray(0, 6).equals(Buffer.from("\x93NUMPY", "latin1"))) return [];
  const major = buf[6]!;
  const hlen = major === 1 ? buf.readUInt16LE(8) : buf.readUInt32LE(8);
  const hstart = major === 1 ? 10 : 12;
  const header = buf.toString("latin1", hstart, hstart + hlen);
  if (!/'descr'\s*:\s*'\|O'/.test(header)) return [];
  const r = pickleImports(buf, hstart + hlen);
  const bad = judgePickle(file, where, r);
  return bad.length
    ? bad
    : [finding(file, "model.numpy-object-array", "medium", tr("NumPy file holds Python objects (needs allow_pickle to load){where}", { where: where ? tr(" (in {where})", { where }) : "" }), tr("Load it only if you trust where it came from; store plain numeric arrays instead."), where)];
}

/** Finds and scans model files under root. */
export function scanModels(root: string, ignore: RegExp[] = []): { findings: CodeFinding[]; files: string[] } {
  const findings: CodeFinding[] = [];
  const files: string[] = [];
  for (const rel of listFiles(root, ignore, 50_000, true)) {
    const ext = rel.toLowerCase().split(".").pop() ?? "";
    if (!MODEL_EXTENSIONS.includes(ext)) continue;
    // .bin is also used for non-model data; only look at it when it is a zip or a pickle.
    try {
      const f = scanModelFile(join(root, rel), rel);
      files.push(rel);
      findings.push(...f);
    } catch {
      /* unreadable */
    }
  }
  return { findings, files };
}
