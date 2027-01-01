#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Zero-dependency Node.js (`node:wasi` V8 Liftoff/TurboFan +simd128) WASI runner & single-compile batch accelerator.
// Supports both positional (`wasi-runner.mjs <file.wasm> <subcmd> ...`) and flag-driven
// (`wasi-runner.mjs --wasm <file.wasm> --dir <dir> [--reuse-module --batch-json <spec>] [--stats-stderr] -- <subcmd> ...`).

import fs from "node:fs";
import module from "node:module";
try {
  module.enableCompileCache?.();
} catch {
  // Node < 22.8 fallback.
}
import path from "node:path";
import { performance } from "node:perf_hooks";
import { WASI } from "node:wasi";

function winToGuestPath(rawPath) {
  const norm = String(rawPath).replace(/\\/g, "/");
  if (/^[A-Za-z]:(\x2f|$)/.test(norm)) {
    const drive = norm[0].toLowerCase();
    const rest = norm.slice(2);
    return `/${drive}${rest.startsWith("/") ? rest : `/${rest}`}`;
  }
  return norm;
}

function buildPreopensAndMappings(extraDirs) {
  const cwd = process.cwd();
  const preopens = { ".": cwd };
  const winPairs = [];
  if (process.platform !== "win32") {
    preopens["/"] = "/";
    preopens["/tmp"] = "/tmp";
  } else {
    const cwdGuest = winToGuestPath(cwd);
    preopens[cwdGuest] = cwd;
    winPairs.push([cwd.replace(/\\/g, "/").replace(/\/+$/, ""), cwdGuest.replace(/\/+$/, "")]);
  }
  for (const raw of extraDirs) {
    const idx = raw.indexOf("::");
    if (idx > 0) {
      const hostDir = raw.slice(0, idx);
      const guestDir = raw.slice(idx + 2);
      preopens[guestDir] = hostDir;
      if (process.platform === "win32") {
        winPairs.push([hostDir.replace(/\\/g, "/").replace(/\/+$/, ""), guestDir.replace(/\/+$/, "")]);
      }
    } else if (process.platform === "win32") {
      const hostResolved = path.resolve(raw);
      const guestDir = winToGuestPath(hostResolved);
      preopens[guestDir] = hostResolved;
      winPairs.push([hostResolved.replace(/\\/g, "/").replace(/\/+$/, ""), guestDir.replace(/\/+$/, "")]);
    } else {
      preopens[raw] = raw;
    }
  }
  winPairs.sort((a, b) => b[0].length - a[0].length);
  return { preopens, winPairs };
}

function mapGuestArg(tok, winPairs) {
  if (process.platform !== "win32" || typeof tok !== "string") {
    return tok;
  }
  const norm = tok.replace(/\\/g, "/");
  const normLow = norm.toLowerCase();
  for (const [hPre, gPre] of winPairs) {
    const hLow = hPre.toLowerCase();
    if (normLow === hLow) {
      return gPre;
    }
    if (normLow.startsWith(`${hLow}/`)) {
      return `${gPre}${norm.slice(hPre.length)}`;
    }
  }
  if (/^[A-Za-z]:\x2f/.test(norm)) {
    return winToGuestPath(norm);
  }
  return tok;
}

function wrapWin32WasiImport(origImport, preopens, instanceRef) {
  if (process.platform !== "win32") {
    return origImport;
  }
  const ENOSYS = 52;
  const EBADF = 8;
  const ENOTDIR = 54;
  const decoder = new TextDecoder("utf-8");
  const encoder = new TextEncoder();
  const fdPaths = new Map();
  const preopenNorm = new Map();
  for (const [g, h] of Object.entries(preopens)) {
    preopenNorm.set(g, h);
    preopenNorm.set(g.replace(/\/+$/, "") || "/", h);
  }
  const getMem = () => {
    const mem = instanceRef.instance?.exports?.memory;
    if (!mem) return null;
    return { bytes: new Uint8Array(mem.buffer), view: new DataView(mem.buffer) };
  };
  return {
    ...origImport,
    fd_prestat_dir_name(fd, pathPtr, pathLen) {
      const rc = origImport.fd_prestat_dir_name(fd, pathPtr, pathLen);
      if (rc === 0) {
        const mem = getMem();
        if (mem) {
          const guest = decoder.decode(mem.bytes.subarray(pathPtr, pathPtr + pathLen)).replace(/\0+$/, "");
          const host = preopenNorm.get(guest) ?? preopenNorm.get(guest.replace(/\/+$/, "") || "/");
          if (host) {
            fdPaths.set(fd, path.resolve(host));
          }
        }
      }
      return rc;
    },
    path_open(dirfd, dirflags, pathPtr, pathLen, oflags, rightsBase, rightsInh, fdflags, openedFdPtr) {
      const rc = origImport.path_open(
        dirfd,
        dirflags,
        pathPtr,
        pathLen,
        oflags,
        rightsBase,
        rightsInh,
        fdflags,
        openedFdPtr
      );
      if (rc === 0) {
        const mem = getMem();
        const baseHost = fdPaths.get(dirfd);
        if (mem && baseHost) {
          const rel = decoder.decode(mem.bytes.subarray(pathPtr, pathPtr + pathLen)).replace(/\0+$/, "");
          const newFd = mem.view.getUint32(openedFdPtr, true);
          fdPaths.set(newFd, path.resolve(baseHost, rel));
        }
      }
      return rc;
    },
    fd_close(fd) {
      fdPaths.delete(fd);
      return origImport.fd_close(fd);
    },
    fd_readdir(fd, bufPtr, bufLen, cookie, bufusedPtr) {
      const rc = origImport.fd_readdir(fd, bufPtr, bufLen, cookie, bufusedPtr);
      if (rc !== ENOSYS) {
        return rc;
      }
      const mem = getMem();
      const hostDir = fdPaths.get(fd);
      if (!mem || !hostDir) {
        return EBADF;
      }
      let dirents;
      try {
        dirents = fs.readdirSync(hostDir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
      } catch {
        return ENOTDIR;
      }
      const all = [
        { name: ".", dType: 3 },
        { name: "..", dType: 3 },
        ...dirents.map((d) => ({
          name: d.name,
          dType: d.isDirectory() ? 3 : d.isSymbolicLink() ? 7 : d.isFile() ? 4 : 0,
        })),
      ];
      let used = 0;
      const startIdx = Number(cookie);
      for (let i = startIdx; i < all.length && used < bufLen; i += 1) {
        const ent = all[i];
        const nameBytes = encoder.encode(ent.name);
        const recLen = 24 + nameBytes.length;
        const rec = new Uint8Array(recLen);
        const rv = new DataView(rec.buffer);
        rv.setBigUint64(0, BigInt(i + 1), true);
        rv.setBigUint64(8, BigInt(i + 1), true);
        rv.setUint32(16, nameBytes.length, true);
        rv.setUint8(20, ent.dType);
        rec.set(nameBytes, 24);
        const toCopy = Math.min(recLen, bufLen - used);
        mem.bytes.set(rec.subarray(0, toCopy), bufPtr + used);
        used += toCopy;
      }
      mem.view.setUint32(bufusedPtr, used, true);
      return 0;
    },
  };
}

function runSingleInstance(compiledModule, argvList, extraDirs) {
  const { preopens, winPairs } = buildPreopensAndMappings(extraDirs);
  const mappedArgs = argvList.map((a) => mapGuestArg(a, winPairs));
  const cwd = process.cwd();
  const guestPwd = process.platform === "win32" ? winToGuestPath(cwd) : cwd;
  const guestTmp = process.env.APPLE_CROSS_WASI_TMPDIR
    ? mapGuestArg(process.env.APPLE_CROSS_WASI_TMPDIR, winPairs)
    : `${guestPwd.replace(/\/+$/, "")}/.apple-cross-wasi-tmp`;
  const wasiEnv = {
    ...process.env,
    PWD: guestPwd,
    APPLE_CROSS_WASI_TMPDIR: guestTmp,
  };
  const wasi = new WASI({
    version: "preview1",
    args: ["apple-cross-core", ...mappedArgs],
    env: wasiEnv,
    preopens,
    returnOnExit: true,
  });
  const instanceRef = { instance: null };
  const wasiImport = wrapWin32WasiImport(wasi.wasiImport, preopens, instanceRef);
  const instance = new WebAssembly.Instance(compiledModule, {
    wasi_snapshot_preview1: wasiImport,
  });
  instanceRef.instance = instance;
  return wasi.start(instance) ?? 0;
}

const rawArgs = process.argv.slice(2);
if (rawArgs.length === 0) {
  console.error("Usage: wasi-runner.mjs [--wasm <module.wasm>] [--dir <dir>] [--reuse-module] [--batch-json <spec>] [--stats-stderr] [--] <args...>");
  process.exit(2);
}

let wasmPath = "";
let reuseModule = false;
let batchSpec = "";
let statsStderr = process.env.APPLE_CROSS_WASI_METRICS === "1";
const extraDirs = [];
const positional = [];

for (let i = 0; i < rawArgs.length; i += 1) {
  const tok = rawArgs[i];
  if (tok === "--") {
    positional.push(...rawArgs.slice(i + 1));
    break;
  } else if (tok === "--wasm" && i + 1 < rawArgs.length) {
    wasmPath = path.resolve(rawArgs[i + 1]);
    i += 1;
  } else if (tok.startsWith("--wasm=")) {
    wasmPath = path.resolve(tok.slice("--wasm=".length));
  } else if ((tok === "--dir" || tok === "--preopen") && i + 1 < rawArgs.length) {
    extraDirs.push(rawArgs[i + 1]);
    i += 1;
  } else if (tok.startsWith("--dir=")) {
    extraDirs.push(tok.slice("--dir=".length));
  } else if (tok === "--reuse-module") {
    reuseModule = true;
  } else if ((tok === "--batch-json" || tok === "--spec") && i + 1 < rawArgs.length) {
    batchSpec = rawArgs[i + 1];
    reuseModule = true;
    i += 1;
  } else if (tok === "--stats-stderr" || tok === "--report-timings") {
    statsStderr = true;
  } else if (!wasmPath && !tok.startsWith("-")) {
    wasmPath = path.resolve(tok);
  } else {
    positional.push(...rawArgs.slice(i));
    break;
  }
}

if (!wasmPath) {
  console.error("wasi-runner.mjs: missing <module.wasm> path");
  process.exit(2);
}

const t0 = performance.now();
const wasmBytes = fs.readFileSync(wasmPath);
const compiledModule = new WebAssembly.Module(wasmBytes);
const compileMs = performance.now() - t0;

if (reuseModule) {
  const specArg = batchSpec || positional[0] || "";
  if (!specArg) {
    console.error("wasi-runner.mjs: --reuse-module requires <commands_json_or_path>");
    process.exit(2);
  }
  const rawJson = fs.existsSync(specArg) ? fs.readFileSync(specArg, "utf8") : specArg;
  const commandList = JSON.parse(rawJson);

  const stepTimes = [];
  let exitCode = 0;
  for (const cmdArgs of commandList) {
    const ts = performance.now();
    const rc = runSingleInstance(compiledModule, cmdArgs, extraDirs);
    stepTimes.push(Number((performance.now() - ts).toFixed(3)));
    if (rc !== 0 && exitCode === 0) {
      exitCode = rc;
    }
  }
  const execTotalMs = Number(stepTimes.reduce((a, b) => a + b, 0).toFixed(3));
  const totalMs = Number((performance.now() - t0).toFixed(3));
  if (statsStderr) {
    console.error(
      JSON.stringify({
        wasi_engine: "node-v8-simd128-reuse",
        node_version: process.versions.node,
        v8_version: process.versions.v8,
        wasm_bytes: wasmBytes.length,
        compile_ms: Number(compileMs.toFixed(3)),
        compile_once_ms: Number(compileMs.toFixed(3)),
        steps_executed: commandList.length,
        step_exec_ms: stepTimes,
        exec_total_ms: execTotalMs,
        exec_sum_ms: execTotalMs,
        total_ms: totalMs,
      })
    );
  }
  process.exitCode = exitCode;
} else {
  const ts = performance.now();
  const rc = runSingleInstance(compiledModule, positional, extraDirs);
  const execMs = Number((performance.now() - ts).toFixed(3));
  const totalMs = Number((performance.now() - t0).toFixed(3));
  if (statsStderr) {
    console.error(
      JSON.stringify({
        wasi_engine: "node-v8-simd128-single",
        node_version: process.versions.node,
        v8_version: process.versions.v8,
        wasm_bytes: wasmBytes.length,
        compile_ms: Number(compileMs.toFixed(3)),
        exec_total_ms: execMs,
        total_ms: totalMs,
      })
    );
  }
  process.exitCode = rc;
}
