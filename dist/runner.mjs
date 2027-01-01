import { spawnSync } from "node:child_process";
import module from "node:module";
try {
  module.enableCompileCache?.();
} catch {
  // Node < 22.8 fallback.
}
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export const REPO_ROOT = path.resolve(__dirname, "..");
export const DEFAULT_HARMONYBREW_ROOT = "/storage/Users/currentUser/.harmonybrew";

/**
 * Resolve normalized prebuilt `apple-cross-core` release asset name across Windows (x86_64/ARM64),
 * Linux (x86_64/ARM64/LoongArch64/RISC-V 64), Android (ARM64/x86_64), and macOS (ARM64/x86_64).
 */
export function resolvePrebuiltCoreAssetName(platform = process.platform, arch = process.arch, env = process.env) {
  const a = String(arch || "").toLowerCase();
  if (platform === "win32") {
    if (a === "arm64" || a === "aarch64") return "apple-cross-core-windows-arm64.exe";
    if (a === "x64" || a === "x86_64") return "apple-cross-core-windows-x86_64.exe";
  }
  if (platform === "darwin") {
    if (a === "arm64" || a === "aarch64") return "apple-cross-core-macos-arm64";
    if (a === "x64" || a === "x86_64") return "apple-cross-core-macos-x86_64";
  }
  if (platform === "android" || env.ANDROID_ROOT || env.TERMUX_VERSION) {
    if (a === "x64" || a === "x86_64") return "apple-cross-core-android-x86_64";
    if (a === "arm64" || a === "aarch64") return "apple-cross-core-android-arm64";
  }
  if (platform === "linux") {
    if (a === "x64" || a === "x86_64") return "apple-cross-core-linux-x86_64";
    if (a === "arm64" || a === "aarch64") return "apple-cross-core-linux-arm64";
    if (a === "loong64" || a === "loongarch64") return "apple-cross-core-linux-loongarch64";
    if (a === "riscv64") return "apple-cross-core-linux-riscv64";
  }
  return null;
}

/**
 * Detect whether the current runtime is HarmonyOS / OpenHarmony (ohos-musl).
 */
export function isHarmonyOs(env = process.env, platform = process.platform) {
  const override = String(env.APPLE_CROSS_HOST_OVERRIDE || "").trim().toLowerCase();
  if (override) {
    return override === "harmonyos" || override === "openharmony" || override === "ohos";
  }
  const flag = String(env.APPLE_CROSS_HARMONYOS || "").trim().toLowerCase();
  if (flag === "1" || flag === "true" || flag === "yes") {
    return true;
  }
  if (flag === "0" || flag === "false" || flag === "no") {
    return false;
  }
  if (platform === "openharmony") {
    return true;
  }
  if (platform === "win32" || platform === "darwin") {
    return false;
  }
  const explicitPrefix = String(env.HARMONYBREW_PREFIX || env.APPLE_CROSS_HARMONYBREW_ROOT || "").trim();
  if (explicitPrefix && fs.existsSync(explicitPrefix)) {
    return true;
  }
  if (fs.existsSync(DEFAULT_HARMONYBREW_ROOT) || fs.existsSync("/system/etc/param")) {
    return true;
  }
  const homeDir = env.HOME && env.HOME.trim() ? env.HOME.trim() : "";
  if (homeDir && fs.existsSync(path.join(homeDir, ".harmonybrew"))) {
    return true;
  }
  return false;
}

/**
 * Return deduplicated existing Harmonybrew root directories.
 */
export function getHarmonybrewRoots(env = process.env) {
  const candidates = [];
  for (const key of ["HARMONYBREW_PREFIX", "APPLE_CROSS_HARMONYBREW_ROOT"]) {
    const val = String(env[key] || "").trim();
    if (val) {
      candidates.push(val);
    }
  }
  candidates.push(DEFAULT_HARMONYBREW_ROOT);
  const homeDir = env.HOME && env.HOME.trim() ? env.HOME.trim() : "";
  if (homeDir) {
    candidates.push(path.join(homeDir, ".harmonybrew"));
  }
  const seen = new Set();
  const roots = [];
  for (const c of candidates) {
    if (!c || seen.has(c)) {
      continue;
    }
    seen.add(c);
    try {
      if (fs.existsSync(c) && fs.statSync(c).isDirectory()) {
        roots.push(c);
      }
    } catch {
      // Ignore inaccessible directories.
    }
  }
  return roots;
}

export function getHarmonybrewBinDirs(env = process.env) {
  const dirs = [];
  const seen = new Set();
  for (const root of getHarmonybrewRoots(env)) {
    for (const rel of ["opt/llvm/bin", "opt/lld/bin", "bin"]) {
      const candidate = path.join(root, rel);
      if (!seen.has(candidate) && fs.existsSync(candidate)) {
        seen.add(candidate);
        dirs.push(candidate);
      }
    }
  }
  return dirs;
}

export function getHarmonybrewLibDirs(env = process.env) {
  const dirs = [];
  const seen = new Set();
  for (const root of getHarmonybrewRoots(env)) {
    for (const rel of ["opt/llvm/lib", "opt/lld/lib", "musl-compat", "lib/musl-compat", "lib"]) {
      const candidate = path.join(root, rel);
      if (!seen.has(candidate) && fs.existsSync(candidate)) {
        seen.add(candidate);
        dirs.push(candidate);
      }
    }
  }
  return dirs;
}

function prependPathList(existing, additions, delimiter = path.delimiter) {
  const parts = [];
  const seen = new Set();
  for (const entry of [...additions, ...String(existing || "").split(delimiter)]) {
    const clean = String(entry || "").trim();
    if (!clean || seen.has(clean)) {
      continue;
    }
    seen.add(clean);
    parts.push(clean);
  }
  return parts.join(delimiter);
}

/**
 * Resolve the fallback manifest path for tracking temporary directories and
 * credential files that must be wiped unconditionally by dist/post.mjs.
 */
export function getScrubManifestPath(env = process.env) {
  if (env.MACOS_CROSS_SCRUB_MANIFEST && env.MACOS_CROSS_SCRUB_MANIFEST.trim()) {
    return path.resolve(env.MACOS_CROSS_SCRUB_MANIFEST.trim());
  }
  const baseDir =
    env.RUNNER_TEMP && env.RUNNER_TEMP.trim() ? env.RUNNER_TEMP.trim() : os.tmpdir();
  return path.join(baseDir, ".macos-cross-scrub-paths");
}

/**
 * Read all registered scrub paths from the fallback manifest file.
 */
export function readScrubManifest(manifestPath) {
  try {
    if (!fs.existsSync(manifestPath)) {
      return [];
    }
    const raw = fs.readFileSync(manifestPath, "utf8");
    return raw
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean);
  } catch {
    return [];
  }
}

/**
 * Register a path for unconditional cleanup in both $GITHUB_STATE (SCRUB_PATHS)
 * and the fallback manifest file ($RUNNER_TEMP/.macos-cross-scrub-paths).
 */
export function registerScrubPath(targetPath, env = process.env) {
  if (!targetPath || !String(targetPath).trim()) {
    return;
  }
  const absTarget = path.resolve(String(targetPath).trim());
  const manifestPath = getScrubManifestPath(env);
  const existing = readScrubManifest(manifestPath);
  if (!existing.includes(absTarget)) {
    existing.push(absTarget);
  }

  try {
    fs.mkdirSync(path.dirname(manifestPath), { recursive: true });
    fs.writeFileSync(manifestPath, `${existing.join("\n")}\n`, "utf8");
  } catch {
    // Continue and still attempt GITHUB_STATE registration.
  }

  const stateFile = env.GITHUB_STATE;
  if (stateFile && stateFile.trim()) {
    const delimiter = `__MACOS_CROSS_SCRUB_${process.pid}_${Date.now()}__`;
    const payload =
      `SCRUB_MANIFEST_PATH=${manifestPath}\n` +
      `SCRUB_PATHS<<${delimiter}\n${existing.join("\n")}\n${delimiter}\n`;
    try {
      fs.appendFileSync(stateFile, payload, "utf8");
    } catch {
      // Fallback manifest already captured the path.
    }
  }
}

function parsePython3Minor(versionOutput) {
  const m = /Python\s+3\.(\d+)/i.exec(versionOutput || "");
  return m ? Number.parseInt(m[1], 10) : -1;
}

/**
 * Locate a working Python 3 interpreter, preferring Python >= 3.10 across
 * macOS Homebrew / hostedtoolcache / PATH before falling back to system
 * `/usr/bin/python3` (which is Xcode Python 3.9 on macos-15 runners).
 */
export function findPythonExecutable(env = process.env) {
  const candidates = [];
  const pushUnique = (cand) => {
    const c = String(cand || "").trim();
    if (c && !candidates.includes(c)) {
      candidates.push(c);
    }
  };
  if (env.MACOS_CROSS_PYTHON && env.MACOS_CROSS_PYTHON.trim()) {
    pushUnique(env.MACOS_CROSS_PYTHON);
  }
  if (isHarmonyOs(env)) {
    for (const hbRoot of getHarmonybrewRoots(env)) {
      for (const leaf of ["bin/python3", "bin/python"]) {
        const hbPy = path.join(hbRoot, leaf);
        if (fs.existsSync(hbPy)) {
          pushUnique(hbPy);
        }
      }
    }
  }
  if (process.platform !== "win32") {
    const pyLoc = String(env.pythonLocation || "").trim();
    if (pyLoc) {
      const setupPy = path.join(pyLoc, "bin", "python3");
      try {
        if (fs.statSync(setupPy).size > 0) {
          fs.accessSync(setupPy, fs.constants.X_OK);
          pushUnique(setupPy);
        }
      } catch {
        // Fall through.
      }
    }
    if (process.platform === "darwin") {
      for (const macPy of [
        "/opt/homebrew/bin/python3",
        "/usr/local/bin/python3",
        "/Library/Frameworks/Python.framework/Versions/Current/bin/python3",
      ]) {
        try {
          if (fs.statSync(macPy).size > 0) {
            fs.accessSync(macPy, fs.constants.X_OK);
            pushUnique(macPy);
          }
        } catch {
          // Fall through.
        }
      }
      pushUnique("python3");
      pushUnique("python");
      if (fs.existsSync("/usr/bin/python3")) {
        pushUnique("/usr/bin/python3");
      }
    } else {
      pushUnique("python3");
      for (const posixPy of ["/usr/bin/python3", "/usr/local/bin/python3"]) {
        try {
          if (fs.statSync(posixPy).size > 0) {
            fs.accessSync(posixPy, fs.constants.X_OK);
            pushUnique(posixPy);
          }
        } catch {
          // Fall through.
        }
      }
      pushUnique("python");
    }
  } else {
    pushUnique("python3");
    pushUnique("python");
  }

  let fallbackPy3 = null;
  for (const candidate of candidates) {
    try {
      const probe = spawnSync(candidate, ["--version"], {
        env,
        encoding: "utf8",
        stdio: "pipe",
        windowsHide: true,
      });
      if (probe.status === 0) {
        const versionOutput = `${probe.stdout || ""} ${probe.stderr || ""}`;
        const minor = parsePython3Minor(versionOutput);
        if (minor >= 10) {
          return candidate;
        }
        if (minor >= 0 && !fallbackPy3) {
          fallbackPy3 = candidate;
        }
      }
    } catch {
      // Try next candidate.
    }
  }
  return fallbackPy3 || (process.platform === "win32" ? "python" : "python3");
}

/**
 * Execute `python -m src.cli <mode>` with PYTHONPATH pointing at REPO_ROOT.
 */
export function runMode(mode, extraArgs = []) {
  const env = { ...process.env };
  const manifestPath = getScrubManifestPath(env);
  env.MACOS_CROSS_REPO_ROOT = REPO_ROOT;
  env.MACOS_CROSS_SCRUB_MANIFEST = manifestPath;

  if (isHarmonyOs(env)) {
    env.APPLE_CROSS_HARMONYOS = env.APPLE_CROSS_HARMONYOS || "1";
    const hbBins = getHarmonybrewBinDirs(env);
    if (hbBins.length > 0) {
      env.PATH = prependPathList(env.PATH, hbBins, path.delimiter);
    }
    const hbLibs = getHarmonybrewLibDirs(env);
    if (hbLibs.length > 0) {
      env.LD_LIBRARY_PATH = prependPathList(env.LD_LIBRARY_PATH, hbLibs, ":");
    }
  }

  const existingPythonPath = env.PYTHONPATH || "";
  env.PYTHONPATH = existingPythonPath
    ? `${REPO_ROOT}${path.delimiter}${existingPythonPath}`
    : REPO_ROOT;

  if (env.GITHUB_STATE && env.GITHUB_STATE.trim()) {
    try {
      fs.appendFileSync(
        env.GITHUB_STATE,
        `SCRUB_MANIFEST_PATH=${manifestPath}\n`,
        "utf8"
      );
    } catch {
      // Non-fatal; post.mjs also probes the default manifest path.
    }
  }

  const pythonExe = findPythonExecutable(env);
  if (!env.MACOS_CROSS_PYTHON && path.isAbsolute(pythonExe)) {
    env.MACOS_CROSS_PYTHON = pythonExe;
  }
  const result = spawnSync(pythonExe, ["-m", "src.cli", mode, ...extraArgs], {
    cwd: process.cwd(),
    env,
    stdio: "inherit",
    windowsHide: true,
  });

  if (result.error) {
    console.error(
      `[macos-cross-action] Failed to invoke ${pythonExe}: ${result.error.message}`
    );
    process.exit(1);
  }

  process.exit(typeof result.status === "number" ? result.status : 1);
}
