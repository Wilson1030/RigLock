import { spawnSync } from "node:child_process";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
export const PACKAGE_ROOT = resolve(__dirname, "..");

interface PythonCandidate {
  cmd: string;
  prefixArgs: string[];
}

const CANDIDATES: PythonCandidate[] =
  process.platform === "win32"
    ? [
        { cmd: "python", prefixArgs: [] },
        { cmd: "python3", prefixArgs: [] },
        { cmd: "py", prefixArgs: ["-3"] },
      ]
    : [
        { cmd: "python3", prefixArgs: [] },
        { cmd: "python", prefixArgs: [] },
      ];

let cachedPython: PythonCandidate | null = null;

function buildPythonEnv(): NodeJS.ProcessEnv {
  const sep = process.platform === "win32" ? ";" : ":";
  const env = Object.fromEntries( // CHANGED
    Object.keys(process.env).map((name) => [name, /_API_KEY$/i.test(name) ? "" : process.env[name]])
  );
  return {
    ...env,
    PYTHONUTF8: "1",
    PYTHONIOENCODING: "utf-8",
    PYTHONDONTWRITEBYTECODE: "1",
    RIGLOCK_PARENT_PID: process.env.RIGLOCK_PARENT_PID || String(process.ppid),
    PYTHONPATH: process.env.PYTHONPATH
      ? `${PACKAGE_ROOT}${sep}${process.env.PYTHONPATH}`
      : PACKAGE_ROOT,
  };
}

export function findPython(): PythonCandidate {
  if (cachedPython) {
    return cachedPython;
  }
  const probeEnv = Object.fromEntries( // CHANGED
    ["PATH", "PATHEXT", "SystemRoot", "WINDIR", "HOME", "USERPROFILE", "LOCALAPPDATA"]
      .map((name) => [name, process.env[name]])
  );
  for (const cand of CANDIDATES) {
    const res = spawnSync(
      cand.cmd,
      [...cand.prefixArgs, "-B", "-c", "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)"],
      { encoding: "utf-8", env: probeEnv, stdio: "ignore" }
    );
    if (res.status === 0) {
      cachedPython = cand;
      return cand;
    }
  }
  throw new Error("Python 3.10+ is required for RigLock core execution but was not found on PATH.");
}

export function runRiglock(args: string[]): { status: number; stdout: string; stderr: string } { // CHANGED
  const py = findPython();
  const env = buildPythonEnv();
  const res = spawnSync(py.cmd, [...py.prefixArgs, "-B", "-m", "riglock", ...args], {
    encoding: "utf-8",
    env,
    stdio: ["ignore", "pipe", "pipe"],
  });
  if (res.error) throw res.error;
  return { status: res.status ?? 1, stdout: res.stdout ?? "", stderr: res.stderr ?? "" };
}

export function runRiglockInTerminal(args: string[]): number { // CHANGED
  const py = findPython();
  const res = spawnSync(py.cmd, [...py.prefixArgs, "-B", "-m", "riglock", ...args], {
    env: buildPythonEnv(),
    stdio: "inherit",
  });
  if (res.error) throw res.error;
  return res.status ?? 1;
}

export class PythonProcessError extends Error { // CHANGED
  constructor(readonly status: number, readonly stderr: string, message: string) {
    super(message);
  }
}

export function runRiglockJson<T = unknown>(args: string[], allowNonZero = false): { status: number; data: T } {
  const { status: exitCode, stdout, stderr } = runRiglock(args);

  if (exitCode !== 0 && !allowNonZero) {
    throw new PythonProcessError(exitCode, stderr, stdout || `riglock ${args.join(" ")} exited with code ${exitCode}`);
  }
  if (!stdout.trim()) {
    throw new PythonProcessError(exitCode || 1, stderr, `No JSON output from riglock ${args.join(" ")}`);
  }
  return { status: exitCode, data: JSON.parse(stdout) as T };
}
