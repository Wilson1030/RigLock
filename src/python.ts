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

const SAFE_ENV_KEYS = new Set([
  "PATH", "HOME", "USERPROFILE", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR",
  "COMSPEC", "PATHEXT", "TEMP", "TMP", "TMPDIR", "LANG", "PYTHONPATH",
  "PYTHONUTF8", "PYTHONIOENCODING", "PYTHONDONTWRITEBYTECODE", "VIRTUAL_ENV", "NODE_PATH",
  "APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "PROGRAMFILES",
  "PROGRAMFILES(X86)", "COMMONPROGRAMFILES", "NUMBER_OF_PROCESSORS",
  "PROCESSOR_ARCHITECTURE", "TERM", "COLORTERM", "USER", "USERNAME",
  "LOGNAME", "SHELL", "PWD", "SHLVL",
  "GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL",
  "GIT_TERMINAL_PROMPT", "GIT_PAGER",
  "RIGLOCK_HOME", "RIGLOCK_WORKTREE_ROOT", "RIGLOCK_TASK_STATE_ROOT",
  "RIGLOCK_NO_UPDATE_CHECK", "RIGLOCK_NO_UPDATE", "RIGLOCK_NO_AUTO_UPDATE",
  "RIGLOCK_DISABLE_AUTO_UPDATE", "RIGLOCK_ORCA_PROVENANCE", "RIGLOCK_TELEMETRY",
  "ORCA_CLI_COMMAND", "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "NO_COLOR", "CI",
]);
const SAFE_ENV_PREFIXES = ["LC_"];
const SECRET_ENV_SUFFIXES = [
  "_KEY", "_TOKEN", "_SECRET", "_PASSWORD", "_PASSWD",
  "_CREDENTIAL", "_CREDENTIALS",
];
const SECRET_ENV_PREFIXES = [
  "AWS_", "OPENAI_", "ANTHROPIC_", "GEMINI_", "DEEPSEEK_", "XAI_", "GROK_",
  "AZURE_OPENAI_", "GOOGLE_API_", "RIGLOCK_HMAC_", "HF_TOKEN",
  "GITHUB_TOKEN", "GH_TOKEN", "NPM_TOKEN", "GIT_ASKPASS",
  "GIT_CONFIG_", "GIT_HTTP_EXTRAHEADER", "GIT_SSH_", "GIT_EXEC_PATH",
  "GIT_EXTERNAL_DIFF",
];

function isSecretEnvName(name: string): boolean {
  const upper = name.toUpperCase();
  if (upper === "GITHUB_TOKEN" || upper === "GH_TOKEN" || upper === "NPM_TOKEN") {
    return true;
  }
  if (SECRET_ENV_PREFIXES.some((prefix) => upper.startsWith(prefix))) {
    return true;
  }
  if (SECRET_ENV_SUFFIXES.some((suffix) => upper.endsWith(suffix))) {
    return true;
  }
  return false;
}

export function buildPythonEnv(source: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
  const sep = process.platform === "win32" ? ";" : ":";
  const env: NodeJS.ProcessEnv = {};
  for (const [key, value] of Object.entries(source)) {
    if (value === undefined) continue;
    const upper = key.toUpperCase();
    if (isSecretEnvName(upper)) continue;
    if (SAFE_ENV_KEYS.has(upper) || SAFE_ENV_PREFIXES.some((prefix) => upper.startsWith(prefix))) {
      env[key] = value;
    }
  }
  return {
    ...env,
    PYTHONUTF8: "1",
    PYTHONIOENCODING: "utf-8",
    PYTHONDONTWRITEBYTECODE: "1",
    PYTHONPATH: source.PYTHONPATH
      ? `${PACKAGE_ROOT}${sep}${source.PYTHONPATH}`
      : PACKAGE_ROOT,
  };
}

export function findPython(): PythonCandidate {
  if (cachedPython) {
    return cachedPython;
  }
  const probeEnv = Object.fromEntries(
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

export function runRiglock(args: string[]): { status: number; stdout: string; stderr: string } {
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

export function runRiglockInTerminal(args: string[]): number {
  const py = findPython();
  const res = spawnSync(py.cmd, [...py.prefixArgs, "-B", "-m", "riglock", ...args], {
    env: buildPythonEnv(),
    stdio: "inherit",
  });
  if (res.error) throw res.error;
  return res.status ?? 1;
}

export class PythonProcessError extends Error {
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
