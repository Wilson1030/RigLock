import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { PythonProcessError, runRiglock, runRiglockInTerminal } from "./python.js";
import { CostProfile, HostName, PresetName, runNodeWizard } from "./wizard.js";
import { ThemeName } from "./theme.js";

const VALID_THEMES: readonly ThemeName[] = ["blue", "purple"];
const VALID_PRESETS: readonly PresetName[] = ["auto", "dual", "single", "gate-only"];
const VALID_COST_PROFILES: readonly CostProfile[] = ["lean", "balanced", "full"];
const VALID_HOSTS: readonly HostName[] = ["orca", "claude-code", "codex", "cursor", "grok", "gemini", "deepseek", "generic"];

function printHelp(): void {
  console.log(`RigLock v0.3.0 — Platform-agnostic multi-model orchestration & 0-token Git guardrails

Usage:
  riglock [command] [options]

Commands:
  init            Run the 5-step setup wizard (default)
  reconfigure     Re-run the wizard using existing manifest defaults
  doctor          Verify Python, Git, hooks, manifest, HMAC key, and spine
  models check    Check for same-family tier model updates
  models update   Approve and apply selected tier model updates
  upgrade         Upgrade RigLock package or templates while preserving manifest.json
  config          View or update RigLock updater settings (list, get, set)
  uninstall       Remove RigLock hooks, owned excludes, and managed files
  audit-check     Check agent context, source LOC, and opt-in telemetry
  stats           Show local ROI ledger (guardrails, tokens/cache, context diet, calibration)
  demo            Run zero-key offline end-to-end governance demo
  bootstrap       Initialize ratchet baseline and starter .project/FEATURE_MAP.json
  mcp             Run zero-dependency 4-tool stdio JSON-RPC 2.0 MCP server
  task            Task state machine (init, status, doctor, list, approve, gate, verify, merge, abort, prompt, prove)
  render          Render the 6 derived contract docs (deterministic single source, --check for byte drift)
  confirm         Validate closure and write the immutable riglock-snapshot-v1 confirmation snapshot
  verify-batch    Check verifier artifacts for identical raw bytes
  solve           Print deterministic tier assignments
  queue <run|status>  Closed-loop state-machine queue (deterministic ready batches, manifest-tier 2-shot ladder)
  skeleton init   Copy the single python-lib skeleton into --target
  benchmark       Run the Step 11 reproducible multi-feature closed-loop benchmark (--json, --keep)
  ci-verify       Remote CI hard gate (risk, assertions, invariants, ratchet, proof)
  ratchet         Monotonic architectural ratchet (init, check)
  invariant       Self-compiling portable invariants (add, verify, check)
  promote         Promote a failure pattern into a self-verifying invariant or custom diff rule
  check           Run staged 0-token pre-commit check (alias for pre-commit)
  pre-commit      Run staged 0-token pre-commit check

Options:
  --theme <blue|purple>         Accent color theme (default: blue)
  --no-color                    Disable ANSI colors
  --yes, -y                     Accept defaults non-interactively
  --preset <auto|dual|single|gate-only>
  --dry-run                     Preview without modifying files
  --target-dir <path>           Target workspace directory
  --host <orca|claude-code|codex|cursor|grok|gemini|deepseek|generic>
  --user-language <lang>        English | Chinese (zh-CN) | Follow user
  --cost-profile <lean|balanced|full>
  --force                       Overwrite existing user-owned host files
  --with-hook                   Install opt-in Git pre-commit hook (chains existing hooks)
  --no-hook                     Skip Git hook installation (default; use 'riglock check')
  --offline                     Check models with local data only
  --version, -v                 Show version
  --help, -h                    Show this help
`);
}

function validateChoice<T extends string>(
  flag: string,
  val: string | undefined,
  allowed: readonly T[]
): T | undefined {
  if (val === undefined) return undefined;
  if (!(allowed as readonly string[]).includes(val)) {
    console.error(`Invalid value for ${flag}: '${val}' (expected one of: ${allowed.join(", ")})`);
    return undefined;
  }
  return val as T;
}

function forwardToPython(args: string[]): number {
  const { status, stdout, stderr } = runRiglock(args);
  process.stdout.write(stdout);
  process.stderr.write(stderr);
  return status;
}

function parseWizardArgs(args: string[]) {
  const valueFlags = ["--theme", "--preset", "--target-dir", "--host", "--user-language", "--language", "--cost-profile",
    "--catalog", "--catalog-url", "--ttl-hours"];
  const booleanFlags = ["--no-color", "--yes", "-y", "--dry-run", "--force", "--with-hook", "--no-hook",
    "--offline", "--no-cache"];
  const values = new Map<string, string>();
  const switches = new Set<string>();
  for (let index = 0; index < args.length; index++) {
    const token = args[index];
    if (token === undefined) break;
    const delimiter = token.indexOf("=");
    const flag = delimiter === -1 ? token : token.slice(0, delimiter);
    if (valueFlags.includes(flag)) {
      const value = delimiter === -1 ? args[index + 1] : token.slice(delimiter + 1);
      if (value === undefined || (delimiter === -1 && value.startsWith("-"))) {
        throw new Error(`Missing value for ${flag}`);
      }
      if (delimiter === -1) index++;
      values.set(flag, value);
    } else if (booleanFlags.includes(token)) {
      switches.add(token);
    } else {
      throw new Error(`Unrecognized argument: ${token}`);
    }
  }
  if (switches.has("--with-hook") && switches.has("--no-hook")) {
    throw new Error("Cannot specify both --with-hook and --no-hook");
  }
  return { values, switches };
}

async function runWizardCommand(command: string, rest: string[]): Promise<number> {
  if (rest.includes("--json")) return forwardToPython([command, ...rest]);
  let parsed;
  try {
    parsed = parseWizardArgs(rest);
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    return 2;
  }
  const { values, switches } = parsed;
  const theme = validateChoice("--theme", values.get("--theme") ?? "blue", VALID_THEMES);
  const preset = validateChoice("--preset", values.get("--preset") ?? "auto", VALID_PRESETS);
  const host = validateChoice("--host", values.get("--host"), VALID_HOSTS);
  const costProfile = validateChoice("--cost-profile", values.get("--cost-profile"), VALID_COST_PROFILES);
  if (!theme || !preset || (values.has("--host") && !host) || (values.has("--cost-profile") && !costProfile)) {
    return 2;
  }
  try {
    return await runNodeWizard({
      reconfigure: command === "reconfigure",
      theme,
      noColor: switches.has("--no-color"),
      yes: switches.has("--yes") || switches.has("-y"),
      preset,
      dryRun: switches.has("--dry-run"),
      targetDir: values.get("--target-dir"),
      host,
      userLanguage: values.get("--user-language") ?? values.get("--language"),
      costProfile,
      force: switches.has("--force"),
      installHook: switches.has("--with-hook") ? true : switches.has("--no-hook") ? false : undefined,
      catalogFlags: [
        ...["--offline", "--no-cache", "--no-color"].filter((flag) => switches.has(flag)),
        ...["--catalog", "--catalog-url", "--ttl-hours"].filter((flag) => values.has(flag))
          .map((flag) => `${flag}=${values.get(flag)}`),
      ],
    });
  } catch (error) {
    if (!(error instanceof PythonProcessError)) throw error;
    process.stderr.write(error.stderr || `${error.message}\n`);
    return error.status;
  }
}

export async function main(argv: string[]): Promise<number> {
  const first = argv[0];
  const command = first && !first.startsWith("-") ? first : "init";
  const rest = first && !first.startsWith("-") ? argv.slice(1) : argv;
  if (command === "models" || command === "doctor" || command === "mcp") {
    return runRiglockInTerminal([command, ...rest]);
  }
  if (["audit-check", "demo", "bootstrap", "stats", "upgrade", "config", "uninstall", "pre-commit", "check", "task",
       "render", "confirm", "ci-verify", "verify-batch", "solve", "ratchet", "invariant", "promote", "queue", "skeleton", "benchmark"].includes(command)) {
    return forwardToPython([command, ...rest]);
  }

  if (argv.includes("--help") || argv.includes("-h")) {
    printHelp();
    return 0;
  }
  if (argv.includes("--version") || argv.includes("-v")) {
    console.log("riglock 0.3.0");
    if (process.stdout.isTTY) {
      try {
        const home = process.env.RIGLOCK_HOME?.trim() || join(homedir(), ".riglock");
        const journalPath = join(home, "updater_journal.json");
        if (existsSync(journalPath)) {
          const j = JSON.parse(readFileSync(journalPath, "utf-8")) as {
            last_auto_update_at?: number;
            previous_version?: string;
            installed_version?: string;
          };
          if (typeof j.last_auto_update_at === "number" && Number.isFinite(j.last_auto_update_at)) {
            const iso = new Date(j.last_auto_update_at * 1000).toISOString().slice(0, 16).replace("T", " ") + " UTC";
            if (j.previous_version && j.installed_version) {
              console.log(`last updated ${iso} (${j.previous_version} -> ${j.installed_version})`);
            } else {
              console.log(`last updated ${iso}`);
            }
          }
        }
      } catch {
        // Never fail --version if journal is unreadable.
      }
    }
    return 0;
  }

  if (command === "init" || command === "reconfigure") {
    return runWizardCommand(command, rest);
  }

  console.error(`Unknown command: ${command}`);
  printHelp();
  return 2;
}
