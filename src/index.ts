import { runRiglockJson } from "./python.js";
import { CostProfile, HostName, PresetName, runNodeWizard } from "./wizard.js";
import { ThemeName } from "./theme.js";

const VALID_THEMES: readonly ThemeName[] = ["blue", "purple"];
const VALID_PRESETS: readonly PresetName[] = ["auto", "dual", "single", "gate-only"];
const VALID_COST_PROFILES: readonly CostProfile[] = ["lean", "balanced", "full"];
const VALID_HOSTS: readonly HostName[] = ["orca", "claude-code", "codex", "cursor", "generic"];

function printHelp(): void {
  console.log(`RigLock v0.1.0 — Platform-agnostic multi-model orchestration & 0-token Git guardrails

Usage:
  riglock [command] [options]

Commands:
  init            Run the 5-step setup wizard (default)
  reconfigure     Re-run the wizard using existing manifest defaults
  doctor          Verify Python, Git, hooks, manifest, HMAC key, and spine
  upgrade         Upgrade templates/skills while preserving manifest.json
  uninstall       Remove RigLock hooks, owned excludes, and managed files
  demo            Run isolated 0-token gate demo (violation -> block -> fix -> pass)

Options:
  --theme <blue|purple>         Accent color theme (default: blue)
  --no-color                    Disable ANSI colors
  --yes, -y                     Accept defaults non-interactively
  --preset <auto|dual|single|gate-only>
  --dry-run                     Preview without modifying files
  --target-dir <path>           Target workspace directory
  --host <orca|claude-code|codex|cursor|generic>
  --user-language <lang>        English | Chinese (zh-CN) | Follow user
  --cost-profile <lean|balanced|full>
  --force                       Overwrite existing user-owned host files
  --version, -v                 Show version
  --help, -h                    Show this help
`);
}

function getFlagValue(args: string[], flag: string): { present: boolean; value?: string; missingValue: boolean } {
  const idx = args.indexOf(flag);
  if (idx === -1) {
    return { present: false, missingValue: false };
  }
  const next = args[idx + 1];
  if (next === undefined || next.startsWith("-")) {
    return { present: true, missingValue: true };
  }
  return { present: true, value: next, missingValue: false };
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

export async function main(argv: string[]): Promise<number> {
  if (argv.includes("--help") || argv.includes("-h")) {
    printHelp();
    return 0;
  }
  if (argv.includes("--version") || argv.includes("-v")) {
    console.log("riglock 0.1.0");
    return 0;
  }

  const first = argv[0];
  const command = first && !first.startsWith("-") ? first : "init";
  const rest = first && !first.startsWith("-") ? argv.slice(1) : argv;

  if (command === "demo") {
    const { status, data } = runRiglockJson(["demo"], true);
    console.log(JSON.stringify(data, null, 2));
    return status;
  }

  if (command === "doctor" || command === "upgrade" || command === "uninstall") {
    const { status, data } = runRiglockJson([command, ...rest], true);
    console.log(JSON.stringify(data, null, 2));
    return status;
  }

  if (command === "init" || command === "reconfigure") {
    const themeFlag = getFlagValue(rest, "--theme");
    if (themeFlag.missingValue) {
      console.error("Missing value for --theme (expected: blue, purple)");
      return 2;
    }
    let theme: ThemeName = "blue";
    if (themeFlag.present) {
      const checked = validateChoice("--theme", themeFlag.value, VALID_THEMES);
      if (!checked) return 2;
      theme = checked;
    }

    const presetFlag = getFlagValue(rest, "--preset");
    if (presetFlag.missingValue) {
      console.error(`Missing value for --preset (expected: ${VALID_PRESETS.join(", ")})`);
      return 2;
    }
    let preset: PresetName = "auto";
    if (presetFlag.present) {
      const checked = validateChoice("--preset", presetFlag.value, VALID_PRESETS);
      if (!checked) return 2;
      preset = checked;
    }

    const costFlag = getFlagValue(rest, "--cost-profile");
    if (costFlag.missingValue) {
      console.error(`Missing value for --cost-profile (expected: ${VALID_COST_PROFILES.join(", ")})`);
      return 2;
    }
    let costProfile: CostProfile | undefined = undefined;
    if (costFlag.present) {
      const checked = validateChoice("--cost-profile", costFlag.value, VALID_COST_PROFILES);
      if (!checked) return 2;
      costProfile = checked;
    }

    const hostFlag = getFlagValue(rest, "--host");
    if (hostFlag.missingValue) {
      console.error(`Missing value for --host (expected: ${VALID_HOSTS.join(", ")})`);
      return 2;
    }
    let host: HostName | undefined = undefined;
    if (hostFlag.present) {
      const checked = validateChoice("--host", hostFlag.value, VALID_HOSTS);
      if (!checked) return 2;
      host = checked;
    }

    const targetFlag = getFlagValue(rest, "--target-dir");
    if (targetFlag.missingValue) {
      console.error("Missing value for --target-dir");
      return 2;
    }

    const langFlag = getFlagValue(rest, "--user-language");
    const langAliasFlag = getFlagValue(rest, "--language");
    if (langFlag.missingValue || langAliasFlag.missingValue) {
      console.error("Missing value for --user-language");
      return 2;
    }
    const userLanguage = langFlag.value ?? langAliasFlag.value;

    return runNodeWizard({
      reconfigure: command === "reconfigure",
      theme,
      noColor: rest.includes("--no-color"),
      yes: rest.includes("--yes") || rest.includes("-y"),
      preset,
      dryRun: rest.includes("--dry-run"),
      targetDir: targetFlag.value,
      host,
      userLanguage,
      costProfile,
      force: rest.includes("--force"),
    });
  }

  console.error(`Unknown command: ${command}`);
  printHelp();
  return 2;
}
