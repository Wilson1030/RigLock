import { runRiglockJson } from "./python.js";
import { CostProfile, HostName, PresetName, runNodeWizard } from "./wizard.js";
import { ThemeName } from "./theme.js";

function printHelp(): void {
  console.log(`RigLock v0.1.0 — Platform-agnostic multi-model orchestration & 0-token Git guardrails

Usage:
  riglock [command] [options]

Commands:
  init            Run the 5-step setup wizard (default)
  reconfigure     Re-run the wizard using existing manifest defaults
  doctor          Verify Python, Git, hooks, manifest, HMAC key, and spine
  upgrade         Upgrade templates/skills while preserving manifest.json
  uninstall       Remove RigLock hook blocks and managed files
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
  --version, -v                 Show version
  --help, -h                    Show this help
`);
}

function getFlagValue(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx !== -1 && idx + 1 < args.length) {
    return args[idx + 1];
  }
  return undefined;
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
    const theme = (getFlagValue(rest, "--theme") ?? "blue") as ThemeName;
    const preset = (getFlagValue(rest, "--preset") ?? "auto") as PresetName;
    const costProfile = (getFlagValue(rest, "--cost-profile") ?? "balanced") as CostProfile;
    const host = getFlagValue(rest, "--host") as HostName | undefined;
    const targetDir = getFlagValue(rest, "--target-dir");
    const userLanguage = getFlagValue(rest, "--user-language") ?? getFlagValue(rest, "--language");

    return runNodeWizard({
      reconfigure: command === "reconfigure",
      theme,
      noColor: rest.includes("--no-color"),
      yes: rest.includes("--yes") || rest.includes("-y"),
      preset,
      dryRun: rest.includes("--dry-run"),
      targetDir,
      host,
      userLanguage,
      costProfile,
    });
  }

  console.error(`Unknown command: ${command}`);
  printHelp();
  return 2;
}
