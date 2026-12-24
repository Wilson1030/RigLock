import * as p from "@clack/prompts";
import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { resolve } from "node:path";
import { findPython, PACKAGE_ROOT, runRiglockInTerminal, runRiglockJson } from "./python.js";
import { Palette, ThemeName, createPalette } from "./theme.js";

export type HostName = "orca" | "claude-code" | "codex" | "cursor" | "grok" | "gemini" | "deepseek" | "generic";
export type PresetName = "auto" | "dual" | "single" | "gate-only";
export type CostProfile = "lean" | "balanced" | "full";

export interface WizardOptions {
  reconfigure?: boolean;
  theme?: ThemeName;
  noColor?: boolean;
  yes?: boolean;
  preset?: PresetName;
  dryRun?: boolean;
  targetDir?: string;
  host?: HostName;
  userLanguage?: string;
  costProfile?: CostProfile;
  force?: boolean;
  installHook?: boolean;
  catalogFlags?: string[];
}

interface DetectOutput {
  python: { version: string; supported: boolean };
  tools: {
    git: { available: boolean; version: string | null };
    node: { available: boolean; version: string | null };
    bitelock: { available: boolean; path: string | null };
  };
  api_keys: Record<string, boolean>;
  clis: Record<string, { available: boolean; path: string | null }>;
  hosts: HostName[];
}

interface DefaultsOutput {
  env: DetectOutput;
  detected_hosts: HostName[];
  host: HostName;
  target_dir: string;
  user_language: string;
  cost_profile: CostProfile;
  providers: string[];
  reconfigure: boolean;
}

interface TierSpec {
  agent: string | null;
  model: string | null;
  effort: string | null;
  provider: string | null;
  enabled: boolean;
  alternatives: string[];
}

interface SolvedOutput {
  mode: string;
  cost_profile: CostProfile;
  providers: string[];
  tiers: Record<string, TierSpec>;
  isolation_contract: {
    enforce_cold_start: boolean;
    require_distinct_dispatch_id: boolean;
    cross_vendor_verification: boolean;
  };
  tradeoffs: string[];
}

interface DoctorOutput {
  status: "ok" | "warn" | "fail";
  spine_backend: string;
  checks: Array<{ name: string; status: string; detail: string }>;
}

interface ApplyOutput {
  dry_run: boolean;
  host: string;
  target_dir: string;
  is_git_repo: boolean;
  manifest_path: string;
  hmac_key_path: string;
  planned_actions?: string[];
  adapter?: { written_files: string[]; preserved_user_files?: string[] };
  hook?: { action: string } | null;
  exclude?: { action: string } | null;
}

const PROVIDER_OPTIONS = [
  { value: "anthropic", label: "Anthropic (Claude / claude)" },
  { value: "openai", label: "OpenAI (GPT / codex)" },
  { value: "gemini", label: "Google (Gemini / gemini)" },
  { value: "deepseek", label: "DeepSeek (pi / deepseek)" },
  { value: "openrouter", label: "OpenRouter (opencode)" },
  { value: "xai", label: "xAI (Grok / grok — external research)" },
];

const HOST_LABELS: Record<HostName, string> = {
  orca: "Orca (SOUL.md + dept/ + skills)",
  "claude-code": "Claude Code (CLAUDE.md + .claude/skills)",
  codex: "Codex CLI (AGENTS.md + .agents/skills)",
  cursor: "Cursor (.cursor/rules/riglock.mdc)",
  grok: "xAI Grok (AGENTS.md + .agents/skills)",
  gemini: "Gemini / Antigravity (AGENTS.md + .agents/skills)",
  deepseek: "DeepSeek / Pi (AGENTS.md + .agents/skills)",
  generic: "Generic (AGENTS.md)",
};

function formatRoutingLines(solved: SolvedOutput, pal: Palette): string[] {
  const lines: string[] = [];
  const cross = solved.isolation_contract?.cross_vendor_verification;
  const badge = cross
    ? pal.green("ON (cross-vendor blind audit)")
    : pal.yellow("COLD-START ONLY (same-vendor / gate-only)");
  lines.push(`Mode: ${pal.bold(solved.mode)} · Cost: ${pal.bold(solved.cost_profile)} · Blind Audit: ${badge}`);
  lines.push("");
  lines.push(pal.gray(`${"TIER".padEnd(24)} ${"AGENT".padEnd(10)} ${"MODEL".padEnd(26)} ${"EFFORT"}`));
  lines.push(pal.gray("─".repeat(68)));
  for (const [tier, spec] of Object.entries(solved.tiers)) {
    if (!spec.enabled) {
      lines.push(pal.gray(`${tier.padEnd(24)} ${"—".padEnd(10)} ${"0-token gate only".padEnd(26)} —`));
    } else {
      lines.push(
        `${tier.padEnd(24)} ${(spec.agent ?? "—").padEnd(10)} ${(spec.model ?? "—").padEnd(26)} ${spec.effort ?? "—"}`
      );
    }
  }
  for (const note of solved.tradeoffs) {
    lines.push(note.toLowerCase().includes("pruned") ? pal.yellow(`● ${note}`) : pal.gray(note));
  }
  return lines;
}

async function runOptionalAction(action: "_install_bitelock" | "_star_riglock"): Promise<void> {
  const python = findPython();
  const child = spawn(
    python.cmd,
    [...python.prefixArgs, "-B", "-c", `from riglock.wizard import ${action}; ${action}()`],
    { cwd: PACKAGE_ROOT, stdio: "inherit" },
  );
  const cancel = () => child.kill("SIGINT");
  process.on("SIGINT", cancel);
  try {
    const status = await new Promise<number | null>((resolveStatus) => {
      child.once("error", () => resolveStatus(1));
      child.once("close", resolveStatus);
    });
    if (status !== 0) p.log.warn("Optional action did not complete.");
  } finally {
    process.off("SIGINT", cancel);
  }
}

function buildApplyArgs(
  host: HostName,
  targetDir: string,
  userLanguage: string,
  solved: SolvedOutput,
  installHook: boolean,
  options: WizardOptions,
  preserveManifest: boolean,
): string[] {
  const args = [
    "apply", "--host", host, "--target-dir", targetDir, "--user-language", userLanguage,
    "--solved-json", JSON.stringify(solved), installHook ? "--with-hook" : "--no-hook",
  ];
  if (options.dryRun) args.push("--dry-run");
  if (options.force) args.push("--force");
  if (preserveManifest) args.push("--preserve-manifest");
  return args;
}

function runDoctorChecks(applied: ApplyOutput, targetDir: string, dryRun: boolean, pal: Palette): { status: string; lines: string[] } {
  const docArgs = ["doctor", "--skip-model-check"];
  if (applied.is_git_repo) docArgs.push("--repo", targetDir);
  if (!dryRun && existsSync(applied.manifest_path)) docArgs.push("--manifest", applied.manifest_path);
  const { data: doc } = runRiglockJson<DoctorOutput>(docArgs, true);
  const lines = doc.checks.map((chk) => {
    const g = chk.status === "ok" ? pal.green("✓") : chk.status === "warn" ? pal.yellow("●") : pal.red("●");
    return `${g} ${chk.name.padEnd(10)} ${chk.detail}`;
  });
  return { status: doc.status, lines };
}

export async function runNodeWizard(options: WizardOptions): Promise<number> {
  const pal = createPalette(options.theme ?? "blue", Boolean(options.noColor));
  const interactive = !options.yes && Boolean(process.stdin.isTTY) && Boolean(process.stdout.isTTY);
  const offerExtras = interactive && !options.dryRun && !options.reconfigure && !process.env.CI;

  const defaultsArgs = ["defaults", "--preset", options.preset ?? "auto"];
  if (options.reconfigure) defaultsArgs.push("--reconfigure");
  if (options.targetDir) defaultsArgs.push("--target-dir", resolve(options.targetDir));
  if (options.host) defaultsArgs.push("--host", options.host);
  if (options.userLanguage) defaultsArgs.push("--user-language", options.userLanguage);
  if (options.costProfile) defaultsArgs.push("--cost-profile", options.costProfile);

  const { data: defaults } = runRiglockJson<DefaultsOutput>(defaultsArgs);
  const envInfo = defaults.env;
  const detectedHosts = defaults.detected_hosts?.length > 0 ? defaults.detected_hosts : (["generic"] as HostName[]);
  let host: HostName = defaults.host;
  let targetDir = defaults.target_dir;
  let userLanguage = defaults.user_language;
  let providers = defaults.providers;
  let costProfile: CostProfile = defaults.cost_profile;
  let preserveManifest = (options.preset ?? "auto") === "auto" && !options.costProfile;
  const checkModels = () => runRiglockInTerminal([
    "models", "check", "--startup", "--target-dir", targetDir, "--host", host,
    ...(!interactive || options.dryRun ? ["--yes"] : []), ...(options.dryRun ? ["--no-cache"] : []),
    ...(options.catalogFlags ?? []),
  ]);
  const routingArgs = () => preserveManifest ? ["--target-dir", targetDir, "--host", host] : [];

  const headerTitle = options.reconfigure
    ? "RigLock Reconfigure - Local Only · Zero Telemetry"
    : "RigLock Init - Local Only · Zero Telemetry";

  if (!interactive) {
    const modelStatus = checkModels();
    if (modelStatus) return modelStatus;
    console.log();
    console.log(`  ${pal.pill(" RigLock v0.3.0 ")}  ${pal.gray(headerTitle)}`);
    console.log(`  ${pal.rail("│")}`);
    console.log(`  ${pal.accent("●")}  ${pal.accent("Step 1/5")}  ${pal.bold("Workspace, Host & Reply Language")}`);
    console.log(`  ${pal.green("✓")}  Target: ${targetDir} · Host: ${host} · Language: ${userLanguage}`);
    console.log(`  ${pal.rail("│")}`);
    console.log(`  ${pal.accent("●")}  ${pal.accent("Step 2/5")}  ${pal.bold("Local Environment & Subscription Scan")}`);
    console.log(`  ${pal.rail("│")}  ${pal.gray("100% local · zero telemetry · keys never read")}`);
    console.log(`  ${pal.green("✓")}  Confirmed providers: ${providers.length ? providers.join(", ") : "none (gate-only)"}`);
    console.log(`  ${pal.rail("│")}`);

    const { data: solved } = runRiglockJson<SolvedOutput>([
      "solve",
      ...routingArgs(),
      "--cost-profile",
      costProfile,
      "--providers",
      ...providers,
    ]);
    console.log(`  ${pal.accent("●")}  ${pal.accent("Step 3/5")}  ${pal.bold("Deterministic Tier Routing")}`);
    for (const line of formatRoutingLines(solved, pal)) {
      console.log(`  ${pal.rail("│")}  ${line}`);
    }
    console.log(`  ${pal.green("✓")}  Routing locked (${solved.mode}, ${solved.cost_profile})`);
    console.log(`  ${pal.rail("│")}`);

    const installHook = options.installHook ?? false;
    const { data: applied } = runRiglockJson<ApplyOutput>(
      buildApplyArgs(host, targetDir, userLanguage, solved, installHook, options, preserveManifest),
    );

    console.log(`  ${pal.accent("●")}  ${pal.accent("Step 4/5")}  ${pal.bold(options.dryRun ? "Dry-Run Simulation (no files written)" : "Non-Invasive Installation")}`);
    if (options.dryRun) {
      for (const act of applied.planned_actions ?? []) {
        console.log(`  ${pal.rail("│")}  [dry-run] ${act}`);
      }
      console.log(`  ${pal.rail("│")}  [dry-run] No target configuration files modified`);
      console.log(`  ${pal.green("✓")}  Dry-run complete (no target configuration files modified)`);
    } else {
      console.log(`  ${pal.rail("│")}  Rendered ${applied.adapter?.written_files.length ?? 0} managed file(s) for ${host}`);
      const preservedCount = applied.adapter?.preserved_user_files?.length ?? 0;
      if (preservedCount > 0) {
        console.log(`  ${pal.yellow("●")}  ${pal.yellow(`Preserved ${preservedCount} existing user file(s) (pass --force to overwrite)`)}`);
      }
      if (applied.hook) {
        console.log(`  ${pal.rail("│")}  Git pre-commit hook: ${applied.hook.action}`);
      } else if (applied.is_git_repo) {
        console.log(`  ${pal.rail("│")}  Git pre-commit hook: hook-free mode (run 'riglock check' manually or in CI)`);
      }
      console.log(`  ${pal.green("✓")}  Installation complete`);
    }
    console.log(`  ${pal.rail("│")}`);

    const doc = runDoctorChecks(applied, targetDir, Boolean(options.dryRun), pal);
    console.log(`  ${pal.accent("●")}  ${pal.accent("Step 5/5")}  ${pal.bold("Health Check (riglock doctor)")}`);
    for (const line of doc.lines) {
      console.log(`  ${pal.rail("│")}  ${line}`);
    }
    console.log(`  ${pal.green("✓")}  Doctor status: ${doc.status}`);
    if (!options.dryRun) {
      console.log(`  ${pal.gray("ℹ")}  Auto-update is ON (minor/patch only). Disable: riglock config set auto_update false`);
    }
    console.log(`  ${pal.green("└")}  ${pal.green(options.dryRun ? "RigLock dry-run finished." : "RigLock is ready.")}`);
    console.log();
    return doc.status === "fail" ? 1 : 0;
  }

  p.intro(`${pal.pill(" RigLock v0.3.0 ")}  ${pal.gray(headerTitle)}`);

  if (offerExtras) {
    try {
      const updFlags = ["upgrade", "--check", "--cached", "--json", ...(options.catalogFlags?.includes("--offline") ? ["--offline"] : [])];
      const { data: upd } = runRiglockJson<{ current?: string; latest?: string | null; update_available?: boolean; tier?: string; install_method?: string }>(updFlags, true);
      if (upd.update_available && upd.latest) {
        const isMajor = upd.tier === "major";
        const labelPrefix = isMajor ? "Major update available" : "Update available";
        const action = await p.select({
          message: `${labelPrefix} (${upd.current ?? "0.3.0"} -> ${upd.latest})`,
          initialValue: "skip",
          options: [
            { value: "update", label: `Update now (${upd.current ?? "0.3.0"} -> ${upd.latest})` },
            { value: "skip", label: "Skip for now" },
          ],
        });
        if (action === "update") {
          const upgradeArgs = isMajor
            ? ["upgrade", "--self", "--accept-major", upd.latest]
            : ["upgrade", "--self", "--yes"];
          const res = runRiglockInTerminal(upgradeArgs);
          if (res === 0) {
            p.log.success(`Upgraded to ${upd.latest}. Restart riglock to use the new version.`);
          } else {
            p.log.warn("Upgrade did not complete. Continuing with current version.");
          }
        }
      }
    } catch {
      // Update check failure must never block interactive setup.
    }
  }

  const targetAns = await p.text({
    message: "Step 1/5 · Workspace / target directory",
    initialValue: targetDir,
  });
  if (p.isCancel(targetAns)) {
    p.cancel("Setup cancelled.");
    return 1;
  }
  targetDir = resolve(String(targetAns));

  const hostAns = await p.select({
    message: "Step 1/5 · Target host runtime",
    initialValue: host,
    options: (Object.keys(HOST_LABELS) as HostName[]).map((h) => ({
      value: h,
      label: HOST_LABELS[h] + (detectedHosts.includes(h) && h !== "generic" ? " [detected]" : ""),
    })),
  });
  if (p.isCancel(hostAns)) {
    p.cancel("Setup cancelled.");
    return 1;
  }
  host = hostAns as HostName;

  const langAns = await p.select({
    message: "Step 1/5 · User-reply language",
    initialValue: userLanguage,
    options: [
      { value: "English", label: "English" },
      { value: "Chinese (zh-CN)", label: "Chinese (zh-CN)" },
      { value: "Follow user", label: "Follow user" },
    ],
  });
  if (p.isCancel(langAns)) {
    p.cancel("Setup cancelled.");
    return 1;
  }
  userLanguage = String(langAns);
  const modelStatus = checkModels();
  if (modelStatus) return modelStatus;

  p.log.info(
    `Step 2/5 · Local Environment (${pal.gray("100% local · zero telemetry · keys never read")})\n` +
      `Python ${envInfo.python.version} · Git: ${envInfo.tools.git.version ?? "not found"}`
  );

  const provAns = await p.multiselect({
    message: "Step 2/5 · Confirm available subscriptions / API providers",
    initialValues: providers,
    required: false,
    options: PROVIDER_OPTIONS,
  });
  if (p.isCancel(provAns)) {
    p.cancel("Setup cancelled.");
    return 1;
  }
  const selectedProviders = provAns as string[];
  if (providers.length !== selectedProviders.length || providers.some((provider) => !selectedProviders.includes(provider))) {
    preserveManifest = false;
  }
  providers = selectedProviders;

  let { data: solved } = runRiglockJson<SolvedOutput>([
    "solve",
    ...routingArgs(),
    "--cost-profile",
    costProfile,
    "--providers",
    ...providers,
  ]);
  p.note(formatRoutingLines(solved, pal).join("\n"), "Step 3/5 · Deterministic Tier Routing");

  const routeAction = await p.select({
    message: "Step 3/5 · Routing decision",
    options: [
      { value: "accept", label: "Accept recommended routing" },
      { value: "lean", label: "Switch to lean cost profile" },
      { value: "full", label: "Switch to full cost profile" },
      { value: "single", label: "Fold to Single-Vendor" },
    ],
  });
  if (p.isCancel(routeAction)) {
    p.cancel("Setup cancelled.");
    return 1;
  }
  if (routeAction === "lean" || routeAction === "full") {
    preserveManifest = false;
    costProfile = routeAction;
    solved = runRiglockJson<SolvedOutput>(["solve", "--cost-profile", costProfile, "--providers", ...providers]).data;
  } else if (routeAction === "single") {
    preserveManifest = false;
    const [primaryProvider] = providers;
    const primary = primaryProvider ? [primaryProvider] : ["anthropic"];
    solved = runRiglockJson<SolvedOutput>(["solve", "--cost-profile", costProfile, "--providers", ...primary]).data;
  }

  let installHook = options.installHook;
  if (installHook === undefined) {
    const hookChoice = await p.select({
      message: "Step 4/5 · Git pre-commit guardrail mode",
      initialValue: "manual",
      options: [
        {
          value: "manual",
          label: "Manual / CI only (Recommended — zero Git hooks touched; run 'riglock check' anytime)",
        },
        {
          value: "hook",
          label: "Opt-in pre-commit hook (Non-invasive chaining; preserves Husky/Lefthook, byte-restored on uninstall)",
        },
      ],
    });
    if (p.isCancel(hookChoice)) {
      p.cancel("Setup cancelled.");
      return 1;
    }
    installHook = hookChoice === "hook";
  }

  const spin = p.spinner();
  spin.start(options.dryRun ? "Step 4/5 · Simulating dry-run..." : "Step 4/5 · Installing RigLock...");
  const { data: applied } = runRiglockJson<ApplyOutput>(
    buildApplyArgs(host, targetDir, userLanguage, solved, installHook, options, preserveManifest),
  );
  spin.stop(options.dryRun ? "[dry-run] No target configuration files modified" : "Installation complete");

  if (offerExtras && !envInfo.tools.bitelock.available) {
    const install = await p.confirm({ message: "Optional: Install BiteLock Rust spine now?", initialValue: false });
    if (install === true) await runOptionalAction("_install_bitelock");
  }

  if (offerExtras) {
    const autoUpd = await p.confirm({
      message: "Keep automatic updates enabled? (opt out anytime via 'riglock config set auto_update false')",
      initialValue: true,
    });
    if (!p.isCancel(autoUpd) && autoUpd === false) {
      runRiglockInTerminal(["config", "set", "auto_update", "false"]);
    }
  }

  const doc = runDoctorChecks(applied, targetDir, Boolean(options.dryRun), pal);
  p.note(doc.lines.join("\n"), `Step 5/5 · Doctor (${doc.status})`);

  if (offerExtras && doc.status !== "fail") {
    const star = await p.confirm({ message: "Optional: Star Wilson1030/riglock (and BiteLock) on GitHub?", initialValue: false });
    if (star === true) await runOptionalAction("_star_riglock");
  }

  p.outro(
    `${pal.green(options.dryRun ? "RigLock dry-run finished." : "RigLock is ready.")}\n` +
      `  ${pal.accent("▸")} ${pal.bold("riglock check")}        Run 0-token staged checks manually or in CI\n` +
      `  ${pal.accent("▸")} ${pal.bold("riglock demo")}         Run isolated 0-token gate demo\n` +
      `  ${pal.accent("▸")} ${pal.bold("riglock doctor")}       Verify hooks, manifest, HMAC key, and spine\n` +
      `  ${pal.accent("▸")} ${pal.bold("riglock reconfigure")}  Update providers or host`
  );
  return doc.status === "fail" ? 1 : 0;
}
