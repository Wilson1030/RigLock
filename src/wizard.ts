import * as p from "@clack/prompts";
import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { resolve } from "node:path";
import { runRiglockJson } from "./python.js";
import { Palette, ThemeName, createPalette } from "./theme.js";

export type HostName = "orca" | "claude-code" | "codex" | "cursor" | "generic";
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
  adapter?: { written_files: string[] };
  hook?: { action: string } | null;
  exclude?: { action: string } | null;
}

const KEY_TO_PROVIDER: Record<string, string> = {
  ANTHROPIC_API_KEY: "anthropic",
  OPENAI_API_KEY: "openai",
  GEMINI_API_KEY: "gemini",
  XAI_API_KEY: "xai",
  DEEPSEEK_API_KEY: "deepseek",
  OPENROUTER_API_KEY: "openrouter",
};

const CLI_TO_PROVIDER: Record<string, string> = {
  claude: "anthropic",
  codex: "openai",
  gemini: "gemini",
  antigravity: "gemini",
  pi: "deepseek",
  opencode: "openrouter",
  grok: "xai",
};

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
  generic: "Generic (AGENTS.md)",
};

function inferProviders(envInfo: DetectOutput): string[] {
  const found: string[] = [];
  for (const [k, present] of Object.entries(envInfo.api_keys)) {
    const prov = KEY_TO_PROVIDER[k];
    if (present && prov && !found.includes(prov)) {
      found.push(prov);
    }
  }
  for (const [cli, info] of Object.entries(envInfo.clis)) {
    const prov = CLI_TO_PROVIDER[cli];
    if (info.available && prov && !found.includes(prov)) {
      found.push(prov);
    }
  }
  return found;
}

function resolvePreset(preset: PresetName, detected: string[]): string[] {
  if (preset === "gate-only") return [];
  if (preset === "single") return detected.length > 0 ? [detected[0]] : ["anthropic"];
  if (preset === "dual") {
    const eng = detected.filter((x) => x !== "xai");
    if (eng.length >= 2) return eng.slice(0, 2);
    if (eng.length === 1) return [eng[0], eng[0] === "openai" ? "anthropic" : "openai"];
    return ["anthropic", "openai"];
  }
  return detected;
}

function smartDefaultTarget(host: HostName, explicit?: string): string {
  if (explicit) return resolve(explicit);
  const cwd = process.cwd();
  if (existsSync(resolve(cwd, ".git"))) return cwd;
  if (host === "orca") return resolve(homedir(), ".orca", "bots", "riglock-coordinator");
  return cwd;
}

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

function loadExistingManifest(targetDir: string, host: HostName): Record<string, unknown> {
  const dept = resolve(targetDir, host === "orca" ? "dept" : ".riglock");
  const manifestPath = resolve(dept, "manifest.json");
  if (!existsSync(manifestPath)) return {};
  try {
    return JSON.parse(readFileSync(manifestPath, "utf-8")) as Record<string, unknown>;
  } catch {
    return {};
  }
}

export async function runNodeWizard(options: WizardOptions): Promise<number> {
  const pal = createPalette(options.theme ?? "blue", Boolean(options.noColor));
  const interactive = !options.yes && Boolean(process.stdin.isTTY) && Boolean(process.stdout.isTTY);

  const envArgs = ["detect"];
  if (options.targetDir) envArgs.push("--cwd", resolve(options.targetDir));
  const { data: envInfo } = runRiglockJson<DetectOutput>(envArgs);

  const detectedHosts = envInfo.hosts?.length > 0 ? envInfo.hosts : (["generic"] as HostName[]);
  let host: HostName = options.host ?? detectedHosts[0];
  let targetDir = smartDefaultTarget(host, options.targetDir);
  const existing = options.reconfigure ? loadExistingManifest(targetDir, host) : {};
  let userLanguage = options.userLanguage ?? "English";
  const langMandate = existing.language_mandate as { user_facing?: string } | undefined;
  if (!options.userLanguage && langMandate?.user_facing) {
    userLanguage = langMandate.user_facing;
  }

  let providers = resolvePreset(options.preset ?? "auto", inferProviders(envInfo));
  let costProfile: CostProfile = options.costProfile ?? "balanced";

  const headerTitle = options.reconfigure
    ? "RigLock Reconfigure - Local Only · Zero Telemetry"
    : "RigLock Init - Local Only · Zero Telemetry";

  if (!interactive) {
    // Non-interactive left-axis summary matching Python wizard
    console.log();
    console.log(`  ${pal.pill(" RigLock v0.1.0 ")}  ${pal.gray(headerTitle)}`);
    console.log(`  ${pal.gray("│")}`);
    console.log(`  ${pal.accent("●")}  ${pal.accent("Step 1/5")}  ${pal.bold("Workspace, Host & Reply Language")}`);
    console.log(`  ${pal.green("✓")}  Target: ${targetDir} · Host: ${host} · Language: ${userLanguage}`);
    console.log(`  ${pal.gray("│")}`);
    console.log(`  ${pal.accent("●")}  ${pal.accent("Step 2/5")}  ${pal.bold("Local Environment & Subscription Scan")}`);
    console.log(`  ${pal.gray("│")}  ${pal.gray("100% local · zero telemetry · keys never read")}`);
    console.log(`  ${pal.green("✓")}  Confirmed providers: ${providers.length ? providers.join(", ") : "none (gate-only)"}`);
    console.log(`  ${pal.gray("│")}`);

    const { data: solved } = runRiglockJson<SolvedOutput>([
      "solve",
      "--cost-profile",
      costProfile,
      "--providers",
      ...providers,
    ]);
    console.log(`  ${pal.accent("●")}  ${pal.accent("Step 3/5")}  ${pal.bold("Deterministic Tier Routing")}`);
    for (const line of formatRoutingLines(solved, pal)) {
      console.log(`  ${pal.gray("│")}  ${line}`);
    }
    console.log(`  ${pal.green("✓")}  Routing locked (${solved.mode}, ${solved.cost_profile})`);
    console.log(`  ${pal.gray("│")}`);

    const applyArgs = [
      "apply",
      "--host",
      host,
      "--target-dir",
      targetDir,
      "--user-language",
      userLanguage,
      "--solved-json",
      JSON.stringify(solved),
    ];
    if (options.dryRun) applyArgs.push("--dry-run");
    const { data: applied } = runRiglockJson<ApplyOutput>(applyArgs);

    console.log(`  ${pal.accent("●")}  ${pal.accent("Step 4/5")}  ${pal.bold(options.dryRun ? "Dry-Run Simulation (no files written)" : "Non-Invasive Installation")}`);
    if (options.dryRun) {
      for (const act of applied.planned_actions ?? []) {
        console.log(`  ${pal.gray("│")}  [dry-run] ${act}`);
      }
      console.log(`  ${pal.green("✓")}  Dry-run complete (0 files modified)`);
    } else {
      console.log(`  ${pal.gray("│")}  Rendered ${applied.adapter?.written_files.length ?? 0} managed file(s) for ${host}`);
      console.log(`  ${pal.green("✓")}  Installation complete`);
    }
    console.log(`  ${pal.gray("│")}`);

    const docArgs = ["doctor"];
    if (existsSync(resolve(targetDir, ".git"))) docArgs.push("--repo", targetDir);
    if (!options.dryRun && existsSync(applied.manifest_path)) docArgs.push("--manifest", applied.manifest_path);
    const { data: doc } = runRiglockJson<DoctorOutput>(docArgs, true);
    console.log(`  ${pal.accent("●")}  ${pal.accent("Step 5/5")}  ${pal.bold("Health Check (riglock doctor)")}`);
    for (const chk of doc.checks) {
      const g = chk.status === "ok" ? pal.green("✓") : chk.status === "warn" ? pal.yellow("●") : pal.red("●");
      console.log(`  ${pal.gray("│")}  ${g} ${chk.name.padEnd(10)} ${chk.detail}`);
    }
    console.log(`  ${pal.green("✓")}  Doctor status: ${doc.status}`);
    console.log(`  ${pal.green("└")}  ${pal.green(options.dryRun ? "RigLock dry-run finished." : "RigLock is ready.")}`);
    console.log();
    return 0;
  }

  // Interactive Clack TUI
  p.intro(`${pal.pill(" RigLock v0.1.0 ")}  ${pal.gray(headerTitle)}`);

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
  providers = provAns as string[];

  let { data: solved } = runRiglockJson<SolvedOutput>([
    "solve",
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
    costProfile = routeAction;
    solved = runRiglockJson<SolvedOutput>(["solve", "--cost-profile", costProfile, "--providers", ...providers]).data;
  } else if (routeAction === "single") {
    const primary = providers.length ? [providers[0]] : ["anthropic"];
    solved = runRiglockJson<SolvedOutput>(["solve", "--cost-profile", costProfile, "--providers", ...primary]).data;
  }

  const spin = p.spinner();
  spin.start(options.dryRun ? "Step 4/5 · Simulating dry-run..." : "Step 4/5 · Installing RigLock...");
  const applyArgs = [
    "apply",
    "--host",
    host,
    "--target-dir",
    targetDir,
    "--user-language",
    userLanguage,
    "--solved-json",
    JSON.stringify(solved),
  ];
  if (options.dryRun) applyArgs.push("--dry-run");
  const { data: applied } = runRiglockJson<ApplyOutput>(applyArgs);
  spin.stop(options.dryRun ? "Dry-run complete (0 files modified)" : "Installation complete");

  const docArgs = ["doctor"];
  if (existsSync(resolve(targetDir, ".git"))) docArgs.push("--repo", targetDir);
  if (!options.dryRun && existsSync(applied.manifest_path)) docArgs.push("--manifest", applied.manifest_path);
  const { data: doc } = runRiglockJson<DoctorOutput>(docArgs, true);

  const docLines = doc.checks.map((chk) => {
    const g = chk.status === "ok" ? pal.green("✓") : chk.status === "warn" ? pal.yellow("●") : pal.red("●");
    return `${g} ${chk.name.padEnd(10)} ${chk.detail}`;
  });
  p.note(docLines.join("\n"), `Step 5/5 · Doctor (${doc.status})`);

  p.outro(
    `${pal.green(options.dryRun ? "RigLock dry-run finished." : "RigLock is ready.")}\n` +
      `  ${pal.accent("▸")} ${pal.bold("riglock demo")}         Run isolated 0-token gate demo\n` +
      `  ${pal.accent("▸")} ${pal.bold("riglock doctor")}       Verify hooks, manifest, HMAC key, and spine\n` +
      `  ${pal.accent("▸")} ${pal.bold("riglock reconfigure")}  Update providers or host`
  );
  return 0;
}
