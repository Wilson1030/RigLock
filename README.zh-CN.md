<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/header-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/header-light.svg">
  <img src="assets/header-light.svg" alt="RigLock — Stop coding agents from approving their own edits." width="100%">
</picture>

[English](./README.md) | 简体中文 · [快速开始](#安装) · [故障模式](docs/FAILURE_MODES.md) · [GitHub Action](#在-github-actions-中使用5-行配置) · [官网](https://wilson1030.github.io/riglock/)

[![CI](https://github.com/wilson1030/riglock/actions/workflows/ci.yml/badge.svg?style=flat-square)](https://github.com/wilson1030/riglock/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/wilson1030/riglock?style=flat-square)](https://github.com/wilson1030/riglock/releases/latest)
[![npm](https://img.shields.io/npm/v/@wilson1030/riglock?style=flat-square)](https://www.npmjs.com/package/@wilson1030/riglock)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/trust-flow-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/trust-flow-light.svg">
  <img src="assets/trust-flow-light.svg" alt="RigLock trust boundary: Coordinator -> Author Worktree -> Cold-Start Verifier (A != V) -> ci-verify -> Merge" width="100%">
</picture>

</div>

https://github.com/user-attachments/assets/b8390b1c-6338-4d9a-a7ce-853e0f011a4d

**示例仓库基准**（`riglock benchmark --json`）：相对未切片基线提示字节比 **4.49x 最大 / 6.63x 平均** · **0** 次人工干预 · **0** 协调器 Token *（仅代表示例基准仓库实测值，详参下方说明）*。

```sh
npx @wilson1030/riglock demo   # 5 秒离线演示，零 API Key
npx @wilson1030/riglock check  # 零 Token 静态检查，零写入
```

### 在 GitHub Actions 中使用（5 行配置）

在 Linux、macOS 或 Windows Runner 上直接运行零 Token 静态护栏（`mode: check`）或 PR 证明包校验（`mode: ci-verify`），无需从 PyPI 或 npm 安装依赖。建议使用浮动 minor 标签 `@v0.3`（仅跟随 `0.3.x` 补丁），或固定精确版本 `@v0.3.2`：

```yaml
- uses: Wilson1030/RigLock@v0.3
  with:
    mode: check        # 默认：零 Token 静态护栏
    # mode: ci-verify  # 在 PR 中校验 riglock-proof-v1 证明包
    # update-notice: "true"  # 可选：2s 只读 npm 检查 -> GITHUB_STEP_SUMMARY + ::notice::
```

<details>
<summary>可选：固定版本时配合 Dependabot 自动提 PR</summary>

```yaml
# .github/dependabot.yml
version: 2
updates:
  - package-ecosystem: "github-actions"
    directory: "/"
    schedule:
      interval: "weekly"
```

</details>

三个可复现的失效模式对比与验证命令见 [docs/FAILURE_MODES.md](docs/FAILURE_MODES.md)。

写代码的 Agent 经常自己改完自己验收、上下文一长就跳过检查，或者拿最贵的模型干最琐碎的活。RigLock 根据你已订阅的模型服务商把任务确定性地路由到 8 个层级，强制冷启动独立验证（作者派发不能自审通过），并以**零强制 Git Hook** 运行零 Token 静态检查（手动、CI 或通过 `--with-hook` 主动接入）。默认零遥测；轻量的只读版本检查与默认开启的自动更新可随时通过 `riglock config set auto_update false`、`RIGLOCK_NO_UPDATE_CHECK=1` 或 `--offline` 关闭。

## 安装

环境要求：**Python 3.10+** 和 **Git**。Node.js 18+ 为可选项，用于运行基于 `@clack/prompts` 的交互式终端界面；如果没有安装 Node.js，RigLock 会自动回退到零依赖的 Python ANSI 向导。

使用 Node.js 18+ 一键初始化：

```sh
npx @wilson1030/riglock init
# 或全局安装
npm install -g @wilson1030/riglock
```

可以先运行零 Key 离线演示（在临时 Git 仓库中完成 `bootstrap`、高风险升级拦截、防自审拒绝、生成 `riglock-proof-v1` 证明包以及 `ci-verify` 校验，全程不到 5 秒）：

```sh
npx @wilson1030/riglock demo
```

macOS / Linux 一键安装：

```sh
curl -fsSL https://raw.githubusercontent.com/Wilson1030/RigLock/main/install.sh | sh
```

Windows（PowerShell 5.1+ 或 7+）一键安装：

```powershell
powershell -NoProfile -ExecutionPolicy ByPass -c "irm https://raw.githubusercontent.com/Wilson1030/RigLock/main/install.ps1 | Out-String | iex"
```

在写入任何文件前，可以先运行 `riglock init --yes --dry-run`（或 `python3 -B init.py --yes --dry-run`）预览将要改动的内容。Windows、macOS、Linux、与 Husky 共存以及升级说明请参考 [docs/INSTALL.md](docs/INSTALL.md)。

交互式初始化在应用配置后，会提供两个默认选“否”的可选项：安装可选的 BiteLock 二进制文件，或在 GitHub 上给项目点 Star。这两个操作在联网访问 GitHub 前都需要你明确同意。使用 `--yes`、`--dry-run` 或在非交互式终端下运行时，都不会弹出这两个提示。

<details>
<summary>手动下载校验压缩包，或从源码克隆运行</summary>

从 [GitHub Releases](https://github.com/Wilson1030/RigLock/releases/tag/v0.3.2) 下载 `riglock-v0.3.2.tar.gz`（macOS/Linux）或 `riglock-v0.3.2.zip`（Windows）以及 `SHA256SUMS.txt`。

```sh
# macOS / Linux
sha256sum -c SHA256SUMS.txt --ignore-missing
tar -xzf riglock-v0.3.2.tar.gz && cd riglock-v0.3.2
./install.sh
```

```powershell
# Windows (PowerShell)
Get-FileHash -Algorithm SHA256 .\riglock-v0.3.2.zip
Expand-Archive .\riglock-v0.3.2.zip -DestinationPath .
cd riglock-v0.3.2
.\install.ps1
```

也可以直接克隆仓库运行，不需要 npm 依赖：

```sh
git clone https://github.com/Wilson1030/RigLock.git
cd riglock
python3 -B init.py
```

</details>

## 支持的宿主与 Agent

| 宿主 / Agent | 托管入口文件 | 状态与清单 | Skills 目录 |
| :--- | :--- | :--- | :--- |
| **xAI Grok** (`grok`) | `AGENTS.md` | `.riglock/manifest.json` | `.agents/skills/` |
| **Orca** | `SOUL.md` + `dept/CHARTER.md` | `dept/manifest.json` | `dept/skills/` |
| **Claude Code** | `CLAUDE.md` | `.riglock/manifest.json` | `.claude/skills/` |
| **Codex CLI** | `AGENTS.md` | `.riglock/manifest.json` | `.agents/skills/` |
| **Cursor** | `.cursor/rules/riglock.mdc` | `.riglock/manifest.json` | — |
| **Gemini / Antigravity** | `AGENTS.md` | `.riglock/manifest.json` | `.agents/skills/` |
| **DeepSeek / Pi** | `AGENTS.md` | `.riglock/manifest.json` | `.agents/skills/` |
| **Generic** | `AGENTS.md` | `.riglock/manifest.json` | — |

仓库里原有的宿主配置文件（`AGENTS.md`、`CLAUDE.md`、`.cursor/rules/riglock.mdc` 以及已有的 skills）会自动保留，除非显式传入 `--force`。

## 订阅降级矩阵

RigLock 会把你已确认的模型服务商确定性地映射到 8 个层级，具体运行模式取决于可用工程类服务商的数量。Grok 可用时默认负责外部调研层，只有在它是唯一配置的服务商时才算作工程类服务商。输入顺序不会影响最终路由方案。

| 工程类服务商数量 | 路由模式 | 验证边界 |
| :--- | :--- | :--- |
| **3+**（例如 Anthropic + OpenAI + Gemini + DeepSeek） | `full-heterogeneous` | 跨厂商盲审 + 独立的轻量构建与侦察层 |
| **2**（例如 OpenAI + Gemini） | `dual-vendor` | 保留跨厂商盲审；轻量构建与侦察层共用 |
| **1**（单一服务商） | `single-vendor` | 强制冷启动隔离（`author_dispatch_id != verifier_dispatch_id`） |
| **0**（无 LLM 服务商） | `gate-only` | 启用零 Token 的确定性 Git 与静态质量门禁 |

![RigLock 第 3 步确定性分层路由预览](assets/wizard.png)

## 架构概览

新生成的 manifest 会在 `ped_version` 中保留兼容性的架构版本字段（为向后兼容保留），在 `version` 中记录包版本；升级时会保留用户原有的 manifest。

关于单角色路由、重复派发检测、紧凑源码切片、固定版本审查交接以及可选的按模型统计，详见 [RigLock 工作流](docs/ARCHITECTURE.md#riglock-workflow)。

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/architecture.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/architecture-light.svg">
  <img src="assets/architecture-light.svg" alt="RigLock 端到端执行与治理流程" width="100%">
</picture>

### 常驻协调器与 8 层分级架构

每条编排工作流只有一个常驻协调器（`TIER_ORCHESTRATE`），负责和开发者对齐需求与验收标准、拆分互不冲突的子任务、安排共享改动的顺序，并掌握 HMAC 签名和最终合并权限。运行目标是**每个任务 2–4 轮协调器交互**。机械检查和修复诊断全部由本地脚本以零 LLM Token 完成，因此协调器可以直接派发 Worker，不需要额外的 LLM 中间管理层。Worker 按需启动，只拿任务相关的最小上下文，并在一次性的隔离 Git worktree 中运行。`gate-only` 模式不需要协调器。

| 层级 | 职责 | 并发规则 | Token 与审批边界 |
| :--- | :--- | :--- | :--- |
| `TIER_ORCHESTRATE` | 与人类对齐范围、定义验收标准、派发任务、签署凭证并批准合并。 | 每条工作流仅一个常驻协调器。 | 将需求对齐与合并权限集中在一个会话内，位于 Worker 的 worktree 之外。 |
| `TIER_RECON` | 调研陌生仓库或检索笔记库上下文，返回关键发现。 | 只读；任务独立时可并行。 | 为构建者提供聚焦的上下文切片，避免重复探索。 |
| `TIER_BUILD_LIGHT` | 修改文档、配置、JSON/YAML 或格式调整；执行受限的 Strike-1 局部修复。 | 互不重叠的编辑可并行；修复任务在同一通道内紧跟失败检查执行。 | 使用精简的门禁诊断信息，在可用时优先选用低成本模型。 |
| `TIER_BUILD` | 在确定性上下文切片完成后，实现明确范围内的代码改动。 | 文件与契约互不重叠时可并行。 | 限制实现阶段的上下文体积；作者不能独立验证自己的派发。 |
| `TIER_CORE` | 修改共享 Schema、公开 API 或紧耦合的核心逻辑。 | 对共享契约强制串行。 | 避免冲突修改和反复集成返工。 |
| `TIER_VERIFY` | 依据审计简报，从冷启动独立复测高风险候选改动。 | 在候选改动通过门禁后运行；相互独立且已锁定版本的候选可并行验证。 | 即使在单厂商模式下也强制要求 `author_dispatch_id != verifier_dispatch_id`。 |
| `TIER_AUDIT` | 锁定高风险红测、质疑前置假设，或执行冷启动 Strike-2 救援。 | 按需触发；救援在同一任务 Strike-1 之后执行。 | 仅在风险高或反复失败时动用更深层推理；高风险路径下救援作者仍需独立验证者复核。 |
| `TIER_RESEARCH_EXTERNAL` | 在明确需要时收集外部资料与证据。 | 按需触发；独立问题可并行。 | 将外部调研上下文隔离在默认工程路径之外。 |

本地门禁通过后，低风险的 Oracle-Direct 路径只需要确定性证据即可由协调器批准；高风险路径则会追加一名冷启动验证者，并在合并到 `main` 前于外部协调器的 HMAC 边界校验签名证据。如果门禁失败，紧凑的 Strike-1 修复或冷启动 Strike-2 救援必须重新通过门禁；触发 Strike-3 则停止自动重试。更多关于宿主、worktree 和 Hook 契约的细节，见 [RigLock 架构文档](docs/ARCHITECTURE.md)；可复现失效模式见 [docs/FAILURE_MODES.md](docs/FAILURE_MODES.md)。

## 核心工程设计

### 1. 冷启动防自审与协调器 HMAC 信任边界

写代码的人已经带入了实现时的假设，很难像旁观者一样挑刺。RigLock 的流程会把验证交给另一个冷启动派发（`riglock task prompt --role verify` 会剥离作者重试/Shot-1 修复对话），只要发现 `author_dispatch_id == verifier_dispatch_id` 就直接拒绝通过结果。协调器使用 HMAC-SHA256 对派发元数据和验收结论绑定签名，密钥存放在所有 Git 仓库和 worktree 之外，Worker 无法改动或提交它。即使不通过 Orca 运行，RigLock 也会强制执行这条路径边界。

**验证者工件碰撞门禁（`VERIFIER_COLLISION_IDENTICAL_BYTES`）：** 当同一任务或批次收集多份验证者判决工件时（`riglock ci-verify --verifier-artifact ...`、`riglock verify-batch` 或 `TaskManager.verify(..., verifier_artifacts=...)`），RigLock 会对原始序列化字节执行成对精确相等检查（二进制读取，不做解码、去空白或 JSON 重序列化），并配合非空守卫（`VERIFIER_ARTIFACT_EMPTY`）和不可读检查（`VERIFIER_ARTIFACT_UNREADABLE`）。任意两份非空工件逐字节相同即失败关闭（退出码 `1`，`proof_valid=false`），同时保持 `riglock-proof-v1` schema 完全不变。该门禁借鉴自 [`@inkandchoice`](https://github.com/PvPro2008/interactive-stories)（`PvPro2008/interactive-stories`）公开的盲评分仪器纪律：run9 中由"同一证据字节一致性检查"抓到的 runtime 会话碰撞（[`audit/SYNTHESIS.md`](https://pvpro2008.github.io/interactive-stories/audit/SYNTHESIS.md)），以及禁令压缩审计（[`audit/run9/FP1_GATE_PINNING.md`](https://pvpro2008.github.io/interactive-stories/audit/run9/FP1_GATE_PINNING.md)）。文中的 14/14 禁令压缩观察仅限于该研究冻结的 16 条目语料与编码规程，仅作为"比较原始序列化字节而非解释后字段"的经验动机引用，不表述为普适定律。

### 2. 零 Token 护栏优先与可选的 BiteLock Rust 核心

对暂存区改动运行 `riglock check`，可以零 Token 拦截确定性违规：Python 语法错误、未使用导入等 `SIMPLICITY_*` AST 规则、反作弊的 skip/断言防护，以及自定义的 `custom_diff_rules`。完整的 `git_gate.py gate` 路径还会额外检查 Python 循环导入、预设的架构边界，以及 CSV、DOCX 和 UI Token 的产物契约；对于符合条件的 Python 改动，其变异探测（mutation probe）会在临时副本中改写变动逻辑并运行指定测试，检验测试是否真能抓住回归。加上 `--spine auto` 后，只要本机存在 BiteLock 二进制文件、策略和凭证，RigLock 就会自动切换到原生 Rust 门禁。详见[与 BiteLock 配合使用](#与-bitelock-配合使用)。

### 3. 上下文消融盲测审计与可选每周膨胀检查

[`context-ablation-audit` 技能](riglock/templates/skills/context-ablation-audit/SKILL.md.tmpl)用来检验写给 Agent 的指令到底值不值得占 Prompt 空间：

1. 用本地脚本清点文档、规则和技能的精确字节数，区分重复信息、可机械强制的规则和需要主观判断的指导。
2. 把能机械检查的要求挪进 lint、类型检查、CI 或测试，删掉只是复述代码或类型的文字。
3. 在跑代表性任务前先定好评分标准和删减规则，对比 A（完整指令）、B（仅领域指令）和 C（极简根指令），把输出匿名交给独立验证者评审，并结合自动化探针打分。
4. 删掉缺失后仍满足删减规则的段落，保留删除后会引发回归的精简指导，并把重复出现的错误沉淀为自动检查。

仓库所有者还可以安排每周一次的零 Token 清点，对比基线标记文档膨胀并在超标时触发审计。清点本身完全在本地运行、可单独使用；盲测评估只在你实际执行时才会调用模型。

### 4. Strike-1 / Strike-2 / Strike-3 熔断与受限复用

触发 Strike-1 时，当前 Worker 会拿到一段精简 JSON（包含出错文件、行号、原因和修复提示）并获得一次本地修复机会。如果再次失败，任务会转交给冷启动的 `TIER_AUDIT` 派发做定向救援。触发 Strike-3 则停止自动重试，把失败现场交回协调器或开发者处理，防止卡死的任务无限烧额度。

### 5. 按需加载技能与零 Token AST 上下文切片

技能正文平时都留在磁盘上，不常驻 Prompt：在 Orca（`dept/skills/`）里，连摘要都不会放进常驻 Prompt（0 常驻 Token），直到协调器显式挂载；在 Claude Code、Codex 和 Grok（`.claude/skills/`、`.agents/skills/`）里，宿主只在启动时索引一行 frontmatter 摘要用于意图匹配，命中后才按需加载完整的 `SKILL.md`。针对 Python 项目，`context_slice.py` 会从 `.project/FEATURE_MAP.json` 定位受影响的功能，通过 AST 提取相关符号骨架，并在配置的 Token 预算内查找反向调用方，让 Worker 不用把整个模块塞进 Prompt 就能直接动手。

### 6. 按订阅情况降级层级与零强制 Hook

路由求解器会根据已确认的服务商自动分配 8 个层级：3 家及以上支持专职通道；2 家共享轻量构建和侦察能力，同时保持跨厂商验证；1 家则在同厂商内保持作者与验证者派发隔离；0 家则只启用本地门禁。RigLock 不安装任何 Agent 运行时 Hook；你可以手动或在 CI 中运行 `riglock check`，也可以通过 `--with-hook` 主动接入 Git pre-commit 链。

### 7. 启动时更新模型需经所有者确认

启动时，`init`（已有 manifest 时）、`reconfigure` 和 `doctor` 会检查 `manifest.json` 中已配置的服务商。RigLock 只会推荐同一系列的新版本模型，并保留每个层级原本的推理强度（effort）设置。交互式运行支持“全部更新 / 选择更新 / 跳过”，自动化环境只打印提示。你也可以随时运行 `riglock models` 检查或批准更新，或用 `--offline` 跳过服务商探测和公开目录请求。

### 8. 极致优化与 Token 瘦身

挂载 `extreme-optimization` 可以执行一次可量化的专项优化：定位性能瓶颈（`100x-speed`）、清理死代码与多余抽象（`delete-half`）、把历史 Bug 修复转成属性测试（`bugs-to-property-tests`）、证明不变量或构造反例（`prove-or-break-invariants`），或用确定性脚本和 AST 切片压低 Token 消耗（`cut-token-burn`）。

按需运行 `riglock audit-check` 可检查 Agent 文档与代码行数预算：用 `--write-baseline <file>` 记录本地源码基线，再用 `--baseline <file>` 做对比；传入 `--telemetry <file>` 可结合本地合并记录查看近期的 Strike 率、延迟和 Token 消耗。未超阈值时静默退出，超标时输出 JSON 建议并以退出码 2 返回。你可以手动执行，也可以接入自己的定时任务。

## 内置技能（按需加载）

技能正文永远不会常驻在 Prompt 里。在 **Orca**（`dept/skills/`）中，技能在协调器显式挂载或所有者调用前产生 **0 常驻 Token**（连摘要也不加载）。在 **Claude Code / Codex / Grok**（`.claude/skills/`、`.agents/skills/`）中，宿主启动时只读取一行 frontmatter 摘要以便自动发现，匹配到任务时才加载完整的 `SKILL.md`。

- **自定义技能小贴士**：工程与审计类技能建议放在 `dept/skills/`（零摘要开销）；如果你希望某些领域或设计类技能（比如前端 UI/UX 规范）不用点名就能被自动匹配，可以放在宿主的原生技能目录（`.agents/skills/` 或 `.claude/skills/`）。

| 技能 | 适用场景 |
| :--- | :--- |
| `context-ablation-audit` | 对 Agent 指令做 A/B/C 盲测评估，并将可强制执行的规则迁移到 lint 和测试中。 |
| `interrogate` | 在动手写代码前拷问需求文档或代码路径，暴露矛盾点、缺失证据和薄弱的验收条件。 |
| `compound-and-correct` | 把反复踩坑的错误沉淀为确定性测试或静态检查，避免后续再犯。 |
| `deep-trace` | 在修改代码前顺着调用图和数据流追查根因。 |
| `laziness-refactor` | 找出最小可行改动范围，避免顺手做需求之外的重构。 |
| `feature-map-builder` | 构建并校验 `FEATURE_MAP.json`，为零 Token AST 上下文切片提供索引。 |
| `project-intake` | 执行前向所有者完整复述范围、约束与验收标准，确认无偏差后再开工。 |
| `obsidian-vault-lookup` | 按需检索本地 Obsidian 笔记库中的相关资料。 |
| `extreme-optimization` | 按需执行一次性能优化、代码瘦身、回归测试、不变量验证或降 Token 专项任务。 |

## 常用命令

| 命令 | 用途 |
| :--- | :--- |
| `riglock init` | 运行 5 步配置向导（支持 `--yes`、`--dry-run`、`--with-hook`、`--no-hook`、`--preset auto\|dual\|single\|gate-only`、`--theme blue\|purple`、`--no-color`、`--force`） |
| `riglock reconfigure` | 预加载现有 `manifest.json` 并重新运行配置向导 |
| `riglock defaults` | 为 Node 与外部启动器解析向导默认值并以 JSON 返回（支持 `--reconfigure`、`--preset`、`--target-dir`、`--host`、`--user-language`、`--cost-profile`） |
| `riglock apply` | 供 Node 与外部启动器使用的无头非交互式应用（支持 `--host`、`--target-dir`、`--providers`、`--cost-profile`、`--user-language`、`--solved-json`、`--dry-run`、`--with-hook\|--no-hook`、`--force`） |
| `riglock bootstrap` | 初始化 `.riglock/baseline.json`，并根据近期 `git log` 变更/回滚热点和导入扇入生成初始 `.project/FEATURE_MAP.json`（支持 `--repo`、`--force`、`--json`） |
| `riglock demo` | 在临时仓库中运行零 Key 离线端到端治理演示（支持 `--keep-dir`、`--json`） |
| `riglock detect` | 探测本地环境、可用的 Agent CLI 以及 API Key 是否存在（支持 `--cwd`、`--json`） |
| `riglock solve` | 对已确认的 Provider 运行确定性的层级降级求解器（支持 `--providers`、`--cost-profile lean\|balanced\|full`、`--disable-external-research`） |
| `riglock task <subcmd>` | 任务状态机与 worktree 生命周期：`init`、`prompt`（`--role build\|verify`）、`gate`（含同门禁边界崩溃探针）、`verify`、`prove`、`merge`、`status`、`doctor`、`approve`、`abort`、`list` |
| `riglock render` | 从单一契约源渲染 6 份衍生契约文档（支持 `--repo`、`--out-dir`、`--check` 对任意 1 字节漂移报错、`--json`） |
| `riglock confirm` | 校验闭合条件并写入不可变的 `riglock-snapshot-v1` 确认快照（支持 `--repo`、`--out`、`--timeout`、`--json`） |
| `riglock queue <run\|status>` | 基于已确认快照的闭环状态机队列：按 `prerequisites` 与单路径写锁生成确定性就绪批次；清单层级两枪阶梯（Shot 1 用 `TIER_BUILD`/`TIER_BUILD_LIGHT`，仅当 `TIER_CORE`/`TIER_AUDIT` 已启用时才有 Shot 2）；失败后回滚并将其传递依赖标记为未完成（零模型调用）；收尾仅本地合并且用 `riglock render --check` 验证（支持 `--repo`、`--manifest`、`--executor path.py::func`、`--max-tokens`、`--max-bytes`、`--json`） |
| `riglock skeleton init` | 将唯一的 `python-lib` 骨架（`src/` + `tests/` 布局、`.project/FEATURE_MAP.json`、`.riglock/baseline.json`）复制到 `--target`（支持 `--force`、`--json`） |
| `riglock benchmark` | 用确定性模拟 Worker 和零 API Key 运行可复现的 Step 11 多特征闭环基准（支持 `--json`、`--keep`） |
| `riglock ci-verify` | 远端 CI 硬门禁：校验风险升级、AST 断言保留、不变量、架构棘轮、`riglock-proof-v1` 证明包，以及可选的成对验证者工件字节碰撞检查（支持 `--base`、`--head`、`--proof`、`--verifier-artifact`、`--verifier-dispatch-id`、`--json`） |
| `riglock verify-batch` | 对验证者判决工件集合执行成对原始字节碰撞检查（支持 `--artifact PATH\|LABEL:DISPATCH_ID:PATH`、`--dispatch-id`、`--json`） |
| `riglock ratchet <init\|check>` | 维护并检查 `.riglock/baseline.json` 单调架构基线（循环导入、公开 API 签名、最大圈复杂度） |
| `riglock invariant <add\|verify\|check>` | 添加并自验证可移植规则到 `.riglock/invariants/<id>.json`（`red_example` 必挂，`green_example` 必过），并检查仓库文件 |
| `riglock promote` | 将失败模式提升为待验证的不变量或自定义 diff 规则（支持 `--id`、`--pattern`、`--rule-kind regex\|import\|call`、`--target invariant\|custom-diff-rule`、`--path-glob`、`--policy`、`--json`） |
| `riglock mcp` | 零依赖 stdio JSON-RPC 2.0 MCP 服务，暴露 4 个原子工具：`acquire_scope`、`get_sliced_context`、`verify_change`、`record_invariant`（支持 `--repo`） |
| `riglock stats` | 查看本地 ROI 账本：零 Token 护栏、Token/缓存统计、上下文预算以及基于 HMAC 校验账本的实证校准（按 `(provider, role, risk)` 分组，无真实成本记录时 `cost_per_verified_pr` 严格保持 `null`） |
| `riglock check` | 手动或在 CI 中运行零 Token 暂存区检查（`riglock pre-commit` 的别名，支持 `--spine auto\|python\|bitelock`、`--format text\|json`） |
| `riglock doctor` | 检查 Python、Git、护栏模式 / Hook 包装、manifest 结构、HMAC 密钥与检查核心状态 |
| `riglock models check` | 列出已配置层级可用的同系列新模型（支持 `--json`、`--offline`、`--catalog`、`--catalog-url`、`--ttl-hours`、`--no-cache`） |
| `riglock models update` | 交互式批准模型更新，或显式使用 `--yes --tiers TIER_VERIFY`（或 `--tiers all`）；支持同样的目录与离线参数 |
| `riglock upgrade` | 升级 RigLock 包本身（支持 `--check`、`--cached`、`--yes`、`--offline`、`--self`、`--rollback [VERSION]`、`--accept-major VERSION`），或重新渲染宿主模板并保留 `manifest.json`（支持 `--templates`、`--host`、`--target`、`--force`、`--json`） |
| `riglock config <list\|get\|set>` | 查看或修改更新器配置：`update_check`、`auto_update`、`update_notify`、`remind_interval`（如 `24h`）、`pinned_version`（semver 或 `null`）、`notify_language`（`auto\|en\|zh`）（支持 `--json`） |
| `riglock uninstall` | 原样恢复原有的 pre-commit Hook 字节内容与权限，仅移除 RigLock 托管的文件与忽略项 |
| `riglock audit-check` | 检查本地上下文与代码行数预算，可选读取合并遥测；正常时静默退出，超标时输出 JSON 建议并返回退出码 2 |
| `riglock pre-commit` | `riglock check` 对应的目标命令（支持 `--spine auto\|python\|bitelock`、`--format text\|json`） |

CI 和脚本场景也可以直接使用无头 JSON 子命令：`python -B -m riglock detect`、`solve`、`defaults`、`apply`、`bootstrap`、`promote`、`mcp`、`stats`、`task`、`render`、`confirm`、`queue`、`skeleton`、`benchmark`、`ci-verify`、`verify-batch`、`ratchet`、`invariant`、`audit-check`、`models`、`config`、`doctor`、`upgrade`、`uninstall`、`check`、`pre-commit`、`demo`。

<details>
<summary>可选：每周一次的零 Token 上下文膨胀审计（需自行开启 GitHub Actions 定时任务）</summary>

RigLock 不会在你的机器上安装任何 cron 任务、计划任务或后台定时器；不主动配置就不会定时运行。

内置监视器只读取本地文件（`AGENTS.md`、`CLAUDE.md`、`.claude/skills/`、`dept/skills/` 等 Agent 文档体积，以及源码行数；若显式传入 `--telemetry`，再读取本地合并 JSONL），不调用模型，零 Token 开销。可直接运行模块，也可用 CLI 别名：

```sh
python -m riglock.harnesses.context_audit_monitor --repo . --write-baseline .riglock/context-baseline.json
python -m riglock.harnesses.context_audit_monitor --repo . --baseline .riglock/context-baseline.json --json
riglock audit-check --repo . --json   # 同一套审计的 CLI 入口
```

GitHub Actions 每周定时示例：

```yaml
name: context-audit
on: {schedule: [{cron: "0 3 * * 1"}], workflow_dispatch: {}}
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with: {node-version: "20"}
      - run: npx --yes @wilson1030/riglock audit-check --repo . --json
```

退出码：`0` 表示未超阈值，`2` 表示超阈值并给出 JSON 建议，`1` 表示输入读取失败。阈值可调：`--max-doc-bytes`、`--max-single-doc-bytes`、`--max-loc-growth`、`--max-strike-rate`、`--max-latency-ms`、`--max-tokens`；传入 `--telemetry <merge.jsonl>` 可结合本地合并记录检查近期 Strike 率、延迟和 Token 消耗。

</details>


## 闭环队列基准（Step 11）

`riglock benchmark --json` 在 `python-lib` 骨架上用模拟 Worker 运行确定性多特征队列（无需 API Key）。特征场景：`alpha`/`beta` 在同一就绪批次中 Shot 1 通过；`gamma` Shot 1 失败并由更强清单层级（`TIER_CORE`）在 Shot 2 救援；`delta` 两枪均失败并被回滚，其依赖 `epsilon` 被标记为未完成且模型调用为 `0`。

本仓库基准样本的实测数值：

| 指标 | 实测值 |
| :--- | :--- |
| `human_interventions` | `0` |
| `coordinator_tokens` | `0` |
| `max_prompt_bytes` | `5055`（上限 `16384`） |
| `max_calls_per_feature` | `2` |
| `immutable_prefix_byte_identical` | `true` |
| 未切片仓库提示字节（基线） | `22681` |
| RigLock 限流提示字节（最大 / 平均） | `5055` / `3420` |
| 提示字节压缩比，基线 vs RigLock（最大 / 平均） | `4.49x` / `6.63x` |

以上仅为该基准仓库样本的实测比值，绝对字节数会因操作系统与临时路径长度略有差异（Windows 实测 `max_prompt_bytes=5191`、基线 `22721`、平均 `3454`，比值 `4.38x`/`6.58x`），但四项硬性指标与 `immutable_prefix_byte_identical` 完全一致；不声称任何 KV-Cache 折扣或更大仓库上的倍率。

## 与 BiteLock 配合使用

RigLock 的 Git Hook 默认以 `--spine auto` 运行，由内置的零依赖 Python 暂存区检查决定提交能否通过。当 `PATH`（或 `~/.cargo/bin/bitelock`）中安装了 [BiteLock](https://github.com/Wilson1030/bitelock) 且仓库存在 `.project/RISK_POLICY.json` 时，RigLock 会自动委托给原生 Rust 门禁并采信干净的原生结果；如果缺少策略文件、缺少凭证（`RECEIPT_MISSING`）或出现其他原生错误，则会回退以 Python 检查结果为准。如需强制执行 BiteLock 的策略和凭证门禁，传入 `--spine bitelock` 即可。

## 隐私、安全与边界

- **本地优先，默认零遥测**：所有环境探测、路由求解、模板渲染和门禁检查均在本机完成，零遥测、不发送任何机器标识。交互式 CLI 运行会执行轻量的只读版本检查（24 小时缓存、`1.5s` 超时），并对 `npm-global` 与 `archive` 安装默认开启自动更新；可随时通过 `--offline`、`RIGLOCK_NO_UPDATE_CHECK=1`、`RIGLOCK_NO_AUTO_UPDATE=1`、`riglock config set update_check false` 或 `riglock config set auto_update false` 关闭。本地合并遥测默认关闭，仅在显式设置 `RIGLOCK_TELEMETRY=1` 或传入 `--telemetry` 时开启。
- **Prompt 目录隔离与子进程环境变量清洗**：`riglock task prompt` 只读取任务 worktree 内的常规文件（拒绝外部符号链接和联接点）；门禁与验证子进程通过环境变量白名单清洗运行，剥离密钥与 Token 变量。
- **绝不读取 API Key**：`detect` 只检查环境变量名是否存在（`key in source`），不读取其值。
- **仓库外的 HMAC 边界**：协调器派发签名使用的 HMAC-SHA256 密钥保存在仓库之外（`~/.riglock_secrets/coordinator_hmac.key`），在 POSIX 系统上以 `0600` 权限创建。如果检测到密钥路径位于任何 Git 仓库或 worktree 内部，RigLock 会在写入文件前直接失败退出（fail-closed）。
- **远端合并权限边界**：RigLock 不替代 GitHub 分支保护。远端合并权限依赖仓库所有者在受保护分支上将 `riglock ci-verify` 配置为必需检查（required check）。
- **不做源码密钥内容扫描**：RigLock **不会**扫描源代码中的密钥内容（硬编码 Key、Token 或凭据）。如需密钥内容扫描，请在你的 CI 必需检查中接入专门的扫描工具（如 gitleaks 或 GitHub secret scanning）。
- **零强制 Git Hook 与无侵入式链式调用**：默认的 `--yes` 和推荐的交互式配置不会改动 `.git/hooks/`（仅手动或 CI 运行 `riglock check`）。当你通过 `--with-hook` 主动启用时，Hook 目录通过 `git rev-parse --git-path hooks` 解析，兼容 `.husky`、Lefthook 和 linked worktree。原有的 Hook 会连同原始权限按字节完整备份到 `pre-commit.riglock.orig`，先于 RigLock 检查执行，并在 `uninstall` 时原样还原。

## 许可证

[MIT](LICENSE)。
