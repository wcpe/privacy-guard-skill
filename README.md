# Privacy Guard

一个「隐私 / 敏感数据检测」AI 编码技能：扫描**当前项目工作区**与 **git 全量历史**，找出被硬编码进去的敏感数据，按**五大类**分级、**脱敏**报告，并给出**按类修复指引**。同一套 `SKILL.md` 通用于 **Claude Code / Devin / OpenAI Codex / Antigravity**（插件一键装）与任何只认技能目录的 agent（opencode、Cursor、Gemini CLI 等，拷目录即用）。在 [sdd-skills](https://github.com/wcpe/sdd-skills) 项目里，验收 / 发版 / 审查 / 改造技能会自动接入它。

**只检测、只报告、给指引——绝不替你改写 git 历史、force-push 或吊销密钥**（这些不可逆、牵动远端与团队的操作，交由你知情后亲自执行）。

## 它查什么（五大类）

| # | 类别 | 典型命中 |
|---|---|---|
| 1 | **凭证与密钥** | 私钥块、AWS `AKIA`/阿里云 `LTAI`、`ghp_` PAT、Slack/Google/Stripe key、连接串里的 `://user:pass@`、JWT/Bearer、通用高熵密钥（熵值检测） |
| 2 | **个人身份信息(PII)** | 身份证（校验码）、银行卡（Luhn）、手机号、内部邮箱 |
| 3 | **基础设施与内网** | 内网 IP（10./172.16-31./192.168.）、`.corp/.internal/.local` 主机名、MAC |
| 4 | **环境上下文/元数据** | 本地用户名路径（`/Users/张三/`）、SMB/共享路径、暴露业务含义的敏感注释 |
| 5 | **敏感文件名/类型** | `.env*`（放过 `.example`）、`*.pem/.p12/.keystore`、`id_rsa`、含 `secret/credential` 的配置文件 |

检测引擎 `skills/privacy-guard/scripts/scan.py`：**rg + Python**——有 ripgrep 时用它加速文件预筛，再用 Python 做精确分类与**熵值 / Luhn / 身份证校验 / 白名单**降误报；无 rg 时全量遍历，结果一致。历史扫描用 `git cat-file --batch` 流式读取 blob，并先跑规则 union 预筛，避免大库每份 blob 启一次 git 进程。报告里命中片段一律**打码**，绝不落明文。

## 能力一览

- **五种范围**：`worktree` / `history` / `staged` / `all`，以及 `--since <ref>` 只扫区间新增（PR 门、发版门）。
- **项目配置** `.privacy-guard.json`：按规则 / 路径 / 指纹豁免（必须写理由）、行内 `privacy-guard:allow`、改级别或关规则、加自定义规则、设 `fail_on` 门槛。
- **基线**：老项目 `--write-baseline` 先记账已有命中，之后只拦新增；基线只存指纹、规则与路径，不存片段。
- **输出**：Markdown / JSON / SARIF（GitHub Code Scanning），退出码 2=critical、1=达到门槛、0=通过、3=配置错误。
- **可选拦截**。可为目标仓库安装原生 Git `pre-commit` 钩子，也可接入 pre-commit 框架或 CI。插件默认不在每次命令或编辑时启动 Node 钩子。

## 怎么用

技能触发后会：圈定范围（工作区 / 历史 / 暂存 / 全部）→ 跑 `scan.py` 出脱敏分级报告到 `.tmp/`（不入库）→ 对 🔴 项指出位置供你核实 → 按类给修复建议 → （你明确要时）装可选的 pre-commit 拦截钩子。

直接跑引擎也行：

```bash
python skills/privacy-guard/scripts/scan.py --mode staged --path . --fail-on critical
python skills/privacy-guard/scripts/scan.py --mode all --path . --out .tmp/privacy-scan
python skills/privacy-guard/scripts/scan.py --since v1.2.0 --fail-on critical      # 只看上个版本以来新增
python skills/privacy-guard/scripts/scan.py --mode all --write-baseline .privacy-guard-baseline.json  # 老项目记基线
python skills/privacy-guard/scripts/scan.py --mode worktree --format sarif --out .tmp/privacy        # 给 Code Scanning
```

配置格式、基线与豁免规则见 `skills/privacy-guard/SKILL.md`「项目配置与基线」。

### 仅在 Git 提交时检查

如需自动拦截敏感信息，可从插件仓库运行 `python skills/privacy-guard/scripts/install_hook.py --path <目标仓库>`。安装器只修改指定仓库的 Git 钩子目录，保留已存在的其他 `pre-commit`。已安装的 Git 钩子独立运行，插件更新不会卸载它们。

### 接入 pre-commit 框架 / CI

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/wcpe/privacy-guard-skill
    rev: <已发布的提交 SHA>  # 请替换为所选版本的完整提交号
    hooks:
      - id: privacy-guard
```

GitHub Actions：把 `skills/privacy-guard/assets/ci/github-actions.yml` 拷到 `.github/workflows/privacy-scan.yml`。GitLab CI：把 `skills/privacy-guard/assets/ci/gitlab-ci.yml` 的内容合并进项目根 `.gitlab-ci.yml`。

## 升级到 0.7.0

运行时只用 Python 标准库、Git 和可选的 rg。移除插件级命令钩子、编辑钩子和 Node MCP 服务。升级时请检查宿主中自行添加的旧服务和钩子，已有的原生 Git `pre-commit` 不受影响。

原 `privacy_scan` 调用改用 `python skills/privacy-guard/scripts/scan.py --path <项目根> --mode worktree --format json`。旧参数 `since`、`fail_on`、`no_baseline` 对应 `--since`、`--fail-on`、`--no-baseline`。扫描区间时使用 `--mode range --since <ref>`。用进程退出码是否为 0 判断是否通过，报告内保留脱敏明细与豁免统计。命令不会推断宿主项目路径，请显式传入目标仓库。

### 手动检查写入

`scan_changes.py` 通过 UTF-8 标准输入读取内容，避免把待检查的内容写进命令历史和临时文件。单次检查使用内置 critical 文件名和内容规则。内容检查支持行内豁免，敏感文件名按路径去重，行号为 0。每次检查显示最多 5 个脱敏位置。命中返回 2，未命中返回 0，输入解析失败返回 3。不会自动拦截写入。需核对项目配置或基线时请再运行 `scan.py`。

```bash
git diff --no-color | python skills/privacy-guard/scripts/scan_changes.py --input patch
python skills/privacy-guard/scripts/scan_changes.py --input event < edit.json
python skills/privacy-guard/scripts/scan_changes.py --input text --file config.txt < config.txt
python skills/privacy-guard/scripts/scan_changes.py --staged repo-a repo-b
```

补丁支持 unified diff 和 apply_patch。事件 JSON 可传 `tool_input` 对象中的 `file_path` 与 `content`、`new_string`、`edits` 或 `patch`。文本行号相对于输入片段，标准 diff 采用新文件行号。多仓暂存检查分别加载各仓配置，返回所有扫描退出码的最大值。

## 安装

同一套 `skills/`，多个宿主都能用。仓库地址：`https://github.com/wcpe/privacy-guard-skill`。

### Claude Code（插件）

本插件经 **wcpe 组织市场**（[wcpe/plugin-marketplaces](https://github.com/wcpe/plugin-marketplaces)）分发，装后默认 **User 作用域**（所有项目可用）：

```
/plugin marketplace add wcpe/plugin-marketplaces        # wcpe 组织市场（含 privacy-guard 等）
/plugin install privacy-guard@wcpe                  # 格式：<插件名>@<市场名>
/plugin marketplace update wcpe                     # 以后更新到最新
```

CLI 等价：`claude plugin marketplace add wcpe/plugin-marketplaces` / `claude plugin install privacy-guard@wcpe`。

### Devin（插件）

在 Devin 的插件设置里从 GitHub 安装 `https://github.com/wcpe/privacy-guard-skill/tree/master`（个人或组织范围均可；只填仓库地址可能停在旧提交），或在 Devin CLI 里 `devin plugins install wcpe/privacy-guard-skill`。装好后对新会话生效：

- 技能以 `/privacy-guard:privacy-guard [worktree|staged|history|all] [项目路径]` 调用；Claude 的 `commands/` 斜杠命令在 Devin 下不加载，用技能参数代替。
- 使用脚本时给 `--path` 传入目标项目根目录。

### OpenAI Codex

已配置 wcpe 市场时运行 `codex plugin add privacy-guard@wcpe`。也可以直接复制技能目录。

```
git clone https://github.com/wcpe/privacy-guard-skill
cp -r privacy-guard-skill/skills/* ~/.codex/skills/     # 全局：所有项目可用
# 或仅当前项目：拷进 <项目>/.codex/skills/
```

### Antigravity（插件）

原生插件清单位于 `.antigravity-plugin/plugin.json`，安装后通过 `/privacy-guard` 使用技能。

```bash
agy plugin install https://github.com/wcpe/privacy-guard-skill
agy plugin list
```

### opencode

opencode 原生认 `SKILL.md`（并兼容 `.claude/skills/`），靠目录发现：

```
git clone https://github.com/wcpe/privacy-guard-skill
cp -r privacy-guard-skill/skills/* ~/.config/opencode/skills/   # 全局
# 或仅当前项目：拷进 <项目>/.opencode/skills/（或 .claude/skills/）
```

### 其他只认技能的 agent

| agent | 全局目录 | 项目目录 |
|---|---|---|
| Claude Code（不装插件） | `~/.claude/skills/` | `<项目>/.claude/skills/` |
| Cursor | `~/.cursor/skills/` | `<项目>/.cursor/skills/` |
| Gemini CLI | `~/.gemini/skills/` | `<项目>/.gemini/skills/` |
| 通用约定 | `~/.agents/skills/` | `<项目>/.agents/skills/` |

拷 `skills/privacy-guard` 整个目录即可；具体目录以各 agent 当前文档为准。需要提交时自动拦截，可通过 `install_hook.py` 安装原生 Git 钩子。

> Windows 用 `Copy-Item privacy-guard-skill\skills\* <目标> -Recurse`。技能自带的 `scripts/` 与 `assets/` 随技能目录一起拷贝。

## 仓库结构

- `plugin.json` 与四个平台的插件清单提供技能元数据。
- `commands/` 提供 Claude Code 扫描和原生 Git 钩子安装命令。
- `skills/privacy-guard/` 提供 SKILL.md、Python 扫描脚本、规则说明、Git 钩子及 CI 模板。
- `.pre-commit-hooks.yaml` 定义 pre-commit 框架入口。
- `tests/` 为开发回归测试，运行 `node --test tests/*.test.mjs`。

## 边界与免责

- **不**自动改写 git 历史 / force-push / 删文件 / 改业务代码 / 轮换密钥——只给指引，你自己评估后执行。
- 报告留 `.tmp/`，**不要入库**（它含敏感数据位置）。
- 检测有边界：正则 + 熵值挡不住一切，仍可能漏 / 误报；它是**自查辅助**，不替代专业密钥扫描服务与安全评审。
