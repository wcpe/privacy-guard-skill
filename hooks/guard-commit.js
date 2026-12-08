#!/usr/bin/env node
'use strict'
// privacy-guard 提交门（PreToolUse: Claude 的 Bash / Devin 的 exec / Antigravity 的 run_command）。检测到 git commit 时，对**暂存内容**跑 scan.py：
//   退出码 2=critical → 阻断提交（Claude/Devin/Codex: exit 2 + decision:block；Antigravity: exit 0 + decision:deny）；1=major → 警告不阻断；0/异常 → 放行。
// 复用现成 Python 引擎；python 缺失则优雅降级（不阻断正常提交，仅提示）。
const { spawnSync } = require('child_process')
const path = require('path')
const { findPython } = require('./find-python.cjs')

function summarizeJsonReport (data, cwd, severity) {
  const findings = Array.isArray(data && data.findings) ? data.findings : []
  const matching = findings.filter(function (item) { return item.severity === severity }).slice(0, 5)
  const lines = []
  for (const item of matching) {
    const loc = String(item.path || '?') + ':' + String(item.line || '?')
    const detail = String(item.match || item.rule || '').trim()
    lines.push('  - ' + loc + ' [' + String(item.rule || '?') + '] ' + detail)
  }
  const total = ((data && data.counts) || {})[severity] || matching.length
  if (total > matching.length) lines.push('  - …另有 ' + (total - matching.length) + ' 项未列出')
  if (!lines.length) lines.push('  - 未能解析明细，请在终端运行 scan.py --mode staged 查看')
  const suppressed = (data && data.suppressed) || {}
  return '仓库 ' + cwd + '：' + severity + ' 共 ' + total + ' 项；片段已脱敏。' +
    '\n' + lines.join('\n') +
    '\n  已豁免：行内 ' + (suppressed.inline || 0) + ' · 配置 ' + (suppressed.config || 0) + ' · 基线 ' + (suppressed.baseline || 0)
}

function parseScanJson (stdout) {
  try { return JSON.parse(stdout || '{}') } catch (e) { return null }
}

let raw = ''
process.on('uncaughtException', function () { process.exit(0) })
process.on('unhandledRejection', function () { process.exit(0) })
process.stdout.on('error', function () { process.exit(0) })
process.stdin.on('error', function () { process.exit(0) })
process.stdin.setEncoding('utf8')
process.stdin.on('data', function (c) { raw += c })
process.stdin.on('end', function () {
  try {
    let input
    try { input = JSON.parse(raw || '{}') || {} } catch (e) { process.exit(0) }
    const isAntigravity = process.env.AGENT_HOOK_HOST === 'antigravity' || Boolean(input.toolCall)
    const writeAndExit = function (payload, code) {
      process.stdout.write(payload, function () { process.exit(code) })
    }
    const allow = function () {
      if (isAntigravity) {
        writeAndExit(JSON.stringify({ decision: 'allow' }) + '\n', 0)
        return
      }
      process.exit(0)
    }

    const ti = (input.toolCall && input.toolCall.args) || input.tool_input || {}
    const cmd = String(ti.CommandLine || ti.command || '')
    // 只在 git commit 时动；用户显式 --no-verify 绕过则尊重其意图、放行
    const ARG = '("[^"]+"|\'[^\']+\'|[^\\s;&|]+)'
    const commitRe = new RegExp('\\bgit\\s+(?:-C\\s+' + ARG + '\\s+)?commit\\b', 'g')
    const commits = Array.from(cmd.matchAll(commitRe))
    if (!commits.length) return allow()
    if (/--no-verify\b/.test(cmd)) return allow()

    // 提交实际发生的仓库：Antigravity run_command 的 Cwd / workspacePaths、Devin exec 的 workdir、命令开头的 `cd <dir> &&`、每处 `git -C <dir>`，否则为事件 cwd / hook cwd
    const unquote = function (s) { return s.replace(/^["']|["']$/g, '') }
    let base = String(
      ti.Cwd || ti.workdir || input.cwd ||
      (Array.isArray(input.workspacePaths) && input.workspacePaths[0]) ||
      process.cwd()
    )
    const cd = cmd.match(new RegExp('^\\s*cd\\s+' + ARG + '\\s*&&'))
    if (cd) base = path.resolve(base, unquote(cd[1]))
    const repos = Array.from(new Set(commits.map(function (m) { return m[1] ? path.resolve(base, unquote(m[1])) : base })))

    const py = findPython()
    if (!py) {
      console.error('[privacy-guard] 提交门跳过：未找到可用的 python（扫描引擎依赖它）。装好 python 即自动生效。')
      return allow()
    }
    const scan = path.join(__dirname, '..', 'skills', 'privacy-guard', 'scripts', 'scan.py')
    const critical = []
    const major = []
    const configErrors = []
    repos.forEach(function (cwd) {
      const r = spawnSync(py, [scan, '--mode', 'staged', '--path', cwd, '--format', 'json'], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 })
      // 报告大到撑爆缓冲区时子进程已被杀、拿不到退出码：不能当作「引擎跑不起来」放行，按拦截处理
      if (r.error && r.error.code === 'ENOBUFS') {
        critical.push((repos.length > 1 ? '仓库 ' + cwd + '：\n' : '') + '扫描报告过大（超出 64MB 输出缓冲），无法确认暂存区是否安全；请先在终端运行 scan.py --mode staged 查看。')
        return
      }
      if (r.error || typeof r.status !== 'number') return // 引擎跑不起来不阻断
      const data = parseScanJson(r.stdout)
      if (r.status === 2) {
        critical.push(data ? summarizeJsonReport(data, cwd, 'critical') : '仓库 ' + cwd + '：JSON 报告解析失败，请运行 scan.py --mode staged 查看')
      } else if (r.status === 1) {
        major.push(data ? summarizeJsonReport(data, cwd, 'major') : '仓库 ' + cwd + '：JSON 报告解析失败，请运行 scan.py --mode staged 查看')
      } else if (r.status === 3) {
        configErrors.push('仓库 ' + cwd + '：' + ((r.stderr || '').trim() || '.privacy-guard.json 或扫描参数配置错误'))
      }
    })

    if (critical.length) {
      const reason = '[privacy-guard] ⛔ 暂存区检测到致命敏感数据(critical)，已拦下本次提交：\n\n' + critical.join('\n\n') +
        '\n\n请移除 / 脱敏后重新提交。确属误报时，在项目根 `.privacy-guard.json` 的 `allow` 里按规则 + 路径（或指纹）登记并写明 reason；内容命中也可在该行加 `privacy-guard:allow <规则>`（文件名命中只能用 allow）。然后照常提交，不必用 --no-verify。'
      if (isAntigravity) {
        // Antigravity 要求退出码为 0 并输出 decision: deny；等待 stdout 刷新完毕再退出以防长报告截断
        writeAndExit(JSON.stringify({ decision: 'deny', reason: reason }) + '\n', 0)
        return
      }
      // decision:block 给 Devin / Claude，hookSpecificOutput.permissionDecision=deny 给 Codex / 新版 Claude
      console.error(reason)
      writeAndExit(JSON.stringify({
        decision: 'block',
        reason: reason,
        hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: reason }
      }) + '\n', 2)
      return
    }
    if (major.length) {
      console.error('[privacy-guard] ⚠ 暂存区有疑似敏感数据(major)，未拦截，请核实：\n\n' + major.join('\n\n'))
    }
    if (configErrors.length) {
      console.error('[privacy-guard] ⚠ 隐私扫描配置或参数错误，未阻断本次提交：\n\n' + configErrors.join('\n\n'))
    }
    allow()
  } catch (e) {
    process.exit(0)
  }
})
