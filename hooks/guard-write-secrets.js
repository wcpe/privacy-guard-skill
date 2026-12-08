#!/usr/bin/env node
'use strict'
// privacy-guard 写入后即时密钥提示（PostToolUse）。
// 只检查本轮新增写入内容；命中 critical 凭证/密钥时以退出码 2 把提示回流给模型，
// 只输出脱敏片段、不修改文件、不做阻断决定。任何异常与缺 python 一律静默放行。
const { spawnSync } = require('child_process')
const fs = require('fs')
const os = require('os')
const path = require('path')
const { findPython } = require('./find-python.cjs')

const TEXT_KEYS = ['content', 'new_string', 'newString', 'new_str', 'newText', 'new_text', 'new_source', 'file_text']
const PATCH_FILE_RE = /^\*\*\* (?:Add|Update|Delete) File:\s*(.+?)\s*$/
const MAX_FILES = 50

function toolInputOf (input) {
  const ti = input && (input.tool_input || input.toolInput || input.tool && input.input)
  return ti && typeof ti === 'object' ? ti : {}
}

function collectText (ti) {
  const parts = []
  const command = Array.isArray(ti.command) ? ti.command.join('\n') : typeof ti.command === 'string' ? ti.command : ''
  if (command) parts.push(command)
  for (const key of ['patch', 'diff', 'input'].concat(TEXT_KEYS)) {
    if (typeof ti[key] === 'string' && ti[key]) parts.push(ti[key])
  }
  for (const key of ['edits', 'changes', 'replacements']) {
    if (!Array.isArray(ti[key])) continue
    for (const edit of ti[key]) {
      if (!edit || typeof edit !== 'object') continue
      for (const field of TEXT_KEYS) {
        if (typeof edit[field] === 'string' && edit[field]) {
          parts.push(edit[field])
          break
        }
      }
    }
  }
  return parts.join('\n')
}

function parseApplyPatch (text) {
  if (!text.includes('*** Begin Patch') && !PATCH_FILE_RE.test(text)) return null
  const sections = []
  let current = null
  for (const line of String(text).split(/\r?\n/)) {
    const match = PATCH_FILE_RE.exec(line)
    if (match) {
      current = { path: match[1].trim(), isDelete: line.startsWith('*** Delete File:'), added: [] }
      sections.push(current)
      continue
    }
    if (line.startsWith('*** End Patch')) {
      current = null
      continue
    }
    if (line.startsWith('*** Move to:') && current) {
      const moved = line.split(':')[1].trim()
      if (moved) current.path = moved
      continue
    }
    if (current && line.startsWith('+') && !line.startsWith('+++')) current.added.push(line.slice(1))
  }
  return sections.length ? sections : null
}

function fallbackFilePath (ti) {
  for (const key of ['file_path', 'filePath', 'path', 'filename', 'target_file', 'notebook_path']) {
    if (typeof ti[key] === 'string' && ti[key]) return ti[key]
  }
  if (Array.isArray(ti.edits)) {
    for (const edit of ti.edits) {
      if (!edit || typeof edit !== 'object') continue
      for (const key of ['file_path', 'filePath', 'path', 'filename', 'target_file']) {
        if (typeof edit[key] === 'string' && edit[key]) return edit[key]
      }
    }
  }
  return ''
}

function safeFileName (value, index) {
  const base = path.basename(String(value || 'snippet.txt')).replace(/[\\/:*?"<>|]/g, '_')
  return String(index) + '-' + (base || 'snippet.txt')
}

function writeAddedFiles (root, cwd, ti, text) {
  const written = []
  const sections = parseApplyPatch(text)
  if (sections) {
    for (const [index, section] of sections.entries()) {
      if (written.length >= MAX_FILES) break
      if (!section || section.isDelete || !section.path || !section.added.length) continue
      const file = path.join(root, safeFileName(section.path, index))
      fs.writeFileSync(file, section.added.join('\n'), 'utf8')
      written.push({ original: section.path, file })
    }
    return written
  }
  const target = fallbackFilePath(ti) || 'snippet.txt'
  const file = path.join(root, safeFileName(target, 0))
  fs.writeFileSync(file, text, 'utf8')
  written.push({ original: target, file })
  return written
}

function restoreOriginalPath (hit, written) {
  const tempName = path.basename(String(hit.path || ''))
  const match = written.find(function (item) {
    return path.basename(item.file) === tempName
  })
  return match ? Object.assign({}, hit, { path: match.original }) : hit
}

function scanPayload (payload) {
  const ti = toolInputOf(payload)
  const text = collectText(ti)
  if (!text.trim()) return null
  const cwd = payload.cwd || ti.cwd || ti.workdir || process.cwd()
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'privacy-write-scan-'))
  try {
    const written = writeAddedFiles(tempDir, cwd, ti, text)
    if (!written.length) return null
    const scan = path.join(__dirname, '..', 'skills', 'privacy-guard', 'scripts', 'scan.py')
    const py = findPython()
    if (!py || !fs.existsSync(scan)) return null
    const r = spawnSync(py, [scan, '--mode', 'worktree', '--path', tempDir, '--format', 'json', '--fail-on', 'critical'], {
      encoding: 'utf8', maxBuffer: 32 * 1024 * 1024
    })
    if (!r || r.status === null) return null
    let data
    try { data = JSON.parse(r.stdout || '{}') } catch (e) { return null }
    const critical = (data.findings || []).filter(function (item) { return item.severity === 'critical' })
    if (!critical.length) return null
    return critical.slice(0, 5).map(function (hit) { return restoreOriginalPath(hit, written) })
  } finally {
    try { fs.rmSync(tempDir, { recursive: true, force: true }) } catch (e) {}
  }
}

function main () {
  let raw = ''
  process.stdin.setEncoding('utf8')
  process.stdin.on('data', function (chunk) { raw += chunk })
  process.stdin.on('end', function () {
    try {
      const input = JSON.parse(raw || '{}')
      const hits = scanPayload(input)
      if (!hits || !hits.length) process.exit(0)
      const lines = ['[privacy-guard] 本轮写入内容含高置信 critical 敏感数据，请先移除/脱敏再继续：']
      for (const hit of hits) {
        lines.push('  - ' + String(hit.path || '?') + ':' + String(hit.line || '?') + ' [' + String(hit.rule || '?') + '] ' + String(hit.match || ''))
      }
      lines.push('片段已脱敏；确属误报时按 .privacy-guard.json 的 allow 精确豁免。')
      console.error(lines.join('\n'))
      process.exit(2)
    } catch (e) {
      process.exit(0)
    }
  })
}

process.on('uncaughtException', function () { process.exit(0) })
process.on('unhandledRejection', function () { process.exit(0) })
main()
