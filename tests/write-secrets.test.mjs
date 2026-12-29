import test from 'node:test';
import { PYTHON } from './python.mjs';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const guard = path.join(repoRoot, 'skills', 'privacy-guard', 'scripts', 'scan_changes.py');
const fakeToken = `sk-proj-${'A'.repeat(40)}${'B'.repeat(10)}`;

function runGuard(payload) {
  return spawnSync(PYTHON, [guard, '--input', 'event'], {
    input: JSON.stringify(payload),
    encoding: 'utf8',
    timeout: 30000,
  });
}

test('Write 粘贴高置信 critical token 会回流脱敏提示', () => {
  const result = runGuard({
    tool_name: 'Write',
    tool_input: {
      file_path: 'config.js',
      content: `const token = "${fakeToken}"`,
    },
    cwd: repoRoot,
  });
  assert.equal(result.status, 2, result.stderr);
  assert.match(result.stderr, /critical/);
  assert.match(result.stderr, /openai-api-key/);
  assert.ok(!result.stderr.includes(fakeToken));
});

test('apply_patch 只扫新增行，删除 token 不误报', () => {
  const patch = [
    '*** Begin Patch',
    '*** Update File: config.js',
    '@@',
    `-const token = "${fakeToken}"`,
    '+const token = process.env.TOKEN',
    '*** End Patch',
  ].join('\n');
  const result = runGuard({
    tool_name: 'apply_patch',
    tool_input: { patch },
    cwd: repoRoot,
  });
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stderr.trim(), '');
});

test('apply_patch 多文件命中时报告原始路径，不暴露临时文件名', () => {
  const patch = [
    '*** Begin Patch',
    '*** Add File: src/config.js',
    `+const token = "${fakeToken}"`,
    '*** Add File: src/plain.js',
    '+console.log("ok")',
    '*** End Patch',
  ].join('\n');
  const result = runGuard({
    tool_name: 'apply_patch',
    tool_input: { patch },
    cwd: repoRoot,
  });
  assert.equal(result.status, 2, result.stderr);
  assert.match(result.stderr, /src\/config\.js:1/);
  assert.doesNotMatch(result.stderr, /0-config\.js/);
});

test('普通写入不报警，损坏的事件明确报告输入错误', () => {
  const normal = runGuard({
    tool_name: 'Write',
    tool_input: { file_path: 'config.js', content: 'console.log("ok")' },
    cwd: repoRoot,
  });
  assert.equal(normal.status, 0);

  const malformed = spawnSync(PYTHON, [guard, '--input', 'event'], {
    input: 'not-json',
    encoding: 'utf8',
    timeout: 30000,
  });
  assert.equal(malformed.status, 3);
});

test('写入与新增按原始文件名检查一次，忽略非 critical、删除文件及仅删行', () => {
  const result = runGuard({ tool_input: { edits: [
    { file_path: 'keys/demo.p12', content: 'plain\nmore' },
    { file_path: 'keys/demo.p12', new_text: 'another' },
    { file_path: 'keys/.env', content: '' },
    { file_path: '.npmrc', content: 'plain' },
  ] } });
  assert.equal(result.status, 2);
  assert.match(result.stderr, /keys\/demo\.p12:0 \[key-cert-file\]/);
  assert.equal(result.stderr.split('key-cert-file').length, 2);
  assert.match(result.stderr, /dotenv-file/);
  assert.doesNotMatch(result.stderr, /npmrc/);
  const patch = ['*** Begin Patch', '*** Delete File: demo.key',
    '*** Update File: other.p12', '@@', '-plain', '*** End Patch'].join('\n');
  assert.equal(runGuard({ tool_input: { patch } }).status, 0);
  assert.equal(runGuard({ tool_input: { patch: '*** Add File: keys/demo.p12\n+plain' } }).status, 2);
});

test('Git 默认八进制和未转义的中文路径均还原文件名并忽略删除', t => {
  const cwd = mkdtempSync(path.join(tmpdir(), 'privacy-patch-'));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const git = (...args) => execFileSync('git', args, { cwd, encoding: 'utf8' });
  git('init', '-q');
  writeFileSync(path.join(cwd, '中文 测试.p12'), 'first\n');
  git('add', '--', '中文 测试.p12');
  for (const quoted of [true, false]) {
    const patch = git('-c', 'core.quotePath=' + quoted, 'diff', '--cached', '--no-color');
    const r = runGuard({ tool_input: { diff: patch } });
    assert.equal(r.status, 2, r.stderr);
    assert.ok(r.stderr.includes('中文 测试.p12:0 [key-cert-file]'), r.stderr);
  }
  rmSync(path.join(cwd, '中文 测试.p12'));
  assert.equal(runGuard({ tool_input: { diff: git('diff', '--no-color') } }).status, 0);
});

test('多文件编辑保留路径、忽略旧内容，兼容命名变体', () => {
  const r = runGuard({ toolInput: { edits: [
    { filePath: 'before.js', old_string: fakeToken, new_string: 'safe' },
    { file_path: 'after.js', newText: fakeToken }
  ] } });
  assert.equal(r.status, 2);
  assert.match(r.stderr, /after\.js:1/);
  assert.doesNotMatch(r.stderr, /before\.js/);
  assert.ok(!r.stderr.includes(fakeToken));
});

test('补丁移动文件后使用新路径，保留 Windows 盘符', () => {
  const r = runGuard({ tool: 'apply_patch', input: [
    '*** Begin Patch', '*** Update File: old.js', '*** Move to: D:/demo/new.js',
    '+' + fakeToken, '*** End Patch'
  ].join('\n') });
  assert.equal(r.status, 2);
  assert.ok(r.stderr.includes('D:/demo/new.js:1'));
});

test('unified diff 只报新增行，保留新文件行号', () => {
  const patch = [
    '--- a/path.txt', '+++ b/path.txt', '@@ -9,2 +9,2 @@',
    '-' + fakeToken, ' context', '+' + fakeToken
  ].join('\n');
  const r = spawnSync(PYTHON, [guard, '--input', 'patch'], { input: patch, encoding: 'utf8' });
  assert.equal(r.status, 2);
  assert.match(r.stderr, /path\.txt:10/);
  assert.equal(r.stderr.split('openai-api-key').length, 2);
});

test('补丁行内容以双加号开头时不能把明文当作路径', () => {
  const patch = ['--- a/file.txt', '+++ b/file.txt', '@@ -1 +1 @@',
    '--- old', '+++ ' + fakeToken].join('\n');
  const r = runGuard({ tool_input: { diff: patch } });
  assert.equal(r.status, 2);
  assert.match(r.stderr, /file\.txt:1/);
  assert.ok(!r.stderr.includes(fakeToken));
});

test('文本从 stdin 传入，遵循行内豁免和 5 项展示上限', () => {
  const r = spawnSync(PYTHON, [guard, '--file', 'data.txt'], {
    input: [fakeToken + ' # privacy-guard:allow openai-api-key', ...Array(7).fill(fakeToken)].join('\n'),
    encoding: 'utf8'
  });
  assert.equal(r.status, 2);
  assert.match(r.stderr, /data\.txt:2/);
  assert.doesNotMatch(r.stderr, /data\.txt:1\b/);
  assert.equal(r.stderr.split('openai-api-key').length, 6);
  assert.ok(!r.stderr.includes(fakeToken));
});
