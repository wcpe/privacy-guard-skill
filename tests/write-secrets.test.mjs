import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const guard = path.join(repoRoot, 'hooks', 'guard-write-secrets.js');
const fakeToken = `sk-proj-${'A'.repeat(40)}${'B'.repeat(10)}`;

function runGuard(payload) {
  return spawnSync(process.execPath, [guard], {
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
  assert.doesNotMatch(result.stderr, /sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ/);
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

test('普通写入与 malformed 输入静默放行', () => {
  const normal = runGuard({
    tool_name: 'Write',
    tool_input: { file_path: 'config.js', content: 'console.log("ok")' },
    cwd: repoRoot,
  });
  assert.equal(normal.status, 0);

  const malformed = spawnSync(process.execPath, [guard], {
    input: 'not-json',
    encoding: 'utf8',
    timeout: 30000,
  });
  assert.equal(malformed.status, 0);
});
