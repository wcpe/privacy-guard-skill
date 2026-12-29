import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync, mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync, spawnSync } from 'node:child_process';
import { PYTHON } from './python.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const json = file => JSON.parse(readFileSync(join(root, file), 'utf8'));
const scripts = join(root, 'skills', 'privacy-guard', 'scripts');

test('五份插件清单身份与版本一致，不注册工具钩子和 MCP', () => {
  const portable = json('plugin.json');
  assert.equal(portable.$schema, 'https://agent-plugins.org/schemas/1.0.0/plugin.schema.json');
  assert.equal(portable.name, 'privacy-guard');
  assert.equal(portable.version, '0.7.0');
  for (const dir of ['.', '.codex-plugin', '.claude-plugin', '.antigravity-plugin', '.devin-plugin']) {
    const manifest = json(join(dir, 'plugin.json'));
    for (const key of ['version', 'name', 'repository', 'homepage']) {
      assert.equal(manifest[key], portable[key], dir + ' ' + key);
    }
    if (dir !== '.antigravity-plugin') assert.equal(manifest.license, 'MIT');
    for (const entry of [manifest, manifest.extensions?.['com.openai'] || {}]) {
      assert.equal(entry.hooks, undefined);
      assert.equal(entry.mcpServers, undefined);
    }
    assert.doesNotMatch(manifest.description, /privacy_scan|MCP/i);
  }
  assert.equal(json('.codex-plugin/plugin.json').skills, './skills/');
  const agy = json('.antigravity-plugin/plugin.json');
  assert.equal(agy.$schema, 'https://antigravity.google/schemas/v1/plugin.json');
  assert.ok(agy.suggestedPrompts.length <= 3);
  for (const file of ['hooks.json', 'hooks/hooks.json', 'hooks/codex.json', '.mcp.json', '.codex-mcp.json', 'mcp_config.json', 'mcp/privacy-mcp.mjs']) {
    assert.ok(!existsSync(join(root, file)), file);
  }
  for (const script of ['scan.py', 'scan_changes.py', 'install_hook.py']) {
    assert.ok(existsSync(join(scripts, script)));
  }
});

function staged(t, contents) {
  const dir = mkdtempSync(join(tmpdir(), 'guard repo '));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const git = (...args) => execFileSync('git', args, { cwd: dir, stdio: 'ignore' });
  git('init', '-q');
  writeFileSync(join(dir, 'data.txt'), contents);
  git('add', 'data.txt');
  return dir;
}

const token = 'sk-proj-' + 'A'.repeat(40) + 'B'.repeat(10);
const check = (...dirs) => spawnSync(PYTHON, [join(scripts, 'scan_changes.py'), '--staged', ...dirs], { encoding: 'utf8' });

test('显式指定两个含空格的仓库时均扫描，按暂存内容报警，去重并脱敏', t => {
  const clean = staged(t, 'plain');
  const affected = staged(t, token);
  writeFileSync(join(affected, 'data.txt'), 'replaced but not staged');
  assert.equal(check(clean).status, 0);
  const result = check(clean, affected, affected);
  assert.equal(result.status, 2, result.stderr);
  assert.equal(result.stderr.split(affected).length, 2);
  assert.ok(result.stderr.includes(clean));
  assert.match(result.stdout, /openai-api-key/);
  assert.ok(!(result.stdout + result.stderr).includes(token));
});

test('多仓检查区分警告、配置错误与无效仓库', t => {
  const major = staged(t, 'host = db.corp\n');
  assert.equal(check(major).status, 1);
  writeFileSync(join(major, '.privacy-guard.json'), '{');
  assert.equal(check(major).status, 3);
  assert.equal(check(join(major, 'missing')).status, 3);
});

test('原 MCP 的结构化扫描可直接传入目标仓库和门槛，忽略宿主项目变量', t => {
  const dir = staged(t, token);
  const out = spawnSync(PYTHON, [join(scripts, 'scan.py'), '--mode', 'worktree', '--path', dir,
    '--format', 'json', '--fail-on', 'critical', '--no-baseline'], {
    cwd: root, env: { ...process.env, DEVIN_PROJECT_DIR: root, CLAUDE_PROJECT_DIR: root }, encoding: 'utf8'
  });
  assert.equal(out.status, 2);
  const data = JSON.parse(out.stdout);
  assert.equal(data.counts.critical, 1);
  assert.equal(data.findings[0].path, 'data.txt');
  assert.ok(!out.stdout.includes(token));
});
