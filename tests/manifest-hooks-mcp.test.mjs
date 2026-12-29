import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const readJson = (...p) => JSON.parse(readFileSync(path.join(repoRoot, ...p), 'utf8'));
const exists = (...p) => existsSync(path.join(repoRoot, ...p));

function hookCommand(file) {
  const json = readJson(file);
  const groups = json.hooks ? json.hooks.PreToolUse : json.PreToolUse;
  assert.ok(Array.isArray(groups) && groups.length >= 1, `${file} 应有 PreToolUse 组`);
  assert.ok(Array.isArray(groups[0].hooks) && groups[0].hooks.length === 1, `${file} 应只有一个 hook`);
  assert.equal(groups[0].hooks[0].type, 'command');
  return { matcher: groups[0].matcher, command: groups[0].hooks[0].command };
}

function hookEvent(file, event, index = 0) {
  const json = readJson(file);
  const groups = json.hooks ? json.hooks[event] : json[event];
  assert.ok(Array.isArray(groups) && groups.length > index, `${file} 缺少 ${event}`);
  return groups[index];
}

function mcpPath(config) {
  const server = config.mcpServers['privacy-guard'];
  assert.ok(server, '缺少 privacy-guard MCP server');
  assert.equal(server.command, 'node');
  assert.equal(server.args.length, 1);
  return server.args[0]
    .replace(/^\$\{(?:CLAUDE_PLUGIN_ROOT|PLUGIN_ROOT)\}\//, '')
    .replace(/^\.\//, '');
}

test('根 plugin.json 使用 agent-plugins schema，且元数据与 Codex 清单一致', () => {
  const root = readJson('plugin.json');
  const codex = readJson('.codex-plugin', 'plugin.json');

  assert.equal(root.$schema, 'https://agent-plugins.org/schemas/1.0.0/plugin.schema.json');
  assert.deepEqual(Object.keys(root).sort(), [
    '$schema', 'author', 'description', 'homepage', 'license', 'name', 'repository', 'version',
  ].sort());
  assert.equal(root.name, 'privacy-guard');
  assert.equal(root.version, '0.5.0');
  for (const key of ['name', 'version', 'description', 'author', 'homepage', 'repository', 'license']) {
    assert.deepEqual(root[key], codex[key], `根清单的 ${key} 应与 Codex 清单一致`);
  }
});

test('Claude / Codex / Devin / Antigravity 四端清单名称与版本一致，组件声明指向真实文件', () => {
  const root = readJson('plugin.json');
  const claude = readJson('.claude-plugin', 'plugin.json');
  const codex = readJson('.codex-plugin', 'plugin.json');
  const devin = readJson('.devin-plugin', 'plugin.json');
  const antigravity = readJson('.antigravity-plugin', 'plugin.json');

  for (const manifest of [claude, codex, devin, antigravity]) {
    assert.equal(manifest.name, root.name);
    assert.equal(manifest.version, root.version);
  }

  assert.equal(claude.hooks, undefined, 'Claude auto-loads hooks/hooks.json; declaring it again duplicates hooks');
  assert.equal(codex.skills, './skills/');
  assert.equal(codex.mcpServers, './.codex-mcp.json');
  assert.equal(codex.hooks, './hooks/codex.json');
  assert.equal(devin.hooks, './hooks.json');
  assert.ok(exists('hooks', 'hooks.json'));
  assert.ok(exists(codex.hooks));
  assert.ok(exists(devin.hooks));
});

test('三端 hook 的 matcher 与宿主工具名匹配，命令统一走 run-hook.mjs', () => {
  const claude = hookCommand(path.join('hooks', 'hooks.json'));
  const codex = hookCommand(path.join('hooks', 'codex.json'));
  const devin = hookCommand('hooks.json');

  assert.equal(claude.matcher, 'Bash');
  assert.match(claude.command, /\/hooks\/run-hook\.mjs/);
  assert.match(claude.command, /--host claude guard-commit\.js/);

  assert.equal(codex.matcher, '^exec_command$');
  assert.match(codex.command, /\/hooks\/run-hook\.mjs/);
  assert.match(codex.command, /--host codex guard-commit\.js/);
  assert.doesNotMatch(codex.command, /--host claude/);

  assert.equal(devin.matcher, '^exec$');
  assert.match(devin.command, /DEVIN_PLUGIN_ROOT/);
  assert.match(devin.command, /\/hooks\/run-hook\.mjs/);
  assert.match(devin.command, /--host devin guard-commit\.js/);

  for (const hook of [claude, codex, devin]) {
    assert.doesNotMatch(hook.command, /run-hook\.sh/);
  }
  assert.ok(exists('hooks', 'run-hook.mjs'));
  assert.ok(exists('hooks', 'guard-commit.js'));
});

test('Codex 提交门使用 PLUGIN_ROOT 并补 Windows 命令；三端都有写入后密钥提示', () => {
  const codexPre = hookEvent(path.join('hooks', 'codex.json'), 'PreToolUse');
  assert.match(codexPre.hooks[0].command, /\$\{PLUGIN_ROOT\}/);
  assert.doesNotMatch(codexPre.hooks[0].command, /CLAUDE_PLUGIN_ROOT/);
  assert.match(codexPre.hooks[0].commandWindows || '', /%PLUGIN_ROOT%\/hooks\/run-hook\.mjs/);

  const writeMatcher = /apply_patch\|Edit\|Write\|MultiEdit\|edit\|write\|str_replace_editor\|replace/;
  const claudePost = hookEvent(path.join('hooks', 'hooks.json'), 'PostToolUse');
  const codexPost = hookEvent(path.join('hooks', 'codex.json'), 'PostToolUse');
  const devinPost = hookEvent('hooks.json', 'PostToolUse');
  for (const [label, post] of [['claude', claudePost], ['codex', codexPost], ['devin', devinPost]]) {
    assert.match(post.matcher, writeMatcher, `${label}: PostToolUse matcher`);
    assert.match(post.hooks[0].command, /guard-write-secrets\.js/, `${label}: write guard target`);
    assert.match(post.hooks[0].command, /run-hook\.mjs/, `${label}: write guard launcher`);
  }
  assert.ok(exists('hooks', 'guard-write-secrets.js'));
});

test('四份 MCP 配置都指向同一个 privacy-mcp.mjs', () => {
  const configs = [
    readJson('.mcp.json'),
    readJson('.codex-mcp.json'),
    readJson('.devin-plugin', 'plugin.json'),
    readJson('mcp_config.json'),
  ];
  for (const config of configs) {
    const target = mcpPath(config);
    assert.equal(target, 'mcp/privacy-mcp.mjs');
    assert.ok(exists(target), `${target} 应存在`);
  }
});

test('MCP initialize 与 tools/list 暴露 privacy_scan 及其完整参数', () => {
  const messages = [
    { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05' } },
    { jsonrpc: '2.0', method: 'notifications/initialized' },
    { jsonrpc: '2.0', id: 2, method: 'tools/list' },
  ].map((m) => JSON.stringify(m)).join('\n') + '\n';
  const r = spawnSync(process.execPath, ['mcp/privacy-mcp.mjs'], {
    cwd: repoRoot,
    input: messages,
    encoding: 'utf8',
    env: { PATH: process.env.PATH, HOME: process.env.HOME },
  });
  assert.equal(r.status, 0, r.stderr);
  const replies = r.stdout.trim().split(/\r?\n/).map((line) => JSON.parse(line));
  const init = replies.find((m) => m.id === 1);
  const list = replies.find((m) => m.id === 2);

  assert.equal(init.result.serverInfo.name, 'privacy-guard');
  assert.equal(init.result.serverInfo.version, readJson('plugin.json').version);
  assert.deepEqual(init.result.capabilities, { tools: {} });
  assert.equal(list.result.tools.length, 1);

  const tool = list.result.tools[0];
  assert.equal(tool.name, 'privacy_scan');
  assert.equal(tool.inputSchema.type, 'object');
  assert.deepEqual(Object.keys(tool.inputSchema.properties).sort(), [
    'fail_on', 'mode', 'no_baseline', 'path', 'since',
  ].sort());
  assert.deepEqual(tool.inputSchema.properties.mode.enum, [
    'worktree', 'history', 'staged', 'range', 'all',
  ]);
});
