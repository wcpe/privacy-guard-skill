#!/usr/bin/env python3
"""手工检查写入内容或多个仓库的暂存区。写入内容只经标准输入传递。"""
import argparse
import codecs
import json
import os
from pathlib import Path
import re
import subprocess
import sys

import scan


TEXT_FIELDS = ("content", "new_string", "newString", "new_str", "newText",
               "new_text", "new_source", "file_text")
PATH_FIELDS = ("file_path", "filePath", "path", "filename", "target_file", "notebook_path")
FILE_HEADER = re.compile(r"^\*\*\* (Add|Update|Delete) File:\s*(.+)$")
HUNK = re.compile(r"^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def git_path(name):
    """Git 的 core.quotePath 会把非 ASCII 文件名编码为 UTF-8 八进制转义。"""
    if name.startswith('"') and name.endswith('"'):
        name = codecs.escape_decode(name[1:-1].encode("utf-8"))[0].decode("utf-8", "replace")
    return re.sub(r"^b/", "", name)


def additions(patch, fallback):
    """解析 apply_patch 和标准 unified diff，不读取补丁指定的文件。"""
    path, line_no, section = fallback, 0, False
    remaining = 0
    for raw in patch.splitlines():
        header = FILE_HEADER.match(raw)
        if header:
            path = None if header[1] == "Delete" else header[2].strip()
            line_no, section, remaining = 0, True, 0
            if header[1] == "Add":
                yield path, 0, ""
        elif raw.startswith("*** Move to:") and path:
            path = raw.partition(":")[2].strip()
            yield path, 0, ""
        elif raw.startswith(("*** End Patch", "diff --git ")):
            path, section, remaining = None, False, 0
        elif raw.startswith("+++ ") and not section and not remaining:
            path = raw[4:].split("\t", 1)[0]
            path = None if path == "/dev/null" else git_path(path)
        elif raw.startswith("@@"):
            match = HUNK.match(raw)
            if match:
                line_no = int(match[2]) - 1
                # A deleted line beginning "-- " or an added line beginning
                # "++ " inside a hunk is content rather than a file header.
                remaining = int(match[1] or 1) + int(match[3] or 1)
        elif path and raw.startswith("+"):
            line_no += 1
            yield path, line_no, raw[1:]
        elif path and raw.startswith(" "):
            line_no += 1
        if remaining and raw.startswith(("+", "-", " ")):
            remaining = max(0, remaining - (2 if raw.startswith(" ") else 1))


def event_lines(event, fallback):
    if not isinstance(event, dict):
        raise ValueError
    call = event.get("toolCall")
    entry = event.get("tool_input") or event.get("toolInput") or (
        call.get("args") if isinstance(call, dict) else None
    ) or (event.get("input") if event.get("tool") else None) or event
    if isinstance(entry, str):
        entry = {"input": entry}
    if not isinstance(entry, dict):
        raise ValueError
    path = next((entry[k] for k in PATH_FIELDS if isinstance(entry.get(k), str) and entry[k]), fallback)
    for key in ("patch", "diff", "input", "command") + TEXT_FIELDS:
        text = entry.get(key)
        if isinstance(text, list) and key == "command":
            text = "\n".join(str(part) for part in text)
        if not isinstance(text, str):
            continue
        if not text and key in ("content", "file_text"):
            yield path, 0, ""
        if key in ("patch", "diff") or (key in ("input", "command") and "*** Begin Patch" in text):
            yield from additions(text, path)
        else:
            for number, line in enumerate(text.splitlines(), 1):
                yield path, number, line
    for key in ("edits", "changes", "replacements"):
        for edit in entry.get(key) or []:
            if isinstance(edit, dict):
                yield from event_lines(edit, path)


def check_input(mode, path):
    text = sys.stdin.buffer.read().decode("utf-8-sig")
    if mode == "event":
        lines = event_lines(json.loads(text), path)
    elif mode == "patch":
        lines = additions(text, path)
    else:
        lines = ((path, n, value) for n, value in enumerate(text.splitlines() or [""], 1))
    hits, checked = [], set()
    for name, number, line in lines:
        if name not in checked:
            checked.add(name)
            hits.extend(f for f in scan.check_filename(name) if f["severity"] == "critical")
        if number:
            hits.extend(f for f in scan.classify_line(name, number, line) if f["severity"] == "critical")
    if not hits:
        return 0
    print("[privacy-guard] 写入内容命中 critical 共 %d 项，最多显示 5 项。" % len(hits), file=sys.stderr)
    for hit in hits[:5]:
        path = json.dumps(hit["path"], ensure_ascii=False)[1:-1]
        detail = hit["match"] if hit["line"] else "敏感文件名"
        print("%s:%s [%s] %s" % (path, hit["line"], hit["rule"], detail), file=sys.stderr)
    return 2


def check_staged(repos):
    """每仓独立运行，避免配置、基线或自定义规则串仓。"""
    status = 0
    for repo in dict.fromkeys(map(os.path.abspath, repos)):
        print("[privacy-guard] %s" % repo, file=sys.stderr, flush=True)
        if subprocess.run(["git", "-C", repo, "rev-parse", "--is-inside-work-tree"],
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL).stdout.strip() != b"true":
            print("目录不是 Git 工作区。", file=sys.stderr)
            status = 3
            continue
        result = subprocess.run([sys.executable, str(Path(scan.__file__).resolve()), "--path", repo,
                                 "--mode", "staged", "--format", "md"])
        status = max(status, result.returncode if result.returncode in (0, 1, 2) else 3)
    return status


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--input", choices=("text", "event", "patch"), help="UTF-8 标准输入类型，默认 text")
    modes.add_argument("--staged", nargs="+", metavar="REPO", help="逐个检查指定仓库的暂存区")
    parser.add_argument("--file", default="snippet.txt", help="输入内容对应的文件名，仅用于报告")
    args = parser.parse_args()
    try:
        return check_staged(args.staged) if args.staged else check_input(args.input, args.file)
    except (ValueError, OSError, RecursionError, TypeError):
        print("无法解析输入或执行扫描，请核对输入和运行环境。", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.stderr.reconfigure(encoding="utf-8")
    sys.exit(main())
