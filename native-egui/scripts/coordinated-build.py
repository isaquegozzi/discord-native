#!/usr/bin/env python3
"""Preflight a local build; route registered worktrees through their compiler slot.

Exit 0 permits the calling shell to continue. Exit 75 requests --dispatch,
which replaces this process with the shared wrapper. Other exits fail closed.
This is workflow coordination, not a security boundary against the local user.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

NEEDS_DISPATCH = 75
MAX_JSON_BYTES = 1024 * 1024
ALLOWED_SCRIPTS = ("native-egui/scripts/build-stage4.sh", "captcha-helper/build-helper.sh")


class BuildContextError(Exception):
    pass


def read_json(path: Path) -> dict:
    try:
        if not path.is_file() or path.stat().st_size > MAX_JSON_BYTES:
            raise BuildContextError("coordination metadata is missing or too large")
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise BuildContextError("coordination metadata is unreadable or invalid") from error
    if not isinstance(value, dict):
        raise BuildContextError("coordination metadata must be an object")
    return value


def context(project: Path) -> tuple[str, Path, Path] | None:
    hint = os.environ.get("DISCORD_NATIVE_BUILD_LAYOUT")
    shared = project / "work/round4-shared"
    if hint:
        layout_path = Path(hint).resolve()
    elif shared.exists() or shared.is_symlink():
        layout_path = (shared / "layout.json").resolve()
    else:
        return None
    layout = read_json(layout_path)
    roles = layout.get("roles")
    if not isinstance(roles, dict):
        raise BuildContextError("coordination roles are invalid")
    matches = []
    for owner, role in roles.items():
        if isinstance(owner, str) and isinstance(role, dict) and isinstance(role.get("path"), str):
            if Path(role["path"]).resolve() == project:
                matches.append((owner, role))
    if len(matches) != 1:
        raise BuildContextError("this checkout has no unique registered build owner")
    owner, role = matches[0]
    expected_branch = role.get("branch")
    if not isinstance(expected_branch, str) or not expected_branch:
        raise BuildContextError("registered branch is missing")
    try:
        result = subprocess.run(
            ["git", "-c", "core.fsmonitor=false", "branch", "--show-current"],
            cwd=project, env=dict(os.environ, GIT_OPTIONAL_LOCKS="0"),
            capture_output=True, text=True, timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise BuildContextError("cannot verify the registered branch") from error
    if result.returncode or result.stdout.strip() != expected_branch:
        raise BuildContextError("checkout branch differs from its registered owner")
    wrapper = layout_path.parent / "build/with-build-slot.py"
    if not wrapper.is_file():
        raise BuildContextError("the shared compiler wrapper is missing")
    return owner, wrapper, layout_path.parent / "build/BUILD_SLOT.json"


def is_ancestor(pid: int) -> bool:
    current = os.getpid()
    for _ in range(128):
        if current == pid:
            return True
        if current <= 1:
            return False
        try:
            lines = Path(f"/proc/{current}/status").read_text().splitlines()
            parent = next(line.split()[1] for line in lines if line.startswith("PPid:"))
            current = int(parent)
        except (OSError, StopIteration, ValueError):
            return False
    return False


def is_wrapper_process(pid: int, wrapper: Path) -> bool:
    # A stale pid reused by another ancestor must not count as a compiler slot.
    try:
        with Path(f"/proc/{pid}/cmdline").open("rb") as stream:
            command = stream.read(128 * 1024 + 1)
        if len(command) > 128 * 1024:
            return False
        cwd = Path(f"/proc/{pid}/cwd").resolve(strict=True)
        for argument in command.split(b"\0")[1:]:
            if not argument or argument.startswith(b"-"):
                continue
            candidate = Path(os.fsdecode(argument))
            if not candidate.is_absolute():
                candidate = cwd / candidate
            if candidate.resolve() == wrapper.resolve():
                return True
    except (OSError, ValueError):
        return False
    return False


def inside_slot(owner: str, state_path: Path, wrapper: Path) -> bool:
    state = read_json(state_path)
    pid = state.get("wrapper_pid")
    return (
        state.get("status") == "active" and state.get("owner") == owner
        and type(pid) is int and pid > 1 and is_ancestor(pid) and is_wrapper_process(pid, wrapper)
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", required=True, type=Path)
    parser.add_argument("--script", required=True, type=Path)
    parser.add_argument("--dispatch", action="store_true")
    parser.add_argument("args", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    project = args.project.resolve()
    script = args.script.resolve()
    arguments = args.args[1:] if args.args[:1] == ["--"] else args.args
    try:
        if script not in [project / relative for relative in ALLOWED_SCRIPTS]:
            raise BuildContextError("only this checkout's build entrypoints can be dispatched")
        found = context(project)
        if found is None:
            if args.dispatch:
                raise BuildContextError("coordination disappeared before dispatch")
            return 0
        owner, wrapper, state = found
        held = inside_slot(owner, state, wrapper)
        if not args.dispatch:
            return 0 if held else NEEDS_DISPATCH
        if held:
            # The second check can only reuse a slot held by an ancestor.
            os.execv("/bin/bash", ["/bin/bash", str(script), *arguments])
        os.chdir(project)
        os.execv(sys.executable, [
            sys.executable, str(wrapper), "--owner", owner, "--",
            "/bin/bash", str(script), *arguments,
        ])
    except (BuildContextError, OSError) as error:
        reason = str(error) if isinstance(error, BuildContextError) else "could not start the coordinated build"
        print("Build not started: " + reason, file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
