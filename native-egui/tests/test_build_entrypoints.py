"""Exercise real entrypoints with a fake Cargo: no Rust/native compiler is run."""
from pathlib import Path
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[2]
ENTRY = "native-egui/scripts/build-stage4.sh"
HELPER = "captcha-helper/build-helper.sh"
GUARD = "native-egui/scripts/coordinated-build.py"

FAKE_CARGO = r'''#!/usr/bin/env python3
from pathlib import Path
import json,os,sys
args=sys.argv[1:];manifest=Path(args[args.index('--manifest-path')+1])
helper=manifest.parent.name=='captcha-helper'
record={'kind':'helper' if helper else 'frontend','action':args[0],
        'args':args,'target':os.environ.get('CARGO_TARGET_DIR'),
        'cargo_home':os.environ.get('CARGO_HOME'),
        'fixtures':os.environ.get('DAVE_TEST_FIXTURES'),
        'offline':os.environ.get('CARGO_NET_OFFLINE')}
with Path(os.environ['FAKE_CALLS']).open('a') as out:out.write(json.dumps(record)+'\n')
if os.environ.get('FAKE_FAIL_KIND')==record['kind']:
    raise SystemExit(int(os.environ.get('FAKE_EXIT','101')))
if args[0]=='build':
    target=Path(record['target'])/'release';target.mkdir(parents=True,exist_ok=True)
    binary=target/('discord-captcha-helper' if helper else 'discord-native-egui')
    binary.write_text(record['kind']+' built');binary.chmod(0o755)
'''

FAKE_WRAPPER = r'''#!/usr/bin/env python3
from pathlib import Path
import json,os,subprocess,sys
root=Path(__file__).resolve().parent
owner=sys.argv[sys.argv.index('--owner')+1]
command=sys.argv[sys.argv.index('--')+1:]
l=json.loads((root.parent/'layout.json').read_text());r=l['roles'][owner]
state={'status':'active','owner':owner,'wrapper_pid':os.getpid()}
(root/'BUILD_SLOT.json').write_text(json.dumps(state))
with Path(os.environ['FAKE_WRAPPER_CALLS']).open('a') as f:f.write(owner+'\n')
env=dict(os.environ,CARGO_HOME=l['cargo_home'],CARGO_TARGET_DIR=r['target'],CARGO_NET_OFFLINE='true')
try:code=subprocess.call(command,env=env,cwd=r['path'])
finally:(root/'BUILD_SLOT.json').write_text(json.dumps({'status':'free','owner':None}))
raise SystemExit(code)
'''


class BuildEntrypoints(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="native build tests ")
        self.root = Path(self.temp.name)
        self.project = self.root / "checkout with spaces"
        for relative in (ENTRY, HELPER, GUARD):
            dest = self.project / relative
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(REPO / relative, dest)
        for relative in ("native-egui/Cargo.toml", "captcha-helper/Cargo.toml"):
            (self.project / relative).touch()
        self.cargo = self.root / "fake cargo"
        self.cargo.write_text(FAKE_CARGO)
        self.cargo.chmod(0o755)
        self.calls = self.root / "cargo-calls.jsonl"
        self.wrapper_calls = self.root / "wrapper-calls"
        self.env = {k: v for k, v in os.environ.items() if not k.startswith(("CARGO_", "CAPTCHA_", "DAVE_", "DISCORD_NATIVE_BUILD_"))}
        self.env.update(CARGO_BIN=str(self.cargo), FAKE_CALLS=str(self.calls), FAKE_WRAPPER_CALLS=str(self.wrapper_calls))

    def tearDown(self):
        self.temp.cleanup()

    def invoke(self, script=ENTRY, args=(), expected=0, cwd=None, env=None):
        result = subprocess.run(
            ["/bin/bash", str(self.project / script), *args], cwd=cwd or self.root,
            env=dict(self.env, **(env or {})), capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
        return result

    def records(self):
        return [json.loads(line) for line in self.calls.read_text().splitlines()] if self.calls.exists() else []

    def coordinated(self, *, owner="example"):
        subprocess.run(["git", "init", "-q", "-b", "test/build", str(self.project)], check=True)
        shared = self.root / "shared coordination"
        build = shared / "build"
        build.mkdir(parents=True)
        wrapper = build / "with-build-slot.py"
        wrapper.write_text(FAKE_WRAPPER)
        (build / "BUILD_SLOT.json").write_text(json.dumps({"status": "free", "owner": None}))
        (shared / "layout.json").write_text(json.dumps({
            "roles": {owner: {"path": str(self.project), "branch": "test/build", "target": str(self.root / "owned target")}},
            "cargo_home": str(self.root / "shared cargo"),
        }))
        (self.project / "work").mkdir()
        (self.project / "work/round4-shared").symlink_to(shared, target_is_directory=True)
        return shared

    def test_standalone_build_uses_one_inherited_target_and_publishes_executables(self):
        target = self.root / "custom target"
        self.invoke(env={"CARGO_TARGET_DIR": str(target), "DAVE_TEST_FIXTURES": "1"})
        records = self.records()
        self.assertEqual([r["kind"] for r in records], ["helper", "frontend"])
        self.assertTrue(all(r["target"] == str(target) for r in records))
        self.assertTrue(all(r["fixtures"] is None for r in records))
        for name in ("discord-captcha-helper", "discord-native-egui"):
            self.assertEqual((self.project / name).stat().st_mode & 0o777, 0o755)
        self.assertFalse((self.project / "work/captcha-helper/target").exists())

    def test_standalone_default_target_and_home_remain_local(self):
        self.invoke()
        for r in self.records():
            self.assertEqual(r["target"], str(self.project / "work/native-egui/target"))
            self.assertEqual(r["cargo_home"], str(self.project / "work/native-egui/cargo-home"))

    def test_helper_standalone_keeps_its_default_target(self):
        self.invoke(HELPER)
        self.assertEqual(self.records()[0]["target"], str(self.project / "work/captcha-helper/target"))
        self.assertEqual((self.project / "discord-captcha-helper").read_text(), "helper built")

    def test_dedicated_helper_target_override_does_not_change_frontend(self):
        target, helper = self.root / "main target", self.root / "helper target"
        self.invoke(env={"CARGO_TARGET_DIR": str(target), "CAPTCHA_CARGO_TARGET_DIR": str(helper)})
        self.assertEqual([r["target"] for r in self.records()], [str(helper), str(target)])

    def test_test_mode_sets_fixtures_only_for_frontend_and_never_publishes(self):
        self.invoke(args=("test",))
        self.assertEqual([r["action"] for r in self.records()], ["test", "test"])
        self.assertIsNone(self.records()[0]["fixtures"])
        self.assertEqual(self.records()[1]["fixtures"], "1")
        self.assertFalse((self.project / "discord-native-egui").exists())
        self.assertFalse((self.project / "discord-captcha-helper").exists())

    def test_frontend_failure_preserves_both_previously_published_binaries(self):
        for name in ("discord-native-egui", "discord-captcha-helper"):
            (self.project / name).write_text("old " + name)
        self.invoke(expected=101, env={"FAKE_FAIL_KIND": "frontend"})
        for name in ("discord-native-egui", "discord-captcha-helper"):
            self.assertEqual((self.project / name).read_text(), "old " + name)
        self.assertEqual(list(self.project.glob(".*.next.*")), [])

    def test_directory_destinations_fail_before_compiling_and_preserve_other_binary(self):
        for script, name in ((ENTRY, "discord-native-egui"), (ENTRY, "discord-captcha-helper"), (HELPER, "discord-captcha-helper")):
            with self.subTest(script=script, destination=name):
                target = self.project / name
                other = self.project / ("discord-captcha-helper" if name == "discord-native-egui" else "discord-native-egui")
                target.mkdir()
                other.write_text("old binary")
                self.invoke(script, expected=1)
                self.assertTrue(target.is_dir())
                self.assertEqual(list(target.iterdir()), [])
                self.assertEqual(other.read_text(), "old binary")
                self.assertEqual(self.records(), [])
                target.rmdir()
                other.unlink()

    def test_publication_replaces_local_symlink_without_modifying_external_target(self):
        outside = self.root / "external binary"
        outside.write_text("must remain unchanged")
        (self.project / "discord-native-egui").symlink_to(outside)
        self.invoke()
        self.assertFalse((self.project / "discord-native-egui").is_symlink())
        self.assertEqual((self.project / "discord-native-egui").read_text(), "frontend built")
        self.assertEqual(outside.read_text(), "must remain unchanged")

    def test_helper_failure_prevents_frontend_and_publication(self):
        self.invoke(expected=101, env={"FAKE_FAIL_KIND": "helper"})
        self.assertEqual(len(self.records()), 1)
        self.assertFalse((self.project / "discord-native-egui").exists())

    def test_real_child_exit_75_or_200_is_not_confused_with_preflight(self):
        for code in (75, 200):
            with self.subTest(code=code):
                self.invoke(expected=code, env={"FAKE_FAIL_KIND": "helper", "FAKE_EXIT": str(code)})
        self.assertEqual(len(self.records()), 2)

    def test_invalid_arguments_never_start_cargo(self):
        for script in (ENTRY, HELPER):
            for args in (("typo",), ("build", "unexpected")):
                self.invoke(script, args, expected=2)
        self.assertEqual(self.records(), [])

    def test_registered_build_routes_exactly_once_without_nested_helper_lock(self):
        self.coordinated()
        self.invoke()
        self.assertEqual(self.wrapper_calls.read_text().splitlines(), ["example"])
        self.assertEqual([r["kind"] for r in self.records()], ["helper", "frontend"])
        self.assertTrue(all(r["offline"] == "true" for r in self.records()))
        self.assertTrue(all(r["target"] == str(self.root / "owned target") for r in self.records()))

    def test_helper_direct_entry_is_also_coordinated(self):
        self.coordinated()
        self.invoke(HELPER)
        self.assertEqual(self.wrapper_calls.read_text().splitlines(), ["example"])
        self.assertEqual(len(self.records()), 1)

    def test_registered_compile_failure_propagates_once(self):
        self.coordinated()
        self.invoke(expected=200, env={"FAKE_FAIL_KIND": "frontend", "FAKE_EXIT": "200"})
        self.assertEqual(self.wrapper_calls.read_text().splitlines(), ["example"])
        self.assertEqual(len(self.records()), 2)

    def test_unrelated_active_pid_never_grants_permission_to_bypass_wrapper(self):
        shared = self.coordinated()
        # This pid exists, but it is neither this test nor an ancestor of the build.
        sleeper = subprocess.Popen([sys.executable, "-c", "import time;time.sleep(20)"])
        try:
            (shared / "build/BUILD_SLOT.json").write_text(json.dumps({"status": "active", "owner": "example", "wrapper_pid": sleeper.pid}))
            self.invoke()
            self.assertEqual(self.wrapper_calls.read_text().splitlines(), ["example"])
        finally:
            sleeper.terminate()
            sleeper.wait(timeout=5)

    def test_stale_pid_reused_by_a_non_wrapper_ancestor_cannot_bypass_queue(self):
        shared = self.coordinated()
        (shared / "build/BUILD_SLOT.json").write_text(json.dumps({
            "status": "active", "owner": "example", "wrapper_pid": os.getpid(),
        }))
        self.invoke()
        self.assertEqual(self.wrapper_calls.read_text().splitlines(), ["example"])

    def test_broken_coordination_link_fails_closed(self):
        (self.project / "work").mkdir()
        (self.project / "work/round4-shared").symlink_to(self.root / "missing", target_is_directory=True)
        self.invoke(expected=2)
        self.assertEqual(self.records(), [])

    def test_invalid_layout_and_wrong_branch_never_start_cargo(self):
        shared = self.coordinated()
        layout = shared / "layout.json"
        original = layout.read_text()
        layout.write_text("not json")
        self.invoke(expected=2)
        layout.write_text(original)
        subprocess.run(["git", "symbolic-ref", "HEAD", "refs/heads/wrong"], cwd=self.project, check=True)
        self.invoke(expected=2)
        self.assertEqual(self.records(), [])

    def test_wrong_or_ambiguous_owner_never_starts_cargo(self):
        shared = self.coordinated()
        p = shared / "layout.json"
        layout = json.loads(p.read_text())
        layout["roles"]["duplicate"] = dict(layout["roles"]["example"])
        p.write_text(json.dumps(layout))
        self.invoke(expected=2)
        del layout["roles"]["duplicate"]
        layout["roles"]["example"]["path"] = str(self.root / "different")
        p.write_text(json.dumps(layout))
        self.invoke(expected=2)
        self.assertEqual(self.records(), [])

    def test_symlink_entrypoint_resolves_checkout_and_keeps_spaces(self):
        alias = self.root / "entrypoint alias"
        alias.symlink_to(self.project / ENTRY)
        result = subprocess.run(["/bin/bash", str(alias)], env=self.env, cwd=self.root, capture_output=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(self.records()), 2)


if __name__ == "__main__":
    unittest.main()
