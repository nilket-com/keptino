#!/usr/bin/env python3
"""Exercise ci/heavy from outside a job, against the build host's real lock."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

RUNNER = Path(__file__).resolve().with_name("heavy")
CGROUP = Path("/proc/self/cgroup")


def wait_for(predicate, process, timeout=300):
    deadline = time.monotonic() + timeout
    while not predicate():
        if process.poll() is not None:
            raise AssertionError(f"Runner exited early with {process.returncode}")
        if time.monotonic() >= deadline:
            raise AssertionError("Timed out waiting for the runner")
        time.sleep(0.05)


class HeavyTests(unittest.TestCase):
    def contend(self, *, manager, cancel):
        env = os.environ.copy()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            if not manager:
                env["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={root}/missing"
                env["XDG_RUNTIME_DIR"] = directory
            # The shell waits for our signal. In a scope it also leaves a
            # detached child so its lifetime is independent of the shell.
            script = """
                cat /proc/self/cgroup > outer
                "$1" cat /proc/self/cgroup > inner || exit 1
                if [ "$2" = scope ]; then
                    setsid sleep 300 </dev/null >/dev/null 2>&1 &
                    echo $! > daemon
                fi
                touch ready
                while [ ! -e finish ]; do sleep 0.05; done
            """
            def launch(*command):
                proc = subprocess.Popen([RUNNER, *command], cwd=root, env=env, stderr=log)
                def cleanup():
                    if proc.poll() is None:
                        proc.terminate()
                        proc.wait(timeout=30)
                self.addCleanup(cleanup)
                return proc

            with (root / "log").open("wb") as log:
                first = launch("sh", "-ec", script, "test", RUNNER, "scope" if manager else "lock")
                try:
                    wait_for((root / "ready").exists, first)
                    outer = (root / "outer").read_text()
                    self.assertEqual(outer, (root / "inner").read_text())
                    self.assertEqual("keptino-heavy-" in outer, manager)
                    if manager:
                        group = Path("/sys/fs/cgroup") / outer.strip().split("::", 1)[1].lstrip("/")
                        self.assertLessEqual(int((group / "memory.high").read_text()),
                                             int((group / "memory.max").read_text()))
                        self.assertGreater(int((group / "cpu.max").read_text().split()[0]), 0)
                        os.kill(int((root / "daemon").read_text()), 0)
                    # The next job checks for live scope members with the
                    # lock held. A stopped scope may already be collected.
                    offset = (root / "log").stat().st_size
                    second = launch("sh", "-ec", """
                        if [ -e "$1" ]; then
                            [ -z "$(cat "$1")" ] || exit 1
                        fi
                        touch entered
                    """, "test", group / "cgroup.procs" if manager else root / "absent")
                    wait_for(lambda: b"Waiting for the Keptino heavy-job lock." in
                             (root / "log").read_bytes()[offset:], second)
                    self.assertFalse((root / "entered").exists())
                    if cancel:
                        first.terminate()
                    else:
                        (root / "finish").touch()
                    self.assertEqual(first.wait(timeout=30), 143 if cancel else 0)
                    self.assertEqual(second.wait(timeout=30), 0)
                    self.assertTrue((root / "entered").exists())
                    if not manager:
                        self.assertIn(b"host lock only", (root / "log").read_bytes())
                finally:
                    (root / "finish").touch()

    def test_lock_only(self):
        self.contend(manager=False, cancel=False)

    def test_scope_cleanup(self):
        self.contend(manager=True, cancel=False)

    def test_scope_cancellation(self):
        self.contend(manager=True, cancel=True)

    def test_command_interface(self):
        data = bytes(range(256))
        command = 'import sys; assert sys.argv[1:] == ["$HOME", "a b", ""]; sys.stdout.buffer.write(sys.stdin.buffer.read()); sys.exit(23)'
        result = subprocess.run([RUNNER, sys.executable, "-c", command, "$HOME", "a b", ""],
                                input=data, capture_output=True, timeout=300)
        self.assertEqual(result.returncode, 23, result.stderr)
        self.assertEqual(result.stdout, data)


if __name__ == "__main__":
    if not CGROUP.exists() or "keptino-heavy-" in CGROUP.read_text():
        sys.exit("Run this check directly on the Linux build host, outside ci/heavy.")
    unittest.main()
