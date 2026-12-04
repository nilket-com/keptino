"""Exercise intact but contradictory shards through the real Linux unlock path."""
import json
import os
from pathlib import Path
import subprocess
import sys

binary, fixture_dir, scratch = map(Path, sys.argv[1:])
manifest = json.loads((fixture_dir / "manifest.json").read_bytes())
base = (fixture_dir / "linux-debug-unmarked.keptino").read_bytes()


def prepare(name, data):
    directory = scratch / name / ".config/keptino"
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "pepper.cred").write_text(manifest["pepper_hex"] + "\n")
    (directory / "main.storage").write_bytes(b"")
    vault = directory / "main.keptino"
    vault.write_bytes(data)
    return vault


def invoke(home, command="read", entry=None, password=manifest["password"]):
    return subprocess.run(
        [binary, command, "main", password],
        env=dict(os.environ, HOME=str(scratch / home), PATH=str(scratch / "bin") + ":" + os.environ["PATH"]),
        input=json.dumps([{"name": "test", "note": entry}]).encode() if entry else None,
        capture_output=True,
    )


def same_length_saves():
    by_length = {}
    for i in range(32):
        label = f"edit {i:02}"
        home = f"fork-{i}"
        vault = prepare(home, base)
        invoke(home, "write", label).check_returncode()
        data = vault.read_bytes()
        length = int.from_bytes(data[:8], "little")
        assert 0 < length <= 4096
        if length in by_length:
            return (data, label), by_length[length]
        by_length[length] = (data, label)
    raise AssertionError("Could not make two same-length saves")


(current, current_note), (older, old_note) = same_length_saves()
pitch = len(current) // 12


def stale(*shards):
    mix = bytearray(current)
    for i in shards:
        part = slice(i * pitch + 8, (i + 1) * pitch)
        mix[part] = older[part]
    return mix


# The prefix contains the entire old authenticated envelope.
assert stale(0)[:pitch] == older[:pitch] and stale(0)[pitch:] == current[pitch:]
prepare("older", older)
assert any(e.get("note") == old_note for e in json.loads(invoke("older").stdout))

for name, mixed in [("data", stale(0)), ("two-parity", stale(8, 11))]:
    vault = prepare(name, mixed)
    before = vault.stat().st_ino
    refused = invoke(name)
    assert refused.returncode and b"damaged beyond" in refused.stderr, refused.stderr
    assert vault.stat().st_ino == before and vault.read_bytes() == mixed
    assert not vault.with_suffix(".revision").exists()
    assert not vault.with_suffix(".verified").exists()
    assert not Path(str(vault) + ".damaged").exists()

mixed = stale(8)
vault = prepare("parity", mixed)
assert invoke("parity", password="wrong fixture password").returncode
assert vault.read_bytes() == mixed
opened = invoke("parity")
opened.check_returncode()
assert b"vault file was repaired." in opened.stderr
assert any(e.get("note") == current_note for e in json.loads(opened.stdout))
assert vault.read_bytes() == current and not Path(str(vault) + ".1").exists()
before = vault.stat().st_ino
assert invoke("parity").stdout == opened.stdout and vault.stat().st_ino == before
print("One stale parity shard repaired to the current save. A stale data shard carrying an older valid save and two stale parity shards were refused with the original files intact.")
