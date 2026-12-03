"""Storage provisioning in linux/setup.sh, run through its own functions.

The functions are cut out of the script by name and run in bash with
stand-ins for systemd-ask-password and systemd-creds on PATH, so nothing
touches the user's credentials or the system's.
"""

import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

SETUP = Path(__file__).resolve().parent / "setup.sh"
FUNCTIONS = (
    "fail",
    "provider_label",
    "provider_hint",
    "ask_echo_supported",
    "ask_field",
    "validate_dns_label",
    "validate_bucket",
    "encrypt_credential",
    "backblaze_region",
    "provision_object_store",
    "credential_format_ok",
)

# Answers are read one per call from $ANSWERS, a file of NUL-separated values.
ASK = """#!/bin/bash
[[ $1 == --help ]] && { echo --echo; exit 0; }
n=$(cat "$ANSWERS.n" 2>/dev/null || echo 0)
python3 -c 'import sys; print(open(sys.argv[1], "rb").read().split(b"\\0")[int(sys.argv[2])].decode(), end="")' "$ANSWERS" "$n"
echo $((n + 1)) > "$ANSWERS.n"
"""
# encrypt copies stdin to the file; decrypt copies the file to stdout.
CREDS = """#!/bin/bash
case $1 in
    encrypt) cat > "${@: -1}" ;;
    decrypt) cat "${@: -2:1}" ;;
    *) exit 1 ;;
esac
"""


def functions() -> str:
    text = SETUP.read_text()
    out = []
    for name in FUNCTIONS:
        match = re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", text, re.M | re.S)
        assert match, name
        out.append(match.group(0))
    return "\n".join(out)


class Provisioning(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        bin_dir = self.dir / "bin"
        bin_dir.mkdir()
        for name, body in (("systemd-ask-password", ASK), ("systemd-creds", CREDS)):
            (bin_dir / name).write_text(body)
            (bin_dir / name).chmod(0o755)
        for name in ("temp", "config"):
            (self.dir / name).mkdir()
        self.env = dict(
            os.environ,
            PATH=f"{bin_dir}:{os.environ['PATH']}",
            ANSWERS=str(self.dir / "answers"),
        )
        self.script = functions()

    def bash(self, body: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["bash", "-c", f"set -Eeuo pipefail\ntemp_dir={self.dir}/temp\nconfig_dir={self.dir}/config\n{self.script}\n{body}"],
            env=self.env,
            capture_output=True,
            text=True,
        )

    def provision(self, *answers: str) -> subprocess.CompletedProcess:
        (self.dir / "answers").write_bytes(b"\0".join(a.encode() for a in answers))
        (self.dir / "answers.n").unlink(missing_ok=True)
        return self.bash("provision_object_store backblaze")

    def test_backblaze_writes_the_four_fields_the_head_reads(self):
        for endpoint in (
            "s3.us-west-004.backblazeb2.com",
            "https://s3.us-west-004.backblazeb2.com/",
            "S3.US-WEST-004.BACKBLAZEB2.COM",
            "us-west-004",
        ):
            with self.subTest(endpoint=endpoint):
                result = self.provision("vaults", endpoint, "keyid", "appkey")
                self.assertEqual(result.returncode, 0, result.stderr)
                credential = (self.dir / "config" / "backblaze.cred").read_bytes()
                self.assertEqual(credential, b"vaults\0us-west-004\0keyid\0appkey")

    def test_backblaze_accepts_dotted_bucket_names(self):
        result = self.provision("vault.prod", "s3.us-west-004.backblazeb2.com", "id", "key")
        self.assertEqual(result.returncode, 0, result.stderr)
        credential = (self.dir / "config" / "backblaze.cred").read_bytes()
        self.assertEqual(credential.split(b"\0")[0], b"vault.prod")

    def test_backblaze_refuses_bad_buckets_and_endpoints(self):
        for bucket, endpoint in (
            ("Vaults", "us-west-004"),
            ("short", "us-west-004"),
            ("vault..prod", "us-west-004"),
            ("vault_prod", "us-west-004"),
            ("vaults", "s3.us-west-004.evil.com"),
            ("vaults", "us-west-004.backblazeb2.com"),
            ("vaults", "http://s3.us-west-004.backblazeb2.com"),
            ("vaults", "s3.us-west-004.backblazeb2.com/x"),
            ("vaults", "us west"),
        ):
            with self.subTest(bucket=bucket, endpoint=endpoint):
                result = self.provision(bucket, endpoint, "id", "key")
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse((self.dir / "config" / "backblaze.cred").exists())

    def test_the_format_check_takes_the_new_credential_and_refuses_the_native_one(self):
        cred = self.dir / "config" / "backblaze.cred"
        for content, ok in (
            (b"vaults\0us-west-004\0id\0key", True),
            (b"keptino-key\0id\0key", False),
            (b"endpoint\0vaults\0us-west-004\0id\0key", False),
        ):
            with self.subTest(content=content):
                cred.write_bytes(content)
                result = self.bash(f"credential_format_ok backblaze {cred}")
                self.assertEqual(result.returncode == 0, ok, result.stderr)


if __name__ == "__main__":
    unittest.main()
