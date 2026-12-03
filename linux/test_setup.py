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
    "is_provider",
    "valid_profile_name",
    "credential_name_of",
    "profile_provider",
    "provider_label",
    "profile_label",
    "provider_hint",
    "ask_echo_supported",
    "ask_field",
    "validate_dns_label",
    "validate_bucket",
    "encrypt_credential",
    "backblaze_region",
    "provision_object_store",
    "provision_s3",
    "provision_provider",
    "credential_format_ok",
    "configure_storage",
    "add_profile",
    "list_storage",
    "select_storage_provider",
    "read_storage_provider",
)
PREAMBLE = "providers=(backblaze aws gcs r2 s3)\nprovider_file_name=storage-provider\n"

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
            ["bash", "-c", f"set -Eeuo pipefail\ntemp_dir={self.dir}/temp\nconfig_dir={self.dir}/config\n{PREAMBLE}{self.script}\n{body}"],
            env=self.env,
            capture_output=True,
            text=True,
        )

    def answer(self, *answers: str) -> None:
        (self.dir / "answers").write_bytes(b"\0".join(a.encode() for a in answers))
        (self.dir / "answers.n").unlink(missing_ok=True)

    def asked(self) -> int:
        n = self.dir / "answers.n"
        return int(n.read_text()) if n.exists() else 0

    def provision(self, *answers: str) -> subprocess.CompletedProcess:
        self.answer(*answers)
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


    def test_messages_name_a_built_in_profile_by_provider_and_an_added_one_as_given(self):
        for name, shown in (
            ("backblaze", "Backblaze B2"),
            ("aws", "Amazon S3"),
            ("gcs", "Google Cloud Storage"),
            ("r2", "Cloudflare R2"),
            ("s3", "Custom S3"),
            ("b2-old", "b2-old"),
        ):
            result = self.bash(f"profile_label {name}")
            self.assertEqual((result.returncode, result.stdout), (0, shown), result.stderr)

    def test_configure_storage_reuses_a_saved_key_unless_asked_to_replace_it(self):
        config = self.dir / "config"
        saved = b"vaults\0abcdef0123456789abcdef0123456789\0id\0secret"
        (config / "r2.cred").write_bytes(saved)
        self.answer("other", "abcdef0123456789abcdef0123456789", "id2", "secret2")
        result = self.bash("configure_storage r2 no")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Reusing the saved Cloudflare R2 credential.", result.stdout)
        self.assertIn("now sync with Cloudflare R2.", result.stdout)
        self.assertEqual(self.asked(), 0)
        self.assertEqual((config / "r2.cred").read_bytes(), saved)
        self.assertEqual((config / "storage-provider").read_text(), "r2\n")
        result = self.bash("configure_storage r2 yes")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.asked(), 4)
        self.assertEqual(
            (config / "r2.cred").read_bytes(),
            b"other\0abcdef0123456789abcdef0123456789\0id2\0secret2",
        )
        # A saved credential that does not read is asked for again.
        (config / "aws.cred").write_bytes(b"broken")
        self.answer("vaults", "us-east-1", "id", "secret")
        result = self.bash("configure_storage aws no")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((config / "aws.cred").read_bytes(), b"vaults\0us-east-1\0id\0secret")

    def test_an_added_profile_carries_its_provider_and_keeps_the_default(self):
        config = self.dir / "config"
        (config / "storage-provider").write_text("backblaze\n")
        self.answer("vaults", "s3.us-west-002.backblazeb2.com", "oldid", "oldkey")
        result = self.bash("add_profile b2-old backblaze no")
        self.assertEqual(result.returncode, 0, result.stderr)
        cred = config / "storage-b2-old.cred"
        self.assertEqual(cred.read_bytes(), b"backblaze\0vaults\0us-west-002\0oldid\0oldkey")
        self.assertEqual((config / "storage-provider").read_text(), "backblaze\n")
        result = self.bash(f'credential_format_ok b2-old {cred} && profile_provider b2-old && echo "$profile_provider"')
        self.assertEqual(result.stdout.strip(), "backblaze", result.stderr)
        # The same name again needs --replace-key.
        result = self.bash("add_profile b2-old backblaze no")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("--replace-key", result.stderr)
        # An added profile can be the default, its key reused.
        result = self.bash("configure_storage b2-old no")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.asked(), 4)
        self.assertEqual((config / "storage-provider").read_text(), "b2-old\n")
        # An added s3 profile writes its five fields after the provider.
        self.answer("https://rustfs.home:9000", "vaults", "", "id", "secret")
        result = self.bash("add_profile home s3 no")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            (config / "storage-home.cred").read_bytes(),
            b"s3\0https://rustfs.home:9000\0vaults\0us-east-1\0id\0secret",
        )
        result = self.bash(f"credential_format_ok home {config / 'storage-home.cred'}")
        self.assertEqual(result.returncode, 0, result.stderr)
        # Names and providers are checked before anything is asked.
        for name, provider in (("r2", "r2"), ("2b", "r2"), ("B2", "r2"), ("b" * 33, "r2"), ("ok", "ftp")):
            with self.subTest(name=name, provider=provider):
                self.answer()
                result = self.bash(f"add_profile {name} {provider} no")
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.asked(), 0)
                self.assertFalse((config / f"storage-{name}.cred").exists())
        # A credential whose first field is not a provider does not read.
        (config / "storage-bad.cred").write_bytes(b"ftp\0vaults\0us\0id\0key")
        result = self.bash(f"credential_format_ok bad {config / 'storage-bad.cred'}")
        self.assertNotEqual(result.returncode, 0)

    def test_list_storage_names_the_profiles_the_default_and_each_vaults_switches(self):
        config = self.dir / "config"
        (config / "backblaze.cred").write_bytes(b"vaults\0us-west-004\0id\0key")
        (config / "storage-b2-old.cred").write_bytes(b"backblaze\0vaults\0us-west-002\0id\0key")
        (config / "pepper.cred").write_bytes(b"0" * 64)
        (config / "storage-provider").write_text("b2-old\n")
        (config / "main.storage").write_text("backblaze\nb2-old\n")
        (config / "travel.storage").write_text("")
        result = self.bash("list_storage")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout,
            "Profiles:\n"
            "  backblaze (Backblaze B2)\n"
            "  b2-old (Backblaze B2, the default)\n"
            "Vaults with switches of their own:\n"
            "  main: backblaze b2-old\n"
            "  travel: every switch off\n"
            "Other vaults sync with b2-old.\n",
        )

    def test_the_usage_lines_list_every_provider_and_command(self):
        result = subprocess.run(["bash", str(SETUP), "--help"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        for word in ("s3", "--add-profile", "--list-storage", "--replace-key", "--configure-storage NAME"):
            self.assertIn(word, result.stdout)


if __name__ == "__main__":
    unittest.main()
