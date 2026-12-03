# Keptino for Android

The Android application reads and writes Linux `.keptino` vaults. It uses a Rust
core for the vault, key derivation and encryption; Kotlin handles the editor,
Android Keystore, local files and sync to your storage buckets. The former plaintext JSON prototype
is not used or automatically imported.

## Move an existing Android vault

Keptino installs alongside DigiSafe under the new application ID `com.keptino.app`.
Android keeps each installation's private files and Keystore settings separate.

1. Open each vault in the old app (`com.digisafe.app`), save your edits and use
   **Export saved vault** to put the encrypted file in Downloads or another folder you can access.
2. Install Keptino and configure it with the original pepper seed or pepper value.
   For Backblaze B2 sync, enter the bucket name, S3 region, key ID and application key.
3. Enter the same database name, choose **Import Linux vault**, select the exported
   `.digisafe` file and unlock with the original master password. Check the entries
   before removing the old app. Keptino uses `.keptino` for new saves and exports.

Sync now uses the object key `<database name>.keptino`. To migrate a cloud-only
vault, copy the existing `<database name>.digisafe` object to that key in the same
bucket, preserving its contents. If you have the latest local vault, you can
import it and use **Save** with sync configured to upload it under the new key.

## Install or update over ADB

To install a published release over USB, download its APK and run this from
the repository root. A previously signed local APK works the same way.

```sh
./android/setup.sh --apk ~/Downloads/keptino-0.4.0.apk
```

This uses ADB, the SDK build tools, Java and Python. It skips the build and
the signing password prompt. Setup checks the APK against your configured
`release.sha256` if present, otherwise against the publisher's certificate.
It checks the signing lineage, refuses downgrades, and verifies the installed
bytes. Use `--serial` and `--user` as described below to select the target.

To build and sign releases yourself, create a key on your trusted host. Keep the key
and its password in separate backups you can recover without opening Keptino.
These commands prompt for the password. Use JDK 21's `keytool`.

```sh
(
    set -eu
    umask 077
    mkdir -p ~/.config/keptino-signing
    cd ~/.config/keptino-signing
    keytool -genkeypair -storetype PKCS12 -keystore release.p12 -alias keptino \
        -keyalg RSA -keysize 3072 -validity 10000 -dname "CN=Keptino release"
    keytool -exportcert -keystore release.p12 -alias keptino -file release.der
    sha256sum release.der | cut -d' ' -f1 > release.sha256
)
```

Compare the pinned digest in `release.sha256` with the SHA-256 fingerprint
shown by `keytool -list -v -keystore release.p12`. Keep a trusted copy of the
fingerprint with your backup. To use another private directory outside the
checkout, set `KEPTINO_SIGNING_DIR`.

Connect the phone, enable **USB debugging** and authorize this computer.
For an existing debug install, supply its original signing key once:

```sh
./android/setup.sh --rotate-from ~/.android/debug.keystore
```

The installer checks the installed certificate, signs the rotation with both
keys and saves `release.lineage` alongside the release key. Back up this
public file too. Android checks the signer of the private receiver permission
that AndroidX declares. Setup installs the same non-debuggable release twice
during rotation. The first update transfers ownership of the permission. The
second retires the old signer's permission capability. If interrupted
between updates, rerun setup with the release key and saved lineage to finish.
The final lineage grants the old certificate continuity for installed data
and disables rollback to the debug signer. A missing or mismatched key
stops the upgrade before installation. Keep your existing installation
while you locate the original key.

For a fresh install and subsequent updates, run:

```sh
./android/setup.sh
```

Setup verifies the package, version code, signer and packaged manifest before
and after installation. An upgrade preserves vaults, revision records and
Keystore-protected settings. On a fresh install, enter the pepper and optional
sync credentials on the phone. Interactive signing reads the keystore
passwords from the terminal. Automation can pass a descriptor number in
`KEPTINO_RELEASE_PASSWORD_FD` and, for rotation, `KEPTINO_OLD_PASSWORD_FD`;
each descriptor supplies one line and must be inherited by the installer.

With several devices or emulators connected, use `adb devices -l` to find the
target and run `./android/setup.sh --serial SERIAL`. Setup also honors
`ANDROID_SERIAL`. Setup installs for the foreground Android user by default.
Use `--user ID` to select a different numeric Android user on that device.
Package checks, installation, and debug R2 provisioning use that same ID.
Android shares updated APK code with other users who already have the app.
Setup puts the selected JDK's bin directory first on PATH for SDK tools.

### Build prerequisites

Use a 64-bit Linux host, Rust, JDK 21, and Android SDK command-line tools. The
project uses Android command-line tools 23.0 and pins AGP 9.5.1, Gradle 9.9.1, Compose compiler 2.4.21, Compose BOM
2026.09.00, Android API 37, and NDK 30.0.16248370. AGP provides built-in Kotlin.
The wrapper downloads Gradle; no system Gradle installation is required.

Set `JAVA_HOME` and `ANDROID_HOME` if your tools are outside the default search
paths. For example:

```sh
export JAVA_HOME="$HOME/.local/opt/jdk-21.0.13+9"
export ANDROID_HOME="$HOME/Android/Sdk"
export PATH="$JAVA_HOME/bin:$ANDROID_HOME/cmdline-tools/23.0/bin:$ANDROID_HOME/platform-tools:$PATH"
```

Setup uses `sdkmanager` to install missing SDK packages. The native build
adds the required Rust targets through `rustup`. To build the APK on an
already configured host without installing it, run `cd android && ./gradlew :app:assembleDebug`.

Gradle invokes `droid/build.sh` to build and package the Rust library for ARM64
and x86-64. A native library built only for the host will not work in the APK.
Minimum supported Android version is Android 11 (API 30), on 64-bit devices.
Debug and release applications use the production Linux KDF defaults when a vault
has no recorded costs. New saves record the Argon2id memory, passes and lanes as
ordinary TLV metadata. Android bounds these costs before derivation and checks
them against the authenticated inner copy before opening the vault.

## Choose which buckets sync

Open a vault and choose **Vault actions → Storage**. You can also enter the vault
name on the locked screen and open **Settings → Storage**. Choose **Add bucket**
to save a named Backblaze B2, Cloudflare R2, Amazon S3, Google Cloud Storage or
custom HTTPS S3 bucket. For Google Cloud Storage, enter the HMAC access key and
its signing region. Custom S3 needs its endpoint and signing region.

You can switch to email to copy each field when adding a bucket or changing
its keys. Keptino keeps the form in memory until you save, cancel, or lock.
The two-minute idle lock also applies while you are away. During first-time
setup, collect the bucket credentials first and enter the pepper last.

Each vault has its own switches. For example, turn on Backblaze B2 and Cloudflare R2 for
your main vault and leave Amazon S3 off. Your existing bucket is the default until
you change a vault's switches. Turning off the last switch makes that vault
local-only. Turning a switch off keeps the key and the object in the bucket.
The system credential prompts protect changes to the saved settings.

When you enable a bucket, Keptino checks its copy. If the vault is locked,
the first check runs at the next unlock. An empty bucket receives
the saved vault, and Keptino reads it back before marking it synced. Matching
bytes need no upload. Each row shows the revision, a pending transfer or a
conflict. **Retry pending buckets** retries the affected buckets. A save
writes locally first. Each enabled bucket checks its own last verified copy.
Backblaze B2 has a window between its check and upload in which a concurrent
writer can be overwritten. Other providers use a conditional upload.

When copies disagree, review their revisions and times. Choosing a bucket
copy asks for the vault password and any enrolled security key. The previous
local file stays in `<name>.keptino.1`. Keptino can offer to replace a bucket
copy with the device's saved copy when both belong to this vault and have
different revisions. A different salt or different bytes at the same revision
prevents replacement. Recover a copy below the device's revision floor under
a fresh vault name.

## Use your Linux R2 setup on Android

An everyday release keeps existing R2 settings during an upgrade. On a fresh
release, choose **Use Cloudflare R2** on the phone. For a separate development
installation, USB import is available with an explicit debug build:

```sh
./android/setup.sh --debug --r2
```

The installer updates Keptino in place. On the phone, tap **Receive setup**
and approve the device authentication prompt. The helper reads the existing
Linux `pepper.cred` and `r2.cred` with systemd-creds and sends them through
an app-private FIFO. The phone reads the selected vault object before saving
its settings. The terminal reports whether it found the vault. The vault
master password stays with you and is used on the ordinary unlock screen.

Use `--serial SERIAL --debug --r2` if several devices are attached. For manual
setup, select **Use Cloudflare R2** and enter the account ID, bucket, access
key ID and secret access key, along with the original pepper. R2 uses the
same default-jurisdiction endpoint, `auto` region and base64 object as Linux.
A changed object stops the conditional upload and preserves the local save.

## Enter a secret with the randomized keypad

Tap **Use randomized keypad** beside a master password, security key PIN, or
pepper field. Tap **Done** to keep the input for the current form. **Cancel**
clears it. Keptino remembers the keyboard choice on this device. **Use system
keyboard** clears that field and returns to ordinary Unicode and screen-reader
input. The entry editor also offers keypad replacement for passwords and PINs.

Keys shuffle when you open the keypad, change layers, or tap **Shuffle**.
Only the masked count changes as you type. Someone who sees both the layout
and your taps can still read the input. Android handles its own device
credential prompt.

## Import a Bitcoin wallet backup

Update every device that opens this vault. In the vault list, open **New entry
(+) → Bitcoin backup**. Enter a name and tap **Pick recovery words**
to enter the English words on the in-app keypad. Enter a whole three-letter
word or its first four letters, then tap **Add**. **Use phrase** places the
words in the current draft. The pencil replaces a field without revealing its current value. The eye shows it.

**Set entry** fixes the entry's kind in the open vault. **Save** writes it.
To keep a backup alongside an existing login, create a new Bitcoin backup
under a different name.
The editor shows a secret’s check in its reveal dialog. The editor and
health report check the recovery phrase, descriptor, fingerprint and path.
A matching checksum helps catch transcription errors. It does not establish
which wallet the backup belongs to. Keep any independent recovery copy.
Storing the optional BIP39 passphrase here gives anyone who unlocks the
vault access to both secrets.

On v0.3.0 a backup appears as a login with the usual password copy action.
Setting it under a new name on that version keeps the phrase, passphrase
and notes but drops the descriptor, fingerprint and path from the copy.
A multisig wallet may need that descriptor for recovery.

## Create a vault on Android

After setup, choose **Create a new vault**, enter a new vault name, and enter the
master password twice. Keptino uses the pepper in the phone's protected
settings. Use the same pepper on Linux to open this vault there.

With all switches off, creation saves the file on the phone. With one
conditional-write bucket enabled, leave **Open local copy only** unchecked.
Keptino reserves the name in that bucket before saving the local file. If
another device wins the race, Keptino tries to open its copy. If the
connection drops, use **Unlock** to check the bucket. To create a vault for
Backblaze B2 or several buckets, create it locally and enable the buckets in
**Storage**.

## Open an existing Linux vault

1. Configure a device PIN, pattern or password. In Keptino setup, enter the **original pepper seed** used by Linux, or its original
   32-byte pepper encoded as 64 hexadecimal characters. A new seed cannot unlock
   an existing vault. Do not paste real credentials into test fixtures or logs.
2. For sync, use the same provider and bucket as Linux. R2 settings can be
   transferred over USB as described above. For Backblaze B2, enter the
   bucket name, S3 region (or the regional S3 endpoint from the bucket page), and
   bucket-restricted key ID and application key. To replace an older Backblaze B2
   setup, choose **Change setup** and leave both pepper fields empty to keep
   your saved pepper. **Open local copy only** works with the saved pepper while
   cloud setup is pending. Leave all Backblaze B2 fields empty for local import and export.
3. Enter the database name used on Linux. Unlock with sync enabled to download
   the encrypted vault, or import a Linux `.keptino` file. Import refuses to
   overwrite an existing local file.
4. Enter the master password and unlock. “Open local copy only” skips network
   access explicitly. Failed remote requests do not silently create an empty vault.
5. Find an entry by part of its name or an exact tag, or use the tag and
   weak-password filters. Tap a row to open it. The list shows usernames and
   flags. Passwords, PINs, and notes stay hidden until you reveal them.
6. The die beside Password opens the generator. Choose characters or words,
   adjust the length, and tap **Use this password** to apply the preview.
   **Revert** restores the set entry. Back discards unset edits.
   **Set entry** returns to the list. If a new or renamed entry would replace another
   entry of the same kind, **Replace** confirms the named destination and **Cancel**
   keeps the draft open. **Save** writes the set entries and
   confirmed deletions locally before syncing. If the upload fails, you
   can retry Save. Use **Export** in the vault menu for the last saved file.
7. Choose **Health** in the vault menu to see which entries have reused,
   potentially weak, stale, or empty passwords. The report uses the set
   entries and runs offline. **Back to vault** returns to the list.
8. Open **Keys** to protect the vault or add a spare. Choose the attached USB
   key and follow the touch or PIN prompts. Each of the four slots can unlock
   the vault independently. NFC is experimental and has been tested with
   the fixture authenticator only. Android key management passed the emulator
   checks. The Samsung recognized the USB-C YubiKey, but physical enrollment
   stopped at touch confirmation. Physical unlock and revocation are unverified.
   Removing slots requires the master password and each key you keep. Losing
   every enrolled key while locked prevents recovery with the password alone.

To change the master password, save or discard entry changes first. Choose
**Vault actions → Change master password**. Enter the current password and the
new one twice. **Save password change** asks for device authentication and,
on a protected vault, a fresh assertion from an enrolled security key. It saves
locally and then syncs. The recorded strength and enrolled keys carry over.
Use the new password on other devices. Earlier copies, including local
generations and bucket versions, still open with their original password.

A password change gives the vault a new salt. If another device changed
the password, choose the bucket copy at unlock and enter its password.
Keptino preserves the previous local file. A bucket that missed a local
password change can catch up when it still holds the last verified copy.
An independent edit in that bucket needs a decision before uploading.

Create defaults to **Standard** (256 MiB, three passes). Strong uses 1 GiB
and three passes. Desktop uses 4 GiB and one pass. Choose a preset or edit
memory and passes directly. All settings use one Argon2id lane. The form
shows the native memory budget and an estimated time for this phone.

To change an existing vault, save any entry edits, return to the list, and
choose **Vault actions → Protection strength**. Enter the master password
and confirm with the device credential. A vault with key slots also needs
an enrolled security key. Keptino saves the new cost under a fresh salt and
applies its usual upload checks. Backups keep their old cost. Other devices
need enough memory to open the new save.
Unlock and Save honor the cost in the vault. When the vault records no cost,
Android uses 4 GiB, one pass, and one lane. Deriving the pepper from its seed
also needs 4 GiB, at four passes. Importing the original pepper skips that step.

On every open, Android compares the plaintext metadata against the copy inside
the authenticated ciphertext, including on older vaults without a revision.
New saves omit the format marker and advance the revision. Marked format-2
files still open and convert on save. Pre-format-2 builds can edit unmarked files
when their KDF defaults match. They preserve the revision without advancing it.
The short-lived Android build that required the marker for revisions needs updating.

Android remembers the highest
revision opened or saved for each local vault name in a Keystore-protected
record. To deliberately recover an older file, import it under a fresh name
and select **Open local copy only**.

If the preferred copy fails authentication and the other opens, uploads pause
for that session. Before each upload, Android checks whether the encrypted
remote object has changed since unlock or the last successful upload. If it
changed, the edit stays in the local file and can be exported before reopening.
Concurrent writes between the final check and the upload remain possible.

## Device behavior

Android Keystore encrypts the pepper and optional sync credentials with
AES-GCM. Saving setup and unlocking the vault require the system prompt for a
strong biometric or the device credential, including offline unlocks. The prompt
authorizes that specific cipher operation. The master password still unlocks the
vault separately. Saving an already unlocked vault uses its session credentials.
Changing cloud credentials while retaining the stored pepper requires authorization
to read the pepper and again to encrypt the replacement settings.

Setup requests StrongBox when available and falls back to the default Android
Keystore if StrongBox is unavailable. The locked screen reports the storage key's
security level. The first authenticated read migrates existing settings and retires
the legacy key after writing and verifying the replacement. A canceled prompt
leaves the existing setup usable. If a lock-screen reset invalidates the key, use
**Change setup** and enter the original pepper and storage credentials. Android
can retain this key across biometric enrollment because device credentials are
also allowed. [Android Keystore authentication](https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec.Builder#setUserAuthenticationParameters(int,int))

The native startup check disables process dumps where the kernel permits and
refuses vault access when it detects tracing or known injected libraries. The
native master key and derived pepper use dedicated, wiped pages with best-effort
memory locking. The key-derivation buffer uses dump exclusion where
supported and may be swapped. The locked screen shows available bootloader,
Verified Boot, debug-image, developer-options, ADB and native memory warnings.
These are local observations. OEMs can withhold boot properties.

Android backup is disabled. The window blocks screenshots, filters obscured
touches and excludes the vault from autofill. Android 13+ also suppresses the
Recents screenshot, and Android 14+ marks the vault window's accessibility
data sensitive. Native allocations request synchronous memory tagging on devices
that support ARM MTE. [Android MTE](https://developer.android.com/ndk/guides/arm-mte)

By default, turning the screen off locks the vault. To change this on one
Android profile, open Settings and toggle **Lock when screen turns off**.
The app also locks after two minutes without interaction, including time spent in the
background. A monotonic deadline is checked again when the app resumes, so a
frozen background process does not extend the unlock period. Unsaved changes are
discarded when it locks. Locking hides revealed fields immediately, even during
a save or upload. An in-progress local save can finish after the editor locks.
Switching to another app does not immediately lock the
vault or erase a copied password. Clipboard copies are marked sensitive and
clearing is attempted after 30 seconds, provided the clipboard still contains the
application's copy. Locking or finishing the activity also triggers an immediate
cleanup attempt. Android may refuse background clipboard access; the app retries
when resumed. Clearing is best effort, and other clipboard consumers may retain copies.
Secret inputs disable keyboard suggestions, and ordinary inputs disable autocorrect
and automatic capitalization. This is a request to the IME, not a guarantee against
a malicious keyboard. Revert entry edits discards only the current working edit.

The native core owns master keys and the vault. Kotlin requests secret fields only
on reveal or copy. Revealed/edited text still passes through JVM/Compose strings,
which cannot be reliably wiped. Locking clears application references.

Both builds use HTTPS for cloud requests. The instrumentation tests trust a temporary
certificate for their isolated RustFS bucket in the test process.

## Verification

The compatibility tests and fixture generation are under `droid/`. Emulator tests
are under `app/src/androidTest/`. Run:

```sh
cargo test --manifest-path droid/Cargo.toml
./gradlew connectedDebugAndroidTest
```

To exercise USB and NFC framing through JNI using the public fixture keys,
build the debug and test APKs, set `ANDROID_SERIAL` to a running emulator, and
run `python3 interop/check-keys.py`. The authenticator runs on host loopback.
For physical checks, the opt-in `PhysicalSecurityKeyTest` requires a separate
debug application ID ending in `.keycheck`. It uses the public debug fixture
and a file called `hardware.keptino` in that installation. The Linux companion
`cargo run -p keptino --example phone-key-check -- enroll NEW_FILE` writes a
protected fixture. Use `unlock PHONE_FILE` to verify the reverse direction.
For PIN-configured keys, pipe a local hidden-input password prompt into
the example with `--pin-stdin`.

Do not treat an APK build as proof of compatibility. The end-to-end check must
open a fixture emitted by Linux, edit and save it through the Android native
library, then reopen the Android result in Linux. Use synthetic credentials only.

Toolchain references: [AGP compatibility](https://developer.android.com/build/releases/agp-9-5-0-release-notes),
[Android SDK tools](https://developer.android.com/tools),
[Compose BOM](https://developer.android.com/develop/ui/compose/bom).

The debug interoperability run also builds the Android vault core at
`be0f6f3` from local Git history. It has that historical writer edit an
unmarked Linux file, then checks the edit, revision and recorded KDF costs
with the current reader.

For the full emulator check, use the committed Linux fixtures. Build both APKs with
`./gradlew assembleDebug assembleDebugAndroidTest`, and run:

```sh
python3 test-emulator.py --avd keptino-api37 --memory 2048
```

The runner starts the AVD under the host resource limits, waits for Android,
and shuts it down before checking the resulting files on Linux. Use a dedicated
AVD with no existing screen lock. The emulator selects its graphics backend
automatically. Use `--gpu host` to select the host GPU. Use `--serial SERIAL` for an externally
managed emulator. If its launcher already holds the host lock, invoke the
tests inside that same job. For a targeted test, append `-- COMMAND [ARG ...]`.
The command inherits the managed emulator's `ANDROID_SERIAL`. The full suite
sets a temporary test PIN (default `1234`, configurable with `--device-pin`)
and clears it at the end. It exercises the real system
credential prompt, canceled reads and writes, and migration of legacy setup.
Install `rustfs`, `openssl` and a `curl` build with `--aws-sigv4` on the host.
The script starts a temporary RustFS server and reaches its HTTPS endpoint through
`adb reverse`. It checks native error handling, Keystore/local storage, the Linux
debug fixture and signed Backblaze B2 and Cloudflare R2 reads and writes. The two-bucket case
starts with a Linux vault, enables a second bucket and checks the Android edit
against both encrypted objects. Linux reopens both copies independently, along
with the single-bucket and local Android outputs using the public pepper in `droid/tests/fixtures/manifest.json`.
Use `--storage-only` for the bucket checks. Logs and outputs are under `build/reports/interop/`.

To exercise the 4 GiB Argon2id fixture through both editor paths, add
`--argon2-4gib`. That run previously passed on the Android 17 (API 37)
x86-64 emulator with 8.5 GiB of guest RAM. Use `--memory 8704` or more for the 4 GiB run. Create the AVD using the SDK tools.

```sh
sdkmanager 'emulator' 'system-images;android-37.0;default;x86_64'
printf 'no\n' | avdmanager create avd --name keptino-api37 \
  --package 'system-images;android-37.0;default;x86_64' --device pixel_6
```

The test script replaces the debug application's test setup and
vault files; use a dedicated emulator with no personal vaults. A real phone has
not been used to validate memory availability or OEM lifecycle behavior.

Both apps choose a fresh random nonce on every save. Android also advances the
modification timestamp on each save so Linux can recognize the newer copy. ARM64 and x86-64 libraries are built; only x86-64 has been
executed in the emulator. `assembleRelease` produces an unsigned APK: `setup.sh` signs it with the host release key and verifies it for the device.

Use command-line tools 23.0 when creating the API 37 AVD. Older tools can silently
write `target=android-0`, causing emulator graphics/system-server crashes. Check
`~/.android/avd/keptino-api37.ini` contains `target=android-37.0`.
