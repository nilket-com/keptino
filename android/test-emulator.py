#!/usr/bin/env python3
"""Run the real JNI/storage/B2 and production UI round trips on an emulator.
Requires a dedicated 64-bit emulator, built APKs and the committed Linux fixtures.
Writes the Android-produced vaults and instrumentation logs to build/reports/interop.
"""
import argparse
import base64
from contextlib import contextmanager, nullcontext
import json
import os
from pathlib import Path
import re
import shlex
import socket
import subprocess
import sys
import tempfile
import time

from interop.s3_fixture import fixture

root = Path(__file__).resolve().parent
parser = argparse.ArgumentParser(description=__doc__)
target = parser.add_mutually_exclusive_group(required=True)
target.add_argument('--avd', help='start this dedicated AVD and stop it after testing')
target.add_argument('--serial', help='use this already running emulator')
parser.add_argument('--memory', type=int, metavar='MiB', help='guest RAM for --avd (default: AVD configuration)')
parser.add_argument('--gpu', metavar='MODE', help='emulator graphics mode for --avd (default: auto)')
parser.add_argument('command', nargs=argparse.REMAINDER, help='optional command after --, with ANDROID_SERIAL set')
parser.add_argument('--device-pin', default='1234', metavar='PIN',
                    help='lock screen PIN to set on the dedicated emulator for the device credential tests (default 1234)')
parser.add_argument('--no-device-pin', action='store_true',
                    help='do not set a lock screen PIN; tests needing the credential prompt are skipped')
parser.add_argument('--storage-only', action='store_true', help='run the Storage panel, signed bucket and Linux read-back checks')
parser.add_argument('--argon2-4gib', action='store_true',
                    help='run the editor tests with the 4 GiB Argon2id fixture (requires a large emulator)')
args = parser.parse_args()
if args.argon2_4gib and args.no_device_pin:
    parser.error('--argon2-4gib needs the device PIN for the editor tests')
ui_fixture = 'linux-release.keptino' if args.argon2_4gib else 'linux-debug-unmarked.keptino'
ui_profile = 'release' if args.argon2_4gib else 'debug'
if not args.no_device_pin and not (args.device_pin.isdigit() and 4 <= len(args.device_pin) <= 16):
    parser.error('--device-pin must be 4 to 16 digits')
if args.memory is not None and (not args.avd or args.memory < 1):
    parser.error('--memory needs --avd and a positive size')
if args.gpu and not args.avd:
    parser.error('--gpu needs --avd')
if sys.platform == 'linux' and os.environ.get('KEPTINO_HEAVY_ENTRY') != str(os.getpid()):
    runner = root.parent / 'ci/heavy'
    os.execv(runner, [str(runner), sys.executable, str(Path(__file__).resolve()), *sys.argv[1:]])
sdk = Path(os.environ.get('ANDROID_HOME', Path.home() / 'Android/Sdk'))
adb = str(sdk / 'platform-tools/adb')

@contextmanager
def start_emulator():
    # Let the emulator allocate its own port. Its report socket identifies
    # the process we just started even when another AVD is already running.
    with tempfile.TemporaryDirectory() as directory, socket.socket(socket.AF_UNIX) as listener:
        address = str(Path(directory) / 'console')
        listener.bind(address)
        listener.listen(1)
        listener.settimeout(1)
        launch = [str(sdk / 'emulator/emulator'), '-avd', args.avd, '-read-only',
                  '-no-window', '-no-audio', '-no-snapshot', '-gpu', args.gpu or 'auto',
                  '-report-console', 'unix:' + address]
        if args.memory:
            launch.extend(['-memory', str(args.memory)])
        proc = subprocess.Popen(launch)
        try:
            deadline = time.monotonic() + 60
            while proc.poll() is None and time.monotonic() < deadline:
                try:
                    channel, _ = listener.accept()
                except TimeoutError:
                    continue
                with channel, channel.makefile('rb') as report:
                    channel.settimeout(5)
                    port = int(report.read(16))
                yield f'emulator-{port}'
                return
            raise RuntimeError('Emulator exited or did not report its port')
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()

session = start_emulator() if args.avd else nullcontext(args.serial)
with session as serial:
    deadline = time.monotonic() + 300
    while time.monotonic() < deadline:
        try:
            boot = subprocess.run([adb, '-s', serial, 'shell', 'getprop', 'sys.boot_completed'],
                                  capture_output=True, text=True, timeout=5)
            if boot.returncode == 0 and boot.stdout.strip() == '1':
                break
        except subprocess.TimeoutExpired:
            pass
        time.sleep(1)
    else:
        raise RuntimeError('Emulator did not finish booting within five minutes')
    avd = subprocess.run([adb, '-s', serial, 'emu', 'avd', 'name'], capture_output=True, text=True, check=True).stdout.splitlines()[0]
    metadata = Path.home() / '.android' / 'avd' / (avd + '.ini')
    if metadata.exists() and 'target=android-0' in metadata.read_text():
        raise RuntimeError('Invalid emulator target: recreate this AVD using Android command-line tools 23.0')
    if args.command:
        command = args.command[1:] if args.command[0] == '--' else args.command
        if not command:
            parser.error('expected a command after --')
        sys.exit(subprocess.call(command, env={**os.environ, 'ANDROID_SERIAL': serial}))
    manifest = json.loads((root / 'droid/tests/fixtures/manifest.json').read_text())
    report = root / 'build/reports/interop'
    report.mkdir(parents=True, exist_ok=True)

    def call(*cmd, **kwargs):
        return subprocess.run(cmd, check=True, **kwargs)

    def shell(*cmd, check=True):
        return subprocess.run([adb, '-s', serial, 'shell', *cmd], check=check, capture_output=True, text=True, timeout=60)

    def set_device_pin(pin):
        """A secure lock screen is required for a Keystore key bound to the device credential.
        The emulator must have no credential yet: this script owns the dedicated AVD's lock."""
        shell('input', 'keyevent', 'KEYCODE_WAKEUP')
        # Keyguard can briefly report that it is hidden before SystemUI finishes
        # starting. Wait for the unsecured keyguard before installing the PIN.
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            policy = shell('dumpsys', 'window', 'policy').stdout
            keyguard = re.search(r'^([ \t]*)KeyguardServiceDelegate:?[ \t]*\n((?:\1[ \t]+[^\n]*\n)+)', policy, re.M)
            if keyguard:
                state = dict(re.findall(r'^\s*(\w+)=(true|false)\s*$', keyguard[2], re.M))
                ready = state.get('systemReady', state.get('systemIsReady')) == 'true'
                if ready and state.get('showing', state.get('mIsShowing')) == 'false' and state.get('secure') != 'true':
                    break
                if ready and state.get('secure') != 'true':
                    shell('wm', 'dismiss-keyguard', check=False)
            time.sleep(.5)
        else:
            raise RuntimeError('Unlock the dedicated emulator before starting the credential tests.')
        shell('svc', 'power', 'stayon', 'true')
        shell('settings', 'put', 'system', 'screen_off_timeout', '1800000')
        result = shell('locksettings', 'set-pin', pin, check=False)
        if result.returncode or 'error' in (result.stdout + result.stderr).lower():
            raise RuntimeError('Could not set the emulator lock screen PIN; the AVD must have no credential of its own, '
                               'or clear it first:\n' + result.stdout + result.stderr)
        print('Set emulator lock screen PIN for the device credential tests', flush=True)

    def clear_device_pin(pin):
        result = shell('locksettings', 'clear', '--old', pin, check=False)
        shell('svc', 'power', 'stayon', 'false', check=False)
        if result.returncode:
            print('Warning: could not clear the emulator lock screen PIN: ' + result.stdout + result.stderr, file=sys.stderr)

    def instrument(label, test_class, values):
        command = ['am', 'instrument', '-w', '-r', '-e', 'class', test_class]
        for key, value in values.items():
            command.extend(['-e', key, str(value)])
        if device_pin: command.extend(['-e', 'devicePin', device_pin])
        command.append('com.keptino.app.test/androidx.test.runner.AndroidJUnitRunner')
        output = subprocess.run([adb, '-s', serial, 'shell', shlex.join(command)], capture_output=True, text=True, timeout=900)
        text = output.stdout + output.stderr
        (report / (label + '.log')).write_text(text)
        # -1 error, -2 failure. -3 (ignored) and -4 (assumption failed) are skips: tests that need the
        # device credential prompt skip without a PIN.
        if output.returncode or re.search(r'INSTRUMENTATION_STATUS_CODE: -[12]\b', text) or not re.search(r'OK \(\d+ tests?', text):
            print(text[-12000:]); raise RuntimeError(label + ' failed; see report log')
        skipped = len(re.findall(r'INSTRUMENTATION_STATUS_CODE: -[34]\b', text))
        if device_pin and skipped:
            raise RuntimeError(f'{label} unexpectedly skipped {skipped} tests; see report log')
        print(label + ': passed' + (f' ({skipped} skipped: no device PIN)' if skipped else ''), flush=True)

    def collect(remote, local):
        result = subprocess.run([adb, '-s', serial, 'exec-out', 'run-as', 'com.keptino.app', 'cat', 'files/' + remote], check=True, capture_output=True)
        (report / local).write_bytes(result.stdout)

    def verify_copy(filename, profile, password, edited=True):
        result = subprocess.run([str(root / 'interop/run.sh'), 'check', str(report / filename), profile, password], cwd=root, capture_output=True, text=True, check=True, timeout=360)
        (report / (filename + '.linux.log')).write_text(result.stdout + result.stderr)
        rows = [json.loads(line) for line in result.stdout.splitlines() if line.startswith('[{')]
        if not rows: raise RuntimeError('Linux did not report entries for ' + filename)
        expected = {entry['name']: dict(entry) for entry in manifest['entries']}
        if edited: expected['bank']['password'] = 'android-edited-password 🔑'
        actual = {entry['name']: entry for entry in rows[-1]}
        if actual != expected: raise RuntimeError('Linux read-back mismatch: ' + filename)
        print('Linux verified ' + filename, flush=True)

    for apk in ['app/build/outputs/apk/debug/app-debug.apk', 'app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk']:
        call(adb, '-s', serial, 'install', '-r', str(root / apk))
    device_pin = None if args.no_device_pin else args.device_pin
    if device_pin: set_device_pin(device_pin)
    try:
      with tempfile.TemporaryDirectory(prefix='keptino-s3-') as directory, fixture(directory) as bucket:
          port = bucket.port
          try:
              call(adb, '-s', serial, 'reverse', f'tcp:{port}', f'tcp:{port}')
              common = {'password': manifest['password'], 'pepperHex': manifest['pepper_hex'], 'entry': 'bank'}
              instrument('writer-stamps', 'com.keptino.app.VaultWriterTest', common)
              repair_class = 'com.keptino.app.VaultRepairTest#'
              instrument('repair-local', repair_class + 'canonicalReadGuardAndRepeatedDamage', {})
              instrument('repair-backup-and-refusals', repair_class + 'frameworkBackupReadRefusalsAndLostStage', {})
              if device_pin:
                  instrument('repair-stale-shards-ui', 'com.keptino.app.VaultUiTest#unlockWithStaleShardsPreservesContradictoryEvidence', common)
              interrupted = 'repair-crash-' + str(os.getpid())
              death = shell('am', 'instrument', '-w', '-e', 'class', repair_class + 'killAfterMovingPrimary',
                            '-e', 'repairName', interrupted,
                            'com.keptino.app.test/androidx.test.runner.AndroidJUnitRunner', check=False)
              if 'crash' not in (death.stdout + death.stderr).lower():
                  raise RuntimeError('Expected process death during vault repair: ' + death.stdout + death.stderr)
              instrument('repair-restart-offline', repair_class + 'finishInterruptedInstallOffline', {'repairName': interrupted})
              instrument('signed-storage', 'com.keptino.app.R2Test', {})
              instrument('bucket-switches', 'com.keptino.app.BucketSyncTest', {})
              if device_pin:
                  instrument('merge-transactions', 'com.keptino.app.MergeTransactionTest', {})
              recovery_name = 'recover-' + Path(directory).name
              recovery_key = recovery_name + '.keptino'
              def recovery(phase):
                  instrument('missing-' + phase, 'com.keptino.app.VaultIntegrationTest#recoverMissingBucket',
                             dict(common, dbName=recovery_name, recoveryPhase=phase, **bucket.args()))
              recovery('seed')
              original = bucket.request('GET', recovery_key)
              bucket.request('DELETE', recovery_key)
              recovery('missing')
              bucket.request('DELETE')
              try:
                  recovery('unavailable')
              finally:
                  bucket.request('PUT', body=b'')
              bucket.request('PUT', recovery_key, original)
              recovery('reappeared')
              bucket.request('DELETE', recovery_key)
              if device_pin:
                  instrument('missing-panel', 'com.keptino.app.VaultUiTest#uploadDeviceCopyFromStorage',
                             dict(common, dbName=recovery_name, **bucket.args()))
              else:
                  recovery('recover')
              if device_pin:
                  instrument('bucket-drafts', 'com.keptino.app.BucketDraftTest', {})
              with tempfile.TemporaryDirectory(prefix='keptino-r2-') as r2dir, fixture(
                      r2dir, host='a' * 32 + '.r2.cloudflarestorage.com', region='auto') as r2:
                  call(adb, '-s', serial, 'reverse', f'tcp:{r2.port}', f'tcp:{r2.port}')
                  try:
                      name = 'panel-' + Path(directory).name
                      base = (root / 'droid/tests/fixtures/linux-debug-unmarked.keptino').read_bytes()
                      bucket.request('PUT', name + '.keptino', base64.b64encode(base))
                      values = dict(common, dbName=name, uiFixture='linux-debug-unmarked.keptino', **bucket.args(),
                                    **{key.replace('s3', 'r2'): value for key, value in r2.args().items()})
                      if device_pin:
                          instrument('bucket-forks', 'com.keptino.app.BucketForkTest', values)
                          instrument('bucket-panel-ui', 'com.keptino.app.VaultUiTest#productionLinuxVaultCanBeEditedAndSavedThroughUi', values)
                      else:
                          instrument('two-bucket-edit', 'com.keptino.app.VaultIntegrationTest#twoBucketEdit', values)
                      for destination, service in [('backblaze', bucket), ('r2', r2)]:
                          saved = base64.b64decode(service.request('GET', name + '.keptino'), validate=True)
                          (report / ('panel-' + destination + '.keptino')).write_bytes(saved)
                      if saved == base or saved != (report / 'panel-backblaze.keptino').read_bytes():
                          raise RuntimeError('The two buckets did not receive identical Android edits')
                  finally:
                      subprocess.run([adb, '-s', serial, 'reverse', '--remove', f'tcp:{r2.port}'], check=False)
              instrument('backblaze-create-refusal', 'com.keptino.app.CreateVaultTest#backblazeCreateRefusesBeforeTouchingEitherCopy', {})
              if args.storage_only:
                  for destination in ['backblaze', 'r2']:
                      verify_copy('panel-' + destination + '.keptino', 'debug', manifest['password'])
                  print('Android storage checks passed.', flush=True)
                  sys.exit(0)
              if device_pin:
                  instrument('randomized-keypad', 'com.keptino.app.SecretKeypadTest', {})
                  instrument('entry-kinds', 'com.keptino.app.EntryKindsTest', {})
                  instrument('entry-history', 'com.keptino.app.EntryHistoryTest', {})
                  instrument('bitcoin-backup', 'com.keptino.app.BitcoinBackupTest', {})
              # The signing rehearsal spans APK installs and has its own runner.
              native_tests = 'com.keptino.app.VaultIntegrationTest'
              original = (root / 'droid/tests/fixtures/linux-debug.keptino').read_bytes()
              bucket.request('PUT', 'vaultdebug.keptino', base64.b64encode(original))
              instrument('native-debug-and-b2', native_tests, dict(common, fixture='linux-debug.keptino',
                         dbName='vaultdebug', memoryKib=4096, **bucket.args(),
                         notClass=','.join(native_tests + '#' + method for method in
                                 ('signingUpdateKeepsVaultAndSettings', 'twoBucketEdit', 'recoverMissingBucket'))))
              collect('android-roundtrip.keptino', 'android-debug-roundtrip.keptino')
              edited = base64.b64decode(bucket.request('GET', 'vaultdebug.keptino'), validate=True)
              if edited == original or edited != (report / 'android-debug-roundtrip.keptino').read_bytes():
                  raise RuntimeError('Android did not publish its saved Linux vault to the bucket')
              for form, label in [('v2', 'format-2'), ('unmarked', 'unmarked')]:
                  instrument('native-' + label, 'com.keptino.app.VaultIntegrationTest#linuxFixtureEditAndExport',
                             dict(common, fixture=f'linux-debug-{form}.keptino', dbName=f'vaultdebug-{form}', memoryKib=8192))
                  collect('android-roundtrip.keptino', f'android-{label}-roundtrip.keptino')
              if device_pin is None:
                  print('No device PIN: the production UI runs need the credential prompt and are skipped', flush=True)
              else:
                  # Each run starts from revision 1. Use fresh local names so a
                  # prior run's trusted revision survives and cannot mask a regression.
                  run_id = Path(directory).name
                  local_name = run_id + '-local'
                  remote_name = run_id + '-remote'
                  instrument('strength-create', 'com.keptino.app.CreateVaultTest#createRecordsSelectedStrengthAndRefusesOversizedArena', {})
                  instrument('strength-form', 'com.keptino.app.CreateVaultDialogTest', {})
                  instrument('strength-change', 'com.keptino.app.VaultUiTest#changeStrengthAuthenticatesAndSaves', {})
                  rotation_name = run_id + '-rotation'
                  linux_password = 'fixture changed on Linux'
                  android_password = 'fixture changed on Android'
                  rotated = report / (rotation_name + '.keptino')
                  call(str(root / 'interop/run.sh'), 'rotation-fixture', rotation_name, str(rotated), linux_password)
                  bucket.request("PUT", rotated.name, base64.b64encode(rotated.read_bytes()))
                  instrument('password-change', 'com.keptino.app.VaultUiTest#rotateLinuxPasswordAndRefuseStaleUpload',
                             dict(common, dbName=rotation_name, linuxPassword=linux_password, newPassword=android_password,
                                  **bucket.args()))
                  rotated.write_bytes(base64.b64decode(bucket.request("GET", rotated.name), validate=True))
                  instrument('generate-and-delete', 'com.keptino.app.VaultUiTest#generateRevertAndConfirmDelete', common)
                  instrument('screen-off', 'com.keptino.app.VaultUiTest#screenOffLocksVaultUnlessDisabled', {})
                  instrument('health-report', 'com.keptino.app.VaultUiTest#healthReportUsesSetEntriesAndClosesOnLock', {})
                  instrument('credential-cancel', 'com.keptino.app.VaultUiTest#cancelledCredentialPromptKeepsVaultLocked', {})
                  instrument('production-ui', 'com.keptino.app.VaultUiTest#productionLinuxVaultCanBeEditedAndSavedThroughUi', dict(common, uiFixture=ui_fixture, dbName=local_name))
                  collect('android-ui-roundtrip.keptino', 'android-ui-roundtrip.keptino')
                  bucket.request('PUT', remote_name + '.keptino', base64.b64encode((root / 'droid/tests/fixtures' / ui_fixture).read_bytes()))
                  instrument('production-ui-b2', 'com.keptino.app.VaultUiTest#productionLinuxVaultCanBeEditedAndSavedThroughUi', dict(common, uiFixture=ui_fixture, dbName=remote_name, **bucket.args()))
                  (report / 'android-b2-roundtrip.keptino').write_bytes(base64.b64decode(bucket.request('GET', remote_name + '.keptino'), validate=True))
          finally:
              subprocess.run([adb, '-s', serial, 'reverse', '--remove', f'tcp:{port}'], check=False)
    finally:
        if device_pin: clear_device_pin(device_pin)
print('Android output files: ' + str(report))
outputs = [('android-debug-roundtrip.keptino', 'debug'), ('android-format-2-roundtrip.keptino', 'debug'), ('android-unmarked-roundtrip.keptino', 'debug')]
outputs += [('panel-backblaze.keptino', 'debug'), ('panel-r2.keptino', 'debug')]
if device_pin: outputs += [('android-ui-roundtrip.keptino', ui_profile), ('android-b2-roundtrip.keptino', ui_profile)]
if device_pin: outputs.append((rotated.name, 'debug'))
for filename, profile in outputs:
    rotation = device_pin and filename == rotated.name
    password = android_password if rotation else manifest['password']
    verify_copy(filename, profile, password, edited=not rotation)
print('Full Android/Linux compatibility checks passed.')
