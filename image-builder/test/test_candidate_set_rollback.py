#!/usr/bin/env python3
"""stage_macos_vm leaves an image root as it found it when staging fails, read_regular never blocks
on a FIFO, and a malformed developer_trust record is refused plainly."""
import hashlib
import os
from pathlib import Path
import sys
import tempfile
import threading
import types
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fixtures  # noqa: E402

c = fixtures.candidate_set

UNIT = 'omarchy-macos-vm-setup.service'
KEYRING = b'dearmored keyring\n'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def tree(root):
    """Every path under ROOT with its kind and (for files) bytes."""
    result = {}
    for dirpath, dirnames, filenames in os.walk(root):
        for name in dirnames:
            result[os.path.relpath(os.path.join(dirpath, name), root)] = 'dir'
        for name in filenames:
            path = os.path.join(dirpath, name)
            result[os.path.relpath(path, root)] = Path(path).read_bytes()
    return result


class StageRollbackTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name)
        self.candidates, self.developer, self.root = base / 'set', base / 'trust', base / 'root'
        for directory in (self.candidates, self.developer, self.root):
            directory.mkdir()
        policy, key = b'{"developer": "policy"}\n', b'-----BEGIN PGP PUBLIC KEY BLOCK-----\n'
        (self.developer / 'policy.json').write_bytes(policy)
        (self.developer / 'public.asc').write_bytes(key)
        packages = []
        for name in ('macos-vm-a', 'macos-vm-b'):
            filename = f'{name}-1-1-aarch64.pkg.tar.zst'
            packages.append(self.write_package(name, filename))
        db = self.write_package('db', 'omarchy-macos-vm.db.tar.zst')
        sealed = {'public.gpg': KEYRING, 'policy.json': policy}
        for name in ('signing.json', 'signing.json.sig', 'manifest.json'):
            data = f'{name} bytes\n'.encode()
            (self.candidates / name).write_bytes(data)
            sealed[name] = data
        self.summary = {
            'macos_vm': {'staged_packages': [p['name'] for p in packages],
                         'repository_db': {k: db[k] for k in ('filename', 'sha256', 'signature_sha256')}},
            'developer_trust': {'developer_only': True, 'policy_sha256': sha(policy), 'key_sha256': sha(key),
                                'keyring_sha256': sha(KEYRING)},
            'packages': packages,
        }
        text = '[Service]\nExecStartPre=/bin/true\n'
        files = {f'/{c.FIRST_BOOT_TRUST}/{c.FIRST_BOOT_VERIFIER}': c.digest(c.FIRST_BOOT_VERIFIER_SOURCE)}
        files.update({f'/{c.FIRST_BOOT_TRUST}/{name}': sha(data) for name, data in sealed.items()})
        files['/' + c.dropin_path(UNIT)] = sha(text.encode())
        self.contract = {'unit': UNIT, 'drop_in_text': text, 'files': files,
                         'pins': {name: sha(data) for name, data in sealed.items()}}
        unit = self.root / c.SYSTEM_UNITS / UNIT
        unit.parent.mkdir(parents=True)
        unit.write_text('[Service]\n')
        for relative in ('etc/systemd/system', 'var/lib'):
            (self.root / relative).mkdir(parents=True)
            (self.root / relative / 'sentinel').write_bytes(b'keep me\n')
        self.verifier = mock.Mock(return_value=types.SimpleNamespace(returncode=0, stderr=''))
        patches = [mock.patch.object(c, 'imported_summary', lambda candidates: self.summary),
                   mock.patch.object(c, 'first_boot_contract', lambda candidates: self.contract),
                   mock.patch.object(c, 'check_setup_unit', lambda data, where: None),
                   mock.patch.object(c, 'check_installed_setup', lambda root, unit: None),
                   mock.patch.object(c, 'dearmor', lambda key: KEYRING),
                   mock.patch.object(c, 'run_verifier', self.verifier)]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)

    def write_package(self, name, filename):
        data, signature = f'{name} archive\n'.encode(), f'{name} signature\n'.encode()
        (self.candidates / filename).write_bytes(data)
        (self.candidates / (filename + '.sig')).write_bytes(signature)
        return {'name': name, 'filename': filename, 'sha256': sha(data), 'signature_sha256': sha(signature)}

    def stage(self):
        return c.stage_macos_vm(self.candidates, self.root, self.developer, chown=False)

    def assert_rolled_back(self, before, error=ValueError, message=None):
        with self.assertRaises(error) as caught:
            self.stage()
        if message is not None:
            self.assertIn(message, str(caught.exception))
        self.assertEqual(tree(self.root), before)
        self.assertEqual((self.root / 'etc/systemd/system/sentinel').read_bytes(), b'keep me\n')
        self.assertEqual((self.root / 'var/lib/sentinel').read_bytes(), b'keep me\n')
        return caught.exception

    def test_success_stages_everything(self):
        staged = self.stage()
        self.assertIn(c.dropin_path(UNIT), staged)
        self.assertEqual(len(staged), 6 + 7)
        self.assertTrue((self.root / c.MACOS_VM_REPO / 'omarchy-macos-vm.db.tar.zst').is_file())
        self.assertEqual((self.root / 'etc/systemd/system/sentinel').read_bytes(), b'keep me\n')
        self.verifier.assert_called_once()

    def test_oserror_mid_copy_rolls_back_and_retry_succeeds(self):
        before = tree(self.root)
        real, calls = c.copy_file, []

        def flaky(root, name, destination):
            calls.append(name)
            if len(calls) == 3:
                (destination / name).write_bytes(b'partial')
                raise OSError(28, 'No space left on device')
            return real(root, name, destination)

        with mock.patch.object(c, 'copy_file', flaky):
            self.assert_rolled_back(before, OSError, 'No space left')
        self.assertFalse((self.root / 'var/lib/omarchy').exists())
        self.assertFalse((self.root / 'usr/lib/omarchy').exists())
        self.assertFalse((self.root / f'etc/systemd/system/{UNIT}.d').exists())
        self.assertEqual(len(self.stage()), 13)

    def test_digest_mismatch_rolls_back(self):
        before = tree(self.root)
        self.summary['packages'][1]['sha256'] = '0' * 64
        self.assert_rolled_back(before, ValueError, 'is not the archive the set signed')

    def test_place_failure_rolls_back(self):
        before = tree(self.root)
        with mock.patch.object(c, 'place', side_effect=PermissionError(13, 'denied')):
            self.assert_rolled_back(before, PermissionError)

    def test_verifier_refusal_rolls_back_and_retry_succeeds(self):
        before = tree(self.root)
        self.verifier.return_value = types.SimpleNamespace(returncode=1, stderr='bad signature\n')
        self.assert_rolled_back(before, ValueError,
                                'the first-boot verifier refuses the staged macOS VM stack: bad signature')
        self.verifier.return_value = types.SimpleNamespace(returncode=0, stderr='')
        self.assertEqual(len(self.stage()), 13)

    def test_interrupt_rolls_back(self):
        before = tree(self.root)
        self.verifier.side_effect = KeyboardInterrupt
        self.assert_rolled_back(before, KeyboardInterrupt)

    def test_rollback_keeps_preexisting_parents_and_new_parents_go(self):
        for relative in ('etc/systemd/system', 'var/lib'):
            (self.root / relative / 'sentinel').unlink()
        (self.root / 'etc/systemd/system').rmdir()
        (self.root / 'etc/systemd').rmdir()
        (self.root / 'var/lib').rmdir()
        before = tree(self.root)
        self.verifier.return_value = types.SimpleNamespace(returncode=1, stderr='no')
        with self.assertRaises(ValueError):
            self.stage()
        self.assertEqual(tree(self.root), before)
        self.assertTrue((self.root / 'etc').is_dir() and (self.root / 'var').is_dir())

    def test_existing_exclusive_directory_is_refused_and_left_alone(self):
        repo = self.root / c.MACOS_VM_REPO
        repo.mkdir(parents=True)
        (repo / 'theirs').write_bytes(b'not ours\n')
        before = tree(self.root)
        with self.assertRaises(ValueError) as caught:
            self.stage()
        self.assertIn(f'/{c.MACOS_VM_REPO} already exists', str(caught.exception))
        self.assertEqual(tree(self.root), before)

    def test_non_object_developer_trust_is_refused_plainly(self):
        for value in (['developer_only'], 'developer_only', 7, True):
            with self.subTest(value=value):
                self.summary['developer_trust'] = value
                with self.assertRaises(ValueError) as caught:
                    self.stage()
                self.assertEqual(str(caught.exception), 'the set carries no developer macOS VM stack')


class ReadRegularTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)

    def test_reads_regular_file(self):
        path = self.base / 'file'
        data = os.urandom(200000)
        path.write_bytes(data)
        self.assertEqual(c.read_regular(path), data)
        (self.base / 'empty').write_bytes(b'')
        self.assertEqual(c.read_regular(self.base / 'empty'), b'')

    def test_refuses_symlink(self):
        path = self.base / 'file'
        path.write_bytes(b'x')
        (self.base / 'link').symlink_to(path)
        with self.assertRaises(OSError):
            c.read_regular(self.base / 'link')

    @unittest.skipUnless(hasattr(os, 'mkfifo'), 'needs FIFOs')
    def test_refuses_fifo_without_blocking(self):
        fifo = self.base / 'fifo'
        os.mkfifo(fifo)
        outcome = {}

        def read():
            try:
                c.read_regular(fifo)
            except BaseException as error:  # noqa: BLE001 - reported below
                outcome['error'] = error

        thread = threading.Thread(target=read, daemon=True)
        thread.start()
        thread.join(5)
        if thread.is_alive():
            os.close(os.open(fifo, os.O_WRONLY | os.O_NONBLOCK))
            thread.join(5)
            self.fail('read_regular blocked on a FIFO')
        self.assertIsInstance(outcome.get('error'), ValueError)
        self.assertEqual(str(outcome['error']), f'{fifo} is not a regular file')


if __name__ == '__main__':
    unittest.main()
