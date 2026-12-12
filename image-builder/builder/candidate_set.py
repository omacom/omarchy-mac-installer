#!/usr/bin/env python3
"""Verify and freeze a signed Apple Silicon candidate set; never trust artifact-supplied keys.

A set is the directory the candidate-set tool of omacom/omarchy-mac-pkgs signs:
manifest.json, signing.json and signing.json.sig, and each package archive
with its detached .sig. Trust comes only from candidate-trust/ beside this
file: the signer's fingerprints, the digest of its public key and the package
set the plan names. The key file that travels with a set is never read.

Besides the runtime and boot packages the plan names, a set may carry the
rest of the Apple default set's closure that the Apple repository order takes
from an Omarchy channel. Those, the boot packages and the boot package the
policy allows may come from that channel instead of a pull request build or
the source commit; each is still signed by the set's key.

The platform packages (omarchy-mac, omarchy-mac-boot) are versioned apart from
the runtime, so a set may carry them built from their own commit of a platform
repository (the policy's platform_repositories: omacom/omarchy-mac-pkgs, their
home, or the source repository they moved from). It says so in its signed
manifest, one entry per such package:

  "platform_sources": {"omarchy-mac": "<commit>", "omarchy-mac-boot": "<commit>"}

Each declared package must name that commit as its source and carry it as its
source revision. Any other runtime package from another commit is refused.

The runtime's source is the policy's source_repositories: omacom/omarchy, where
it lives since omacom/omarchy#14431, or omacom/omarchy-mac, the fork sets named
before that (it serves the same commits).

DEVELOPER IMAGES ONLY (--developer-trust DIR): a set signed by a separate
developer key is taken only when the caller names a developer trust directory
explicitly. DIR holds policy.json and public.asc; the policy says
"developer_only": true, pins the key by its fingerprints and sha256, and may
add developer source repositories (forks) to the production ones. Everything
else (the package plan, refused packages, minimums, device trees) stays the
production policy's. The key must be no production key (the candidate-lane key
or the channel key, by fingerprint or bytes) and DIR is never the production
candidate-trust/. Such a set's signed manifest says "developer_only": true; a
production import refuses any manifest that does. Nothing here is trusted by
default: without --developer-trust a developer-signed set fails as any foreign
signer does.

A developer policy may define the macOS VM stack (macos_vm): the first-boot
hook omarchy-macos-vm, which the image installs, and the staged packages
(qemu-vmapple, mesa-honeykrisp-vmapple, omvm, omvm-uid1-provider), which it puts at
/var/lib/omarchy/macos-vm/repo for first boot and never installs. A set
carries the stack, all of it or none, only when its signed manifest declares it
and the import asks for it (--macos-vm):

  "macos_vm": {"sources": {"omarchy-macos-vm": "<commit>", "omvm": "<commit>", ...},
               "repository_db": {"filename": "omarchy-macos-vm.db.tar.zst", "sha256": "<hex>"}}

Each stack package names a policy macos_vm source repository and its declared
commit as its source, and the repository database (with its detached .sig, in
the signed inventory like every archive) lists exactly the staged archives by
name, version, architecture, size and sha256. Everything is signed by the
developer key.

First boot trusts the staged stack only through the developer verifier
(developer-trust/verify-macos-vm), never through pacman: stage-macos-vm seals the
dearmored developer key, the developer policy and the set's signing.json,
signing.json.sig and manifest.json beside the verifier in
/usr/lib/omarchy/developer-trust, and gives the hook's setup unit (the one unit
whose ExecStart= runs omarchy-macos-vm-setup) the drop-in
/etc/systemd/system/<unit>.d/50-omarchy-developer-verify.conf, whose
ExecStartPre= runs the verifier with every trust file's sha256. first-boot-contract
prints that unit and the sha256 of every file the gate adds (PROVENANCE's
macos_vm_first_boot_ lines).

  candidate_set.py import --input DIR --output DIR --receipt-sha256 HEX
                          --manifest-sha256 HEX --source-commit HEX
                          [--developer-trust DIR [--macos-vm]]
  candidate_set.py describe --input DIR [--developer-trust DIR [--macos-vm]]
  candidate_set.py developer-trust --developer-trust DIR
  candidate_set.py stage-macos-vm --candidates DIR --developer-trust DIR --root ROOT
  candidate_set.py first-boot-contract --candidates DIR
"""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile

TRUST = Path(__file__).resolve().parent / 'candidate-trust'
HEX40 = re.compile(r'[0-9a-f]{40}')
HEX64 = re.compile(r'[0-9a-f]{64}')
ARCHIVE = re.compile(r'[A-Za-z0-9@._+:-]+\.pkg\.tar\.(xz|zst)')
# The runtime's Apple package list: omarchy-aarch64-apple.packages, named for
# the platform (omacom/omarchy e1b0e5e9b), else an older runtime's
# omarchy-apple-silicon.packages, else an even older one's omarchy-apple.packages.
APPLE_LISTS = ('usr/share/omarchy/install/omarchy-aarch64-apple.packages',
               'usr/share/omarchy/install/omarchy-apple-silicon.packages',
               'usr/share/omarchy/install/omarchy-apple.packages')
NO_APPLE_LIST = ('ships no Apple package list (omarchy-aarch64-apple.packages, '
                 'omarchy-apple-silicon.packages or omarchy-apple.packages)')
# Where each runtime package records the commit it was built from.
REVISION_FILES = {
    'omarchy': 'usr/share/doc/omarchy/source-revision',
    'omarchy-settings': 'usr/share/doc/omarchy-settings/source-revision',
    'omarchy-mac': 'usr/share/omarchy-mac/source-revision',
    'omarchy-mac-boot': 'usr/share/omarchy-mac/boot-source-revision',
}
# Boot payloads the image is assembled and inspected from, and the one package
# that may carry each: every Mac boots the Aurora stack. These are the default
# boot loader's (m1n1-aurora's); a lane that names another (boot_loader below)
# takes its Stage 2 and Stage 1 from the packages it names.
STAGE2 = 'usr/lib/asahi-boot/m1n1.bin'
REQUIRED_OWNERS = {
    STAGE2: 'm1n1-aurora',
    'usr/share/m1n1-aurora/stage1/m1n1-raw.bin': 'm1n1-aurora',
    'usr/lib/asahi-boot/u-boot-nodtb.bin': 'uboot-aurora',
    'usr/lib/omarchy/initcpio/omarchy-mac-encrypt': 'omarchy-mac-boot',
    'usr/lib/omarchy/mac-first-boot/omarchy-mac-first-boot': 'omarchy-mac-boot',
    'usr/share/libalpm/scripts/limine-apple-gate': 'limine-mkinitcpio-hook',
    'usr/share/omarchy/default/limine/limine.conf': 'omarchy-settings',
}
# The boot loader packages and the raw Stage 1 each ships, which the image
# stages as the MacBook Neo's esp/aurora/stage1-j700.bin. Each installs its
# Stage 2 at STAGE2 and conflicts with the other, so only one is installed.
STAGE1_PATHS = {
    'm1n1-aurora': 'usr/share/m1n1-aurora/stage1/m1n1-raw.bin',
    'aura': 'usr/share/aura/stage1/aura-raw.bin',
}
DEFAULT_BOOT_LOADER = {'stage2': 'm1n1-aurora', 'stage1': 'm1n1-aurora'}


def valid_boot_loader(loader):
    """LOADER names the package that installs Stage 2 and the one whose raw Stage 1 the image stages."""
    return (isinstance(loader, dict) and set(loader) == {'stage2', 'stage1'}
            and loader['stage2'] in STAGE1_PATHS and loader['stage1'] in STAGE1_PATHS)


def boot_loader(policy, lane=None):
    """The boot loader LANE's images take: the channel lane's boot_loader, else m1n1-aurora's.
    A candidate set (no lane) keeps the default."""
    if lane is None:
        return dict(DEFAULT_BOOT_LOADER)
    loader = policy['channel']['lanes'][lane].get('boot_loader', DEFAULT_BOOT_LOADER)
    require(valid_boot_loader(loader), f'invalid {lane} lane boot loader')
    return dict(loader)


def boot_packages(policy, loader):
    """The policy's boot packages with LOADER's Stage 2 package in m1n1-aurora's place."""
    return [loader['stage2'] if name == 'm1n1-aurora' else name for name in policy['boot_packages']]


def stage1_only(loader):
    """The package the set carries only for its raw Stage 1, never installed, or None."""
    return None if loader['stage1'] == loader['stage2'] else loader['stage1']


def refused_packages(policy, loader):
    """What an image with LOADER must never install: the policy's refused packages and the boot
    loader it does not install, but never its own Stage 2 package."""
    return sorted((set(policy['refused_packages']) | set(STAGE1_PATHS)) - {loader['stage2']})


def required_owners(loader):
    """REQUIRED_OWNERS for LOADER: Stage 2 from its stage2 package, the raw Stage 1 from its stage1 one."""
    owners = {path: owner for path, owner in REQUIRED_OWNERS.items() if path not in STAGE1_PATHS.values()}
    owners[STAGE2] = loader['stage2']
    owners[STAGE1_PATHS[loader['stage1']]] = loader['stage1']
    return owners


PRODUCTION_FINGERPRINTS = frozenset({'E11E851AF82E02AEF54C8794599A6024E3D35379',
                                     '40DFB630FF42BCFFB047046CF0134EE680CAC571'})
DEVELOPER_KIND = 'omarchy-developer-trust'
DEVELOPER_KEYS = frozenset({'schema', 'kind', 'developer_only', 'label', 'primary_fingerprint',
                            'signing_fingerprint', 'public_key_sha256', 'source_repositories',
                            'platform_repositories', 'macos_vm'})
DEVELOPER_REQUIRED = DEVELOPER_KEYS - {'macos_vm'}
DEVELOPER_LABEL = re.compile(r'[a-z0-9][a-z0-9.-]{0,63}')
REPOSITORY = re.compile(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+')
DEVELOPER_ONLY_KEYS = ('developer_only', 'macos_vm', 'label', 'kind')

MACOS_VM_HOOK = 'omarchy-macos-vm'
MACOS_VM_PRESET = 'usr/lib/systemd/system-preset/80-omarchy-macos-vm.preset'
MACOS_VM_STATE = 'var/lib/omarchy/macos-vm'
MACOS_VM_REPO = MACOS_VM_STATE + '/repo'
MACOS_VM_SIGNATURES = MACOS_VM_STATE + '/signatures'
MACOS_VM_KEYS = frozenset({'installed_packages', 'staged_packages', 'source_repositories', 'repository'})
MACOS_VM_PACKAGES = frozenset({'omarchy-macos-vm', 'qemu-vmapple', 'mesa-honeykrisp-vmapple', 'omvm', 'omvm-uid1-provider'})
MACOS_VM_MARKER = b'macos-vm.enabled'
MACOS_VM_DB = re.compile(r'([a-z0-9][a-z0-9-]*)\.db\.tar\.(gz|xz|zst)')
DB_NAME = re.compile(r'[a-z0-9@._+-]+')
DB_VERSION = re.compile(r'([0-9]+:)?[A-Za-z0-9._+~]+-[0-9]+(\.[0-9]+)?')
BAD_VALIDITY = set('rei')
MACOS_VM_SETUP = '/usr/lib/omarchy-macos-vm/omarchy-macos-vm-setup'
SETUP_PACKAGES = frozenset({'qemu-vmapple', 'mesa-honeykrisp-vmapple', 'omvm', 'omvm-uid1-provider'})
SETUP_ARCHIVE = r'-[0-9][^-/]*-[^-/]+-[^-/]+\.pkg\.tar\.[a-z0-9]+'
FIRST_BOOT_TRUST = 'usr/lib/omarchy/developer-trust'
FIRST_BOOT_VERIFIER = 'verify-macos-vm'
FIRST_BOOT_VERIFIER_SOURCE = Path(__file__).resolve().parent / 'developer-trust' / FIRST_BOOT_VERIFIER
FIRST_BOOT_FILES = ('public.gpg', 'policy.json', 'signing.json', 'signing.json.sig', 'manifest.json')
FIRST_BOOT_DROPIN = '50-omarchy-developer-verify.conf'
SYSTEM_UNITS = 'usr/lib/systemd/system'
SYSTEM_UNIT_DIRS = ('etc/systemd/system.control', 'run/systemd/system.control', 'run/systemd/transient',
                    'run/systemd/generator.early', 'etc/systemd/system', 'etc/systemd/system.attached',
                    'run/systemd/system', 'run/systemd/system.attached', 'run/systemd/generator',
                    'usr/local/lib/systemd/system', SYSTEM_UNITS, 'run/systemd/generator.late',
                    'lib/systemd/system')
UNIT_DEPENDENCY_DIRS = ('.wants', '.requires', '.upholds')
UNIT_TREE = re.compile(r'(?:.*/)?systemd/(?:system|user|system\.control|system\.attached|user\.control'
                       r'|transient|generator|generator\.early|generator\.late)/.+')
PROGRAM_TREE = re.compile(r'(?:.*/)?systemd/(?:system|user)-(?:generators|environment-generators|shutdown|sleep)/.+')
SETUP_REFERENCE = re.compile(r'(?<![A-Za-z0-9_.@-])' + re.escape(PurePosixPath(MACOS_VM_SETUP).name)
                             + r'(?![A-Za-z0-9_.@-])')
SETUP_UNIT_SECTIONS = ('[Unit]', '[Service]', '[Install]')
UNIT_KEY = re.compile(r'[A-Za-z][A-Za-z0-9]*')
UNIT_CONTROL = re.compile(r'[\x00-\x08\x0b-\x1f\x7f]')


def read_regular(path):
    """PATH's bytes, refusing a link or anything but a regular file."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, 'O_CLOEXEC', 0))
    with os.fdopen(fd, 'rb') as stream:
        require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), f'{path} is not a regular file')
        return stream.read()


def key_fingerprints(key):
    """The single OpenPGP public key in the bytes KEY, as gpg reads it without importing it:
    (primary fingerprint, {fingerprint: capabilities} of the primary key and every subkey)."""
    with tempfile.TemporaryDirectory(prefix='candidate-key-') as home:
        Path(home).chmod(0o700)
        path = Path(home) / 'key.asc'
        path.write_bytes(key)
        result = subprocess.run(['gpg', '--homedir', home, '--batch', '--with-colons', '--fixed-list-mode',
                                 '--show-keys', str(path)], capture_output=True, encoding='utf-8', errors='replace')
    require(result.returncode == 0, 'the developer public key is not an OpenPGP public key')
    records = [line.split(':') for line in result.stdout.splitlines()]
    require(sum(record[0] == 'pub' for record in records) == 1 and not any(record[0] == 'sec' for record in records),
            'the developer public key file holds no single public key')
    keys, primary, current = {}, None, None
    for record in records:
        if record[0] in ('pub', 'sub'):
            require(len(record) > 11 and record[1] not in BAD_VALIDITY,
                    'the developer public key is revoked, expired or invalid')
            current = (record[0], record[11])
        elif record[0] == 'fpr' and current is not None:
            require(len(record) > 9 and HEX40.fullmatch(record[9].lower()) is not None,
                    'the developer public key has no fingerprint')
            fingerprint = record[9].upper()
            keys[fingerprint] = current[1]
            if current[0] == 'pub':
                primary = fingerprint
            current = None
    require(primary is not None, 'the developer public key has no primary fingerprint')
    return primary, keys


def repositories(value, what, allow_empty=True):
    require(isinstance(value, list) and (allow_empty or value)
            and all(isinstance(item, str) and REPOSITORY.fullmatch(item) for item in value)
            and len(set(value)) == len(value), f'invalid {what}')
    return list(value)


def production_names(policy):
    """Every package name the production policy plans, refuses or loads a boot payload from."""
    return (set(policy['runtime_packages']) | set(policy['boot_packages']) | set(policy.get('support_packages', []))
            | set(policy['refused_packages']) | set(policy['platform_packages'])
            | set(policy['channel_runtime_packages']) | set(STAGE1_PATHS))


def macos_vm_policy(stack, production):
    """A developer policy's macOS VM stack, held to the hook the builder installs and kept off every
    package the production policy names."""
    require(isinstance(stack, dict) and set(stack) == MACOS_VM_KEYS, 'invalid macOS VM stack policy')
    for key in ('installed_packages', 'staged_packages'):
        require(isinstance(stack[key], list) and stack[key]
                and all(isinstance(item, str) and DB_NAME.fullmatch(item) for item in stack[key]),
                f'invalid macOS VM stack policy: {key}')
    require(stack['installed_packages'] == [MACOS_VM_HOOK],
            f'the macOS VM stack installs exactly {MACOS_VM_HOOK}, not ' + ', '.join(map(str, stack['installed_packages'])))
    names = stack['installed_packages'] + stack['staged_packages']
    require(len(set(names)) == len(names), 'the macOS VM stack names a package twice')
    overlap = sorted(set(names) & production_names(production))
    require(not overlap, 'the macOS VM stack names production packages: ' + ', '.join(overlap))
    require(set(stack['staged_packages']) == SETUP_PACKAGES,
            f'{MACOS_VM_SETUP} installs ' + ', '.join(sorted(SETUP_PACKAGES)) + ', not the staged '
            + ', '.join(sorted(stack['staged_packages'])))
    repositories(stack['source_repositories'], 'macOS VM source repositories', allow_empty=False)
    require(isinstance(stack['repository'], str) and MACOS_VM_DB.fullmatch(stack['repository'] + '.db.tar.zst'),
            'invalid macOS VM repository name')
    return {key: (list(value) if isinstance(value, list) else value) for key, value in stack.items()}


def developer_trust(directory, production=TRUST):
    """The production policy with the explicit developer trust in DIRECTORY as its trust anchor, and that
    key's bytes. Refuses anything that is not plainly a developer-only key."""
    directory = Path(directory)
    require(directory.is_dir() and not directory.is_symlink(), f'the developer trust {directory} is not a directory')
    base = load_policy(production)
    for shipped in {Path(production).resolve(), TRUST.resolve()}:
        require(directory.resolve() != shipped and not os.path.samefile(directory, shipped),
                'the developer trust directory is the production candidate trust')
    for name in ('policy.json', 'public.asc'):
        require((directory / name).is_file() and not (directory / name).is_symlink(),
                f'the developer trust has no regular {name}')
        shipped = Path(production) / name
        require(not shipped.exists() or not os.path.samefile(directory / name, shipped),
                f"the developer trust's {name} is the production one")
    text = read_regular(directory / 'policy.json')
    key = read_regular(directory / 'public.asc')
    policy = json.loads(text)
    require(isinstance(policy, dict) and policy.get('schema') == 1 and policy.get('kind') == DEVELOPER_KIND,
            'the developer trust policy is not an omarchy-developer-trust policy')
    require(policy.get('developer_only') is True, 'the developer trust policy does not declare "developer_only": true')
    unknown = sorted(set(policy) - DEVELOPER_KEYS)
    require(not unknown, 'the developer trust policy names unknown keys: ' + ', '.join(unknown))
    missing = sorted(DEVELOPER_REQUIRED - set(policy))
    require(not missing, 'the developer trust policy lacks ' + ', '.join(missing))
    require(isinstance(policy['label'], str) and DEVELOPER_LABEL.fullmatch(policy['label']) is not None,
            'invalid developer trust label')
    fingerprints = {}
    for field in ('primary_fingerprint', 'signing_fingerprint'):
        value = policy[field]
        require(isinstance(value, str) and HEX40.fullmatch(value.lower()) is not None,
                'invalid developer trust fingerprint')
        fingerprints[field] = value.upper()
    production_keys = set(PRODUCTION_FINGERPRINTS) | {
        base['primary_fingerprint'].upper(), base['signing_fingerprint'].upper(),
        base['channel']['primary_fingerprint'].upper(), base['channel']['signing_fingerprint'].upper()}
    require(not set(fingerprints.values()) & production_keys,
            'the developer trust names a production signing key: developer trust takes developer keys only')
    key_sha256 = hashlib.sha256(key).hexdigest()
    require(isinstance(policy['public_key_sha256'], str) and key_sha256 == policy['public_key_sha256'],
            'developer trust anchor checksum mismatch')
    require(key_sha256 not in {base['public_key_sha256'], base['channel']['public_key_sha256']},
            'the developer public key is a production key')
    primary, keys = key_fingerprints(key)
    require(not set(keys) & production_keys, 'the developer public key is a production signing key')
    require(primary == fingerprints['primary_fingerprint'],
            "the developer public key's fingerprint is not the policy's primary_fingerprint")
    require('s' in keys.get(fingerprints['signing_fingerprint'], ''),
            "the developer public key has no signing key with the policy's signing_fingerprint")
    sources = repositories(policy['source_repositories'], 'developer source repositories')
    platforms = repositories(policy['platform_repositories'], 'developer platform repositories')
    effective = dict(base, primary_fingerprint=fingerprints['primary_fingerprint'],
                     signing_fingerprint=fingerprints['signing_fingerprint'], public_key_sha256=key_sha256,
                     source_repositories=base['source_repositories'] + [r for r in sources if r not in base['source_repositories']],
                     platform_repositories=base['platform_repositories']
                     + [r for r in platforms if r not in base['platform_repositories']])
    if 'macos_vm' in policy:
        effective['macos_vm'] = macos_vm_policy(policy['macos_vm'], base)
    effective['developer_trust'] = {
        'developer_only': True, 'label': policy['label'], 'fingerprint': fingerprints['primary_fingerprint'],
        'policy_sha256': hashlib.sha256(text).hexdigest(), 'key_sha256': key_sha256,
    }
    return effective, key


def read_repository_db(path):
    """name -> desc fields of every package the repository database at PATH lists, read strictly."""
    entries = {}
    with tempfile.TemporaryDirectory(prefix='candidate-db-') as scratch:
        listing = subprocess.run(['bsdtar', '-tf', str(path)], capture_output=True, text=True)
        require(listing.returncode == 0, 'the macOS VM repository database is not a repository database')
        listed, described = set(), set()
        for name in listing.stdout.splitlines():
            parts = name.removeprefix('./').rstrip('/').split('/')
            require(len(parts) in (1, 2) and all(p not in ('', '.', '..') for p in parts)
                    and (len(parts) == 1 or parts[1] in ('desc', 'files')),
                    f'unexpected member in the macOS VM repository database: {name}')
            if len(parts) == 2 or name.endswith('/'):
                listed.add(parts[0])
            if parts[1:] == ['desc']:
                described.add(parts[0])
        missing = sorted(listed - described)
        require(not missing, 'a macOS VM repository entry has no desc: ' + ', '.join(missing))
        subprocess.run(['bsdtar', '-xf', str(path), '-C', scratch], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        for desc in sorted(Path(scratch).glob('*/desc')):
            require(not desc.is_symlink() and desc.is_file(), f'malformed macOS VM repository entry {desc.parent.name}')
            fields, key = {}, None
            try:
                text = desc.read_text(encoding='utf-8')
            except UnicodeDecodeError:
                raise ValueError(f'the macOS VM repository entry {desc.parent.name} has a desc that is not UTF-8') from None
            for line in text.splitlines():
                if line.startswith('%') and line.endswith('%') and len(line) > 2:
                    key = line.strip('%')
                    require(key not in fields, f'a macOS VM repository entry names %{key}% twice')
                    fields[key] = []
                elif line and key:
                    fields[key].append(line)
            single = {}
            for key in ('NAME', 'VERSION', 'FILENAME', 'SHA256SUM', 'CSIZE', 'ARCH'):
                values = fields.get(key, [])
                require(len(values) == 1, f'{desc.parent.name} has no single %{key}%')
                single[key] = values[0]
            require(DB_NAME.fullmatch(single['NAME']) and DB_VERSION.fullmatch(single['VERSION'])
                    and desc.parent.name == f"{single['NAME']}-{single['VERSION']}"
                    and HEX64.fullmatch(single['SHA256SUM']) and single['CSIZE'].isdigit()
                    and ARCHIVE.fullmatch(single['FILENAME']),
                    f'malformed macOS VM repository entry {desc.parent.name}')
            require(single['NAME'] not in entries, f"the macOS VM repository database lists {single['NAME']} twice")
            entries[single['NAME']] = single
    return entries


def verify_macos_vm_db(path, staged, packages):
    """The repository database lists exactly the STAGED archives the set signed."""
    listed = read_repository_db(path)
    require(set(listed) == set(staged), 'the macOS VM repository database lists '
            + (', '.join(sorted(listed)) or 'nothing') + ', not exactly ' + ', '.join(sorted(staged)))
    for name in staged:
        package, entry = packages[name], listed[name]
        archive = path.parent / package['filename']
        require(entry['FILENAME'] == package['filename'] and entry['VERSION'] == package['version']
                and entry['ARCH'] == package['arch'] and entry['SHA256SUM'] == package['sha256']
                and int(entry['CSIZE']) == archive.stat().st_size,
                f"the macOS VM repository database does not list the set's {name} archive")
    return listed


def macos_vm_manifest(data, stack):
    """The signed manifest's macos_vm section, held to the developer policy's stack."""
    section = data['macos_vm']
    require(isinstance(section, dict) and set(section) == {'sources', 'repository_db'}, 'invalid macOS VM manifest')
    sources, db = section['sources'], section['repository_db']
    names = stack['installed_packages'] + stack['staged_packages']
    require(isinstance(sources, dict) and set(sources) == set(names),
            'the manifest names the macOS VM packages ' + ', '.join(sorted(map(str, sources)) if isinstance(sources, dict) else [])
            + ', not exactly ' + ', '.join(sorted(names)))
    for name, commit in sources.items():
        require(isinstance(commit, str) and HEX40.fullmatch(commit) is not None, 'invalid macOS VM source commit: ' + name)
    require(isinstance(db, dict) and set(db) == {'filename', 'sha256'} and isinstance(db['filename'], str)
            and isinstance(db['sha256'], str) and HEX64.fullmatch(db['sha256']) is not None,
            'invalid macOS VM repository database')
    match = MACOS_VM_DB.fullmatch(db['filename'])
    require(match is not None and match[1] == stack['repository'],
            f"the macOS VM repository database is not {stack['repository']}'s")
    return sources, db


def unit_directives(text, section):
    """VALUE of every KEY=VALUE line in SECTION of the unit file TEXT, as [(key, value)]."""
    current, found = None, []
    for line in text.splitlines():
        line = line.strip()
        if line.startswith('[') and line.endswith(']'):
            current = line
        elif current == section and '=' in line and not line.startswith(('#', ';')):
            key, value = line.split('=', 1)
            found.append((key.strip(), value.strip()))
    return found


def exec_path(value):
    """The program an Exec*= line runs, without systemd's prefixes (-, @, :, +, !)."""
    words = value.lstrip('-@:+!').split()
    return words[0] if words else ''


def check_setup_unit(data, where):
    """Holds the setup unit file's bytes DATA (WHERE names it) to the plain unit the hook generates, so
    the drop-in's ExecStartPre= is the only thing that runs before or beside the setup: one [Service]
    ExecStart= that is exactly MACOS_VM_SETUP and no other Exec*= key. Static validation of the unit's
    text only; it says nothing about what the setup program itself does.

    The command takes no prefix and no argument, as the hook's unit has none: "-" would hide the
    setup's failure, "@" sets another argv[0], ":" changes expansion, "+", "!" and "!!" change the
    privileges it runs with, "|" runs it through a shell, and a word or specifier could hand it
    anything. Syntax the unit never needs is refused rather than modelled: line continuations,
    .include, sections other than [Unit], [Service] and [Install] (each may repeat; their keys
    combine, as systemd combines them), assignments outside a section, keys that are not plain
    names, control characters, NUL and anything that is not UTF-8. # and ; comments and ordinary
    [Unit] and [Install] metadata are kept, whatever their values say."""
    require(UNIT_CONTROL.search(data.decode('latin-1')) is None, f'{where} holds NUL or control characters')
    try:
        text = data.decode('utf-8')
    except UnicodeDecodeError:
        raise ValueError(f'{where} is not UTF-8') from None
    require(not text.startswith('\ufeff'), f'{where} starts with a byte order mark')
    section, starts = None, []
    for number, raw in enumerate(text.split('\n'), 1):
        line = raw.strip(' \t')
        require(not line.endswith('\\'), f'{where} line {number} continues on the next line')
        if not line or line.startswith(('#', ';')):
            continue
        require(not line.startswith('.include'), f'{where} line {number} includes another file')
        if line.startswith('['):
            require(line in SETUP_UNIT_SECTIONS, f'{where} line {number} opens the unexpected section {line}')
            section = line
            continue
        require(section is not None and '=' in line, f'{where} line {number} is no KEY=VALUE line in a section')
        key, value = (part.strip(' \t') for part in line.split('=', 1))
        require(UNIT_KEY.fullmatch(key) is not None, f'{where} line {number} has no plain key')
        if key.lower().startswith('exec'):
            require(section == '[Service]' and key == 'ExecStart',
                    f'{where} sets {key}= in {section}: the setup unit runs nothing but ExecStart={MACOS_VM_SETUP}')
            starts.append(value)
    require(starts == [MACOS_VM_SETUP], f'{where} does not run exactly one ExecStart={MACOS_VM_SETUP}, '
            'with no prefix or argument: ' + (', '.join(f'ExecStart={value}' for value in starts) or 'none'))


def runs_setup(data):
    """Whether the unit or drop-in bytes DATA have an Exec*= key (any section, any letter case) whose
    command line names the setup program: as the program, after a prefix, or as an argument of a
    wrapper (sh -c, env, ...). A line continued with a trailing backslash is read both joined, as
    systemd reads it (a # or ; comment line inside a continuation is skipped and the join goes on
    with the line after it), and line by line. Comments, descriptions, dependencies and a systemctl
    start of the setup unit by its name are no execution of the setup and pass."""
    physical = data.decode('utf-8', 'surrogateescape').split('\n')
    lines, joined, continuing = list(physical), '', False
    for raw in physical:
        if continuing and raw.lstrip(' \t').startswith(('#', ';')):
            continue
        if raw.rstrip(' \t').endswith('\\'):
            joined += raw.rstrip(' \t')[:-1] + ' '
            continuing = True
        else:
            lines.append(joined + raw)
            joined, continuing = '', False
    lines.append(joined)
    for line in lines:
        line = line.strip()
        if line.startswith(('#', ';')) or '=' not in line:
            continue
        key, value = line.split('=', 1)
        if key.strip().lower().startswith('exec') and SETUP_REFERENCE.search(value):
            return True
    return False


def hook_entries(archive):
    """{path: (kind, data)} of every entry but directories of the package ARCHIVE: kind 'file' with
    its bytes, 'symlink' or 'hardlink' with the path it names, or 'other'."""
    tar_bytes = subprocess.run(['bsdtar', '-cf', '-', '--format', 'pax', '@' + str(archive)],
                               capture_output=True, check=True).stdout
    entries = {}
    with tarfile.open(fileobj=io.BytesIO(tar_bytes)) as tar:
        for info in tar:
            path = info.name.removeprefix('./').rstrip('/')
            if info.isdir():
                continue
            if info.isreg():
                entries[path] = ('file', tar.extractfile(info).read())
            elif info.issym():
                entries[path] = ('symlink', info.linkname)
            elif info.islnk():
                entries[path] = ('hardlink', info.linkname.removeprefix('./'))
            else:
                entries[path] = ('other', None)
    return entries


def linked_file(entries, path):
    """The payload file the link at PATH resolves to, following links within the payload, or None
    when it leaves the payload (another package's file, /dev/null)."""
    for _ in range(16):
        kind, target = entries[path]
        if kind in ('symlink', 'hardlink') and target is None:
            return None
        if kind == 'hardlink':
            resolved = target
        elif kind == 'symlink':
            resolved = posixpath.normpath(target.lstrip('/') if target.startswith('/')
                                          else posixpath.join(posixpath.dirname(path), target))
        else:
            return path
        if resolved.startswith('..') or resolved not in entries:
            return None
        path = resolved
    raise ValueError(f'{MACOS_VM_HOOK} ships a link loop at /{path}')


def check_no_other_setup(entries, unit, ships=f'{MACOS_VM_HOOK} ships'):
    """No unit, drop-in or systemd-run program the hook ships, other than UNIT itself, runs the setup:
    the setup must only ever start through UNIT and so after the first-boot gate's ExecStartPre=.
    Static and limited to systemd's configuration in the hook's payload (see SYSTEM_UNIT_DIRS). SHIPS
    names where ENTRIES come from in a refusal (the hook, or an image root: see installed_unit_entries)."""
    own = f'{SYSTEM_UNITS}/{unit}'
    for path, (kind, data) in sorted(entries.items()):
        if path == own or not (UNIT_TREE.fullmatch(path) or PROGRAM_TREE.fullmatch(path)):
            continue
        name, directory = PurePosixPath(path).name, posixpath.dirname(path)
        require(not (directory in SYSTEM_UNIT_DIRS and name == unit), f'{ships} /{path}, which overrides {unit}')
        require(kind != 'other', f'{ships} /{path}, which is no file or link')
        unit_link = not name.endswith('.conf') and (
            directory in SYSTEM_UNIT_DIRS
            or (posixpath.dirname(directory) in SYSTEM_UNIT_DIRS
                and PurePosixPath(directory).name.endswith(UNIT_DEPENDENCY_DIRS)))
        content = data
        if kind != 'file':
            target = linked_file(entries, path)
            if target is None:
                continue
            if target == own and unit_link and kind == 'symlink':
                continue
            require(target != MACOS_VM_SETUP.lstrip('/'), f'{ships} /{path}, a link to {MACOS_VM_SETUP}')
            require(entries[target][0] == 'file', f'{ships} /{path}, which is no file or link')
            content = entries[target][1]
        if PROGRAM_TREE.fullmatch(path):
            require(SETUP_REFERENCE.search(content.decode('utf-8', 'surrogateescape')) is None,
                    f'{ships} /{path}, a program systemd runs that names {MACOS_VM_SETUP}')
            continue
        require(not any(line.strip().startswith(b'.include') for line in content.split(b'\n')),
                f'{ships} /{path}, which includes another file')
        require(not runs_setup(content), f'{ships} /{path}, which runs {MACOS_VM_SETUP} beside {unit}')


def image_join(parent, name):
    """The image-relative path of NAME in the image-relative directory PARENT, '' being the image root
    itself (root_path's result for it): never an absolute path, which would leave the root it is joined to."""
    return f'{parent}/{name}' if parent else name


def root_path(root, path):
    """PATH (relative) resolved inside the image root ROOT as the image's own / would resolve it, but
    lexically and never leaving ROOT: each symlink is read (not followed by the OS), an absolute target
    starts again at ROOT and '..' stops at ROOT. The resolved relative path, or None when a component
    is missing, a non-directory is walked through or the links loop."""
    pending, current, links = list(reversed(path.split('/'))), [], 0
    while pending:
        part = pending.pop()
        if part in ('', '.'):
            continue
        if part == '..':
            current = current[:-1]
            continue
        candidate = current + [part]
        try:
            mode = os.lstat(Path(root).joinpath(*candidate)).st_mode
        except (FileNotFoundError, NotADirectoryError):
            return None
        if stat.S_ISLNK(mode):
            links += 1
            if links > 40:
                return None
            target = os.readlink(Path(root).joinpath(*candidate))
            if target.startswith('/'):
                current = []
            pending.extend(reversed(target.split('/')))
        elif pending and not stat.S_ISDIR(mode):
            return None
        else:
            current = candidate
    return '/'.join(current)


INSTALLED_SYSTEMD_TREES = ('etc/systemd', 'run/systemd', 'usr/local/lib/systemd', SYSTEM_UNITS.rsplit('/', 1)[0],
                           'lib/systemd', 'usr/local/share/systemd', 'usr/share/systemd', 'etc/xdg/systemd',
                           'etc/skel/.config/systemd', 'root/.config/systemd')


MAX_UNIT_DIRECTORY_WALKS = 4096


def installed_unit_entries(root):
    """{path: (kind, data)} as hook_entries gives them, of every unit-tree or program-tree path
    (UNIT_TREE, PROGRAM_TREE) under the systemd trees of the image root ROOT (INSTALLED_SYSTEMD_TREES),
    read without ever resolving outside ROOT (root_path). A symlink is ('symlink', '/' + the regular
    file it resolves to, which is an entry too, wherever it lies) or ('symlink', None) when it resolves
    to nothing, a device or another non-file (a masked unit, /dev/null); a link to a directory is walked
    as that directory under the link's own name, as systemd reads it, so a directory reached under two
    names (an alias, a linked drop-in directory) gives entries under both. The one exception is a
    usr-merged image's /lib/systemd: when it resolves to the very directory /usr/lib/systemd does, it is
    the vendor tree under its legacy name, not another tree, and is walked once, as /usr/lib/systemd;
    every other tree is walked under its own name wherever it resolves. A directory is not walked
    again inside itself (a link to an ancestor); beyond that loop guard, at most MAX_UNIT_DIRECTORY_WALKS
    directories are walked and each regular file is read once. Only those paths and the files their
    links resolve to are read: other files of the trees (catalogs, helpers, notes) are no entries, and
    directories no such path can lie under are not walked."""
    root, entries, files, walks = Path(root), {}, {}, [0]

    def relevant(path):
        return UNIT_TREE.fullmatch(path) or PROGRAM_TREE.fullmatch(path)

    def read(resolved):
        if resolved not in files:
            files[resolved] = read_regular(root / resolved)
        return files[resolved]

    def walk(logical, real, ancestors=frozenset()):
        if real in ancestors:
            return
        walks[0] += 1
        require(walks[0] <= MAX_UNIT_DIRECTORY_WALKS,
                f'the image links more than {MAX_UNIT_DIRECTORY_WALKS} systemd directories, at /{logical}')
        ancestors = ancestors | {real}
        for name in sorted(os.listdir(root / real)):
            path, resolved = f'{logical}/{name}', image_join(real, name)
            mode = os.lstat(root / resolved).st_mode
            link = stat.S_ISLNK(mode)
            if link:
                resolved = root_path(root, resolved)
                mode = os.lstat(root / resolved).st_mode if resolved is not None else 0
            if stat.S_ISDIR(mode):
                if relevant(f'{path}/x'):
                    walk(path, resolved, ancestors)
            elif not relevant(path):
                continue
            elif link and stat.S_ISREG(mode):
                if resolved not in entries:
                    entries[resolved] = ('file', read(resolved))
                entries[path] = ('symlink', '/' + resolved)
            elif link:
                entries[path] = ('symlink', None)
            elif stat.S_ISREG(mode):
                entries[path] = ('file', read(resolved))
            else:
                entries[path] = ('other', None)

    homes = root_path(root, 'home')
    trees = list(INSTALLED_SYSTEMD_TREES)
    if homes is not None and stat.S_ISDIR(os.lstat(root / homes).st_mode):
        trees += [f'home/{name}/.config/systemd' for name in sorted(os.listdir(root / homes))]
    vendor = root_path(root, SYSTEM_UNITS.rsplit('/', 1)[0])
    for tree in trees:
        real = root_path(root, tree)
        if tree == 'lib/systemd' and real is not None and real == vendor:
            continue
        if real is not None and stat.S_ISDIR(os.lstat(root / real).st_mode):
            walk(tree, real)
    return entries


DROPIN_REFUSED_KEYS = frozenset({'environment', 'environmentfile', 'passenvironment', 'unsetenvironment',
                                 'execsearchpath'})


def check_installed_setup(root, unit):
    """The image root ROOT runs the setup through UNIT alone, and UNIT as /SYSTEM_UNITS/UNIT says: no
    copy of UNIT (or of a name aliased to it) in a unit directory systemd prefers or reads beside it, no
    drop-in of UNIT's own (the first-boot gate's, staged after this, is the only one), no drop-in for
    many units (service.d/, omarchy-.service.d/, ...) that adds a command or environment, and nothing
    else of ROOT's systemd configuration, system or user, that runs the setup (check_no_other_setup:
    other units' Exec*= of any kind, generators, shutdown and sleep programs). Static, like the
    import's check of the hook; ordinary unit files, descriptions and dependencies that name the
    setup unit, and unrelated units, pass."""
    own = f'{SYSTEM_UNITS}/{unit}'
    entries = installed_unit_entries(root)
    names = {unit} | {PurePosixPath(path).name for path, (kind, _) in entries.items()
                      if kind == 'symlink' and posixpath.dirname(path) in SYSTEM_UNIT_DIRS
                      and linked_file(entries, path) == own}
    for path in sorted(entries):
        directory = posixpath.dirname(path)
        if path != own and directory in SYSTEM_UNIT_DIRS and PurePosixPath(path).name in names - {unit}:
            require(entries[path][0] == 'symlink' and linked_file(entries, path) == own,
                    f'the image has /{path}, which overrides {unit}')
    check_no_other_setup(entries, unit, 'the image has')
    generic = set()
    for name in names:
        stem, _, suffix = name.rpartition('.')
        words = stem.split('-')
        generic |= {'-'.join(words[:count]) + f'-.{suffix}.d' for count in range(1, len(words))} | {f'{suffix}.d'}
    for path, (kind, _) in sorted(entries.items()):
        directory = posixpath.dirname(path)
        dropin_dir, units_dir = PurePosixPath(directory).name, posixpath.dirname(directory)
        if units_dir not in SYSTEM_UNIT_DIRS or not path.endswith('.conf'):
            continue
        if dropin_dir in {f'{name}.d' for name in names}:
            if directory == posixpath.dirname(dropin_path(unit)):
                continue
            require(kind == 'symlink' and linked_file(entries, path) is None,
                    f'the image has /{path}, a drop-in of {unit} beside the first-boot gate')
        elif dropin_dir in generic:
            target = linked_file(entries, path) if kind != 'file' else path
            if target is None:
                continue
            require(entries[target][0] == 'file', f'the image has /{path}, which is no file or link')
            for line in entries[target][1].decode('utf-8', 'surrogateescape').split('\n'):
                line = line.strip()
                if not line or line.startswith(('#', ';')):
                    continue
                require(not line.startswith('.include') and not line.endswith('\\'),
                        f'the image has /{path}, a drop-in for {unit} that includes or continues lines')
                key = line.split('=', 1)[0].strip().lower()
                require('=' not in line or not (key.startswith('exec') or key in DROPIN_REFUSED_KEYS),
                        f'the image has /{path}, a drop-in for {unit} that sets {key}=')


def setup_unit(hook_archive, preset_units):
    """The hook's system unit whose ExecStart= runs omarchy-macos-vm-setup: exactly one, enabled by
    the hook's preset, with no drop-in of the hook's own in any system unit directory. Its text must
    pass check_setup_unit, and nothing else of the hook's systemd configuration may run the setup
    (check_no_other_setup), so the first-boot gate's drop-in runs before every start of the setup the
    hook's unit files define. That is static validation of unit files: the hook's own programs, which
    the signed package is trusted with, could still run the setup some other way."""
    listing = payload_paths(hook_archive)
    require(not any(re.fullmatch(re.escape(directory) + r'/[^/]+\.d/.*', path)
                    for directory in SYSTEM_UNIT_DIRS for path in listing),
            f'{MACOS_VM_HOOK} ships a systemd drop-in of its own')
    units = []
    for path in sorted(listing):
        if re.fullmatch(SYSTEM_UNITS + r'/[A-Za-z0-9@_.:-]+\.service', path):
            text = member(hook_archive, path).decode()
            if any(key == 'ExecStart' and exec_path(value) == MACOS_VM_SETUP
                   for key, value in unit_directives(text, '[Service]')):
                units.append(PurePosixPath(path).name)
    require(len(units) == 1, f'{MACOS_VM_HOOK} has no single unit that runs {MACOS_VM_SETUP}: '
            + (', '.join(units) or 'none'))
    require(units[0] in preset_units, f"{MACOS_VM_HOOK}'s preset does not enable {units[0]}")
    entries = hook_entries(hook_archive)
    own = f'{SYSTEM_UNITS}/{units[0]}'
    require(entries.get(own, ('',))[0] == 'file', f"{MACOS_VM_HOOK}'s /{own} is not a regular file")
    check_setup_unit(entries[own][1], f"{MACOS_VM_HOOK}'s /{own}")
    check_no_other_setup(entries, units[0])
    return units[0]


def dropin_path(unit):
    return f'etc/systemd/system/{unit}.d/{FIRST_BOOT_DROPIN}'


def imported_summary(candidates):
    """The import record (import.json) of the frozen set in CANDIDATES, which must be a JSON object."""
    summary = json.loads((Path(candidates) / 'import.json').read_text())
    require(isinstance(summary, dict), "the set's import record is not a JSON object")
    return summary


def first_boot_contract(candidates):
    """What a developer image with the stack carries for its first-boot gate, from the frozen set in
    CANDIDATES: the setup unit, the drop-in's text, and {image path: sha256} of the verifier, the
    sealed trust files and the drop-in."""
    candidates = Path(candidates)
    summary = imported_summary(candidates)
    stack, trust = summary.get('macos_vm'), summary.get('developer_trust')
    require(isinstance(stack, dict) and isinstance(trust, dict) and trust.get('developer_only') is True,
            'the set carries no developer macOS VM stack')
    unit = stack.get('setup_unit')
    require(isinstance(unit, str) and re.fullmatch(r'[A-Za-z0-9@_.:-]+\.service', unit) is not None,
            'the set names no macOS VM setup unit')
    files = {'public.gpg': trust.get('keyring_sha256'), 'policy.json': trust.get('policy_sha256')}
    for name in ('signing.json', 'signing.json.sig', 'manifest.json'):
        files[name] = digest(candidates / name)
    require(all(isinstance(value, str) and HEX64.fullmatch(value) for value in files.values()),
            'the set records no sealed developer keyring')
    require(files['signing.json'] == summary.get('receipt_sha256')
            and files['manifest.json'] == summary.get('manifest_sha256'),
            "the set's signing.json or manifest.json is not the one it was imported with")
    verifier = f'/{FIRST_BOOT_TRUST}/{FIRST_BOOT_VERIFIER}'
    text = (
        '# DEVELOPER IMAGES ONLY (build-mac-image --developer-trust DIR --macos-vm).\n'
        f'# Before {unit} installs the staged macOS VM stack, the verifier\n'
        '# checks every staged archive, the repository database and their detached\n'
        '# signatures with gpgv against the developer trust sealed in\n'
        f'# /{FIRST_BOOT_TRUST} (that keyring alone), each trust file against the\n'
        '# sha256 the build pinned below. Without the "-" prefix its failure fails the\n'
        '# unit: the setup never runs and nothing falls back to another source.\n'
        '[Service]\n'
        'Environment=OMARCHY_MACOS_VM_STAGED_UID1=1\n'
        f'ExecStartPre=/usr/bin/python3 -I {verifier} --root / --gpgv /usr/bin/gpgv'
        f" --keyring-sha256 {files['public.gpg']} --policy-sha256 {files['policy.json']}"
        f" --receipt-sha256 {files['signing.json']} --receipt-signature-sha256 {files['signing.json.sig']}"
        f" --manifest-sha256 {files['manifest.json']}\n")
    paths = {verifier: digest(FIRST_BOOT_VERIFIER_SOURCE)}
    paths.update({f'/{FIRST_BOOT_TRUST}/{name}': files[name] for name in FIRST_BOOT_FILES})
    paths['/' + dropin_path(unit)] = hashlib.sha256(text.encode()).hexdigest()
    return {'unit': unit, 'drop_in': '/' + dropin_path(unit), 'drop_in_text': text, 'verifier': verifier,
            'pins': files, 'files': paths}


def dearmor(key):
    with tempfile.TemporaryDirectory(prefix='candidate-key-') as home:
        Path(home).chmod(0o700)
        result = subprocess.run(['gpg', '--homedir', home, '--batch', '--dearmor'], input=key,
                                capture_output=True, check=True)
    return result.stdout


def make_directories(root, relative, chown, created=None):
    """Makes ROOT/RELATIVE and its missing parents; appends each directory it made to CREATED."""
    current = root
    for part in PurePosixPath(relative).parts:
        current = current / part
        require(not current.is_symlink(), f'/{current.relative_to(root)} is a link')
        if not current.exists():
            current.mkdir(mode=0o755)
            if created is not None:
                created.append(current)
            current.chmod(0o755)
            if chown:
                os.chown(current, 0, 0)


def unstage(files, directories):
    """Best-effort undo of a failed staging: unlinks FILES (never a directory, never through a link),
    then removes DIRECTORIES, newest first, only while empty. Never raises."""
    for path in reversed(files):
        try:
            if not stat.S_ISDIR(os.lstat(path).st_mode):
                os.unlink(path)
        except OSError:
            pass
    for directory in reversed(directories):
        try:
            os.rmdir(directory)
        except OSError:
            pass


def place(path, data, mode, chown):
    with path.open('xb') as stream:
        stream.write(data)
    path.chmod(mode)
    if chown:
        os.chown(path, 0, 0)


def run_verifier(root, contract, owner, verifier=FIRST_BOOT_VERIFIER_SOURCE, gpgv=None):
    """The first-boot verifier as the drop-in runs it, against the image root ROOT; its exit and output."""
    pins = contract['pins']
    gpgv = gpgv or shutil.which('gpgv') or '/usr/bin/gpgv'
    return subprocess.run([sys.executable, '-I', str(verifier), '--root', str(Path(root).resolve()),
                           '--owner', str(owner), '--gpgv', gpgv,
                           '--keyring-sha256', pins['public.gpg'], '--policy-sha256', pins['policy.json'],
                           '--receipt-sha256', pins['signing.json'],
                           '--receipt-signature-sha256', pins['signing.json.sig'],
                           '--manifest-sha256', pins['manifest.json']], capture_output=True, text=True)


def stage_macos_vm(candidates, root, developer, chown=None):
    """Puts the frozen set's staged macOS VM archives and repository database in ROOT's
    /var/lib/omarchy/macos-vm/repo and their detached signatures in .../signatures, each checked
    against the import as it is copied; seals the developer trust in DEVELOPER (the frozen developer
    trust directory) and the set's signed inventory with the first-boot verifier in
    /usr/lib/omarchy/developer-trust; and gives the hook's setup unit (which ROOT must have installed)
    the drop-in that runs the verifier first. Then runs that verifier against ROOT. Exclusive:
    refuses a staging, trust or drop-in directory that is already there."""
    candidates, root, developer = Path(candidates), Path(root), Path(developer)
    summary = imported_summary(candidates)
    stack = summary.get('macos_vm')
    trust = summary.get('developer_trust') or {}
    require(isinstance(stack, dict) and isinstance(trust, dict) and trust.get('developer_only') is True,
            'the set carries no developer macOS VM stack')
    require(root.is_dir() and not root.is_symlink(), f'{root} is not an image root')
    chown = (os.geteuid() == 0) if chown is None else chown
    contract = first_boot_contract(candidates)
    own = f"{SYSTEM_UNITS}/{contract['unit']}"
    unit = root / own
    require(root_path(root, own) == own and stat.S_ISREG(os.lstat(unit).st_mode),
            f"the image has no /{own} for the first-boot gate's drop-in")
    check_setup_unit(read_regular(unit), f'/{own}')
    check_installed_setup(root, contract['unit'])
    policy = read_regular(developer / 'policy.json')
    key = read_regular(developer / 'public.asc')
    require(hashlib.sha256(policy).hexdigest() == trust.get('policy_sha256')
            and hashlib.sha256(key).hexdigest() == trust.get('key_sha256'),
            'the developer trust is not the one the set was imported with')
    keyring = dearmor(key)
    require(hashlib.sha256(keyring).hexdigest() == trust.get('keyring_sha256'),
            'the developer keyring is not the one the set was verified with')
    packages = {p['name']: p for p in summary['packages']}
    files = [(packages[name]['filename'], packages[name]['sha256'], packages[name]['signature_sha256'])
             for name in stack['staged_packages']]
    db = stack['repository_db']
    files.append((db['filename'], db['sha256'], db['signature_sha256']))
    created, written = [], []
    try:
        make_directories(root, MACOS_VM_STATE, chown, created)
        make_directories(root, str(PurePosixPath(FIRST_BOOT_TRUST).parent), chown, created)
        make_directories(root, 'etc/systemd/system', chown, created)
        staged = []
        for relative in (MACOS_VM_REPO, MACOS_VM_SIGNATURES, FIRST_BOOT_TRUST,
                         str(PurePosixPath(dropin_path(contract['unit'])).parent)):
            directory = root / relative
            require(not directory.exists() and not directory.is_symlink(), f'/{relative} already exists')
            directory.mkdir(mode=0o755)
            created.append(directory)
            directory.chmod(0o755)
            if chown:
                os.chown(directory, 0, 0)
        for filename, sha256, signature_sha256 in files:
            for name, expected, relative in ((filename, sha256, MACOS_VM_REPO),
                                             (filename + '.sig', signature_sha256, MACOS_VM_SIGNATURES)):
                path = root / relative / name
                written.append(path)
                copy_file(candidates, name, root / relative)
                signed = digest(path) == expected
                if not signed:
                    path.unlink()
                require(signed, f'{name} is not the archive the set signed')
                path.chmod(0o644)
                if chown:
                    os.chown(path, 0, 0)
                staged.append(f'{relative}/{name}')
        sealed = {'public.gpg': keyring, 'policy.json': policy,
                  'signing.json': read_regular(candidates / 'signing.json'),
                  'signing.json.sig': read_regular(candidates / 'signing.json.sig'),
                  'manifest.json': read_regular(candidates / 'manifest.json')}
        sealed_files = [(f'{FIRST_BOOT_TRUST}/{FIRST_BOOT_VERIFIER}', read_regular(FIRST_BOOT_VERIFIER_SOURCE), 0o755)]
        sealed_files += [(f'{FIRST_BOOT_TRUST}/{name}', data, 0o644) for name, data in sealed.items()]
        sealed_files.append((dropin_path(contract['unit']), contract['drop_in_text'].encode(), 0o644))
        for relative, data, mode in sealed_files:
            written.append(root / relative)
            place(root / relative, data, mode, chown)
            require(digest(root / relative) == contract['files']['/' + relative],
                    f'/{relative} is not the first-boot gate the set pins')
            staged.append(relative)
        result = run_verifier(root, contract, 0 if chown else os.geteuid(),
                              root / FIRST_BOOT_TRUST / FIRST_BOOT_VERIFIER)
        require(result.returncode == 0, 'the first-boot verifier refuses the staged macOS VM stack: '
                + result.stderr.strip())
    except BaseException:
        unstage(written, created)
        raise
    return staged


# A package the set took from an Omarchy channel's aarch64 repository, by its own file name.
CHANNEL_URL = re.compile(r'https://pkgs\.omarchy\.org/(edge|rc|stable)/aarch64/([^/]+)')
BAD_STATUS = re.compile(r'\b(BADSIG|ERRSIG|REVKEYSIG|EXPKEYSIG|EXPSIG|KEYREVOKED|KEYEXPIRED|SIGEXPIRED)\b')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(path):
    with open(path, 'rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def rpmvercmp(a, b):
    """libalpm's rpmvercmp, segment by segment."""
    if a == b:
        return 0
    i = j = 0
    while i < len(a) and j < len(b):
        start_i, start_j = i, j
        while i < len(a) and not a[i].isalnum():
            i += 1
        while j < len(b) and not b[j].isalnum():
            j += 1
        if i == len(a) or j == len(b):
            break
        # More separators before a segment makes it the newer version.
        if i - start_i != j - start_j:
            return 1 if i - start_i > j - start_j else -1
        numeric = a[i].isdigit()
        kind = str.isdigit if numeric else str.isalpha
        end_i, end_j = i, j
        while end_i < len(a) and kind(a[end_i]):
            end_i += 1
        while end_j < len(b) and kind(b[end_j]):
            end_j += 1
        if end_j == j:
            return 1 if numeric else -1
        first, second = a[i:end_i], b[j:end_j]
        if numeric:
            first, second = first.lstrip('0'), second.lstrip('0')
            if len(first) != len(second):
                return 1 if len(first) > len(second) else -1
        if first != second:
            return 1 if first > second else -1
        i, j = end_i, end_j
    if i == len(a) and j == len(b):
        return 0
    if (i == len(a) and not b[j].isalpha()) or (i < len(a) and a[i].isalpha()):
        return -1
    return 1


def vercmp(a, b):
    """pacman's vercmp for [epoch:]version[-release] strings."""
    def split(value):
        epoch, _, rest = value.rpartition(':') if ':' in value else ('0', '', value)
        version, _, release = rest.partition('-')
        return epoch or '0', version, release or None

    epoch_a, version_a, release_a = split(a)
    epoch_b, version_b, release_b = split(b)
    result = rpmvercmp(epoch_a, epoch_b) or rpmvercmp(version_a, version_b)
    if result == 0 and release_a is not None and release_b is not None:
        result = rpmvercmp(release_a, release_b)
    return result


def load_policy(trust=TRUST):
    policy = json.loads((trust / 'policy.json').read_text())
    require(policy.get('schema') == 1, 'unsupported candidate policy')
    require(digest(trust / 'public.asc') == policy['public_key_sha256'], 'trust anchor checksum mismatch')
    for key in ('primary_fingerprint', 'signing_fingerprint'):
        require(HEX40.fullmatch(policy[key].lower()) is not None, 'invalid trust anchor fingerprint')
    require(not set(DEVELOPER_ONLY_KEYS) & set(policy), 'the production candidate policy carries developer-only keys')
    return policy


def trust_anchor(trust=TRUST, developer=None):
    """The policy a set is checked against and the bytes of the one key it trusts: the production
    candidate trust, or the explicit developer trust in DEVELOPER on top of it."""
    if developer is not None:
        return developer_trust(developer, trust)
    policy = load_policy(trust)
    key = read_regular(trust / 'public.asc')
    require(hashlib.sha256(key).hexdigest() == policy['public_key_sha256'], 'trust anchor checksum mismatch')
    return policy, key


def set_digest(manifest):
    lines = sorted((f"{p['name']} {p['version']} {p['filename']} {p['sha256']}\n" for p in manifest['packages']),
                   key=lambda line: line.encode())
    return hashlib.sha256(''.join(lines).encode()).hexdigest()


def copy_file(root, name, destination):
    require(re.fullmatch(r'[A-Za-z0-9@+_.:-]+', name) is not None and name not in ('.', '..'), 'unsafe filename')
    fd = os.open(root / name, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as source:
        require(stat.S_ISREG(os.fstat(source.fileno()).st_mode), 'non-regular input')
        with (destination / name).open('xb') as target:
            shutil.copyfileobj(source, target)


def verify_signature(home, path, policy):
    """PATH's detached signature, checked by gpgv against the pinned key alone."""
    result = subprocess.run(['gpgv', '--homedir', str(home), '--keyring', str(home / 'trusted.gpg'),
                             '--status-fd', '1', str(path) + '.sig', str(path)],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    statuses = result.stdout.splitlines()
    valid = [line.split() for line in statuses if line.startswith('[GNUPG:] VALIDSIG ')]
    require(result.returncode == 0 and len(valid) == 1, 'invalid signature: ' + path.name)
    require(valid[0][2] == policy['signing_fingerprint'].upper()
            and valid[0][-1] == policy['primary_fingerprint'].upper(), 'unapproved signer: ' + path.name)
    require(not any(BAD_STATUS.search(line) for line in statuses), 'expired or revoked signature: ' + path.name)


def member(package, name):
    return subprocess.check_output(['bsdtar', '-xOf', str(package), name])


def apple_list(package):
    """The Apple package list the runtime archive ships, as (member, text). A
    link is passed over: bsdtar reads it as empty, and the list it names is a
    member of its own."""
    for name in APPLE_LISTS:
        entry = subprocess.run(['bsdtar', '-tvf', str(package), name], capture_output=True, text=True)
        if entry.returncode == 0 and entry.stdout.startswith('-'):
            return name, member(package, name).decode()
    raise ValueError('the runtime ' + NO_APPLE_LIST)


def payload_paths(package):
    listing = subprocess.check_output(['bsdtar', '-tf', str(package)], text=True).splitlines()
    return {path.removeprefix('./') for path in listing
            if not path.endswith('/') and not path.removeprefix('./').startswith('.')}


def pkginfo(package):
    fields = {}
    for line in member(package, '.PKGINFO').decode().splitlines():
        if ' = ' in line:
            key, value = line.split(' = ', 1)
            fields.setdefault(key, []).append(value)
    return fields


def from_channel(origin, filename):
    # A release asset cannot hold the colon of an epoch, so the set names it with a dot.
    match = CHANNEL_URL.fullmatch(origin.get('url', ''))
    return (match is not None and match[2].replace(':', '.') == filename
            and origin.get('channel') == f'omacom {match[1]} aarch64' and 'commit' not in origin)


# The device-tree buckets follow the qualification ladder of
# scripts/supported-models.json: device_trees holds the fully qualified Macs',
# and each looser rung its own. A lane carries every rung it reaches, so edge
# carries rc's too, and a candidate set (no lane) carries only the qualified.
LANE_DEVICE_TREES = {
    'stable': (),
    'rc': ('rc_device_trees',),
    'edge': ('rc_device_trees', 'edge_device_trees'),
}


def device_trees(policy, lane=None):
    """The device trees LANE's kernel must carry."""
    trees = list(policy['device_trees'])
    for key in LANE_DEVICE_TREES.get(lane, ()):
        trees += policy.get(key, [])
    return trees


def verify_payloads(payloads, policy, loader=DEFAULT_BOOT_LOADER, lane=None):
    """Every installed file has one owner, each boot payload the image needs its
    expected one (LOADER's for Stage 2 and the raw Stage 1), and the kernel
    carries every supported Mac's device tree, the edge-only Macs' too on the
    edge lane. A Stage 1 source the image never
    installs owns no installed file: it only has to carry its raw Stage 1."""
    owners = {}
    source = stage1_only(loader)
    for name, paths in sorted(payloads.items()):
        if name == source:
            continue
        for path in paths:
            require(path not in owners, f'candidate payload ownership conflict: {path} ({owners.get(path)}, {name})')
            owners[path] = name
    for path, owner in required_owners(loader).items():
        carried = path in payloads.get(owner, ()) if owner == source else owners.get(path) == owner
        require(carried, f'{path} is not in {owner}')
    kernels = [p for p in payloads.get('linux-aurora', ()) if PurePosixPath(p).match('usr/lib/modules/*/vmlinuz')]
    require(len(kernels) == 1, 'linux-aurora does not carry one kernel')
    release = PurePosixPath(kernels[0]).parts[3]
    dtbs = [p for p in payloads['linux-aurora'] if PurePosixPath(p).match(f'usr/lib/modules/{release}/dtbs/*.dtb')]
    require(dtbs, 'linux-aurora carries no device trees')
    # Stage 2 hands U-Boot the kernel's tree; the Aurora U-Boot ships none of its own.
    names = {PurePosixPath(path).name for path in dtbs}
    missing = [tree for tree in device_trees(policy, lane) if f'{tree}.dtb' not in names]
    require(not missing, 'linux-aurora lacks the device trees of ' + ', '.join(missing))
    require(not any('omarchy-arm-repository.key' in path for path in owners), 'a fork repository key is in the set')
    return owners


def snapshot(root, destination, receipt_sha256, source_commit, manifest_sha256=None, trust=TRUST,
             developer=None, macos_vm=False):
    """Verifies the set in ROOT and freezes it into DESTINATION. DEVELOPER names an explicit developer
    trust directory (developer images only); MACOS_VM asks for the developer policy's macOS VM stack,
    which the set must then carry, and which it must not carry otherwise."""
    require(HEX64.fullmatch(receipt_sha256) is not None, 'invalid receipt hash')
    require(manifest_sha256 is None or HEX64.fullmatch(manifest_sha256) is not None, 'invalid manifest hash')
    require(HEX40.fullmatch(source_commit) is not None, 'invalid source commit')
    require(root.is_dir() and not root.is_symlink(), 'unsafe input directory')
    policy, key = trust_anchor(trust, developer)
    developer_record = policy.get('developer_trust')
    stack = policy.get('macos_vm')
    require(not macos_vm or stack is not None,
            'the macOS VM stack (--macos-vm) needs developer trust whose policy defines it')
    destination.mkdir(mode=0o700)  # Exclusive: a failed import is never reused.
    for name in ('signing.json', 'signing.json.sig', 'manifest.json'):
        copy_file(root, name, destination)
    require(digest(destination / 'signing.json') == receipt_sha256, 'receipt checksum mismatch')
    with tempfile.TemporaryDirectory(prefix='candidate-trust-') as temporary:
        home = Path(temporary)
        home.chmod(0o700)
        subprocess.run(['gpg', '--homedir', str(home), '--batch', '--dearmor', '--output', str(home / 'trusted.gpg')],
                       input=key, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        verify_signature(home, destination / 'signing.json', policy)
        keyring_sha256 = digest(home / 'trusted.gpg')
        receipt = json.loads((destination / 'signing.json').read_text())
        require(receipt.get('schema') == 1, 'wrong candidate receipt')
        signer = receipt.get('signer', {})
        require(signer.get('fingerprint', '').upper() == policy['primary_fingerprint'].upper()
                and signer.get('key_sha256') == policy['public_key_sha256'], 'receipt signer mismatch')
        require(digest(destination / 'manifest.json') == receipt.get('manifest_sha256'), 'build manifest mismatch')
        require(manifest_sha256 is None or receipt['manifest_sha256'] == manifest_sha256, 'build manifest mismatch')
        data = json.loads((destination / 'manifest.json').read_text())
        source = data.get('source', {})
        require(data.get('schema') == 1 and data.get('candidate_only') is True
                and data.get('set') == receipt.get('set')
                and source.get('repository') in policy['source_repositories']
                and source.get('commit') == source_commit, 'wrong build manifest')
        require(data.get('set_sha256') == set_digest(data) == receipt.get('set_sha256'), 'set digest mismatch')
        if developer_record is not None:
            require(data.get('developer_only') is True,
                    'a set imported with developer trust must declare "developer_only": true in its signed manifest')
        else:
            require('developer_only' not in data and 'macos_vm' not in data,
                    'a developer-only set needs explicit developer trust (--developer-trust)')
        # Every image is the one Aurora image; a manifest cannot pick another.
        require('hardware_profile' not in data, 'hardware profiles are retired: every image is the Aurora image')
        runtime, boot = set(policy['runtime_packages']), set(policy['boot_packages'])
        support = set(policy.get('support_packages', []))
        packages = data['packages']
        names = [p['name'] for p in packages]
        require(len(set(names)) == len(names), 'duplicate package in the set')
        require(not set(names) & set(policy['refused_packages']), 'refused package in the set')
        require(runtime | boot | support <= set(names), 'wrong package set: missing '
                + ', '.join(sorted((runtime | boot | support) - set(names))))
        if 'macos_vm' in data:
            require(macos_vm, 'the set carries the macOS VM stack, but the import does not ask for it (--macos-vm)')
        else:
            require(not macos_vm, 'the import asks for the macOS VM stack (--macos-vm), but the set carries none')
        vm_sources, vm_db = macos_vm_manifest(data, stack) if macos_vm else ({}, None)
        installed_vm = set(stack['installed_packages']) if macos_vm else set()
        staged_vm = set(stack['staged_packages']) if macos_vm else set()
        stray = sorted((set(names) & set(MACOS_VM_PACKAGES)) - installed_vm - staged_vm)
        require(not stray, 'macOS VM packages outside a declared stack: ' + ', '.join(stray))
        missing = sorted((installed_vm | staged_vm) - set(names))
        require(not missing, 'the macOS VM stack lacks ' + ', '.join(missing))
        declared = data.get('platform_sources', {})
        require(isinstance(declared, dict), 'invalid platform sources')
        for name, commit in declared.items():
            require(name in policy['platform_packages'], 'platform sources name a package that is not a platform package: '
                    + str(name))
            require(isinstance(commit, str) and HEX40.fullmatch(commit) is not None,
                    'invalid platform source commit: ' + name)
            require(commit != source_commit, "platform sources name the set's own commit: " + name)
        signatures = {entry['file']: entry for entry in receipt.get('signatures', [])}
        inventory = {p['filename'] for p in packages} | ({vm_db['filename']} if vm_db else set())
        require(len(signatures) == len(receipt.get('signatures', []))
                and set(signatures) == inventory and len(inventory) == len(packages) + bool(vm_db),
                'unexpected signed inventory')
        versions, payloads, fields_of, origins, commits = {}, {}, {}, {}, {}
        for package in packages:
            name, filename = package['name'], package['filename']
            require(ARCHIVE.fullmatch(filename) is not None, 'invalid archive name')
            require(name not in staged_vm or re.fullmatch(re.escape(name) + SETUP_ARCHIVE, filename) is not None,
                    f'{name} is staged as {filename}, a name {MACOS_VM_SETUP} does not take')
            copy_file(root, filename, destination)
            copy_file(root, filename + '.sig', destination)
            path = destination / filename
            entry = signatures[filename]
            require(digest(path) == package['sha256'] == entry['sha256'], 'signed file checksum mismatch')
            require(digest(Path(str(path) + '.sig')) == entry['signature_sha256'], 'signature file mismatch')
            verify_signature(home, path, policy)
            fields = pkginfo(path)
            # Only the closure may hold architecture-independent packages (a keyring, fonts).
            arches = ['aarch64'] if name in runtime | boot else ['aarch64', 'any']
            require(fields.get('pkgname') == [name] and fields.get('pkgver') == [package['version']]
                    and fields.get('arch') == [package['arch']] and package['arch'] in arches,
                    'package metadata mismatch: ' + name)
            origin = package.get('source', {})
            if name in runtime:
                revision = member(path, REVISION_FILES[name]).decode().strip()
                if name in declared:
                    require(origin.get('repository') in policy['platform_repositories']
                            and origin.get('commit') == declared[name] == revision, 'mixed package sources: ' + name)
                    origins[name] = 'platform ' + revision
                elif origin.get('repository') in policy['source_repositories'] and origin.get('commit') == source_commit:
                    require(revision == source_commit, 'mixed package sources: ' + name)
                    origins[name] = 'commit'
                else:
                    # Published from another commit; the revision it names is recorded.
                    require(name in policy['channel_runtime_packages'] and from_channel(origin, filename)
                            and HEX40.fullmatch(revision) is not None, 'mixed package sources: ' + name)
                    origins[name] = 'channel ' + revision
                commits[name] = revision
            elif name in boot | support:
                require((origin.get('repository') == policy['boot_repository']
                         and HEX40.fullmatch(origin.get('commit', '')) is not None) or from_channel(origin, filename),
                        'unknown boot package source: ' + name)
                origins[name] = 'channel' if from_channel(origin, filename) else 'pull-request'
            elif name in installed_vm | staged_vm:
                require(isinstance(origin, dict) and set(origin) == {'repository', 'commit'}
                        and origin['repository'] in stack['source_repositories']
                        and origin['commit'] == vm_sources[name], 'unknown macOS VM package source: ' + name)
                origins[name] = 'macos-vm'
                commits[name] = (origin['repository'], origin['commit'], entry['signature_sha256'])
            else:
                require(from_channel(origin, filename), 'unknown closure package source: ' + name)
                origins[name] = 'channel'
            minimum = policy['minimum_versions'].get(name)
            require(minimum is None or vercmp(package['version'], minimum) >= 0,
                    f'{name} {package["version"]} is below the minimum {minimum}')
            versions[name] = package['version']
            if name not in staged_vm:
                payloads[name] = payload_paths(path)
            fields_of[name] = fields
        verify_payloads(payloads, policy)
        require(versions['omarchy'] == versions['omarchy-settings'], 'mixed desktop versions')
        settings_pin = 'omarchy-settings=' + versions['omarchy-settings'].rsplit('-', 1)[0]
        require(settings_pin in fields_of['omarchy'].get('depend', []), 'missing settings version pin')
        for name in ('omarchy-mac', 'omarchy-mac-boot'):
            pins = [d for d in fields_of[name].get('depend', []) if d.startswith('omarchy=')]
            require(all(pin[len('omarchy='):] in (versions['omarchy'], versions['omarchy'].rsplit('-', 1)[0])
                        for pin in pins), f'{name} pins another omarchy')
        _, apple = apple_list(destination / next(p['filename'] for p in packages if p['name'] == 'omarchy'))
        require({'omarchy-mac', 'omarchy-mac-boot'} <= {line.strip() for line in apple.splitlines()},
                'the Apple package list lacks the add-on or boot package')
        if vm_db:
            filename = vm_db['filename']
            copy_file(root, filename, destination)
            copy_file(root, filename + '.sig', destination)
            path = destination / filename
            entry = signatures[filename]
            require(digest(path) == vm_db['sha256'] == entry['sha256'],
                    'the macOS VM repository database is not the one the set signed')
            require(digest(Path(str(path) + '.sig')) == entry['signature_sha256'], 'signature file mismatch')
            verify_signature(home, path, policy)
            verify_macos_vm_db(path, stack['staged_packages'], {p['name']: p for p in packages})
            require(MACOS_VM_PRESET in payloads[MACOS_VM_HOOK], f'{MACOS_VM_HOOK} ships no {MACOS_VM_PRESET}')
            hook_archive = destination / next(p['filename'] for p in packages if p['name'] == MACOS_VM_HOOK)
            preset_units = [line.split()[1] for line in member(hook_archive, MACOS_VM_PRESET).decode().splitlines()
                            if len(line.split()) == 2 and line.split()[0] == 'enable']
            vm_setup_unit = setup_unit(hook_archive, preset_units)
            boot_package = next(p for p in packages if p['name'] == 'omarchy-mac-boot')
            first_boot = member(destination / boot_package['filename'],
                                'usr/lib/omarchy/mac-first-boot/omarchy-mac-first-boot')
            require(MACOS_VM_MARKER in first_boot,
                    "the set's omarchy-mac-boot does not turn the installer's macOS VM tick into its marker")

    def group(name):
        if name in runtime:
            return 'runtime'
        if name in boot:
            return 'boot'
        if name in support:
            return 'support'
        if name in installed_vm:
            return 'macos-vm'
        if name in staged_vm:
            return 'macos-vm-staged'
        return 'closure'

    def entry_of(p):
        name = p['name']
        extra = {}
        if name in runtime:
            extra = {'source_commit': commits[name]}
        elif name in installed_vm | staged_vm:
            repository, commit, signature = commits[name]
            extra = {'source_repository': repository, 'source_commit': commit, 'signature_sha256': signature}
        return {'name': name, 'version': p['version'], 'filename': p['filename'], 'sha256': p['sha256'],
                'group': group(name), 'origin': origins[name], **extra}

    summary = {
        'schema': 1,
        'set': data['set'],
        'candidate_only': data['candidate_only'] is True,
        'source_commit': source_commit,
        'signer': policy['primary_fingerprint'].upper(),
        'receipt_sha256': receipt_sha256,
        'manifest_sha256': receipt['manifest_sha256'],
        'set_sha256': data['set_sha256'],
        'packages': [entry_of(p) for p in packages],
    }
    if developer_record is not None:
        summary['developer_trust'] = dict(developer_record, keyring_sha256=keyring_sha256)
    if vm_db:
        summary['macos_vm'] = {
            'repository': stack['repository'], 'staging_directory': MACOS_VM_REPO,
            'signature_directory': MACOS_VM_SIGNATURES, 'installed_packages': list(stack['installed_packages']),
            'staged_packages': list(stack['staged_packages']),
            'repository_db': {'filename': vm_db['filename'], 'sha256': vm_db['sha256'],
                              'signature_sha256': signatures[vm_db['filename']]['signature_sha256']},
            'setup_unit': vm_setup_unit,
        }
    (destination / 'import.json').write_text(json.dumps(summary, indent=2, sort_keys=True) + '\n')
    for path in destination.iterdir():
        path.chmod(0o444)
    destination.chmod(0o555)
    return summary


def describe(root, trust=TRUST, developer=None, macos_vm=False):
    """Verifies the set in a scratch copy and prints the values an inputs record pins."""
    receipt = json.loads((root / 'signing.json').read_text())
    manifest = json.loads((root / 'manifest.json').read_text())
    with tempfile.TemporaryDirectory(prefix='candidate-describe-') as scratch:
        summary = snapshot(root, Path(scratch) / 'set', digest(root / 'signing.json'),
                           manifest.get('source', {}).get('commit', ''), receipt.get('manifest_sha256'), trust,
                           developer, macos_vm)
        for path in (Path(scratch) / 'set').iterdir():
            path.chmod(0o644)
        (Path(scratch) / 'set').chmod(0o755)
    return summary


def record_lines(summary):
    """What an inputs record and the build compare: the set, its signer, receipt and manifest, and for a
    developer set its trust and macOS VM stack."""
    lines = [f'{key}={summary[key]}' for key in ('set', 'source_commit', 'signer', 'receipt_sha256',
                                                  'manifest_sha256', 'set_sha256')]
    trust = summary.get('developer_trust')
    if trust is not None:
        lines += [f"developer_trust_policy_sha256={trust['policy_sha256']}",
                  f"developer_trust_key_sha256={trust['key_sha256']}",
                  f"developer_trust_label={trust['label']}"]
    if summary.get('macos_vm') is not None:
        lines.append(f"macos_vm_repository_db_sha256={summary['macos_vm']['repository_db']['sha256']}")
    return lines


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest='command', required=True)
    imported = commands.add_parser('import')
    imported.add_argument('--input', type=Path, required=True)
    imported.add_argument('--output', type=Path, required=True)
    imported.add_argument('--receipt-sha256', required=True)
    imported.add_argument('--manifest-sha256', required=True)
    imported.add_argument('--source-commit', required=True)
    described = commands.add_parser('describe')
    described.add_argument('--input', type=Path, required=True)
    for command in (imported, described):
        command.add_argument('--developer-trust', type=Path)
        command.add_argument('--macos-vm', action='store_true')
    trusted = commands.add_parser('developer-trust')
    trusted.add_argument('--developer-trust', type=Path, required=True)
    staged = commands.add_parser('stage-macos-vm')
    staged.add_argument('--candidates', type=Path, required=True)
    staged.add_argument('--root', type=Path, required=True)
    staged.add_argument('--developer-trust', type=Path, required=True)
    contract = commands.add_parser('first-boot-contract')
    contract.add_argument('--candidates', type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command in ('import', 'describe') and args.macos_vm and args.developer_trust is None:
            raise ValueError('--macos-vm needs --developer-trust: the stack is for developer images only')
        if args.command == 'import':
            summary = snapshot(args.input, args.output, args.receipt_sha256, args.source_commit, args.manifest_sha256,
                               developer=args.developer_trust, macos_vm=args.macos_vm)
        elif args.command == 'describe':
            summary = describe(args.input, developer=args.developer_trust, macos_vm=args.macos_vm)
        elif args.command == 'developer-trust':
            policy, _ = developer_trust(args.developer_trust)
            trust = policy['developer_trust']
            for key in ('label', 'fingerprint', 'policy_sha256', 'key_sha256'):
                print(f'{key}={trust[key]}')
            print('macos_vm=' + ('true' if 'macos_vm' in policy else 'false'))
            return 0
        elif args.command == 'first-boot-contract':
            contract = first_boot_contract(args.candidates)
            print(f"unit={contract['unit']}")
            for path, sha256 in sorted(contract['files'].items()):
                print(f'file={path}|{sha256}')
            return 0
        else:
            for path in stage_macos_vm(args.candidates, args.root, args.developer_trust):
                print(path)
            return 0
    except (ValueError, OSError, KeyError, TypeError, subprocess.CalledProcessError, json.JSONDecodeError) as error:
        print(f'candidate_set: {error}', file=sys.stderr)
        return 1
    print('\n'.join(record_lines(summary)))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
