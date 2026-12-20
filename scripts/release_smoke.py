#!/usr/bin/env python3
"""Verify project-owned release archives; execute only the matching packaged CLI.

Checksums establish consistency, not publisher authenticity. Run only on trusted
RepoSpect build output. Never use this helper to execute an inspected repository.
"""
import argparse
import hashlib
from html.parser import HTMLParser
import json
import platform
from posixpath import normpath, join, dirname
from pathlib import Path, PurePosixPath
import re
import subprocess
import tarfile
import tempfile
import zipfile
from urllib.parse import unquote

TARGETS = {(system, arch) for system in ('linux', 'darwin', 'windows') for arch in ('amd64', 'arm64')}
REQUIRED = {'LICENSE', 'README.md', 'SECURITY.md', 'CHANGELOG.md', 'ROADMAP.md',
            'CONTRIBUTING.md', 'docs/INSTALLATION.md', 'docs/REPORT_CONTRACTS.md',
            'docs/assets/repospect-hero.png', 'docs/assets/fixture-trace.svg',
            'testdata/suspicious/package.json', 'testdata/suspicious/scripts/install.js',
            'testdata/suspicious/scripts/bootstrap.sh', 'schemas/README.md',
            'schemas/report-1.2.schema.json', 'schemas/report-1.3.schema.json', 'schemas/vendor/SARIF-LICENSE.md',
            'scripts/release_smoke.py', 'testdata/reports/report-1.1.json',
            'testdata/reports/report-1.2.json'}


def verify_digest(path, expected):
    if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
        raise ValueError(f'Checksum mismatch: {path.name}')


def safe_name(name):
    p = PurePosixPath(name)
    if p.is_absolute() or '..' in p.parts or '\\' in name or ':' in name or not p.parts:
        raise ValueError('Unsafe archive path')
    return p


def read_archive(path):
    files = {}
    def add(name, data):
        safe_name(name)
        if name in files:
            raise ValueError('Duplicate archive file')
        files[name] = data
    if path.suffix == '.zip':
        with zipfile.ZipFile(path) as archive:
            for item in archive.infolist():
                safe_name(item.filename)
                if item.is_dir():
                    continue
                if (item.external_attr >> 16) & 0o170000 not in (0, 0o100000):
                    raise ValueError('Archive special member')
                add(item.filename, archive.read(item))
    else:
        with tarfile.open(path) as archive:
            for item in archive:
                safe_name(item.name)
                if item.isdir():
                    continue
                if not item.isfile():
                    raise ValueError('Archive special member')
                add(item.name, archive.extractfile(item).read())
    return files


def verify_links(files):
    class Links(HTMLParser):
        def __init__(self):
            super().__init__()
            self.links = []

        def handle_starttag(self, tag, attrs):
            self.links.extend(value for key, value in attrs if key in ('href', 'src') and value)

    for name, data in files.items():
        if not name.endswith('.md'):
            continue
        content = data.decode('utf-8')
        html = Links()
        html.feed(content)
        for link in re.findall(r'\]\(([^)]+)\)', content) + html.links:
            if re.match(r'^[a-zA-Z][a-zA-Z0-9+.-]*:', link) or link.startswith(('#', '//')):
                continue
            dest = normpath(join(dirname(name), unquote(link.split('#')[0])))
            if dest not in files:
                raise ValueError(f'Broken packaged link: {name} -> {link}')


def verify_sbom(document, files, archive_name):
    if document.get('bomFormat') != 'CycloneDX' or document.get('specVersion') != '1.5':
        raise ValueError('Expected CycloneDX 1.5 release SBOM')
    if document['metadata']['component']['name'] != archive_name:
        raise ValueError('Release SBOM describes a different archive')
    components = document.get('components', [])
    names = {c['name'] for c in components if c['type'] == 'library'}
    if not {'github.com/IAbuElRuzz/RepoSpect', 'stdlib'} <= names:
        raise ValueError('Release SBOM is missing compiled Go components')
    if 'github.com/santhosh-tekuri/jsonschema/v5' in names:
        raise ValueError('Test-only validator was included in the release runtime inventory')
    indexed = {}
    for component in components:
        if component['type'] != 'file':
            continue
        name = component['name'].removeprefix('/')
        if name in indexed:
            raise ValueError('Duplicate SBOM file')
        indexed[name] = next((h['content'] for h in component.get('hashes', []) if h['alg'] == 'SHA-256'), None)
    if set(indexed) != set(files):
        raise ValueError('Release SBOM file inventory differs from archive contents')
    for name, data in files.items():
        if indexed[name] != hashlib.sha256(data).hexdigest():
            raise ValueError(f'Release SBOM file digest mismatch: {name}')


def run_native(files, system):
    with tempfile.TemporaryDirectory(prefix='repospect-install-') as tmp:
        root = Path(tmp) / 'install space \u03a9'
        root.mkdir()
        for name, data in files.items():
            dest = root.joinpath(*safe_name(name).parts)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
        exe = root / ('repospect.exe' if system == 'windows' else 'repospect')
        exe.chmod(0o700)
        def run(args, expected):
            result = subprocess.run([str(exe), *args], cwd=root, capture_output=True,
                                    text=True, encoding='utf-8', timeout=30)
            if result.returncode != expected:
                raise ValueError(f'Packaged CLI exit {result.returncode}, expected {expected}: {result.stderr}')
            return result.stdout
        version = run(['version'], 0).strip()
        if not version or version == '0.1.0-dev':
            raise ValueError('Packaged version was not injected')
        demo = ['scan', 'testdata/suspicious', '--offline']
        report = json.loads(run(demo + ['--format', 'json'], 0))
        if report['files'] != 3 or len(report['findings']) != 6 or not report['complete'] or report['tool_version'] != version:
            raise ValueError('Packaged demo or tool metadata mismatch')
        run(demo + ['--fail-on', 'high'], 1)
        for fmt in ('sarif', 'sbom'):
            doc = json.loads(run(demo + ['--format', fmt], 0))
            reported = doc['runs'][0]['tool']['driver']['version'] if fmt == 'sarif' else doc['metadata']['tools'][0]['version']
            if reported != version:
                raise ValueError('Packaged format version mismatch')
        partial = root / 'incomplete input'
        partial.mkdir()
        (partial / 'package.json').write_text('{invalid', encoding='utf-8')
        result = json.loads(run(['scan', str(partial), '--offline', '--format', 'json'], 3))
        if result['complete']:
            raise ValueError('Malformed input reported complete')
        run(['scan', str(root / 'missing'), '--offline'], 2)
        # Preserve the existing explicitly selected rule-suppression config shape.
        config = root / 'review.json'
        config.write_text(json.dumps({'suppress': {'RS001': 'Reviewed inert fixture', 'RS200': 'Reviewed inferred fixture path'}}), encoding='utf-8')
        run(demo + ['--config', str(config), '--fail-on', 'high'], 0)
        return version


def verify(dist, native=True):
    checksums = {}
    for line in (dist / 'checksums.txt').read_text().splitlines():
        digest, name = line.split(None, 1)
        name = name.lstrip('*')
        if not re.fullmatch(r'[a-fA-F0-9]{64}', digest) or Path(name).name != name or name in checksums:
            raise ValueError('Invalid checksum manifest')
        checksums[name] = digest.lower()
    archives = sorted([*dist.glob('*.tar.gz'), *dist.glob('*.zip')])
    targets = set()
    host = (platform.system().lower(), {'x86_64': 'amd64', 'AMD64': 'amd64', 'aarch64': 'arm64', 'arm64': 'arm64'}.get(platform.machine()))
    executed = False
    for archive in archives:
        match = re.search(r'_(linux|darwin|windows)_(amd64|arm64)\.(tar\.gz|zip)$', archive.name)
        if not match:
            raise ValueError('Unrecognized release target')
        target = match.group(1), match.group(2)
        if target in targets or (target[0] == 'windows') != (archive.suffix == '.zip'):
            raise ValueError('Duplicate target or incorrect archive format')
        targets.add(target)
        verify_digest(archive, checksums[archive.name])
        files = read_archive(archive)
        required = REQUIRED | {'repospect.exe' if target[0] == 'windows' else 'repospect'}
        if not required <= files.keys():
            raise ValueError(f'{archive.name} missing: {sorted(required - files.keys())}')
        verify_links(files)
        sbom_path = archive.with_name(archive.name + '.cdx.json')
        verify_digest(sbom_path, checksums[sbom_path.name])
        verify_sbom(json.loads(sbom_path.read_text(encoding='utf-8')), files, archive.name)
        print(f'{archive.name}: checksum, contents and Markdown/HTML links verified')
        if native and target == host:
            print(f'Native {target}: {run_native(files, target[0])}, demo and exits 0/1/2/3 passed')
            executed = True
    if targets != TARGETS:
        raise ValueError('Expected exactly six platform archives')
    if native and not executed:
        raise ValueError(f'No archive matches host {host}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dist', type=Path, nargs='?', default=Path('dist'))
    parser.add_argument('--no-native', action='store_true', help='Verify contents only; do not claim runtime support')
    args = parser.parse_args()
    verify(args.dist, native=not args.no_native)
