#!/usr/bin/env python3
"""Compare packaged binaries with two cold-cache builds of committed RepoSpect.

This executes the trusted Go compiler only, never the packaged binary. Results
cover binary bytes on one builder, not independently operated build systems or
archive timestamps. Uncommitted Go source cannot satisfy this comparison.
"""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import tarfile
import tempfile
from release_smoke import read_archive, safe_name, TARGETS


def run(args, cwd=None, env=None):
    return subprocess.check_output(args, cwd=cwd, env=env, text=True, encoding='utf-8', timeout=300).strip()


def compare(expected, attempts):
    if len(attempts) != 2 or any(value != expected for value in attempts):
        raise ValueError('Packaged binary differs from cold-cache committed-source builds')


def rebuild_env(tmp, attempt, module_cache):
    """Empty build and module caches, with no network. Dependencies come from the
    host's download cache through a file proxy, so go.sum verifies every module."""
    downloads = (Path(module_cache) / 'cache' / 'download').resolve()
    return dict(os.environ, CGO_ENABLED='0', GOTOOLCHAIN='local', GOPROXY=downloads.as_uri(),
                GOSUMDB='off', GONOSUMDB='', GONOPROXY='', GOPRIVATE='', GOINSECURE='',
                GOENV='off', GOWORK='off', GOFLAGS='-modcacherw', GOEXPERIMENT='',
                GOCACHE=str(Path(tmp) / f'cache-{attempt}'),
                GOMODCACHE=str(Path(tmp) / f'modcache-{attempt}'), GOAMD64='v1', GOARM64='v8.0')


def reproduce(dist, all_targets=False):
    dist = dist.resolve()
    root = Path(__file__).resolve().parent.parent
    commit = run(['git', 'rev-parse', 'HEAD'], root)
    source = subprocess.check_output(['git', 'archive', '--format=tar', commit], cwd=root, timeout=30)
    version = json.loads((dist / 'metadata.json').read_text())['version']
    if not re.fullmatch(r'[0-9A-Za-z.+-]+', version):
        raise ValueError('Unexpected build version')
    host = (platform.system().lower(), {'x86_64': 'amd64', 'amd64': 'amd64', 'aarch64': 'arm64', 'arm64': 'arm64'}.get(platform.machine().lower()))
    wanted = TARGETS if all_targets else {host}
    expected = {}
    for path in sorted([*dist.glob('*.tar.gz'), *dist.glob('*.zip')]):
        match = re.search(r'_(linux|darwin|windows)_(amd64|arm64)\.(?:tar.gz|zip)$', path.name)
        if not match:
            raise ValueError('Unknown archive target')
        target = match.group(1), match.group(2)
        if target not in wanted:
            continue
        binary = 'repospect.exe' if target[0] == 'windows' else 'repospect'
        if target in expected:
            raise ValueError('Duplicate target')
        expected[target] = hashlib.sha256(read_archive(path)[binary]).hexdigest()
    if set(expected) != wanted:
        raise ValueError('Missing requested binary target')
    results = {target: [] for target in expected}
    module_cache = run(['go', 'env', 'GOMODCACHE'], root)
    with tempfile.TemporaryDirectory(prefix='repospect-rebuild-') as tmp:
        for attempt in range(2):
            work = Path(tmp) / f'source-{attempt}'
            work.mkdir()
            with tarfile.open(fileobj=io.BytesIO(source)) as archive:
                for item in archive:
                    dest = work.joinpath(*safe_name(item.name).parts)
                    if item.isdir():
                        dest.mkdir(parents=True, exist_ok=True)
                    elif item.isfile():
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        dest.write_bytes(archive.extractfile(item).read())
                    else:
                        raise ValueError('Committed source contains a special archive member')
            env = rebuild_env(tmp, attempt, module_cache)
            for target in sorted(expected):
                env.update(GOOS=target[0], GOARCH=target[1])
                output = Path(tmp) / f'binary-{attempt}-{target[0]}-{target[1]}'
                run(['go', 'build', '-trimpath', '-buildvcs=false', '-ldflags',
                     f'-s -w -buildid= -X main.version={version}', '-o', str(output), './cmd/repospect'], work, env)
                results[target].append(hashlib.sha256(output.read_bytes()).hexdigest())
                print(f'Cold build {attempt + 1}: {target[0]}/{target[1]}', flush=True)
    for target, attempts in results.items():
        compare(expected[target], attempts)
    report = {'schema_version': '1', 'source_commit': commit, 'version': version,
              'go_version': run(['go', 'version']), 'builder_host': '/'.join(host),
              'scope': 'binary bytes; two clean source directories and separate initially empty caches on one host',
              'independent_builders': False,
              'targets': [{'target': '/'.join(target), 'sha256': expected[target], 'rebuild_sha256': results[target]}
                          for target in sorted(expected)]}
    (dist / 'reproducibility.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(f'{len(results)} packaged binaries match two cold-cache builds; independent-builder check still required')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dist', type=Path, nargs='?', default=Path('dist'))
    parser.add_argument('--all', action='store_true', help='Compare all six targets, rather than the native target')
    args = parser.parse_args()
    reproduce(args.dist, args.all)
