#!/usr/bin/env python3
"""Install reviewed Syft binaries for maintainer release checks only."""
import argparse
import hashlib
import platform
from pathlib import Path
import tempfile
import urllib.request
from release_smoke import read_archive

VERSION = '1.57.2'
# Official immutable release asset digests reviewed 2026-12-09.
DIGESTS = {
    'darwin_amd64': '73c6100bc43fbcc1c99aed3428d859c6289c4076be7e296dde7e427324c15908',
    'darwin_arm64': '38afbcc03a9d9afac2d7572432fd2c435e051e03930582ea90f4710ffb515224',
    'linux_amd64': 'ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b',
    'windows_amd64': '0a10e03ffd124c304fd7e7491262dba2e5f68eb12378b106d7525146675b2e3a',
}


def install(destination, archive=None):
    system = platform.system().lower()
    arch = {'x86_64': 'amd64', 'amd64': 'amd64', 'aarch64': 'arm64', 'arm64': 'arm64'}.get(platform.machine().lower())
    target = f'{system}_{arch}'
    if target not in DIGESTS:
        raise ValueError(f'No reviewed Syft download for maintainer host {target}')
    suffix = '.zip' if system == 'windows' else '.tar.gz'
    name = f'syft_{VERSION}_{target}{suffix}'
    with tempfile.TemporaryDirectory(prefix='repospect-syft-') as tmp:
        local = Path(tmp) / name
        if archive:
            data = archive.read_bytes()
        else:
            url = f'https://github.com/anchore/syft/releases/download/v{VERSION}/{name}'
            with urllib.request.urlopen(url, timeout=60) as response:
                data = response.read(64 * 1024 * 1024 + 1)
        if len(data) > 64 * 1024 * 1024 or hashlib.sha256(data).hexdigest() != DIGESTS[target]:
            raise ValueError('Syft download differs from reviewed digest')
        local.write_bytes(data)
        files = read_archive(local)
        binary = 'syft.exe' if system == 'windows' else 'syft'
        destination.mkdir(parents=True, exist_ok=True)
        path = destination / binary
        path.write_bytes(files[binary])
        path.chmod(0o755)
        print(f'Installed Syft {VERSION}, {target}, reviewed digest verified')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('destination', type=Path)
    parser.add_argument('--archive', type=Path, help='Use previously downloaded pinned archive')
    args = parser.parse_args()
    install(args.destination, args.archive)
