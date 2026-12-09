#!/usr/bin/env python3
"""Exercise real signed release bundles after the tag-only signing step."""
import argparse
from pathlib import Path
import subprocess
import tempfile
from verify_release import command, verify


def check(dist, tag, commit, bundle, trusted_root):
    assets = sorted([*dist.glob('*.tar.gz'), *dist.glob('*.zip'), *dist.glob('*.cdx.json'),
                     dist / 'checksums.txt', dist / 'reproducibility.json'])
    if len(assets) != 14 or not all(p.is_file() for p in assets):
        raise ValueError('Expected six archives, six SBOMs, checksums and reproduction evidence')
    for asset in assets:
        verify(asset, tag, commit, bundle, trusted_root)
    original = next(dist.glob('*.tar.gz'))
    def must_reject(args):
        result = subprocess.run(args, capture_output=True, timeout=120)
        if result.returncode == 0:
            raise ValueError('Invalid release attestation unexpectedly accepted')
    with tempfile.TemporaryDirectory(prefix='repospect-tamper-') as tmp:
        tampered = Path(tmp) / original.name
        tampered.write_bytes(original.read_bytes() + b'inert-tamper')
        must_reject(command(tampered, tag, commit, bundle, trusted_root))
    for flag, bad in [('--cert-oidc-issuer', 'https://issuer.invalid'),
                      ('--signer-workflow', 'IAbuElRuzz/RepoSpect/.github/workflows/not-the-signer.yml'),
                      ('--source-digest', '0' * 40)]:
        args = command(original, tag, commit, bundle, trusted_root)
        args[args.index(flag) + 1] = bad
        must_reject(args)
    print('Signed bundle rejects tampering, wrong issuer, wrong workflow and wrong source commit')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dist', type=Path, default=Path('dist'))
    parser.add_argument('--tag', required=True)
    parser.add_argument('--commit', required=True)
    parser.add_argument('--bundle', type=Path, required=True)
    parser.add_argument('--trusted-root', type=Path, required=True)
    args = parser.parse_args()
    check(args.dist, args.tag, args.commit, args.bundle, args.trusted_root)
