#!/usr/bin/env python3
"""Verify one RepoSpect release asset using an independently trusted GitHub CLI.

Does not extract or execute the artifact. Trust roots and expected tag/commit must
come from the verifier's own review, not from an unverified downloaded manifest.
"""
import argparse
import json
from pathlib import Path
import re
import subprocess

REPOSITORY = 'IAbuElRuzz/RepoSpect'
REPOSITORY_ID = '1449408104'
WORKFLOW = f'{REPOSITORY}/.github/workflows/release.yml'
ISSUER = 'https://token.actions.githubusercontent.com'


def command(artifact, tag, commit, bundle=None, trusted_root=None):
    if not re.fullmatch(r'v\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?', tag):
        raise ValueError('Expected an explicit vMAJOR.MINOR.PATCH[-prerelease] tag')
    if not re.fullmatch(r'[0-9a-f]{40}', commit):
        raise ValueError('Expected a reviewed full source commit SHA')
    if bool(bundle) != bool(trusted_root):
        raise ValueError('Offline verification requires both bundle and independently trusted roots')
    args = ['gh', 'attestation', 'verify', str(artifact.resolve()),
            '--repo', REPOSITORY, '--signer-workflow', WORKFLOW,
            '--cert-identity', f'https://github.com/{WORKFLOW}@refs/tags/{tag}',
            '--cert-oidc-issuer', ISSUER, '--source-ref', f'refs/tags/{tag}',
            '--source-digest', commit, '--signer-digest', commit,
            '--predicate-type', 'https://slsa.dev/provenance/v1',
            '--deny-self-hosted-runners', '--format', 'json']
    if bundle:
        args += ['--bundle', str(bundle.resolve()), '--custom-trusted-root', str(trusted_root.resolve())]
    return args


def check_repository(results):
    if not isinstance(results, list) or not results:
        raise ValueError('No verified attestations')
    for result in results:
        certificate = result['verificationResult']['signature']['certificate']
        if str(certificate.get('sourceRepositoryIdentifier')) != REPOSITORY_ID:
            raise ValueError('Verified certificate belongs to a different repository ID')


def verify(artifact, tag, commit, bundle=None, trusted_root=None):
    result = subprocess.run(command(artifact, tag, commit, bundle, trusted_root),
                            capture_output=True, text=True, encoding='utf-8', timeout=120)
    if result.returncode:
        raise ValueError(f'Attestation verification failed (exit {result.returncode}): {result.stderr}')
    check_repository(json.loads(result.stdout))
    print(f'Verified {artifact.name}: publisher, workflow, tag, source commit and artifact digest')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('artifact', type=Path)
    parser.add_argument('--tag', required=True)
    parser.add_argument('--commit', required=True)
    parser.add_argument('--bundle', type=Path)
    parser.add_argument('--trusted-root', type=Path)
    args = parser.parse_args()
    verify(args.artifact, args.tag, args.commit, args.bundle, args.trusted_root)
