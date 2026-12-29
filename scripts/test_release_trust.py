import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch
from verify_release import command, check_repository, verify, REPOSITORY_ID
from install_syft import install
import tempfile


class ReleaseTrustTests(unittest.TestCase):
    def test_strict_verification_policy(self):
        args = command(Path('artifact'), 'v0.1.0-preview.1', 'a' * 40, Path('bundle'), Path('root'))
        self.assertIn('--cert-identity', args)
        self.assertIn('--cert-oidc-issuer', args)
        self.assertIn('--source-digest', args)
        self.assertIn('--signer-digest', args)
        self.assertIn('--deny-self-hosted-runners', args)
        self.assertIn('--custom-trusted-root', args)
        for tag, commit in [('main', 'a' * 40), ('v0.1.0', 'abc'), ('v0.1.0;echo', 'a' * 40)]:
            with self.assertRaises(ValueError):
                command(Path('artifact'), tag, commit)
        with self.assertRaises(ValueError):
            command(Path('artifact'), 'v0.1.0', 'a' * 40, Path('bundle'))

    def test_verified_repository_identity(self):
        result = [{'verificationResult': {'signature': {'certificate': {'sourceRepositoryIdentifier': REPOSITORY_ID}}}}]
        check_repository(result)
        result[0]['verificationResult']['signature']['certificate']['sourceRepositoryIdentifier'] = '0'
        with self.assertRaises(ValueError):
            check_repository(result)
        with self.assertRaises(ValueError):
            check_repository([])

    def test_verifier_failure_is_not_success(self):
        # Cryptography belongs to gh; these mocks test wrapper fail-closed behavior only.
        for status, output in [(1, '[]'), (0, '[]'), (0, 'invalid')]:
            with patch('verify_release.subprocess.run', return_value=subprocess.CompletedProcess([], status, output, 'rejected')):
                with self.assertRaises(ValueError):
                    verify(Path('artifact'), 'v0.1.0', 'a' * 40)

    def test_installer_rejects_tampering_before_extracting(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / 'bad.tar.gz'
            archive.write_bytes(b'changed archive')
            dest = Path(tmp) / 'tool'
            with patch('install_syft.platform.system', return_value='Linux'), patch('install_syft.platform.machine', return_value='x86_64'):
                with self.assertRaisesRegex(ValueError, 'reviewed digest'):
                    install(dest, archive)
            self.assertFalse(dest.exists())

class ReproducibilityTests(unittest.TestCase):
    def test_rebuild_is_cold_and_offline(self):
        from reproduce_release import rebuild_env
        cache = Path(__file__).resolve().parent
        env = rebuild_env('scratch', 0, cache)
        self.assertEqual(env['GOPROXY'], (cache / 'cache' / 'download').as_uri())
        self.assertTrue(env['GOPROXY'].startswith('file://'))
        self.assertNotIn(',', env['GOPROXY'])
        self.assertEqual(env['GONOPROXY'] + env['GOPRIVATE'], '')
        for name in ('GOCACHE', 'GOMODCACHE'):
            self.assertEqual(Path(env[name]).parent, Path('scratch'))
            self.assertNotEqual(env[name], rebuild_env('scratch', 1, cache)[name])

    def test_comparison_rejects_mismatch_and_missing_attempt(self):
        from reproduce_release import compare
        compare('digest', ['digest', 'digest'])
        for attempts in (['digest', 'changed'], ['digest']):
            with self.assertRaises(ValueError):
                compare('digest', attempts)


class ReleaseSBOMTests(unittest.TestCase):
    def test_file_coverage_and_digest(self):
        from release_smoke import verify_sbom
        import hashlib
        files = {'binary': b'inert'}
        document = {'bomFormat': 'CycloneDX', 'specVersion': '1.5',
                    'metadata': {'component': {'name': 'archive'}},
                    'components': [{'type': 'library', 'name': 'github.com/IAbuElRuzz/RepoSpect'},
                                   {'type': 'library', 'name': 'stdlib'},
                                   {'type': 'file', 'name': '/binary', 'hashes': [{'alg': 'SHA-256', 'content': hashlib.sha256(b'inert').hexdigest()}]}]}
        verify_sbom(document, files, 'archive')
        with self.assertRaises(ValueError):
            verify_sbom(document, {'binary': b'changed'}, 'archive')
        with self.assertRaises(ValueError):
            verify_sbom(document, {'binary': b'inert', 'missing': b'file'}, 'archive')


if __name__ == '__main__':
    unittest.main()
