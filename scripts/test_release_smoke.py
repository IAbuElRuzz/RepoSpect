import hashlib
from pathlib import Path
import tempfile
import unittest
import zipfile
from release_smoke import verify_digest, read_archive, safe_name, verify_links


class ReleaseValidationTests(unittest.TestCase):
    def test_tampering(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'archive'
            path.write_bytes(b'original')
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            verify_digest(path, digest)
            path.write_bytes(b'changed')
            with self.assertRaises(ValueError):
                verify_digest(path, digest)

    def test_paths(self):
        for name in ('../escape', '/absolute', 'x/../../outside', 'C:drive', 'a\\b'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                safe_name(name)

    def test_archive_traversal(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'bad.zip'
            with zipfile.ZipFile(path, 'w') as archive:
                archive.writestr('../outside', 'inert')
            with self.assertRaises(ValueError):
                read_archive(path)

    def test_links(self):
        files = {'README.md': b'[Guide](docs/guide.md) <img src="docs/image.svg">',
                 'docs/guide.md': b'[Home](../README.md#title) [Remote](https://example.invalid)',
                 'docs/image.svg': b'<svg/>'}
        verify_links(files)
        del files['docs/image.svg']
        with self.assertRaisesRegex(ValueError, 'Broken packaged link'):
            verify_links(files)


if __name__ == '__main__':
    unittest.main()
