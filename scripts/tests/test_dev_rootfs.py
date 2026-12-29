# SPDX-License-Identifier: Apache-2.0
import base64
import gzip
import hashlib
import io
from pathlib import Path
import stat
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import fetch_dev_rootfs as rootfs


class DeveloperRootfs(unittest.TestCase):
    def test_cached_bytes_must_still_match(self):
        data = b"deterministic rootfs"
        expected = hashlib.sha256(data).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp)
            path = cache / "base.tar.gz"
            path.write_bytes(data)
            def read():
                return rootfs.fetch(cache, path.name, lambda b: rootfs.verify(b, expected))
            self.assertEqual(read(), data)
            path.write_bytes(data + b"x")
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                read()

    def test_control_and_payload_are_independently_verified(self):
        signature = gzip.compress(b"signature", mtime=0)
        payload = gzip.compress(b"contents", mtime=0)
        info = f"datahash = {hashlib.sha256(payload).hexdigest()}\n".encode()
        tar = io.BytesIO()
        with tarfile.open(fileobj=tar, mode="w") as archive:
            item = tarfile.TarInfo(".PKGINFO")
            item.size = len(info)
            archive.addfile(item, io.BytesIO(info))
        control = gzip.compress(tar.getvalue(), mtime=0)
        checksum = "Q1" + base64.b64encode(hashlib.sha1(control).digest()).decode()
        data = signature + control + payload
        self.assertEqual(rootfs.verify_apk(data, checksum), payload)
        with self.assertRaisesRegex(ValueError, "control digest"):
            rootfs.verify_apk(data, checksum + "x")
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            rootfs.verify_apk(data + b"x", checksum)

    def test_newc_is_order_independent_and_content_sensitive(self):
        def image(items):
            result = io.BytesIO()
            rootfs.write_cpio(result, dict(items))
            return result.getvalue()
        entries = [("z", (stat.S_IFREG | 0o755, b"code")), ("a", (stat.S_IFDIR | 0o755, b""))]
        self.assertEqual(image(entries), image(reversed(entries)))
        self.assertNotEqual(image(entries), image(entries[:1]))
        self.assertIn(b"TRAILER!!!", image(entries))
