import hashlib
import os
from pathlib import Path
import tempfile
import unittest

from internal.isolation.artifact_gate import approve_artifacts, GateRejected


def pin(data):
    return hashlib.sha256(data).hexdigest()


class ArtifactGate(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def put(self, name, data):
        (self.root / name).write_bytes(data)
        return {name: pin(data)}

    def deny(self, name, data):
        pins = self.put(name, data)
        with self.assertRaises(GateRejected):
            approve_artifacts(self.root, expected_sha256=pins)

    def test_clean_exact_immutable_bytes(self):
        data = b'{"state":"blocked","source":"synthetic"}'
        pins = self.put("report.json", data)
        accepted = approve_artifacts(self.root, expected_sha256=pins)
        (self.root / "report.json").write_bytes(b"changed")
        self.assertEqual((accepted[0].content, accepted[0].digest), (data, pin(data)))

    def test_extra_file(self):
        pins = self.put("report.txt", b"clean")
        self.put("surprise.txt", b"extra")
        with self.assertRaisesRegex(GateRejected, "^inventory$"):
            approve_artifacts(self.root, expected_sha256=pins)

    def test_missing_file(self):
        with self.assertRaisesRegex(GateRejected, "^inventory$"):
            approve_artifacts(self.root, expected_sha256={"report.txt": pin(b"missing")})

    def test_changed_after_review(self):
        pins = self.put("report.txt", b"clean")
        (self.root/"report.txt").write_bytes(b"not reviewed")
        with self.assertRaisesRegex(GateRejected, "^digest$"):
            approve_artifacts(self.root, expected_sha256=pins)

    def test_directory_link(self):
        stage = self.root/"stage"
        stage.mkdir()
        (self.root/"link").symlink_to(stage, target_is_directory=True)
        with self.assertRaisesRegex(GateRejected, "^directory$"):
            approve_artifacts(self.root/"link", expected_sha256={"r.txt": pin(b"foo")})

    def test_file_link(self):
        outside = self.root/"actual"
        outside.write_bytes(b"data")
        stage = self.root/"stage"
        stage.mkdir()
        (stage/"report.txt").symlink_to(outside)
        with self.assertRaises(GateRejected):
            approve_artifacts(stage, expected_sha256={"report.txt": pin(b"data")})

    def test_hard_link(self):
        original = self.root/"source"
        original.write_bytes(b"fixture")
        stage = self.root/"stage"
        stage.mkdir()
        os.link(original, stage/"report.txt")
        with self.assertRaisesRegex(GateRejected, "^not_regular$"):
            approve_artifacts(stage, expected_sha256={"report.txt": pin(b"fixture")})

    def test_html_escaped_credential_field(self):
        self.deny("report.json", b'{"api&#95;key":"fixture"}')

    def test_nested_html_escaped_credential_field(self):
        self.deny("report.json", b'{"nested":[{"api&amp;#95;key":"fixture"}]}')

    def test_traversal(self):
        with self.assertRaisesRegex(GateRejected, "^manifest$"):
            approve_artifacts(self.root, expected_sha256={"../report.txt": pin(b"data")})

    def test_binary(self):
        self.deny("report.txt", b"\xff\x00")

    def test_raw_control(self):
        self.deny("report.txt", b"prefix\x01end")

    def test_json_escaped_control(self):
        self.deny("report.json", b'{"text":"prefix\\u0001end"}')

    def test_c1_control(self):
        self.deny("report.txt", "prefix\u0085end".encode())

    def test_normal_whitespace(self):
        pins = self.put("report.txt", b"line\t1\r\nline 2")
        self.assertEqual(len(approve_artifacts(self.root, expected_sha256=pins)), 1)

    def test_unknown_format(self):
        self.deny("report.png", b"not-an-image")

    def test_oversized(self):
        self.deny("report.txt", b"a"*(2*1024*1024+1))

    def test_duplicate_keys(self):
        self.deny("report.json", b'{"x":"one","x":"two"}')

    def test_credential_field(self):
        self.deny("report.json", b'{"nested":[{"api_key":"synthetic-fixture"}]}')

    def test_escaped_field(self):
        self.deny("report.json", b'{"nested":{"access\\u005ftoken":"fixture"}}')

    def test_private_key(self):
        self.deny("report.txt", b"-----BEGIN PRIVATE KEY-----\nFIXTURE ONLY")

    def test_bearer(self):
        self.deny("report.txt", b"Authorization: Bearer FIXTURE0000000000")

    def test_html_encoded_bearer(self):
        self.deny("report.html", b"Authorization: Bearer&#32;FIXTURE0000000000")

    def test_json_encoded_bearer(self):
        self.deny("report.json", b'{"text":"Bearer\\u0020FIXTURE0000000000"}')

    def test_log_never_contains_secret_or_filename(self):
        marker=b"FIXTURE0000000000"
        pins=self.put("secret-report.txt", b"Bearer "+marker)
        with self.assertRaises(GateRejected) as caught:
            approve_artifacts(self.root, expected_sha256=pins)
        self.assertNotIn(marker.decode(), str(caught.exception))
        self.assertNotIn("secret-report", str(caught.exception))

    def test_whole_batch_rejected(self):
        pins=self.put("a.txt",b"clean")
        pins.update(self.put("b.json",b'{"password":"fixture000"}'))
        with self.assertRaises(GateRejected):
            approve_artifacts(self.root, expected_sha256=pins)


if __name__ == "__main__":
    unittest.main()
