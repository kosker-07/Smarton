"""Focused read-only frame/projection transport checks; no Docker/PG."""
import os,shlex,subprocess,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from tests.deploy import current115_product_test_continued_phase_host as phase

MATERIAL={"pg_hba.conf":b"local synthetic\nclient-ca.pem 5\n",
          "client-ca.pem":b"-----BEGIN PUBLIC TEST-----\nabc\n",
          "client-crl.pem":b"dummy-crl\n", "pg_ident.conf":b"synthetic peer\n"}

def frames(mode):
    names=phase.FILES if mode=="config" else ("pg_ident.conf",)+phase.FILES
    return b"".join(name.encode("ascii")+b" "+str(len(MATERIAL[name])).encode("ascii")+b"\n"+MATERIAL[name] for name in names)

class Cases(unittest.TestCase):
    def test_exact_frame_parser(self):
        self.assertEqual(phase._parse_config_frames(frames("config"),"config"),{k:MATERIAL[k] for k in phase.FILES})
        self.assertEqual(phase._parse_config_frames(frames("peer"),"peer"),{k:MATERIAL[k] for k in ("pg_ident.conf",)+phase.FILES})
        raw=frames("config")
        for bad in (b"",raw[:-1],raw+b"trailing",raw.replace(b"pg_hba.conf ",b"unexpected ",1),
                    raw.replace(b"pg_hba.conf ",b"pg_hba.conf 0",1),
                    b"pg_hba.conf 196609\n"+b"x",b"pg_hba.conf -1\n",frames("peer")):
            with self.subTest(length=len(bad)),self.assertRaises(ValueError):phase._parse_config_frames(bad,"config")
        with self.assertRaises(ValueError):phase._parse_config_frames(raw,"arbitrary")

    def test_opened_descriptor_metadata_before_content(self):
        src=phase.READ_CONFIG_FRAMES
        owner='test "$(stat -Lc \'%u:%g:%a:%h\' /proc/self/fd/3)" = "$owner"'
        self.assertEqual(src.count(owner),1)
        self.assertLess(src.index('exec 3< "$p"'),src.index(owner))
        self.assertLess(src.index('test -f /proc/self/fd/3'),src.index(owner))
        self.assertLess(src.index(owner),src.index('test "$(stat -Lc "$fmt" /proc/self/fd/3)" = "$before"'))
        self.assertLess(src.index(owner),src.index('head -c "$((size+1))" <&3'))

    def test_exact_single_transport_for_each_read(self):
        runtime="a"*64
        with patch.object(phase,"_docker_exec",return_value=frames("config")) as run:
            self.assertEqual(phase._read_config(runtime),{k:MATERIAL[k] for k in phase.FILES})
            run.assert_called_once_with(runtime,"0","sh","-ec",phase.READ_CONFIG_FRAMES,"sh","config",limit=sum(phase._frame_limit(n)+64 for n in phase.FILES))
        with patch.object(phase,"_docker_exec",return_value=frames("peer")) as run:
            self.assertEqual(phase._read_peer_config(runtime),(MATERIAL["pg_hba.conf"],MATERIAL["pg_ident.conf"]))
            run.assert_called_once_with(runtime,"0","sh","-ec",phase.READ_CONFIG_FRAMES,"sh","peer",limit=sum(phase._frame_limit(n)+64 for n in ("pg_ident.conf",)+phase.FILES))

    def test_local_harmless_shell_frame_equivalence_and_negatives(self):
        # Only the fixed directory and expected owner IDs are substituted
        # for this harmless local fixture. No runtime/role/Docker operation.
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            for name,raw in MATERIAL.items():
                p=root/name;p.write_bytes(raw);p.chmod(0o400)
            src=phase.READ_CONFIG_FRAMES
            old_dir="dir=/run/smarton-product-test-business-volatile/private"
            old_owner='owner="$(id -u postgres):$(id -g postgres):400:1"'
            self.assertEqual(src.count(old_dir),1);self.assertEqual(src.count(old_owner),1)
            src=src.replace(old_dir,"dir="+shlex.quote(td),1).replace(old_owner,'owner="$(id -u):$(id -g):400:1"',1)
            def run(mode):return subprocess.run(["/bin/sh","-ec",src,"sh",mode],capture_output=True,timeout=5)
            for mode in ("config","peer"):
                got=run(mode);self.assertEqual(got.returncode,0);self.assertEqual(got.stdout,frames(mode))
                self.assertEqual(phase._parse_config_frames(got.stdout,mode),{n:MATERIAL[n] for n in phase._frame_names(mode)})
            hba=root/"pg_hba.conf";hba.chmod(0o600);self.assertNotEqual(run("config").returncode,0);hba.chmod(0o400)
            hba.unlink();hba.symlink_to(root/"client-ca.pem");self.assertNotEqual(run("config").returncode,0)
            hba.unlink();hba.write_bytes(MATERIAL["pg_hba.conf"]);hba.chmod(0o400)
            ident=root/"pg_ident.conf";ident.unlink();ident.write_bytes(b"x"*2049);ident.chmod(0o400)
            self.assertNotEqual(run("peer").returncode,0)
            self.assertNotEqual(run("unreviewed").returncode,0)
