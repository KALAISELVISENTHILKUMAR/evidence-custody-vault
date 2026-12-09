import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent


class VaultTests(unittest.TestCase):
    def setUp(self):
        self.area = tempfile.TemporaryDirectory()
        self.addCleanup(self.area.cleanup)
        self.base = Path(self.area.name)
        self.v = self.base/"vault"
        self.check = self.base/"independent.json"
        self.assertEqual(self.run_cli("init").returncode,0)
        self.assertEqual(self.run_cli("ingest","c","e","alice",HERE,"evidence.fixture").returncode,0)

    def run_cli(self,*args):
        return subprocess.run([sys.executable,str(HERE/"vault.py"),str(self.v),*map(str,args)],
                              capture_output=True,text=True)

    def test_workflow_and_prefix(self):
        self.assertEqual(self.run_cli("checkpoint",self.check).returncode,0)
        self.assertEqual(self.run_cli("transfer","c","e","alice","bob").returncode,0)
        result = self.run_cli("verify","--checkpoint",self.check)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(json.loads(result.stdout)["inventory"][0]["holder"],"bob")

    def test_duplicate_paths_and_actor_validation(self):
        self.assertEqual(self.run_cli("ingest","c","e","alice",HERE,"evidence.fixture").returncode,2)
        self.assertEqual(self.run_cli("ingest","c","x","alice",HERE,"../evidence.fixture").returncode,2)
        self.assertEqual(self.run_cli("transfer","c","e","mallory","bob").returncode,2)

    def test_tampered_blob(self):
        blob = next((self.v/"objects").iterdir())
        blob.write_bytes(b"changed")
        self.assertEqual(self.run_cli("verify").returncode,2)

    def test_tampered_and_truncated_journal(self):
        self.assertEqual(self.run_cli("checkpoint",self.check).returncode,0)
        log = self.v/"custody.jsonl"
        log.write_bytes(log.read_bytes().replace(b"alice",b"bobby"))
        self.assertEqual(self.run_cli("verify","--checkpoint",self.check).returncode,2)
        log.write_bytes(b"")
        self.assertEqual(self.run_cli("verify","--checkpoint",self.check).returncode,2)

    def test_symlink_and_internal_checkpoint(self):
        fixture = self.base/"link"
        fixture.symlink_to(HERE/"evidence.fixture")
        self.assertEqual(self.run_cli("ingest","c","x","alice",self.base,"link").returncode,2)
        self.assertEqual(self.run_cli("checkpoint",self.v/"checkpoint.json").returncode,2)
