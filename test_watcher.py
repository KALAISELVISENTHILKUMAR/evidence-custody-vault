import json
from pathlib import Path
from queue import Queue, Empty
import subprocess
import sys
import tempfile
from threading import Thread
import time
import unittest

HERE=Path(__file__).resolve().parent


class WatcherTests(unittest.TestCase):
    def setUp(self):
        area=tempfile.TemporaryDirectory()
        self.addCleanup(area.cleanup)
        self.temp=Path(area.name).resolve()
        self.vault=self.temp/"vault"
        self.inbox=self.temp/"inbox"
        self.inbox.mkdir()
        self.assertEqual(self.vault_command("init").returncode,0)

    def vault_command(self,*args):
        return subprocess.run([sys.executable,str(HERE/"vault.py"),str(self.vault),*args],
                              text=True,capture_output=True,timeout=8)

    def watch_args(self,inbox=None):
        return [sys.executable,str(HERE/"watch_inbox.py"),str(self.vault),str(inbox or self.inbox),
                "--case","test","--actor","runner","--poll","0.05","--max-bytes","64"]

    def launch(self):
        process=subprocess.Popen(self.watch_args(),text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        out=Queue()

        def reader():
            for line in process.stdout:
                out.put(json.loads(line))

        Thread(target=reader,daemon=True).start()

        def cleanup():
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=5)
            process.stdout.close()
            process.stderr.close()

        self.addCleanup(cleanup)
        return process,out

    def wait_for(self,out,pred):
        stop=time.monotonic()+5
        while time.monotonic()<stop:
            try:
                row=out.get(timeout=max(stop-time.monotonic(),0.001))
            except Empty:
                break
            if pred(row):
                return row
        self.fail("timed out waiting for watcher status")

    def test_arrival_revision_restart_and_no_mutation(self):
        process,out=self.launch()
        self.wait_for(out,lambda d:d["status"]=="watching")
        file=self.inbox/"arrived.txt"
        file.write_text("first")
        result=self.wait_for(out,lambda d:d["status"]=="ingested")
        self.assertEqual(result["name"],"arrived.txt")
        file.write_text("second")
        revision=self.wait_for(out,lambda d:d["status"]=="revision_ingested")
        self.assertNotEqual(revision["evidence"],result["evidence"])
        process.terminate()
        self.assertEqual(process.wait(timeout=5),0)
        again=subprocess.run([*self.watch_args(),"--stop-after-polls","3"],text=True,
                             capture_output=True,timeout=5)
        self.assertIn('"status": "unchanged"',again.stdout)
        self.assertEqual(file.read_text(),"second")
        verify=self.vault_command("verify")
        self.assertEqual(verify.returncode,0,verify.stderr)
        self.assertEqual(json.loads(verify.stdout)["journal"]["count"],2)

    def test_file_links_limits_and_disjoint_path(self):
        source=self.temp/"external"
        source.write_text("outside")
        (self.inbox/"symbolic.txt").symlink_to(source)
        (self.inbox/"hard.txt").hardlink_to(source)
        (self.inbox/"large.txt").write_text("x"*65)
        (self.inbox/"child").mkdir()
        done=subprocess.run([*self.watch_args(),"--stop-after-polls","3"],text=True,
                            capture_output=True,timeout=5)
        skipped={row["name"] for row in map(json.loads,done.stdout.splitlines()) if row["status"]=="skipped"}
        self.assertEqual(skipped,{"symbolic.txt","hard.txt","large.txt","child"})
        self.assertEqual(json.loads(self.vault_command("verify").stdout)["inventory"],[])
        nested=self.vault/"child"
        nested.mkdir()
        denied=subprocess.run([*self.watch_args(nested),"--stop-after-polls","1"],text=True,
                              capture_output=True,timeout=5)
        self.assertEqual(denied.returncode,2)
        self.assertIn("non-overlapping",denied.stdout)
