import dataclasses
import json
import os
from pathlib import Path
import socket
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch

from vdk import (ActorContext, Contract, PermissionPolicy, PolicyDecision,
                 SQLiteIntentLedger, TrustedState, TrustedWorkflow, ValidationPipeline,
                 VerificationGate, VerificationStatus)
from vdk.sandbox import SandboxRunner, SandboxWorkflow

SUBMIT = b'import json\nprint(json.dumps({"tool":"submit_candidate","payload":{"value":8}}),flush=True)\ninput()\n'

class SandboxTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.runner = SandboxRunner(lab=True)
        self.human = "reviewer"
        self.actor = ActorContext(actor_id="agent",role="worker",allowed_scopes=["execute"])
        self.db = Path(self.tmp.name) / "sink.db"
        with sqlite3.connect(self.db) as db:
            db.executescript("CREATE TABLE state(version TEXT,value INTEGER); INSERT INTO state VALUES('v1',7); CREATE TABLE effects(key TEXT PRIMARY KEY);")
        self.ledger = SQLiteIntentLedger(Path(self.tmp.name)/"ledger.db")
        def validate(req):
            if req.payload != {"value":8} or type(req.payload.get("value")) is not int:
                return PolicyDecision(allowed=False,status=VerificationStatus.REJECTED_SCHEMA,reason_code="VALUE",message="incorrect")
        def resolve(p,c):
            with sqlite3.connect(self.db) as db:
                version = db.execute("SELECT version FROM state").fetchone()[0]
            return TrustedState(self.actor,version,"requester")
        self.flow = TrustedWorkflow(gate=VerificationGate(validators=ValidationPipeline([validate]),
                                     permission_policy=PermissionPolicy(required_scope="execute"),ledger=self.ledger),
            contract=Contract(contract_id="sandbox",intent="increment value",tenant_id="test",workflow="sandbox",
                              action="update",record_id="r",actor_id="agent",required_scope="execute",
                              policy_id="p",required_validator_ids=("value",)),
            signing_key=b"x"*32,resolve=resolve,accepted_by=lambda r:self.human,
            policy_id="p",validator_ids=("value",))
        self.wrapper = SandboxWorkflow(self.runner,self.flow)

    def state(self):
        with sqlite3.connect(self.db) as db:
            return db.execute("SELECT version,value FROM state").fetchone(),db.execute("SELECT COUNT(*) FROM effects").fetchone()[0]

    def commit(self,req,key):
        with sqlite3.connect(self.db) as db:
            db.execute("BEGIN IMMEDIATE")
            changed=db.execute("UPDATE state SET version='v2',value=? WHERE version=?",(req.payload["value"],req.expected_version)).rowcount
            if changed!=1:
                raise RuntimeError("CAS failure")
            db.execute("INSERT INTO effects VALUES(?)",(key,))
        return "effect"

    def verify(self,source=SUBMIT):
        return self.wrapper.run_and_verify(source,{},revision="r1",expected_version="v1")

    def test_opt_in(self):
        with self.assertRaises(PermissionError):
            SandboxRunner()
        with self.assertRaises(ValueError):
            SandboxRunner(lab=True,wall_seconds=float("nan"))

    def test_full_workflow(self):
        source=b'import json\nprint(json.dumps({"tool":"read_input","name":"base"}),flush=True)\nvalue=json.loads(input())["value"]+1\nprint(json.dumps({"tool":"submit_candidate","payload":{"value":value}}),flush=True)\nreply=json.loads(input())\nif reply!={"ok":True,"status":"staged_not_verified"}: raise RuntimeError("unexpected reply")\n'
        result,token=self.wrapper.run_and_verify(source,{"base":7},revision="r1",expected_version="v1")
        self.assertEqual(result.status,"staged",result.reason)
        self.assertEqual(self.state(),(("v1",7),0))
        self.assertTrue(json.loads(token.receipt_body_json)["allowed"])
        self.assertEqual(token.transcript_sha256,result.transcript_sha256)
        with self.assertRaises(PermissionError):
            self.wrapper.accept_and_execute(dataclasses.replace(token,source_sha256="bad"),self.commit)
        self.assertTrue(self.wrapper.accept_and_execute(token,self.commit)[1].allowed)
        self.assertEqual(self.state(),(("v2",8),1))
        with self.assertRaises(PermissionError):
            self.wrapper.accept_and_execute(token,self.commit)

    def test_missing_acceptance(self):
        _,token=self.verify()
        self.assertIsNotNone(token)
        self.human=None
        with self.assertRaises(PermissionError):
            self.wrapper.accept_and_execute(token,self.commit)
        self.assertEqual(self.state(),(("v1",7),0))
        with self.assertRaises(PermissionError):
            self.wrapper.accept_and_execute(token,self.commit)

    def test_no_verify_on_dirty_exit(self):
        samples=[b'raise SystemExit(7)',b'print("x"*5000,flush=True)',b'print("x",end="",flush=True)',
                 b'print("{} ",flush=True)',b'import time;time.sleep(10)',b'print("{}",flush=True)']
        self.wrapper=SandboxWorkflow(SandboxRunner(lab=True,wall_seconds=.5),self.flow)
        with patch.object(self.flow,"verify",wraps=self.flow.verify) as verify:
            for tail in samples:
                with self.subTest(tail=tail):
                    result,token=self.verify(SUBMIT+tail+b'\n')
                    self.assertEqual(result.status,"rejected",result.reason)
                    self.assertIsNone(result.payload_json)
                    self.assertIsNone(token)
            verify.assert_not_called()
        self.assertEqual(self.state(),(("v1",7),0))

    def test_reject_bad_intent(self):
        result, token=self.verify(SUBMIT.replace(b'"value":8',b'"value":9'))
        self.assertEqual(result.status,"staged")
        self.assertIsNone(token)
        self.assertEqual(self.state(),(("v1",7),0))

    def test_invalid_capabilities_and_frames(self):
        lines=[b'{}',b'[]',b'null',b'{"tool":"shell","command":"id"}',
               b'{"tool":"execute"}',b'{"tool":"verify"}',b'{"tool":"accept"}',
               b'{"tool":"read_input","name":"absent"}',b'{"tool":"read_input","name":[]}',
               b'{"tool":"submit_candidate","payload":[]}',b'{"tool":"submit_candidate","payload":{"x":NaN}}',
               b'{"tool":"submit_candidate","payload":{"x":1e400}}',
               b'{"tool":"submit_candidate","payload":{"x":1,"x":2}}',
               b'{"tool":"submit_candidate","payload":{},"tenant_id":"other"}',
               b'{"tool":"submit_candidate","tool":"submit_candidate","payload":{}}',
               b'{"tool":"submit_candidate","payload":{"x":Infinity}}',b'\xff',
               b'{"tool":"read_input","name":"../../etc/passwd"}',b'{"tool":"read_input","name":"base","extra":0}',
               b'{"tool":"submit_candidate","payload":{"x":1}}\n{"tool":"submit_candidate","payload":{}}']
        for line in lines:
            with self.subTest(line=line):
                result=self.runner.run(b'import os\nos.write(1,'+repr(line+b'\n').encode()+b')\n',{"base":7})
                self.assertEqual(result.status,"rejected",result.reason)
                self.assertIsNone(result.payload_json)

    def test_call_limit_after_submission(self):
        source=SUBMIT+b'\nfor _ in range(32):\n print(json.dumps({"tool":"read_input","name":"a"}),flush=True)\n input()\n'
        result=self.runner.run(source,{"a":1})
        self.assertEqual(result.status,"rejected")
        self.assertIn("call limit",result.reason)
        self.assertIsNone(result.payload_json)

    def test_isolation(self):
        secret=Path(self.tmp.name)/"secret"
        secret.write_text("test-secret")
        with socket.socket() as s:
            s.bind(("127.0.0.1",0)); s.listen()
            namespaces={key:os.readlink("/proc/self/ns/"+key) for key in ("pid","mnt","net","user","ipc","uts")}
            code=f"""
import os, socket
from pathlib import Path
def check(condition):
    if not condition: raise RuntimeError("isolation failure")
check(not Path({str(secret)!r}).exists())
check(not Path({str(self.db)!r}).exists())
check(set(os.environ)<= {{'PATH','HOME','LC_CTYPE','PWD'}})
for key,value in {namespaces!r}.items():
    check(os.readlink('/proc/self/ns/'+key)!=value)
for path in ('/dev/sandbox-marker','/dev/shm/sandbox-marker','/agent/no','/sandbox-marker'):
    try: Path(path).write_text('marker')
    except OSError: pass
    else: raise RuntimeError('writable '+path)
check(os.statvfs('/proc').f_flag & os.ST_RDONLY)
check(os.statvfs('/tmp').f_blocks*os.statvfs('/tmp').f_frsize<=8*1024*1024)
Path('/tmp/marker').write_text('ok')
try:
    socket.create_connection(('127.0.0.1',{s.getsockname()[1]}),timeout=.2)
except OSError: pass
else: raise RuntimeError('network reachable')
"""
            result=self.runner.run(code.encode()+SUBMIT,{})
        self.assertEqual(result.status,"staged",result.reason)
        self.assertEqual(secret.read_text(),"test-secret")

    def test_database_lock_not_in_worker_deadline(self):
        with sqlite3.connect(self.db) as lock:
            lock.execute("BEGIN EXCLUSIVE")
            begin=time.monotonic()
            result=SandboxRunner(lab=True,wall_seconds=.5).run(SUBMIT,{})
            self.assertEqual(result.status,"staged",result.reason)
            self.assertLess(time.monotonic()-begin,1.2)
            lock.rollback()

    def test_timeout_and_partial_frame(self):
        begin=time.monotonic()
        result=SandboxRunner(lab=True,wall_seconds=.4).run(SUBMIT+b'import time; print("partial",end="",flush=True); time.sleep(5)\n',{})
        self.assertEqual(result.status,"rejected")
        self.assertIsNone(result.payload_json)
        self.assertLess(time.monotonic()-begin,1.5)

    def test_stale_and_discard(self):
        _,token=self.verify()
        self.wrapper.discard(token)
        with self.assertRaises(PermissionError):
            self.wrapper.accept_and_execute(token,self.commit)
        _,token=self.verify()
        with sqlite3.connect(self.db) as db: db.execute("UPDATE state SET version='v3'")
        with self.assertRaises(PermissionError):
            self.wrapper.accept_and_execute(token,self.commit)
        self.assertEqual(self.state(),(("v3",7),0))

    def test_single_process_tool_profile(self):
        self.wrapper=SandboxWorkflow(SandboxRunner(lab=True,single_process=True),self.flow)
        source=b"""
import os, subprocess, threading
def fork_call():
    pid=os.fork()
    if pid==0: os._exit(0)
    os.waitpid(pid,0)
def child_call():
    subprocess.run(['/usr/bin/true'],check=True)
def thread_call():
    t=threading.Thread(target=lambda:None);t.start();t.join()
for call in (fork_call,child_call,thread_call):
    try: call()
    except (OSError,RuntimeError): pass
    else: raise RuntimeError('unexpected process creation')
"""
        result,token=self.verify(source+SUBMIT)
        self.assertEqual(result.status,"staged",result.reason)
        self.assertEqual(token.profile,"lab-single-process")
        with self.assertRaises(PermissionError):
            self.wrapper.accept_and_execute(dataclasses.replace(token,profile="lab-multiprocess"),self.commit)
        self.assertTrue(self.wrapper.accept_and_execute(token,self.commit)[1].allowed)

    def test_filter_unavailable_never_falls_back(self):
        with patch("vdk.sandbox._process_filter",side_effect=OSError("filter unavailable")):
            with patch("vdk.sandbox.subprocess.Popen") as popen:
                with self.assertRaises(OSError):
                    SandboxRunner(lab=True,single_process=True).run(SUBMIT,{})
                popen.assert_not_called()

    def test_filter_load_failure_rejects(self):
        def invalid(file):
            file.write(b'not-valid-bpf');file.flush();file.seek(0)
        with patch("vdk.sandbox._process_filter",side_effect=invalid):
            result=SandboxRunner(lab=True,single_process=True).run(SUBMIT,{})
        self.assertEqual(result.status,"rejected")
        self.assertIsNone(result.payload_json)

    def test_strict_admission_across_real_runner_instances(self):
        import concurrent.futures
        import threading
        import subprocess
        from vdk.sandbox import SandboxBusyError
        entered=threading.Event()
        real_popen=subprocess.Popen
        launches=[]
        def launch(*args,**kwargs):
            proc=real_popen(*args,**kwargs)
            launches.append(proc)
            entered.set()
            return proc
        first=SandboxRunner(lab=True,single_process=True)
        second=SandboxRunner(lab=True,single_process=True)
        with patch("vdk.sandbox.subprocess.Popen",side_effect=launch):
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                future=pool.submit(first.run,b'import time;time.sleep(.6)\n'+SUBMIT,{})
                self.assertTrue(entered.wait(1.5))
                with self.assertRaises(SandboxBusyError):
                    second.run(SUBMIT,{})
                self.assertEqual(len(launches),1)
                self.assertEqual(future.result(timeout=4).status,"staged")
            self.assertEqual(second.run(SUBMIT,{}).status,"staged")
        self.assertEqual(len(launches),2)

    def test_strict_slot_released_on_dirty_exit_and_filter_error(self):
        r=SandboxRunner(lab=True,single_process=True)
        self.assertEqual(r.run(b'raise SystemExit(1)\n',{}).status,"rejected")
        with patch("vdk.sandbox._process_filter",side_effect=OSError("unavailable")):
            with self.assertRaises(OSError):
                r.run(SUBMIT,{})
        self.assertEqual(r.run(SUBMIT,{}).status,"staged")

    def test_strict_slot_quarantine_on_simulated_cleanup_failure(self):
        import threading
        from vdk.sandbox import SandboxBusyError,SandboxCleanupError
        a=SandboxRunner(lab=True,single_process=True)
        b=SandboxRunner(lab=True,single_process=True)
        with patch("vdk.sandbox._STRICT_SLOT",threading.Lock()):
            with patch.object(a,"_run",side_effect=SandboxCleanupError("simulated")):
                with self.assertRaises(SandboxCleanupError):
                    a.run(SUBMIT,{})
            with patch.object(b,"_run") as launch:
                with self.assertRaises(SandboxBusyError):
                    b.run(SUBMIT,{})
                launch.assert_not_called()

    def test_strict_filter_inherited_across_exec(self):
        replacement=b"""
import os
try:
    child=os.fork()
except OSError as e:
    if e.errno != 1: raise
else:
    if child==0: os._exit(0)
    os.waitpid(child,0)
    raise RuntimeError('filter lost across exec')
"""+SUBMIT
        source=("import os\nos.execv('/usr/bin/python3',['/usr/bin/python3','-I','-c',"+repr(replacement.decode())+"])\n").encode()
        result=SandboxRunner(lab=True,single_process=True).run(source,{})
        self.assertEqual(result.status,"staged",result.reason)
