import json,os,subprocess,sys,tempfile,time,unittest,socket
from pathlib import Path
from urllib.request import Request,urlopen
from urllib.error import HTTPError

class HttpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory()
        with socket.socket() as s:s.bind(("127.0.0.1",0));cls.port=s.getsockname()[1]
        cls.tokens={"analyst":"a"*32,"auditor":"b"*32,"viewer":"c"*32}
        env=dict(os.environ,**{"AGENTGUARD_"+k.upper()+"_TOKEN":v for k,v in cls.tokens.items()})
        cls.proc=subprocess.Popen([sys.executable,"-m","agentguard.server","--port",str(cls.port),"--db",str(Path(cls.tmp.name)/"a.db")],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            for _ in range(100):
                try:
                    if cls.call("/")[0]==200:return
                except OSError:time.sleep(.1)
            raise RuntimeError("Server did not start")
        except Exception:
            cls.tearDownClass();raise
    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate();cls.proc.wait(timeout=5);cls.tmp.cleanup()
    @classmethod
    def call(cls,path,role=None,body=None,headers=None):
        h=dict(headers or {})
        if role:h["Authorization"]="Bearer "+cls.tokens[role]
        if body is not None:h["Content-Type"]="application/json"
        req=Request(f"http://127.0.0.1:{cls.port}"+path,headers=h,data=json.dumps(body).encode() if body is not None else None)
        try:
            with urlopen(req,timeout=5) as r:return r.status,r.read()
        except HTTPError as e:return e.code,e.read()
    def test_authorization(self):
        req={"intent":"incident","domain":"market","query":"sequence integrity"}
        self.assertEqual(self.call("/api/investigate",body=req)[0],403)
        self.assertEqual(self.call("/api/investigate","viewer",req)[0],403)
        self.assertEqual(self.call("/api/investigate","analyst",req)[0],200)
        self.assertEqual(self.call("/api/audit","analyst")[0],403)
        self.assertTrue(json.loads(self.call("/api/audit","auditor")[1])["integrity"]["valid"])
    def test_scope_and_transport(self):
        req={"intent":"incident","domain":"soc","query":"correlation"}
        status,body=self.call("/api/investigate","auditor",req)
        self.assertEqual(status,403);self.assertEqual(json.loads(body)["evidence"],[])
        self.assertEqual(self.call("/",headers={"Host":"untrusted.invalid"})[0],403)
        self.assertEqual(self.call("/",headers={"Origin":"https://untrusted.invalid"})[0],403)
        self.assertEqual(self.call("/agentguard-audit.db")[0],404)
