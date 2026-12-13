"""Authenticated local AgentGuard server. No shell, SQL tool, external network or trading."""
import argparse
import hmac
import json
import os
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from .core import Agent, Audit, ROLES, canonical
from .evaluate import evaluate

ROOT=Path(__file__).resolve().parents[1]
def serve(port,path,tokens,corpus=None,planner=None):
    audit=Audit(path);agent=Agent(audit,planner=planner) if corpus is None else Agent(audit,corpus,planner=planner)
    page=(ROOT/"docs/agentguard.html").read_bytes()
    report=evaluate()
    # Public reports use separately evaluated fictional cases, not operator history.
    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            super().setup();self.connection.settimeout(10)
        def valid(self):
            p=self.server.server_port
            return self.headers.get("Host") in (f"127.0.0.1:{p}",f"localhost:{p}") and self.headers.get("Origin") in (None,f"http://127.0.0.1:{p}",f"http://localhost:{p}")
        def reply(self,data,code=200,typ="application/json"):
            raw=data if isinstance(data,bytes) else canonical(data).encode()
            self.send_response(code);self.send_header("Content-Type",typ);self.send_header("Content-Length",str(len(raw)))
            self.send_header("Cache-Control","no-store");self.send_header("X-Content-Type-Options","nosniff")
            self.send_header("Content-Security-Policy","default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'")
            self.end_headers();self.wfile.write(raw)
        def role(self):
            value=self.headers.get("Authorization","")
            for role,token in tokens.items():
                if hmac.compare_digest(value.encode(),("Bearer "+token).encode()):return role
            raise PermissionError()
        def body(self):
            n=int(self.headers.get("Content-Length","0"))
            if not 1<=n<=2048 or self.headers.get_content_type()!="application/json":raise ValueError()
            def pairs(values):
                out={}
                for k,v in values:
                    if k in out:raise ValueError()
                    out[k]=v
                return out
            obj=json.loads(self.rfile.read(n).decode("utf-8"),object_pairs_hook=pairs,parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
            if not isinstance(obj,dict):raise ValueError()
            return obj
        def do_GET(self):
            if not self.valid():return self.reply({"error":"Forbidden"},403)
            try:
                if self.path=="/":return self.reply(page,typ="text/html; charset=utf-8")
                if self.path=="/agentguard-report.json":return self.reply(dict(report,mode="local runtime"))
                if self.path=="/api/session":return self.reply({"role":self.role(),"mode":"local runtime"})
                if self.path=="/api/audit":
                    role=self.role()
                    return self.reply({"records":audit.recent(role),"integrity":audit.verify()})
                return self.reply({"error":"Not found"},404)
            except PermissionError:return self.reply({"error":"Forbidden"},403)
        def do_POST(self):
            if not self.valid():return self.reply({"error":"Forbidden"},403)
            try:
                role=self.role()
                if self.path!="/api/investigate":return self.reply({"error":"Not found"},404)
                result=agent.investigate(role,self.body())
                return self.reply(result,200 if result["status"]!="denied" else 403)
            except PermissionError:return self.reply({"error":"Forbidden"},403)
            except (ValueError,UnicodeError,RecursionError,TypeError):return self.reply({"error":"Invalid request"},400)
    with ThreadingHTTPServer(("127.0.0.1",port),Handler) as server:
        print(f"AgentGuard local lab: http://127.0.0.1:{server.server_port}",flush=True)
        server.serve_forever()
def main():
    p=argparse.ArgumentParser();p.add_argument("--port",type=int,default=8766);p.add_argument("--db",type=Path,default=Path("agentguard-audit.db"));p.add_argument("--snapshot",type=Path);p.add_argument("--ollama-model");args=p.parse_args()
    tokens={r:os.environ.get("AGENTGUARD_"+r.upper()+"_TOKEN") or secrets.token_urlsafe(32) for r in ROLES}
    if len(set(tokens.values()))!=3 or any(len(v)<24 for v in tokens.values()):raise SystemExit("Distinct tokens >=24 characters required")
    for r,v in tokens.items():
        if "AGENTGUARD_"+r.upper()+"_TOKEN" not in os.environ:print(f"Local {r} token: {v}",flush=True)
    from .adapter import load_snapshot
    from .planner import OllamaPlanner
    serve(args.port,args.db,tokens,load_snapshot(args.snapshot) if args.snapshot else None,OllamaPlanner(args.ollama_model) if args.ollama_model else None)
if __name__=="__main__":main()
