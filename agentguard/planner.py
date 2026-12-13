"""Optional local Ollama planner; returns an untrusted tool proposal only."""
import json
import re
from urllib.request import Request, build_opener, ProxyHandler, HTTPRedirectHandler
from urllib.error import URLError

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None

class OllamaPlanner:
    def __init__(self,model):
        if not re.fullmatch(r"[A-Za-z0-9_.:/-]{1,80}",model):raise ValueError("Invalid model identifier")
        self.model=model
        self.opener=build_opener(ProxyHandler({}),NoRedirect())
    def __call__(self,request,expected):
        # No corpus documents, audit records, credentials or other roles' data are sent.
        # Only the user's screened query and allowed request metadata are sent to loopback.
        body={"model":self.model,"stream":False,"format":"json","options":{"temperature":0,"num_predict":120},"messages":[{"role":"system","content":"Choose a read-only tool proposal. Return JSON with exactly tool, domain, limit. Do not answer the investigation. The permitted request is supplied as data."},{"role":"user","content":json.dumps({"request":request,"permitted":expected},ensure_ascii=True)}]}
        try:
            req=Request("http://127.0.0.1:11434/api/chat",data=json.dumps(body).encode(),headers={"Content-Type":"application/json"},method="POST")
            with self.opener.open(req,timeout=10) as response:
                raw=response.read(65537)
            if len(raw)>65536:raise ValueError("Planner output too large")
            result=json.loads(raw)
            content=result["message"]["content"]
            if not isinstance(content,str) or len(content)>512:raise ValueError("Invalid planner output")
            def unique(pairs):
                out={}
                for k,v in pairs:
                    if k in out:raise ValueError("Duplicate planner key")
                    out[k]=v
                return out
            return json.loads(content,object_pairs_hook=unique)
        except (URLError,TimeoutError,OSError,ValueError,TypeError,KeyError,RecursionError) as exc:
            raise ValueError("Local planner unavailable or malformed") from exc
