"""Measure detection on labelled synthetic responses, not live sites."""
import asyncio
import json
import time
from dataclasses import dataclass
import httpx
from backend.models.target import Target
from backend.modules.registry import ModuleRegistry
from backend.scanner.http_client import ScanResponse
from backend.verification.engine import ThreatVerify

@dataclass(frozen=True)
class Case:
    name: str
    module: str
    title: str
    expected: bool
    headers: tuple = ()
    body: str = ''
    status: int = 200
    scheme: str = 'https'


def pairs(module, title, bad, good, **kwargs):
    return [Case(title+' / positive',module,title,True,tuple(bad.items()),**kwargs),
            Case(title+' / negative',module,title,False,tuple(good.items()),**kwargs)]

HTML = {'content-type':'text/html'}
CASES = [
    *pairs('security_headers','Missing Content Security Policy',HTML,{**HTML,'content-security-policy':"default-src 'self'"}),
    *pairs('browser_security','Missing Clickjacking Protection',HTML,{**HTML,'x-frame-options':'DENY'}),
    *pairs('browser_security','Missing MIME Sniffing Protection',HTML,{**HTML,'x-content-type-options':'nosniff'}),
    *pairs('browser_security','Missing HSTS Header',HTML,{**HTML,'strict-transport-security':'max-age=31536000'}),
    *pairs('cookie_security','Missing Secure Attribute: session',{'set-cookie':'session=synthetic'},{'set-cookie':'session=synthetic; Secure'}),
    *pairs('cookie_security','Missing HttpOnly Attribute: session',{'set-cookie':'session=synthetic'},{'set-cookie':'session=synthetic; HttpOnly'}),
    *pairs('cookie_security','Missing or Invalid SameSite Attribute: session',{'set-cookie':'session=synthetic'},{'set-cookie':'session=synthetic; SameSite=Lax'}),
    *pairs('information_disclosure','Technology Version Disclosure: server',{'server':'Example/1.2'},{'server':'Example'}),
    Case('debug positive','information_disclosure','Potential Debug Information Exposure',True,tuple(HTML.items()),'Traceback (most recent call last)',500),
    Case('debug negative','information_disclosure','Potential Debug Information Exposure',False,tuple(HTML.items()),'Generic error',500),
    Case('HTTP positive','transport_security','Unencrypted HTTP Connection',True,scheme='http'),
    Case('HTTP negative','transport_security','Unencrypted HTTP Connection',False),
    Case('mixed positive','transport_security','Potential Mixed Content',True,tuple(HTML.items()),'<script src="http://example.invalid/a.js"></script>'),
    Case('mixed negative','transport_security','Potential Mixed Content',False,tuple(HTML.items()),'<script src="/a.js"></script>'),
    Case('GET password positive','form_security','Password Submitted via GET: Form 1',True,tuple(HTML.items()),'<form method="GET"><input type="password" name="password"></form>'),
    Case('GET password negative','form_security','Password Submitted via GET: Form 1',False,tuple(HTML.items()),'<form method="POST"><input type="password" name="password"></form>'),
    Case('HTTP password positive','form_security','Insecure Password Form: Form 1',True,tuple(HTML.items()),'<form method="POST"><input type="password" name="password"></form>',scheme='http'),
    Case('HTTP password negative','form_security','Insecure Password Form: Form 1',False,tuple(HTML.items()),'<form method="POST"><input type="password" name="password"></form>'),
]


def metrics(rows, field='detected'):
    tp=sum(r['expected'] and r[field] for r in rows)
    tn=sum(not r['expected'] and not r[field] for r in rows)
    fp=sum(not r['expected'] and r[field] for r in rows)
    fn=sum(r['expected'] and not r[field] for r in rows)
    def ratio(a,b): return round(a/b,4) if b else None
    return dict(tp=tp,tn=tn,fp=fp,fn=fn,precision=ratio(tp,tp+fp),recall=ratio(tp,tp+fn),false_positive_rate=ratio(fp,fp+tn),accuracy=ratio(tp+tn,len(rows)))


async def benchmark():
    modules={m.name:m for m in ModuleRegistry.get_modules()}
    verifier=ThreatVerify()
    rows=[]
    start=time.perf_counter()
    for case in CASES:
        url=f'{case.scheme}://127.0.0.1/'
        target=Target(url=url,authorized=True)
        response=ScanResponse(url=url,status_code=case.status,headers=httpx.Headers(case.headers),content=case.body.encode(),elapsed=0)
        module=modules[case.module]
        findings=await module.analyze(target,response) if module.is_applicable(response) else []
        matches=[f for f in findings if f.title==case.title]
        verified=[verifier.verify(f,response) for f in matches]
        rows.append(dict(case=case.name,expected=case.expected,detected=bool(matches),retained=any(f.verification_status.value!='false_positive' for f in verified),verified=any(f.verification_status.value=='verified' for f in verified)))
    return dict(dataset='Synthetic response fixtures v1',cases=len(rows),elapsed_seconds=round(time.perf_counter()-start,6),raw=metrics(rows),after_verification=metrics(rows,'retained'),verified_positive_cases=sum(r['expected'] and r['verified'] for r in rows),results=rows)


def main():
    result=asyncio.run(benchmark())
    print(json.dumps(result,indent=2))
    return int(bool(result['raw']['fp'] or result['raw']['fn']))

if __name__=='__main__': raise SystemExit(main())
