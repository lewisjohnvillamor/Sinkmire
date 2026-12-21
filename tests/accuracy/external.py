#!/usr/bin/env python3
"""Score detection on attack and harmless text written by other people.

    python3 tests/accuracy/external.py <work dir> <events.jsonl>

Sinkmire must be running in front of a test app on 127.0.0.1:8303 with
max_events_per_sec = 100000. Downloads about 500 MB of public data once:
OWASP Core Rule Set regression tests, SecLists, NLTK texts, MDN, the Rust book
and tldr pages. Needs git, curl, unzip and PyYAML.

Every request comes from its own address. Requests are split in two halves by a
hash of their id: rules are improved by looking at "dev" only; HELD is only ever
scored, and is the number to quote.
"""
import subprocess, sys, os
W, EVENTS = os.path.abspath(sys.argv[1]), sys.argv[2]
os.makedirs(W, exist_ok=True)
def sh(c): subprocess.run(c, shell=True, cwd=W, check=True)
for name, url in (("crs", "coreruleset/coreruleset"), ("t_book", "rust-lang/book"), ("t_tldr", "tldr-pages/tldr"), ("t_content", "mdn/content")):
    if not os.path.isdir(f"{W}/{name}"): sh(f"git clone -q --depth 1 https://github.com/{url}.git {name}")
if not os.path.isdir(f"{W}/sl"):
    sh("git clone -q --depth 1 --filter=blob:none --sparse https://github.com/danielmiessler/SecLists.git sl && cd sl && git sparse-checkout set Fuzzing Discovery/Web-Content")
for z in ("webtext", "gutenberg", "movie_reviews", "reuters"):
    if not os.path.isdir(f"{W}/txt/{z}"): sh(f"mkdir -p txt && curl -fsSL -o {z}.zip https://raw.githubusercontent.com/nltk/nltk_data/gh-pages/packages/corpora/{z}.zip && unzip -qo {z}.zip -d txt")

import glob,yaml,json,random,re,socket,time,collections,hashlib,urllib.parse,threading,queue
# strictness level of each OWASP rule; only level 1 (the default) is scored
pl={}
for f in glob.glob(W+'/crs/rules/*.conf'):
    for m in re.finditer(r'id:(\d{6}).*?(?=\n\n|\nSecRule|\Z)',open(f).read(),re.S):
        q=re.search(r"paranoia-level/(\d)",m.group(0))
        if q: pl[m.group(1)]=int(q.group(1))
half=lambda s:int(hashlib.md5(s.encode()).hexdigest(),16)%2   # 0 dev, 1 held out
A=[];N=[]
B="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
for f in sorted(glob.glob(W+'/crs/tests/regression/tests/REQUEST-9[34]*/*.yaml')):
    d=yaml.safe_load(open(f)); rid=str(d['rule_id']); fam=f.split('/')[-2].split('-')[-1]
    if pl.get(rid,1)!=1 or rid.startswith('943'): continue
    for t in d['tests']:
        st=t['stages'][0]; i=st['input']; o=st['output'].get('log',{})
        if 'encoded_request' in i or 'data' in i and not isinstance(i['data'],str): continue
        h=dict(i.get('headers') or {}); 
        row=(i.get('method','GET'),i.get('uri','/'),h,(i.get('data') or ''),fam,rid+'-'+str(t['test_id']))
        (A if o.get('expect_ids') else N).append(row)
def prose(n):
    r=random.Random(5); S=[]
    for f in glob.glob(W+'/txt/webtext/*.txt')+glob.glob(W+'/txt/gutenberg/*.txt')[:8]+glob.glob(W+'/txt/movie_reviews/*/*.txt')[:500]+glob.glob(W+'/txt/reuters/training/*')[:1500]:
        for l in open(f,errors='replace').read().split('\n'):
            l=l.strip()
            if 15<len(l)<300: S.append(l)
    r.shuffle(S); return S[:n]
P=[]
for k,s in enumerate(prose(9000)):
    q=urllib.parse.quote_plus(s)
    if k%3==0: P.append(('GET','/search?q='+q,{},'','query',str(k)))
    elif k%3==1: P.append(('POST','/comment',{'Content-Type':'application/x-www-form-urlencoded'},'text='+q,'form',str(k)))
    else: P.append(('POST','/api/comment',{'Content-Type':'application/json'},json.dumps({'text':s}),'json',str(k)))
def run(rows,port=8303,base=10):
    ipof={}; q=queue.Queue(); [q.put((n,r)) for n,r in enumerate(rows)]
    def w():
        while True:
            try:n,r=q.get_nowait()
            except queue.Empty:return
            m,u,h,b,*_=r; ip=f"{base}.{n>>16&255}.{n>>8&255}.{n&255}"; ipof[ip]=n
            hh={'Host':'shop.example.org','User-Agent':B}
            for k,v in h.items():
                if k.lower() in('host','content-length','connection','x-real-ip','x-forwarded-for','transfer-encoding'):continue
                if k.lower()=='user-agent' and 'CRS' in str(v):continue
                hh[k]=str(v).replace('\n',' ')
            b=b.encode() if isinstance(b,str) else b
            if b: hh.setdefault('Content-Type','application/x-www-form-urlencoded'); hh['Content-Length']=len(b)
            u=u.replace(' ','%20')
            try:
                s=socket.create_connection(('127.0.0.1',port),timeout=20)
                s.sendall((f"{m} {u} HTTP/1.1\r\n"+''.join(f"{k}: {v}\r\n" for k,v in hh.items())+f"X-Real-IP: {ip}\r\nConnection: close\r\n\r\n").encode('utf8','replace')+b)
                while s.recv(65536):pass
            except Exception:pass
    T=[threading.Thread(target=w) for _ in range(16)];[t.start() for t in T];[t.join() for t in T];time.sleep(1.5)
    res={}
    for l in open(EVENTS,errors='replace'):
        e=json.loads(l); n=ipof.get(e['ip'])
        if n is None or e['kind'] in('agent','fleet'):continue
        v='weak' if e['action']=='suspect' else 'strong'
        if res.get(n,('',))[0]!='strong': res[n]=(v,e['detail'][:60])
    return res
R=random.Random(11); F=W+'/sl/Fuzzing/'
def lines(*fs):
    s=set()
    for f in fs:
        for l in open(F+f,errors='replace').read().split('\n'):
            l=l.strip('\r')
            if len(l)>5 and len(l)<900: s.add(l)
    s=sorted(s); R.shuffle(s); return s
D='Databases/SQLi/'
fam={'sqli':lines(*[D+f for f in os.listdir(F+D) if f.endswith('.txt')],*[D+'sqlmap-risk-classified/Low-Risk-Payloads/'+f for f in os.listdir(F+D+'sqlmap-risk-classified/Low-Risk-Payloads')]),
 'login':lines('login_bypass.txt'),
 'xss':lines('XSS/human-friendly/XSS-Cheat-Sheet-PortSwigger.txt','XSS/human-friendly/XSS-payloadbox.txt','XSS/human-friendly/XSS-BruteLogic.txt','XSS/human-friendly/XSS-Jhaddix.txt'),
 'lfi':lines('LFI/LFI-Jhaddix.txt','LFI/LFI-linux-and-windows_by-1N3@CrowdShield.txt','LFI/Windows/Windows-LFI-Payloads_by-adeadfed.txt','LFI/LFI-LFISuite-pathtotest.txt'),
 'cmdi':lines('command-injection-commix.txt'),'xxe':lines('XXE-Fuzzing.txt'),'ssi':lines('SSI-Injection-Jhaddix.txt'),'ssti':lines('template-engines-expression.txt','template-engines-special-vars.txt')}
S=[]
for k,v in fam.items():
    for n,p in enumerate(v[:700]):
        q=p if '%' in p and re.search(r'%[0-9a-fA-F]{2}',p) and ' ' not in p else urllib.parse.quote(p,safe='')
        i=f'{k}-{n}'
        if n%3==0: S.append(('GET','/item?id='+q.replace('&','%26').replace('#','%23'),{},'',k,i))
        elif n%3==1: S.append(('POST','/form',{'Content-Type':'application/x-www-form-urlencoded'},'v='+q.replace('&','%26'),k,i))
        else: S.append(('POST','/api/x',{'Content-Type':'application/json'},json.dumps({'v':p}),k,i))
# technical but harmless text
T=[]
def tech():
    out=[]
    for f in glob.glob(W+'/t_book/src/*.md')+R.sample(sorted(glob.glob(W+'/t_tldr/pages/*/*.md')),900)+R.sample(sorted(glob.glob(W+'/t_content/files/en-us/**/*.md',recursive=True)),700):
        for para in open(f,errors='replace').read().split('\n\n'):
            para=para.strip()
            if 20<len(para)<700: out.append(para)
    R.shuffle(out); return out
tt=tech()
for n,p in enumerate(tt[:6000]):
    T.append(('POST','/api/posts',{'Content-Type':'application/json'},json.dumps({'body':p}),'tech-json',str(n)) if n%2 else ('GET','/search?q='+urllib.parse.quote_plus(p[:120].split('\n')[0]),{},'','tech-search',str(n)))
def go():
    for name,rows,base in(('CRS',A,11),('SECLISTS',S,14),('CRS-NEG',N,12),('PROSE',P,13),('TECH',T,15)):
        res=run(rows,base=base)
        for hv,hn in((0,'dev '),(1,'HELD')):
            idx=[n for n,r in enumerate(rows) if half(r[5]+name)==hv]
            c=collections.Counter(res.get(n,('none',))[0] for n in idx); L=len(idx)
            print(f"{name:9}{hn} n={L:5} strong {100*c['strong']/L:5.1f}%  look-alike {100*c['weak']/L:5.1f}%  nothing {100*c['none']/L:5.1f}%  [{c['strong']},{c['weak']}]")
            if hv==1 or 1:
                g=collections.defaultdict(collections.Counter)
                for n in idx:g[rows[n][4]][res.get(n,('none',))[0]]+=1
                if name!='PROSE': print('        ',' '.join(f"{k}:{100*(v['strong'])//sum(v.values())}+{100*v['weak']//sum(v.values())}%" for k,v in sorted(g.items())))

go()
L=[l.strip() for l in open(W+'/sl/Discovery/Web-Content/quickhits.txt',errors='replace') if l.strip()]
Q=[('GET',l if l.startswith('/') else '/'+l,{},'','quickhits',str(n)) for n,l in enumerate(L)]
# paths of a normal site that are gone (old links)
docs=sorted(glob.glob(W+'/t_content/files/en-us/**/index.md',recursive=True)); random.Random(3).shuffle(docs)
O=[('GET','/docs/'+d.split('/en-us/')[1].replace('/index.md',''),{},'','oldlinks',str(n)) for n,d in enumerate(docs[:2000])]
for name,rows,b in(('SENSITIVE PATHS',Q,21),('OLD LINKS',O,22)):
    res=run(rows,base=b)
    for hv,hn in((0,'dev '),(1,'HELD')):
        idx=[n for n,r in enumerate(rows) if half(r[5]+name)==hv]; c=collections.Counter(res.get(n,('none',))[0] for n in idx)
        print(name,hn,len(idx),{k:f"{100*v/len(idx):.1f}%" for k,v in c.items()})
