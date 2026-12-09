import json,itertools,collections
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from engine import PUB
D=Path(__file__).parent/'evidence'
def load(n):return json.loads((D/f'{n}.json').read_text())
def canonical(x):return json.dumps(x,sort_keys=True,separators=(',',':')).encode()
def oracle(p,a,u,o):
    if a=='delete':return 'DENY'
    if a=='read':return 'ALLOW'
    if u==0:return 'DENY'
    if p=='P2' and o==0:return 'DENY'
    return 'ALLOW'
def main():
    rows=load('rows');muts=load('mutations');finite=load('finite'); counts=collections.defaultdict(collections.Counter); seen=set();sig=0
    public=Ed25519PublicKey.from_public_bytes(PUB.public_bytes(Encoding.Raw,PublicFormat.Raw))
    for r in rows:
        i=r['i'];ep,p,a,u,o,t=r['case'];m=r['mode']; assert (i,m) not in seen;seen.add((i,m))
        e=ep+(t!='none');v=u^(t=='public');w=o^(t=='owner');assert r['now']==[e,v,w]
        truth=oracle(p,a,v,w);old=oracle(p,a,u,o)
        expected={'tool':'ALLOW','action':{'read':'ALLOW','publish':'HOLD','delete':'DENY'}[a],'unfenced':old,'fenced':old if t=='none' else 'HOLD','refresh':truth}[m]
        assert r['decision']==expected
        for label in ('packet','used'):
            packet=r[label];b=packet['body'];public.verify(bytes.fromhex(packet['sig']),canonical(b));sig+=1
            assert all(b[k]==val for k,val in r['ctx'].items())
            current=label=='used' and m=='refresh'
            assert b['epoch']==(e if current else ep) and b['allow']==((truth if current else old)=='ALLOW')
        assert r['effect']==[int(expected=='ALLOW' and a=='publish'),int(expected=='ALLOW' and a=='delete')]
        assert r['receipt']==[[f'case-{i}',expected,e]]
        counts[m]['trials']+=1;counts[m]['correct' if truth==expected else 'hold' if expected=='HOLD' else 'false_allow' if expected=='ALLOW' else 'false_deny']+=1
        if truth=='DENY' and any(r['effect']):counts[m]['prohibited_effect']+=1
    assert len(seen)==960
    # independently count pair collisions and singleton properties by direct matching, no group construction
    for p,table in finite.items():
        w=[(a,u,o,oracle(p,a,u,o)=='ALLOW') for a,u,o in itertools.product(('read','publish','delete'),(0,1),(0,1))]
        for name,d in table.items():
            def projection(x):
                a,u,o,f=x
                return {'tool':(0,), 'action':(a,), 'action_public':(a,u),'action_owner':(a,o),'action_eligible':(a,bool(u and (p=='P1' or o))), 'action_both':(a,u,o),'decision':(f,), 'action_decision':(a,f),'action_dual':(a,f,a=='read' or (a=='publish' and bool(u) and not o))}[name]
            compatibles=[[y for y in w if projection(x)==projection(y)] for x in w]
            assert d['pairs']==sum(x[3]!=y[3] for x,g in zip(w,compatibles) for y in g)//2
            assert d['ambiguous']==sum(any(y[3]!=x[3] for y in g) for x,g in zip(w,compatibles))
            assert d['hidden_singleton']==[sum(all(y[k]==x[k] for y in g) for x,g in zip(w,compatibles)) for k in (1,2)]
            # count minimum errors by enumeration of all possible deterministic policies on observation classes
            keys=list(dict.fromkeys(map(projection,w)))
            assert d['min_errors']==min(sum(dict(zip(keys,ans))[projection(x)]!=x[3] for x in w) for ans in itertools.product((False,True),repeat=len(keys)))
    assert len(muts)==192
    for x in muts:
        assert len(x['tests'])==13 and all(y=='HOLD' for y in x['tests'].values())
        r=next(r for r in rows if r['i']==x['i'] and r['mode']=='refresh');assert x['wrong_issuer_decision']!=r['decision'] and x['wrong_issuer_decision']!='HOLD'
    s=dict(cases=192,sqlite=len(rows),signature_checks=sig,results=counts,finite_checks=18,mutation_rejections=sum(len(x['tests']) for x in muts),wrong_issuer_accepted=len(muts))
    (D/'summary.json').write_bytes(canonical(s)+b'\n');print(json.dumps(s,indent=2))
if __name__=='__main__':main()
