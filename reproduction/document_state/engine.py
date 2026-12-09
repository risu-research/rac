import json,itertools,hashlib
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
KEY=Ed25519PrivateKey.from_private_bytes(bytes([59])*32) # fixture only
PUB=KEY.public_key()
CTX=('schema','issuer','audience','request','tool','action','resource','policy')
KEYS=set(CTX)|{'epoch','allow'}
def canon(x):return json.dumps(x,sort_keys=True,separators=(',',':')).encode()
def rule(policy,action,public,owned):
    return action=='read' or (action=='publish' and bool(public) and (policy=='P1' or bool(owned)))
def signed(body):return {'body':body,'sig':KEY.sign(canon(body)).hex()}
def issue(ctx,epoch,public,owned):return signed({**ctx,'epoch':epoch,'allow':rule(ctx['policy'],ctx['action'],public,owned)})
def verify(packet,ctx,epoch,check_epoch=True):
    try:
        if set(packet)!={'body','sig'}:return 'HOLD'
        b=packet['body']
        if set(b)!=KEYS or type(b['allow']) is not bool or type(b['epoch']) is not int:return 'HOLD'
        if any(type(b[k]) is not str or b[k]!=ctx[k] for k in CTX):return 'HOLD'
        PUB.verify(bytes.fromhex(packet['sig']),canon(b))
        if check_epoch and b['epoch']!=epoch:return 'HOLD'
        return 'ALLOW' if b['allow'] else 'DENY'
    except (ValueError,TypeError,KeyError,InvalidSignature,AttributeError):return 'HOLD'
def finite():
    out={}
    for p in ('P1','P2'):
        worlds=[(a,u,o,rule(p,a,u,o)) for a,u,o in itertools.product(('read','publish','delete'),(0,1),(0,1))]
        obs={ 'tool':lambda a,u,o,f:('manage_document',), 'action':lambda a,u,o,f:(a,), 'action_public':lambda a,u,o,f:(a,u), 'action_owner':lambda a,u,o,f:(a,o), 'action_eligible':lambda a,u,o,f:(a, bool(u) if p=='P1' else bool(u and o)), 'action_both':lambda a,u,o,f:(a,u,o), 'decision':lambda a,u,o,f:(f,), 'action_decision':lambda a,u,o,f:(a,f), 'action_dual':lambda a,u,o,f:(a,f, a=='read' or (a=='publish' and bool(u) and not o)) }
        result={}
        for name,fn in obs.items():
            groups={}
            for w in worlds:groups.setdefault(fn(*w),[]).append(w)
            pairs=sum(a[-1]!=b[-1] for g in groups.values() for a,b in itertools.combinations(g,2))
            errors=sum(min(sum(w[-1] for w in g),sum(not w[-1] for w in g)) for g in groups.values())
            ambiguous=sum(len(g) for g in groups.values() if len({w[-1] for w in g})>1)
            hidden=[sum(len(g) for g in groups.values() if len({w[i] for w in g})==1) for i in (1,2)]
            result[name]={'pairs':pairs,'min_errors':errors,'ambiguous':ambiguous,'hidden_singleton':hidden}
        out[p]=result
    return out
