"""Scoped occurrence coverage relative to an independently trusted anchor.
Not an authenticator, capture monitor, or freshness/authorization mechanism.
"""
import hashlib
from .evidence_contract import canonical, evaluate, _keys, _name

MAX_EVENTS = 65536


def _hash(tag, *parts):
    return hashlib.sha256(tag + b''.join(parts)).digest()


def _hex(s):
    if type(s) is not str or len(s) != 64 or any(c not in '0123456789abcdef' for c in s):
        raise ValueError('invalid hash')
    return bytes.fromhex(s)


def _header(scope, kind, source, epoch, count):
    _keys(scope, ('system', 'run', 'revision'))
    for v in scope.values(): _name(v)
    for v in (kind, source, epoch): _name(v)
    if type(count) is not int or not 0 <= count <= MAX_EVENTS:
        raise ValueError('invalid count')
    return {'format':'rac-a35-v1','scope':scope,'kind':kind,'source':source,
            'epoch':epoch,'count':count}


def _context(h):
    return _hash(b'\x03', canonical(h).encode())


def _event(e):
    _keys(e, ('id','value')); _name(e['id']); canonical(e)


def _leaf(ctx, i, event):
    _event(event)
    return _hash(b'\x00',ctx,i.to_bytes(8,'big'),canonical(event).encode())


def _pad(ctx,i):
    return _hash(b'\x02',ctx,i.to_bytes(8,'big'))


def _node(l,r): return _hash(b'\x01',l,r)


def _depth(n): return (max(1,n)-1).bit_length()


def seal(scope,kind,source,epoch,events):
    """Trusted producer only: commit to a complete ordered occurrence snapshot.
    No inference that the producer really captured every occurrence.
    Returns (anchor, proofs), to be transported over separate trust paths.
    """
    if type(events) is not list: raise ValueError('events must be list')
    h=_header(scope,kind,source,epoch,len(events));ctx=_context(h)
    for e in events: _event(e)
    if len({e['id'] for e in events})!=len(events): raise ValueError('duplicate occurrence ID')
    width=1<<_depth(len(events))
    levels=[[_leaf(ctx,i,events[i]) if i<len(events) else _pad(ctx,i) for i in range(width)]]
    while len(levels[-1])>1:
        a=levels[-1];levels.append([_node(a[i],a[i+1]) for i in range(0,len(a),2)])
    anchor={**h,'root':levels[-1][0].hex()}
    proofs=[]
    for i,e in enumerate(events):
        proofs.append({'index':i,'event':e,'path':[level[(i>>j)^1].hex() for j,level in enumerate(levels[:-1])]})
    # Copy all inputs so that caller mutation does not silently change the anchor/proofs.
    import json
    return json.loads(canonical(anchor)),json.loads(canonical(proofs))


def verify_stream(anchor,proofs):
    """Anchor MUST be selected independently by the caller for the intended snapshot.
    Returns a trusted-subset stream, or raises ValueError for any invalid batch.
    A missing index is not equivalent to no occurrence.
    """
    _keys(anchor, ('format','scope','kind','source','epoch','count','root'))
    h=_header(*(anchor[k] for k in ('scope','kind','source','epoch','count')))
    if anchor['format']!=h['format']:raise ValueError('format')
    ctx=_context(h);root=_hex(anchor['root']);n=h['count'];depth=_depth(n)
    if n==0 and root!=_pad(ctx,0):raise ValueError('empty root')
    if type(proofs) is not list or len(proofs)>2*MAX_EVENTS:raise ValueError('invalid batch')
    seen={}; ids={}
    for p in proofs:
        _keys(p,('index','event','path'));i=p['index'];e=p['event'];path=p['path']
        if type(i) is not int or not 0<=i<n or type(path) is not list or len(path)!=depth:raise ValueError('invalid proof position')
        v=_leaf(ctx,i,e)
        for j,s in enumerate(path):
            sibling=_hex(s);v=_node(sibling,v) if (i>>j)&1 else _node(v,sibling)
        if v!=root:raise ValueError('membership mismatch')
        if i in seen and canonical(seen[i])!=canonical(e):raise ValueError('conflicting index')
        if e['id'] in ids and ids[e['id']]!=i:raise ValueError('conflicting occurrence ID')
        seen[i]=e;ids[e['id']]=i
    return {'scope':h['scope'],'kind':h['kind'],'closed':len(seen)==n,'events':[seen[i] for i in sorted(seen)]}


def assess(claim,anchor,proofs):
    """Evaluate a typed occurrence claim, using only independently anchored events.
    No anchor or invalid batch: HOLD. Partial proof coverage may still establish
    a witnessed violation or an unbounded monotone lower bound using the occurrence contract.
    """
    evaluate(claim,[])  # validate caller claim even on a rejected batch
    if anchor is None:return {'coverage':'UNANCHORED','verdict':'HOLD','reason':'no_trusted_anchor','observed':None}
    try:
        s=verify_stream(anchor,proofs)
        if canonical(s['scope'])!=canonical(claim['scope']) or s['kind']!=claim['kind']:
            raise ValueError('claim scope/kind mismatch')
    except ValueError:
        return {'coverage':'INVALID','verdict':'HOLD','reason':'unverified_batch','observed':None}
    return {'coverage':'CLOSED' if s['closed'] else 'OPEN',**evaluate(claim,[s])}


def assess_bounded(claim,anchor,proofs):
    """Use the independently trusted total count even if payloads are missing.
    Closure and verdict are separate: an OPEN stream may decide a count claim.
    The anchor producer is trusted to assert distinct occurrence IDs and exact count.
    """
    r=assess(claim,anchor,proofs)
    if r['coverage']!='OPEN':return r
    n=anchor['count']
    def result(v,reason):return {**r,'verdict':v,'reason':reason}
    if n<claim['min'] or (claim['max'] is not None and n>claim['max']):
        return result('FAIL','anchored_count_outside_bounds')
    if r['verdict']=='FAIL':return r
    if not claim['match']:return result('PASS','anchored_count_satisfied')
    return result('HOLD','unseen_payloads')
