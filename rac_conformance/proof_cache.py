"""Snapshot-scoped proof reuse, with fresh membership on every delivery.
Caller selects the trusted current anchor; this module cannot establish freshness.
Cache state is local, bounded and not a portable trust certificate.
"""
import json
from .coverage import verify_stream, _depth, _header, _context, _leaf, _node, _hex, MAX_EVENTS
from .evidence_contract import canonical, digest, _keys
from .multiproof import compact, expand, _positions

FORMAT = 'rac-a39-cache-v1'

class ProofCache:
    def __init__(self, capacity=4096):
        if type(capacity) is not int or not 0 <= capacity <= MAX_EVENTS:
            raise ValueError('capacity')
        self.capacity=capacity
        self._anchor=None
        self._proofs={}
        self._bodies={}

    def _view(self, anchor):
        if self._anchor != digest(anchor): return {},{}
        ctx=_context(_header(*(anchor[k] for k in ('scope','kind','source','epoch','count'))))
        nodes={}
        for i,p in self._proofs.items():
            v=_leaf(ctx,i,p['event']);nodes[0,i]=v.hex()
            for j,h in enumerate(p['path']):
                nodes[j,(i>>j)^1]=h
                v=_node(_hex(h),v) if (i>>j)&1 else _node(v,_hex(h))
                nodes[j+1,i>>(j+1)]=v.hex()
        return self._proofs,nodes

    def remember(self, anchor, proofs):
        """Verify first, then commit a bounded copy. No mutation on rejection."""
        verify_stream(anchor,proofs)
        aid=digest(anchor)
        old=dict(self._proofs) if aid==self._anchor else {}
        bodies=dict(self._bodies)
        for p in json.loads(canonical(proofs)):
            i=p['index'];old.pop(i,None);old[i]=p
            key=digest(p['event']);bodies.pop(key,None);bodies[key]=p['event']
        # Deterministic FIFO with refresh on accepted delivery.
        while len(old)>self.capacity: old.pop(next(iter(old)))
        while len(bodies)>self.capacity: bodies.pop(next(iter(bodies)))
        self._anchor,self._proofs,self._bodies=aid,old,bodies

    def clear(self):
        self._anchor=None;self._proofs={};self._bodies={}

    def encode(self, anchor, proofs):
        """Sender's view of receiver cache; divergence may require full retry."""
        batch=compact(anchor,proofs);old,nodes=self._view(anchor)
        leaves=[]
        for i,e in batch['leaves']:
            key=digest(e)
            if i in old and canonical(old[i]['event'])==canonical(e): value=None
            elif key in self._bodies and len(canonical(key))<len(canonical(e)):value=key
            else:value=e
            leaves.append([i,value])
        positions=list(_positions([i for i,_ in leaves],_depth(anchor['count'])))
        return {'format':FORMAT,'anchor':digest(anchor),'leaves':leaves,
                'frontier':[None if nodes.get(pos)==h else h for pos,h in zip(positions,batch['frontier'])]}

    def accept(self, anchor, batch):
        """Reconstruct shared-frontier payload and verify against current anchor, then cache.
        The returned subset is exactly the requested indices, never the cache union.
        """
        verify_stream(anchor,[])
        _keys(batch,('format','anchor','leaves','frontier'))
        if batch['format']!=FORMAT or batch['anchor']!=digest(anchor):raise ValueError('anchor/format mismatch')
        leaves,frontier=batch['leaves'],batch['frontier']
        if type(leaves) is not list or len(leaves)>anchor['count'] or type(frontier) is not list or len(frontier)>MAX_EVENTS:
            raise ValueError('batch limits')
        old,nodes=self._view(anchor);out=[];last=-1
        for item in leaves:
            if type(item) is not list or len(item)!=2:raise ValueError('leaf schema')
            i,v=item
            if type(i) is not int or not last<i<anchor['count']:raise ValueError('index')
            last=i
            if v is None:
                if i not in old:raise ValueError('missing position cache')
                v=old[i]['event']
            elif type(v) is str:
                _hex(v)
                if v not in self._bodies:raise ValueError('missing body cache')
                v0=self._bodies[v]
                if digest(v0)!=v:raise ValueError('body mismatch')
                v=v0
            out.append([i,v])
        positions=list(_positions([i for i,_ in out],_depth(anchor['count'])))
        if len(frontier)!=len(positions):raise ValueError('frontier length')
        hs=[]
        for pos,h in zip(positions,frontier):
            if h is None:
                if pos not in nodes:raise ValueError('missing node cache')
                h=nodes[pos]
            hs.append(h)
        from .multiproof import FORMAT as F38
        proofs=expand(anchor,{'format':F38,'leaves':out,'frontier':hs})
        self.remember(anchor,proofs)
        return json.loads(canonical(proofs))
