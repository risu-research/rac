"""Shared Merkle frontier over the padded evidence tree.
The anchor must be independently trusted. This is not RFC 9162 wire format.
"""
from .coverage import verify_stream, _depth, _header, _context, _leaf, _node, _hex, MAX_EVENTS
from .evidence_contract import _keys, canonical

FORMAT = 'rac-a38-frontier-v1'


def _positions(indices, depth):
    """Bottom-up frontier, level order then ascending position."""
    current = set(indices)
    for level in range(depth):
        for i in sorted(current):
            if i ^ 1 not in current:
                yield level, i ^ 1
        current = {i // 2 for i in current}


def compact(anchor, proofs):
    """Compress already valid individual proofs; exact duplicates are normalised."""
    verify_stream(anchor, proofs)
    by_index = {p['index']: p for p in proofs}
    indices = sorted(by_index)
    paths = {(level, (i >> level) ^ 1): h for i,p in by_index.items()
             for level,h in enumerate(p['path'])}
    return {'format': FORMAT,
            'leaves': [[i, by_index[i]['event']] for i in indices],
            'frontier': [paths[pos] for pos in _positions(indices, _depth(anchor['count']))]}


def expand(anchor, batch):
    """Verify compact batch and reconstruct equivalent individual proofs.
    No implicit closure: missing indices remain missing. Empty proof is no claim.
    """
    verify_stream(anchor, [])
    _keys(batch, ('format','leaves','frontier'))
    if batch['format'] != FORMAT: raise ValueError('format')
    leaves, frontier = batch['leaves'], batch['frontier']
    n = anchor['count']; depth = _depth(n)
    if type(leaves) is not list or len(leaves)>n or type(frontier) is not list or len(frontier)>MAX_EVENTS:
        raise ValueError('batch limits')
    ctx = _context(_header(*(anchor[k] for k in ('scope','kind','source','epoch','count'))))
    nodes = {}; last = -1; ids=set()
    for item in leaves:
        if type(item) is not list or len(item)!=2: raise ValueError('leaf schema')
        i,e=item
        if type(i) is not int or not last<i<n: raise ValueError('noncanonical index')
        nodes[0,i]=_leaf(ctx,i,e);last=i
        if e['id'] in ids: raise ValueError('duplicate occurrence ID')
        ids.add(e['id'])
    indices=[i for i,e in leaves]; positions=list(_positions(indices,depth))
    if len(positions)!=len(frontier): raise ValueError('frontier length')
    for pos,h in zip(positions,frontier): nodes[pos]=_hex(h)
    current=set(indices)
    for level in range(depth):
        parents={i//2 for i in current}
        for p in parents: nodes[level+1,p]=_node(nodes[level,2*p],nodes[level,2*p+1])
        current=parents
    if indices and nodes[depth,0]!=_hex(anchor['root']): raise ValueError('root mismatch')
    out=[{'index':i,'event':e,'path':[nodes[level,(i>>level)^1].hex() for level in range(depth)]} for i,e in leaves]
    verify_stream(anchor,out)
    return out
