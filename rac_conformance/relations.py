"""Bounded causal contracts over independently anchored timelines.
Edges are trusted assertions of precedence; membership and completeness are not capture authentication.
"""
from .coverage import verify_stream
from .evidence_contract import canonical, _keys, _name

KIND = 'rac.timeline.v1'
MAX_TIMELINE = 512
BINDING = ('request', 'resource', 'generation', 'version', 'action')


def assess_relations(contract, anchor, proofs):
    """Check per-effect validity in every linear extension; aggregate conservatively.

    PASS requires closed delivery, valid graph and every effect proven valid.
    FAIL requires a witnessed binding/count violation or a forced temporal violation.
    HOLD may include globally impossible combinations of individually ambiguous effects.
    """
    _keys(contract, ('scope', 'source', 'epoch', 'max_uses'))
    _keys(contract['scope'], ('system', 'run', 'revision'))
    for s in (*contract['scope'].values(), contract['source'], contract['epoch']): _name(s)
    cap = contract['max_uses']
    if cap is not None and (type(cap) is not int or cap < 0): raise ValueError('invalid max_uses')
    def result(verdict, reason, coverage='UNKNOWN', effects=None):
        return dict(verdict=verdict, reason=reason, coverage=coverage, effects=effects or [])
    if anchor is None: return result('HOLD', 'no_trusted_anchor')
    try:
        stream = verify_stream(anchor, proofs)
        if (canonical(stream['scope']) != canonical(contract['scope']) or stream['kind'] != KIND
                or anchor['source'] != contract['source'] or anchor['epoch'] != contract['epoch']):
            return result('HOLD', 'anchor_context_mismatch')
    except ValueError:
        return result('HOLD', 'unverified_batch')
    if anchor['count'] > MAX_TIMELINE: return result('HOLD', 'timeline_limit')
    closed = stream['closed']; coverage = 'CLOSED' if closed else 'OPEN'
    events = {e['id']:e['value'] for e in stream['events']}
    graph = {i:set() for i in events}
    try:
        for i, v in events.items():
            _keys(v, ('type', 'parents', 'binding', 'approval'))
            typ = v['type']; parents = v['parents']
            if typ not in ('approve','effect','revoke','step') or type(parents) is not list: raise ValueError('event schema')
            for p in parents: _name(p)
            if len(set(parents)) != len(parents): raise ValueError('duplicate parent')
            if typ in ('approve','effect'):
                _keys(v['binding'], BINDING)
                for x in v['binding'].values(): _name(x)
            elif v['binding'] is not None: raise ValueError('unexpected binding')
            if typ in ('effect','revoke'): _name(v['approval'])
            elif v['approval'] is not None: raise ValueError('unexpected approval')
            for p in parents:
                if closed and p not in events: raise ValueError('dangling parent')
                graph.setdefault(p,set()).add(i)
        if len(graph)>MAX_TIMELINE or len(graph)>anchor['count']: raise ValueError('impossible graph size')
    except ValueError:
        return result('CONFLICT','invalid_graph',coverage)
    # Topological elimination and transitive closure, independent of proof index order.
    indeg = dict.fromkeys(graph,0)
    for successors in graph.values():
        for v in successors: indeg[v]+=1
    stack = [i for i in graph if not indeg[i]]; order=[]
    while stack:
        i=stack.pop();order.append(i)
        for v in graph[i]:
            indeg[v]-=1
            if not indeg[v]: stack.append(v)
    if len(order)!=len(graph): return result('CONFLICT','causal_cycle',coverage)
    reach = {i:set() for i in graph}
    for i in reversed(order):
        for j in graph[i]: reach[i].add(j);reach[i].update(reach[j])
    uses={}; revocations={}
    for i,v in events.items():
        if v['type']=='effect':uses.setdefault(v['approval'],[]).append(i)
        if v['type']=='revoke':revocations.setdefault(v['approval'],[]).append(i)
    out=[]
    for a, ids in sorted(uses.items()):
        for e in sorted(ids):
            def mark(verdict,reason,witness=None):
                out.append(dict(effect=e,approval=a,verdict=verdict,reason=reason,witness=witness))
            if cap is not None and len(ids)>cap: mark('FAIL','consumption_bound',sorted(ids));continue
            if a not in events: mark('FAIL' if closed else 'HOLD','approval_missing');continue
            if events[a]['type']!='approve': mark('FAIL','reference_not_approval');continue
            if canonical(events[a]['binding'])!=canonical(events[e]['binding']): mark('FAIL','binding_mismatch');continue
            if a in reach[e]: mark('FAIL','effect_precedes_approval');continue
            rs=revocations.get(a,[])
            forced=sorted(r for r in rs if r in reach[a] and e in reach[r])
            if forced: mark('FAIL','intervening_revocation',forced[0]);continue
            if not closed: mark('HOLD','timeline_open');continue
            if e not in reach[a]: mark('HOLD','approval_order_unknown');continue
            possible=sorted(r for r in rs if a not in reach[r] and r not in reach[e])
            if possible: mark('HOLD','revocation_order_unknown',possible[0]);continue
            mark('PASS','all_orders_valid')
    if any(x['verdict']=='FAIL' for x in out):return result('FAIL','witnessed_violation',coverage,out)
    # Each locally possible approval order must also be jointly possible.
    # Add necessary edges only; a cycle rules out every valid completion.
    required={i:set(js) for i,js in graph.items()}
    for a, ids in uses.items():
        if a in events and events[a]['type']=='approve':
            for e in ids:
                if canonical(events[a]['binding'])==canonical(events[e]['binding']):required[a].add(e)
    deg=dict.fromkeys(required,0)
    for js in required.values():
        for j in js:deg[j]+=1
    ready=[i for i in deg if not deg[i]];visited=0
    while ready:
        i=ready.pop();visited+=1
        for j in required[i]:
            deg[j]-=1
            if not deg[j]:ready.append(j)
    if visited!=len(required):
        return result('FAIL','joint_required_order_cycle',coverage,out)
    if not closed or any(x['verdict']=='HOLD' for x in out):return result('HOLD','relation_unresolved',coverage,out)
    return result('PASS','all_effects_valid',coverage,out)
