"""Scoped retrospective execution assessment.
Caller must obtain current trusted anchor and request independently of the evidence sender.
One timeline per assessment; no cross-snapshot closure or implicit cache union.
"""
from copy import deepcopy
from .coverage import verify_stream, _hex
from .evidence_contract import _keys, _name, canonical, digest, evaluate
from .multiproof import expand
from .proof_cache import ProofCache
from .relations import assess_relations, KIND, BINDING, MAX_TIMELINE

FORMAT = 'rac-a40-v1'
EFFECT_KIND = 'rac.timeline.effect.v1'


def assess(request, anchor, delivery, cache=None):
    """Assess a trusted request and independently selected anchor against untrusted delivery.

    Each result identifies the exact request and anchor. Result is not a signed attestation.
    Valid negative evidence can yield FAIL even when the stream is open. PASS means the
    stated retrospective contract, not live authority. Cache changes only after verified
    delivery, exact subset matching and valid graph; cache is local to one trust domain.
    """
    _keys(request, ('relation','anchor_sha256','binding','min','max','indices'))
    relation=request['relation']; _keys(relation, ('scope','source','epoch','max_uses'))
    _keys(relation['scope'], ('system','run','revision'))
    for v in (*relation['scope'].values(),relation['source'],relation['epoch']): _name(v)
    cap=relation['max_uses']
    if cap is not None and (type(cap) is not int or cap<0): raise ValueError('invalid per-approval limit')
    _keys(request['binding'], BINDING)
    for v in request['binding'].values(): _name(v)
    _hex(request['anchor_sha256'])
    indices=request['indices']
    if (type(indices) is not list or len(indices)>MAX_TIMELINE or
            any(type(i) is not int or not 0<=i<MAX_TIMELINE for i in indices) or
            indices!=sorted(set(indices))): raise ValueError('invalid requested indices')
    claim=dict(scope=relation['scope'],kind=EFFECT_KIND,min=request['min'],max=request['max'],
               match=True,expected=request['binding'])
    evaluate(claim, [])
    if cache is not None and type(cache) is not ProofCache: raise ValueError('cache type')
    rid=digest(request)
    def result(verdict,reason,**kw):
        return dict(format=FORMAT,request_sha256=rid,anchor_sha256=request['anchor_sha256'],
                    verdict=verdict,reason=reason,**kw)
    if anchor is None: return result('HOLD','no_trusted_anchor')
    try:
        verify_stream(anchor, [])
        if (digest(anchor)!=request['anchor_sha256'] or anchor['kind']!=KIND or
            canonical(anchor['scope'])!=canonical(relation['scope']) or
            anchor['source']!=relation['source'] or anchor['epoch']!=relation['epoch']):
            return result('HOLD','anchor_context_mismatch')
        if anchor['count']>MAX_TIMELINE:return result('HOLD','timeline_limit')
        _keys(delivery, ('encoding','payload'))
        mode=delivery['encoding']; payload=delivery['payload']
        if mode=='individual': proofs=payload
        elif mode=='frontier': proofs=expand(anchor,payload)
        elif mode=='cache':
            if cache is None:return result('HOLD','cache_unavailable')
            proofs=deepcopy(cache).accept(anchor,payload)
        else: raise ValueError('unknown encoding')
        stream=verify_stream(anchor,proofs)
        if sorted({p['index'] for p in proofs})!=indices:
            return result('HOLD','requested_subset_mismatch')
    except (ValueError, TypeError, KeyError, IndexError, RecursionError, OverflowError):
        return result('HOLD','unverified_delivery')
    rel=assess_relations(relation,anchor,proofs)
    if rel['verdict']=='CONFLICT':return result('CONFLICT','invalid_timeline',relation=rel)
    # The causal checker may return HOLD for valid incomplete streams; schema is checked before extracting effects.
    if rel['reason'] not in ('all_effects_valid','relation_unresolved','witnessed_violation','joint_required_order_cycle'):
        return result('HOLD','relation_unverified',relation=rel)
    effects=[dict(id=e['id'],value=e['value']['binding']) for e in stream['events'] if e['value']['type']=='effect']
    # Do not use anchor.count as effect count: it includes approvals, revocations and steps.
    service=evaluate(claim,[dict(scope=claim['scope'],kind=EFFECT_KIND,closed=stream['closed'],events=effects)])
    states=(rel['verdict'],service['verdict'])
    verdict='FAIL' if 'FAIL' in states else 'PASS' if states==('PASS','PASS') else 'HOLD'
    if cache is not None:cache.remember(anchor,proofs)
    return result(verdict,'joint_contract',relation=rel,service=service,indices=indices.copy(),
                  coverage='CLOSED' if stream['closed'] else 'OPEN')
