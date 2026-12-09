"""Typed, scoped occurrence claims."""
import json
import hashlib


def canonical(value):
    # JSON roundtrip avoids Python bool/int equality and non-JSON tuples.
    def validate(x):
        if x is None or type(x) in (str, bool, int): return
        if type(x) is list:
            for v in x: validate(v)
        elif type(x) is dict and all(type(k) is str for k in x):
            for v in x.values(): validate(v)
        else: raise ValueError('expected JSON value (no floats)')
    validate(value)
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True)


def digest(value): return hashlib.sha256(canonical(value).encode()).hexdigest()


def _keys(x, keys):
    if type(x) is not dict or set(x)!=set(keys): raise ValueError('invalid object schema')


def _name(x):
    if type(x) is not str or not x.strip(): raise ValueError('invalid name')


def evaluate(claim, streams):
    """A claim constrains cardinality and optional exact payload equality.

    Closure means complete occurrence coverage for this exact semantic kind/scope.
    An open stream is a lower bound only. Unrelated streams convey no evidence.
    IDs are local to a stream; identical retransmissions are deduplicated.
    """
    canonical(claim);canonical(streams)
    _keys(claim, ('scope','kind','min','max','match','expected'))
    _keys(claim['scope'], ('system','run','revision'))
    for v in claim['scope'].values(): _name(v)
    _name(claim['kind'])
    lo,hi=claim['min'],claim['max']
    if type(lo) is not int or lo<0 or (hi is not None and (type(hi) is not int or hi<lo)) or type(claim['match']) is not bool: raise ValueError('invalid claim')
    if type(streams) is not list: raise ValueError('streams must be list')
    seen={}; matching=[]; conflicts=[]
    for s in streams:
        _keys(s,('scope','kind','closed','events'))
        _keys(s['scope'],('system','run','revision'))
        for v in s['scope'].values(): _name(v)
        _name(s['kind'])
        if type(s['closed']) is not bool or type(s['events']) is not list:raise ValueError('invalid stream')
        for e in s['events']:
            _keys(e,('id','value'));_name(e['id'])
        if canonical(s['scope'])==canonical(claim['scope']) and s['kind']==claim['kind']:matching.append(s)
    # Multiple snapshots cannot be merged without an explicit coverage contract.
    unique={canonical(s):s for s in matching}
    if len(unique)>1:return {'verdict':'CONFLICT','reason':'multiple_stream_snapshots','observed':None}
    if not unique:return {'verdict':'HOLD','reason':'no_matching_stream','observed':None}
    s=next(iter(unique.values()))
    for e in s['events']:
        if e['id'] in seen and canonical(seen[e['id']])!=canonical(e['value']):conflicts.append(e['id'])
        seen[e['id']]=e['value']
    n=len(seen)
    def result(v,r):return {'verdict':v,'reason':r,'observed':n}
    if conflicts:return result('CONFLICT','contradictory_occurrence')
    if hi is not None and n>hi:return result('FAIL','upper_bound_exceeded')
    if claim['match'] and any(canonical(v)!=canonical(claim['expected']) for v in seen.values()):return result('FAIL','payload_mismatch')
    if s['closed']:
        return result('PASS','closed_claim_satisfied') if n>=lo else result('FAIL','lower_bound_not_met')
    if hi is None and not claim['match'] and n>=lo:return result('PASS','monotone_lower_bound_satisfied')
    return result('HOLD','coverage_open')
