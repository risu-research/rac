"""Exact bounded adaptive acquisition over a declared finite case catalogue.

Costs are integer model units, case weights are uniform, and no leaf authorizes
live execution. Candidates must be observable in the declared acquisition phase.
"""
from functools import lru_cache
from collections import defaultdict
import json
from .certificate import certify, verify_certificate, _encode, _digest, _projection

SCHEMA = 'rac.adaptive.v1'
MAX_FEATURES = 12
MAX_STATES = 200_000


def _inputs(rows, features, policies, scope, costs, phase):
    p = _projection(rows, features, policies, scope)
    if len(features) > MAX_FEATURES:
        raise ValueError('adaptive candidate limit exceeded')
    if type(costs) is not dict or set(costs) != set(features) or any(type(v) is not int or v < 0 for v in costs.values()):
        raise ValueError('nonnegative integer cost required per feature')
    if phase not in ('pre_action', 'retrospective'):
        raise ValueError('explicit acquisition phase required')
    return p


def _base(p, costs, phase):
    return dict(schema=SCHEMA, scope=p['scope'], features=p['features'], policies=p['policies'],
                costs=costs, phase=phase, projection_sha256=_digest(p), case_count=len(p['rows']),
                objective='minimum total acquisition cost over equally weighted declared cases')


def optimize(rows, features, policies, scope, costs, phase):
    """Exact dynamic program; never silently falls back to an approximate plan."""
    p = _inputs(rows, features, policies, scope, costs, phase)
    base = _base(p, costs, phase)
    c = certify(rows, features, policies, scope)
    if c['status'] != 'SUFFICIENT':
        return {**base, 'status':'INSUFFICIENT', 'tree':None, 'total_cost':None, 'worst_cost':None}
    values = [tuple(_encode(x) for x in r['observation']) for r in p['rows']]
    labels = [tuple(r['decision']) for r in p['rows']]
    visits = 0

    @lru_cache(None)
    def solve(ids, mask):
        nonlocal visits
        visits += 1
        if visits > MAX_STATES:
            raise ValueError('adaptive state limit exceeded; no optimality claim')
        if all(labels[i] == labels[ids[0]] for i in ids):
            return 0, 0, {'decision':list(labels[ids[0]])}
        best = None
        for j,f in enumerate(features):
            if not mask & (1 << j):
                continue
            groups = defaultdict(list)
            for i in ids:
                groups[values[i][j]].append(i)
            if len(groups) == 1:
                continue
            total = len(ids)*costs[f]
            worst = 0
            branches = []
            for v,group in sorted(groups.items()):
                t,w,node = solve(tuple(group), mask ^ (1 << j))
                total += t
                worst = max(worst,w)
                branches.append({'value':json.loads(v),'next':node})
            candidate = (total, costs[f]+worst, j, {'feature':f,'branches':branches})
            # Primary expected cost; deterministic feature-order ties. Worst cost is reported, not optimized globally.
            if best is None or (candidate[0], candidate[2]) < (best[0], best[2]):
                best = candidate
        if best is None:
            raise ValueError('inconsistent sufficient projection')
        return best[0],best[1],best[3]

    total,worst,tree = solve(tuple(range(len(values))), (1 << len(features))-1)
    return {**base,'status':'PLANNED','tree':tree,'total_cost':total,'worst_cost':worst}


def verify_plan(plan, rows, features, policies, scope, costs, phase):
    """Replay the tree against the independent input; verify exact coverage and cost, not optimality."""
    p = _inputs(rows, features, policies, scope, costs, phase)
    base = _base(p, costs, phase)
    c = certify(rows, features, policies, scope)
    verify_certificate(c, rows, features, policies, scope)
    if c['status'] != 'SUFFICIENT':
        expected = {**base,'status':'INSUFFICIENT','tree':None,'total_cost':None,'worst_cost':None}
        if _encode(plan) != _encode(expected):
            raise ValueError('insufficient plan mismatch')
        return {'verified':True,'status':'INSUFFICIENT','cases':len(rows),'optimality_verified':False}
    if type(plan) is not dict or 'tree' not in plan:
        raise ValueError('missing tree')
    # Reconstruct each node's exact branch coverage from rows; do not call optimizer.
    def check(node, cohort, used):
        if type(node) is not dict:
            raise ValueError('invalid node')
        if set(node) == {'decision'}:
            if any(_encode(r['decision']) != _encode(node['decision']) for r in cohort):
                raise ValueError('incorrect decision leaf')
            return [0]*len(cohort)
        if set(node) != {'feature','branches'} or type(node['feature']) is not str or node['feature'] not in features or node['feature'] in used or type(node['branches']) is not list:
            raise ValueError('invalid or repeated acquisition')
        f = node['feature']; j = features.index(f)
        observed = {_encode(r['observation'][j]) for r in cohort}
        branches = {}
        for b in node['branches']:
            if type(b) is not dict or set(b) != {'value','next'}:
                raise ValueError('invalid branch')
            key = _encode(b['value'])
            if key in branches:
                raise ValueError('duplicate branch')
            branches[key] = b['next']
        if len(observed) < 2 or set(branches) != observed:
            raise ValueError('missing or extra branch, or non-discriminating acquisition')
        return [costs[f]+v for key in sorted(observed) for v in check(branches[key], [r for r in cohort if _encode(r['observation'][j]) == key], used | {f})]
    per_case = check(plan['tree'],p['rows'],set())
    expected = {**base,'status':'PLANNED','tree':plan['tree'],'total_cost':sum(per_case),'worst_cost':max(per_case)}
    if _encode(plan) != _encode(expected):
        raise ValueError('plan scope or cost mismatch')
    return {'verified':True,'status':'PLANNED','cases':len(rows),'total_cost':sum(per_case), 'worst_cost':max(per_case),'optimality_verified':False}


def next_step(plan, rows, features, policies, scope, costs, phase, observed, budget=None):
    """Return a conditional catalogue classification or acquisition request; never ALLOW execution."""
    verify_plan(plan,rows,features,policies,scope,costs,phase)
    if type(observed) is not dict or set(observed)-set(features) or any(v is None for v in observed.values()):
        raise ValueError('observed values must be declared and non-null')
    if budget is not None and (type(budget) is not int or budget < 0):
        raise ValueError('budget must be a nonnegative integer')
    # All supplied observations are treated as already acquired. Budget is total cost cap.
    spent = sum(costs[f] for f in observed)
    if budget is not None and spent > budget:
        return {'status':'HOLD_BUDGET','spent':spent}
    cohort = [r for r in rows if all(_encode(r['fields'][f]) == _encode(v) for f,v in observed.items())]
    if not cohort:
        return {'status':'HOLD_OUTSIDE_CATALOGUE','spent':spent}
    vectors = {tuple(r['decisions'][p] for p in policies) for r in cohort}
    if len(vectors) == 1:
        return {'status':'CATALOGUE_DECISION','decision':dict(zip(policies,next(iter(vectors)))),'spent':spent,'compatible_cases':len(cohort),'authorization':False}
    if plan['status'] != 'PLANNED':
        return {'status':'HOLD_INSUFFICIENT','spent':spent}
    node = plan['tree']
    while 'feature' in node:
        f = node['feature']
        if f not in observed:
            if budget is not None and spent+costs[f] > budget:
                return {'status':'HOLD_BUDGET','spent':spent,'next_feature':f}
            return {'status':'ACQUIRE','feature':f,'spent':spent,'additional_cost':costs[f]}
        node = next(b['next'] for b in node['branches'] if _encode(b['value']) == _encode(observed[f]))
    raise ValueError('verified plan and compatible cases disagree')
