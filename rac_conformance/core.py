"""Finite-domain policy analysis. Labels and completeness are explicit input assumptions."""
import itertools
import json
from collections import defaultdict


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False, ensure_ascii=False)


def validate(rows, features, policies):
    if not isinstance(rows, list) or not rows:
        raise ValueError('non-empty case list required')
    if not policies or len(set(policies)) != len(policies) or len(set(features)) != len(features):
        raise ValueError('unique features and non-empty unique policies required')
    seen = set()
    for row in rows:
        if not isinstance(row,dict):
            raise ValueError('case must be an object')
        ident = row.get('id')
        if not isinstance(ident, str) or not ident or ident in seen:
            raise ValueError('unique non-empty string case IDs required')
        seen.add(ident)
        if not isinstance(row.get('fields'), dict) or not isinstance(row.get('decisions'), dict):
            raise ValueError('fields and decisions must be objects')
        for f in features:
            if f not in row['fields'] or row['fields'][f] is None:
                raise ValueError(f'{ident}: missing or null feature {f}; do not treat unknown as a value')
            canonical(row['fields'][f])
        for p in policies:
            if row['decisions'].get(p) not in ('ALLOW', 'DENY'):
                raise ValueError(f'{ident}: missing or invalid binary decision {p}')


def analyze(rows, features, policies):
    """Exact decision-vector partitions, errors and a concrete collision witness."""
    validate(rows, features, policies)
    groups = defaultdict(list)
    for row in rows:
        groups[tuple(canonical(row['fields'][f]) for f in features)].append(row)
    errors = dict.fromkeys(policies, 0)
    vector_errors = 0
    collisions = 0
    refinement_groups = 0
    witness = None
    for key, group in sorted(groups.items()):
        vectors = defaultdict(list)
        for row in group:
            vectors[tuple(row['decisions'][p] for p in policies)].append(row['id'])
        counts = [len(ids) for ids in vectors.values()]
        refinement_groups += len(vectors)
        vector_errors += len(group) - max(counts)
        for i, p in enumerate(policies):
            n = sum(len(ids) for v, ids in vectors.items() if v[i] == 'ALLOW')
            errors[p] += min(n, len(group)-n)
        collisions += sum(a*b for i,a in enumerate(counts) for b in counts[i+1:])
        if len(vectors) > 1 and witness is None:
            (a, aa), (b, bb) = list(sorted(vectors.items()))[:2]
            witness = {'observation': {f:json.loads(v) for f,v in zip(features,key)},
                       'case_a': aa[0], 'case_b': bb[0],
                       'decisions_a': dict(zip(policies,a)), 'decisions_b': dict(zip(policies,b))}
    return {'cases':len(rows), 'features':list(features), 'policies':list(policies),
            'groups':len(groups), 'minimum_refinement_groups':refinement_groups, 'sufficient':vector_errors==0,
            'min_errors_by_policy':errors, 'min_vector_errors':vector_errors,
            'opposite_pairs':collisions, 'witness':witness,
            'scope':'declared finite cases; equal case weights; supplied policy labels'}


def plan(rows, candidates, policies, costs=None, required=()):
    """Enumerate all feature subsets (up to 16). Return every least-cost exact plan."""
    if len(candidates)>16 or not set(required)<=set(candidates):
        raise ValueError('at most 16 candidate features; required features must be candidates')
    validate(rows,candidates,policies)
    costs = {f:1 for f in candidates} if costs is None else costs
    if set(costs)!=set(candidates) or any(type(v) is not int or v<0 for v in costs.values()):
        raise ValueError('costs must be nonnegative integers for each feature')
    subsets = sorted((sum(costs[f] for f in s), s) for k in range(len(candidates)+1)
                     for s in itertools.combinations(sorted(candidates),k) if set(required)<=set(s))
    best = None; plans=[]; evaluated=0
    for cost, fs in subsets:
        if best is not None and cost>best: break
        r=analyze(rows,fs,policies);evaluated+=1
        if r['sufficient']:
            best=cost;plans.append(list(fs))
    return {'status':'SUFFICIENT' if plans else 'INSUFFICIENT', 'minimum_cost':best,
            'plans':plans,'evaluated_subsets':evaluated,'required':list(required),
            'candidate_full_result':analyze(rows,candidates,policies),
            'scope':'fixed feature costs, declared finite domain; not runtime latency or acquisition order'}


def compare(before, after, features, policies):
    """Stable case IDs must identify matched inputs; changed domains never silently pass."""
    old=analyze(before,features,policies);new=analyze(after,features,policies)
    a={r['id']:r for r in before};b={r['id']:r for r in after}
    common=sorted(a.keys()&b.keys()); changes=[]; changed_obs=[]
    for k in common:
        x,y=a[k],b[k]
        if any(canonical(x['fields'][f])!=canonical(y['fields'][f]) for f in features):
            changed_obs.append(k)
        delta={p:[x['decisions'][p],y['decisions'][p]] for p in policies if x['decisions'][p]!=y['decisions'][p]}
        if delta: changes.append({'id':k,'decisions':delta})
    added=sorted(b.keys()-a.keys());removed=sorted(a.keys()-b.keys())
    combined=[{**r,'id':f'{v}:{r["id"]}'} for v,rs in [('before',before),('after',after)] for r in rs]
    return {'before':old,'after':new,'pooled_without_version':analyze(combined,features,policies),
            'matched':len(common),'added':added,'removed':removed,'changed_observation_ids':changed_obs,
            'changed_decisions':changes,'changed_case_count':len(changes),
            'reuse_status':'REVALIDATE' if added or removed or changed_obs or changes or not old['sufficient'] or not new['sufficient'] else 'UNCHANGED_IN_DECLARED_COHORT',
            'scope':'comparison of matched finite cases; no claim about unobserved executions or approval validity'}


REQUIREMENTS=('identity','timing','binding','fail_closed','coverage','policy')

def assess(evidence):
    """Aggregate trusted *input assertions*; this does not authenticate their producers."""
    if not isinstance(evidence,dict) or set(evidence)-set(REQUIREMENTS):
        raise ValueError('unknown requirement')
    result={}
    for name in REQUIREMENTS:
        vals=evidence.get(name,[])
        if not isinstance(vals,list) or any(type(v) is not bool for v in vals):
            raise ValueError('evidence must be lists of boolean assertions')
        result[name]='CONFLICT' if len(set(vals))>1 else 'HOLD' if not vals else 'PASS' if vals[0] else 'FAIL'
    values=set(result.values())
    status='CONFLICT' if 'CONFLICT' in values else 'NONCONFORM' if 'FAIL' in values else 'CONFORM' if values=={'PASS'} else 'HOLD'
    return {'requirements':result,'verdict':status,'scope':'provided scoped evidence assertions; producer trust and completeness are prerequisites'}
