"""Certificate producer and independent finite-partition verifier.

Certificates bind the selected projection, not unobserved program behavior.
The verifier accepts independently supplied scope, fields, policies and cases.
"""
import hashlib
import itertools
import json
import math
from collections import Counter, defaultdict

SCHEMA = 'rac.sufficiency.v1'
SCOPE_KEYS = {'system', 'revision', 'policy_revision', 'observation_schema', 'domain'}


def _json_value(x):
    if type(x) is str:
        try: x.encode('utf-8')
        except UnicodeEncodeError as e: raise ValueError('invalid Unicode string') from e
        return
    if x is None or type(x) in (bool, int):
        return
    if type(x) is float and math.isfinite(x):
        return
    if type(x) is list:
        for v in x:
            _json_value(v)
        return
    if type(x) is dict and all(type(k) is str for k in x):
        for k,v in x.items():
            _json_value(k)
            _json_value(v)
        return
    raise ValueError('selected values must be finite JSON values')


def _encode(x):
    _json_value(x)
    return json.dumps(x, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False)


def _digest(x):
    return hashlib.sha256(_encode(x).encode('utf-8')).hexdigest()


def _names(xs, *, empty=False):
    if type(xs) is not list or (not empty and not xs) or any(type(x) is not str or not x for x in xs) or len(set(xs)) != len(xs):
        raise ValueError('expected unique non-empty names')
    return list(xs)


def _projection(rows, features, policies, scope):
    if type(scope) is not dict or set(scope) != SCOPE_KEYS or any(type(v) is not str or not v.strip() for v in scope.values()):
        raise ValueError('scope requires non-empty system, revision, policy_revision, observation_schema and domain strings')
    features = _names(features, empty=True)
    policies = _names(policies)
    if type(rows) is not list or not rows:
        raise ValueError('nonempty case domain required')
    seen = set()
    projected = []
    for row in rows:
        if type(row) is not dict or type(row.get('id')) is not str or not row['id'] or row['id'] in seen:
            raise ValueError('unique non-empty case IDs required')
        seen.add(row['id'])
        fields, decisions = row.get('fields'), row.get('decisions')
        if type(fields) is not dict or type(decisions) is not dict:
            raise ValueError('fields and decisions must be objects')
        if any(f not in fields or fields[f] is None for f in features):
            raise ValueError('selected observations must be present and non-null')
        if any(type(decisions.get(p)) is not str or decisions[p] not in ('ALLOW','DENY') for p in policies):
            raise ValueError('binary labels required for every selected policy')
        obs = [fields[f] for f in features]
        _encode(obs)
        projected.append({'id': row['id'], 'observation': obs, 'decision': [decisions[p] for p in policies]})
    return {'schema': SCHEMA, 'scope': dict(scope), 'features': features, 'policies': policies,
            'rows': sorted(projected, key=lambda r:r['id'])}


def _envelope(projection, groups, errors, per_policy, pairs):
    return {'schema': SCHEMA, 'scope': projection['scope'], 'features': projection['features'],
            'policies': projection['policies'], 'projection_sha256': _digest(projection),
            'case_count': len(projection['rows']), 'groups': groups,
            'status': 'SUFFICIENT' if errors == 0 else 'INSUFFICIENT',
            'min_vector_errors': errors, 'min_errors_by_policy': dict(zip(projection['policies'],per_policy)),
            'opposite_pairs': pairs}


def certify(rows, features, policies, scope):
    """Produce canonical groups with exact case membership and decision counts."""
    p = _projection(rows, features, policies, scope)
    buckets = defaultdict(lambda: defaultdict(list))
    for r in p['rows']:
        buckets[_encode(r['observation'])][tuple(r['decision'])].append(r['id'])
    groups, errors, pairs = [], 0, 0
    per_policy = [0]*len(policies)
    for obs, vectors in sorted(buckets.items()):
        counts = [len(ids) for ids in vectors.values()]
        n = sum(counts)
        errors += n-max(counts)
        pairs += sum(a*b for i,a in enumerate(counts) for b in counts[i+1:])
        for i in range(len(policies)):
            allow = sum(len(ids) for v,ids in vectors.items() if v[i]=='ALLOW')
            per_policy[i] += min(allow,n-allow)
        groups.append({'observation':json.loads(obs),'vectors':[
            {'decision':list(v),'case_ids':ids} for v,ids in sorted(vectors.items())]})
    return _envelope(p,groups,errors,per_policy,pairs)


def verify_certificate(certificate, rows, features, policies, scope):
    """Reconstruct using sorted runs, not the producer or core analysis engine.

    Exact canonical equality rejects omitted/extra members, changed claims and types.
    Returns validated result or raises ValueError; an INSUFFICIENT claim can be valid.
    """
    p = _projection(rows, features, policies, scope)
    ordered = sorted((_encode(r['observation']), tuple(r['decision']), r['id']) for r in p['rows'])
    groups, errors, pairs = [], 0, 0
    per_policy = [0]*len(policies)
    for obs, run in itertools.groupby(ordered, key=lambda x:x[0]):
        vectors = []
        n = 0; largest = 0; prior = 0
        allows = [0]*len(policies)
        for v, entries in itertools.groupby(run, key=lambda x:x[1]):
            ids = [e[2] for e in entries]
            count = len(ids)
            n += count; largest = max(largest,count)
            pairs += prior*count; prior += count
            for i,label in enumerate(v):
                if label=='ALLOW': allows[i]+=count
            vectors.append({'decision':list(v),'case_ids':ids})
        errors += n-largest
        for i, a in enumerate(allows): per_policy[i] += min(a,n-a)
        groups.append({'observation':json.loads(obs),'vectors':vectors})
    expected = _envelope(p,groups,errors,per_policy,pairs)
    if _encode(certificate) != _encode(expected):
        raise ValueError('certificate mismatch against independently supplied projection and scope')
    return {'verified':True,'status':expected['status'],'projection_sha256':expected['projection_sha256'],
            'case_count':expected['case_count'],'min_vector_errors':errors,'opposite_pairs':pairs}


def audit_transfer(old_certificate, old_rows, old_scope, new_certificate, new_rows, new_scope, features, policies):
    """Audit the old decision table on the target cohort; never authorize live action."""
    a=verify_certificate(old_certificate,old_rows,features,policies,old_scope)
    b=verify_certificate(new_certificate,new_rows,features,policies,new_scope)
    result={'source_status':a['status'],'target_status':b['status'],
            'source_projection_sha256':a['projection_sha256'],'target_projection_sha256':b['projection_sha256'],
            'target_cases':b['case_count'],'scope_changes':sorted(k for k in SCOPE_KEYS if old_scope[k]!=new_scope[k]),
            'status':None,'agree':None,'disagree':None,'uncovered':None,'witnesses':{}}
    if old_scope['system']!=new_scope['system'] or old_scope['observation_schema']!=new_scope['observation_schema']:
        result['status']='INCOMPARABLE_SCOPE';return result
    if a['status']!='SUFFICIENT':
        result['status']='SOURCE_INSUFFICIENT';return result
    table={_encode(g['observation']):g['vectors'][0]['decision'] for g in old_certificate['groups']}
    counts=Counter()
    for r in _projection(new_rows,features,policies,new_scope)['rows']:
        key=_encode(r['observation'])
        if key not in table: kind='uncovered'
        elif table[key]!=r['decision']: kind='disagree'
        else: kind='agree'
        counts[kind]+=1
        if kind!='agree' and kind not in result['witnesses']:
            result['witnesses'][kind]={'case_id':r['id'],'observation':r['observation'],
                                       'source_decision':table.get(key),'target_decision':r['decision']}
    for k in ('agree','disagree','uncovered'):result[k]=counts[k]
    if counts['disagree']: result['status']='REVALIDATE_CONFLICT'
    elif b['status']=='INSUFFICIENT': result['status']='TARGET_INSUFFICIENT'
    elif counts['uncovered']:result['status']='EXTEND_TABLE'
    else:result['status']='TABLE_MATCHES_TARGET'
    return result
