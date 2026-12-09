"""Bounded catalogue generation and label-independent collision testing."""
from collections import defaultdict
from itertools import product, combinations
from math import prod
from .core import canonical
from .certificate import _digest, SCOPE_KEYS
from .projection import project

SCHEMA = 'rac-model-1'
MAX_DOMAIN = 4096


def _names(v, allowed, *, nonempty=False):
    if type(v) is not list or (nonempty and not v) or any(type(x) is not str or x not in allowed for x in v) or len(v) != len(set(v)):
        raise ValueError('invalid or repeated names')
    return v


def catalogue(model):
    """Enumerate declared inputs only; no policy or service is called."""
    if type(model) is not dict or set(model) != {'schema','scope','factors','exclude','costs','current','obligations'} or model['schema'] != SCHEMA:
        raise ValueError('invalid model schema')
    _digest(model)
    scope=model['scope']; factors=model['factors']; costs=model['costs']
    if type(scope) is not dict or set(scope)!=SCOPE_KEYS or any(type(v) is not str or not v.strip() for v in scope.values()):
        raise ValueError('invalid scope')
    if type(factors) is not dict or not 1<=len(factors)<=16 or any(type(k) is not str or not k for k in factors):
        raise ValueError('1–16 named factors required')
    names=sorted(factors); codes={}
    for n in names:
        vals=factors[n]
        if type(vals) is not list or not vals or any(v is None for v in vals): raise ValueError('nonempty non-null factor domain required')
        codes[n]=[canonical(v) for v in vals]
        if len(set(codes[n]))!=len(vals): raise ValueError('duplicate factor value')
    if prod(map(len,codes.values()))>MAX_DOMAIN: raise ValueError('raw Cartesian domain exceeds 4096')
    if type(costs) is not dict or not set(costs)<=set(names) or any(type(v) is not int or v<0 for v in costs.values()): raise ValueError('invalid costs')
    _names(model['current'],costs)
    if type(model['exclude']) is not list or len(model['exclude'])>256: raise ValueError('invalid exclusion list')
    patterns=[]
    for p in model['exclude']:
        if type(p) is not dict or not p or not set(p)<=set(names): raise ValueError('invalid exclusion pattern')
        p={k:canonical(v) for k,v in p.items()}
        if any(v not in codes[k] for k,v in p.items()): raise ValueError('exclusion value outside domain')
        patterns.append(p)
    obs=model['obligations']; seen=set()
    if type(obs) is not list or not obs or len(obs)>32: raise ValueError('1–32 obligations required')
    for o in obs:
        if type(o) is not dict or set(o)!={'name','phase','available','targets'} or type(o['name']) is not str or not o['name'] or o['name'] in seen or o['phase'] not in ('pre_action','retrospective'): raise ValueError('invalid obligation')
        seen.add(o['name']); _names(o['available'],costs)
        t=o['targets']
        if type(t) is not list or not t or any(type(x) is not str or not x for x in t) or len(set(t))!=len(t): raise ValueError('invalid targets')
    rows=[]
    for vals in product(*(factors[n] for n in names)):
        fields=dict(zip(names,vals)); encoded={n:canonical(v) for n,v in fields.items()}
        if any(all(encoded[k]==v for k,v in p.items()) for p in patterns): continue
        rows.append({'id':_digest(fields),'fields':fields})
    if not rows: raise ValueError('empty feasible domain')
    return sorted(rows,key=lambda r:r['id'])


def _obligation(model,name):
    for o in model['obligations']:
        if o['name']==name: return o
    raise ValueError('unknown obligation')


def _groups(rows,features):
    g=defaultdict(list)
    for i,r in enumerate(rows): g[tuple(canonical(r['fields'][f]) for f in features)].append(i)
    return g


def _interactions(rows,names):
    # Actual feasible interactions, not the unconstrained Cartesian product.
    combos=list(combinations(names,min(2,len(names))))
    return [set((fs,tuple(canonical(r['fields'][f]) for f in fs)) for fs in combos) for r in rows]


def select_cases(model, obligation, budget, strategy='matched', seed=0):
    """Select inputs without seeing any target labels. Pairwise greedy is a baseline, not ACTS."""
    import random
    rows=catalogue(model); o=_obligation(model,obligation); features=[f for f in o['available'] if f in model['current']]
    if type(budget) is not int or not 1<=budget<=len(rows) or type(seed) is not int: raise ValueError('invalid query budget or seed')
    groups=_groups(rows,features); inter=_interactions(rows,sorted(model['factors'])); uncovered=set().union(*inter)
    chosen=[]; remaining=set(range(len(rows)))
    def take(i):
        chosen.append(i); remaining.remove(i); uncovered.difference_update(inter[i])
    def greedy(): return min(remaining,key=lambda i:(-len(inter[i]&uncovered),i))
    if strategy=='random':
        for i in random.Random(seed).sample(range(len(rows)),budget): take(i)
    elif strategy=='pairwise':
        for _ in range(budget): take(greedy())
    elif strategy=='matched':
        # Start with two inputs in as many distinct nontrivial fibers as possible.
        # Prefer uncovered feasible pairwise interactions within the chosen fiber.
        # No enumeration of all within-fiber pairs: choose one anchor then a partner.
        fibers=sorted((v for v in groups.values() if len(v)>1),key=lambda v:(len(v),v[0]))
        for members in fibers:
            if len(chosen)+2>budget: break
            a=min(members,key=lambda i:(-len(inter[i]&uncovered),i)); take(a)
            b=min((i for i in members if i!=a),key=lambda i:(-len(inter[i]&uncovered),i)); take(b)
        while len(chosen)<budget: take(greedy())
    else: raise ValueError('unknown strategy')
    return {'schema':'rac-query-plan-1','model_sha256':_digest(model),'obligation':obligation,'strategy':strategy,'budget':budget,'seed':seed,'cases':[rows[i] for i in chosen]}


def _labels(rows,labels,targets):
    if type(labels) is not dict or not set(labels)<={r['id'] for r in rows}: raise ValueError('labels must refer to feasible case IDs')
    for v in labels.values():
        if type(v) is not dict or not set(targets)<=set(v) or any(v[t] is None for t in targets): raise ValueError('missing target label')
    _digest(labels)
    return labels


def audit_labels(model, obligation, labels):
    """Partial labels never prove constancy in an unlabelled nontrivial fiber."""
    rows=catalogue(model); o=_obligation(model,obligation); targets=o['targets']; _labels(rows,labels,targets)
    features=[f for f in o['available'] if f in model['current']]; groups=_groups(rows,features)
    incomplete=paired=nontrivial=0; needed=0; witness=None
    for members in groups.values():
        if len(members)<2: continue
        nontrivial+=1; known=[rows[i]['id'] for i in members if rows[i]['id'] in labels]
        paired+=len(known)>=2; incomplete+=len(known)!=len(members); needed+=len(members)-len(known)
        if known and witness is None:
            a=known[0]; va=canonical([labels[a][t] for t in targets])
            for b in known[1:]:
                if canonical([labels[b][t] for t in targets])!=va: witness=[a,b];break
    inter=_interactions(rows,sorted(model['factors'])); all_i=set().union(*inter)
    covered=set().union(*(x for r,x in zip(rows,inter) if r['id'] in labels))
    labelled=[{**r,'targets':labels[r['id']]} for r in rows if r['id'] in labels]
    return {'schema':'rac-model-audit-1','model_sha256':_digest(model),'labels_sha256':_digest(labels),'obligation':obligation,
            'status':'COUNTEREXAMPLE' if witness else 'INCONCLUSIVE' if incomplete else 'COMPLETE_NO_COLLISION',
            'features':features,'targets':targets,'domain_cases':len(rows),'labelled_cases':len(labels),
            'nontrivial_fibers':nontrivial,'paired_fibers':paired,'incomplete_nontrivial_fibers':incomplete,
            'missing_labels_for_complete_collision_check':needed,'interaction_covered':len(covered),'interaction_total':len(all_i),
            'witness':witness,'sample_projection':project(labelled,features,targets) if labelled else None,
            'authorization':False}


def compile_design(model,labels):
    """Design input, only after complete independently supplied labelling of the declared domain."""
    rows=catalogue(model); targets=sorted({t for o in model['obligations'] for t in o['targets']}); _labels(rows,labels,targets)
    if len(labels)!=len(rows): raise ValueError('complete labels required for design compilation')
    return {'schema':'rac-design-input-1','scope':{**model['scope'],'domain':model['scope']['domain']+'; declared model '+_digest(model)},
            'current':model['current'],'problem':{'costs':model['costs'],'obligations':[{**o,'cases':[{**r,'targets':labels[r['id']]} for r in rows]} for o in model['obligations']]}}


def labelled_input(model, envelope):
    """Reject accidental reuse across different declared models (not authentication)."""
    catalogue(model)
    if type(envelope) is not dict or set(envelope)!={'model_sha256','labels'} or envelope['model_sha256']!=_digest(model):
        raise ValueError('label envelope must bind the exact model SHA-256')
    return envelope['labels']
