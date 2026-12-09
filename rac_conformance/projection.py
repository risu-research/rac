"""Finite categorical target projection, not a runtime authority or retention policy."""
from collections import Counter
from itertools import combinations
from .core import canonical


def _prepare(rows, features, targets):
    if not isinstance(rows, list) or not rows:
        raise ValueError('nonempty case list required')
    for names in (features, targets):
        if not isinstance(names, (list, tuple)) or any(type(n) is not str or not n for n in names) or len(set(names)) != len(names):
            raise ValueError('unique nonempty field names required')
    if not targets:
        raise ValueError('at least one target required')
    ids, xs, ys = [], [], []
    seen = set()
    for row in rows:
        if not isinstance(row, dict) or type(row.get('id')) is not str or not row['id'] or row['id'] in seen:
            raise ValueError('unique nonempty case IDs required')
        if not isinstance(row.get('fields'), dict) or not isinstance(row.get('targets'), dict):
            raise ValueError('fields and targets must be objects')
        ids.append(row['id']); seen.add(row['id'])
        def encode(mapping, names):
            if any(n not in mapping or mapping[n] is None for n in names):
                raise ValueError('missing or null selected value')
            return tuple(canonical(mapping[n]) for n in names)
        xs.append(encode(row['fields'], features)); ys.append(encode(row['targets'], targets))
    return ids, xs, ys


def _evaluate(ids, xs, ys, indices):
    groups = {}
    for ident, x, y in zip(ids, xs, ys):
        key = tuple(x[i] for i in indices)
        counts, examples = groups.setdefault(key, (Counter(), {}))
        counts[y] += 1; examples.setdefault(y, ident)
    error = pairs = refinements = 0
    witness = None
    for counts, examples in groups.values():
        n = sum(counts.values())
        error += n - max(counts.values())
        pairs += (n*n - sum(c*c for c in counts.values())) // 2
        refinements += len(counts)
        if witness is None and len(counts) > 1:
            a,b = list(examples)[:2]; witness = [examples[a], examples[b]]
    return dict(cases=len(ids), groups=len(groups), minimum_refinement_groups=refinements,
                sufficient=error == 0, min_errors=error, opposite_pairs=pairs, witness=witness)


def project(rows, features, targets):
    """Equal-weight minimum categorical errors for a named target vector."""
    ids,xs,ys = _prepare(rows, features, targets)
    return dict(features=list(features), targets=list(targets), **_evaluate(ids,xs,ys,range(len(features))))


def minimum_projections(rows, candidates, targets, costs=None):
    """All minimum-cost sufficient static projections, up to 12 candidates.

    Candidate availability and target truth are caller obligations. Zero-cost ties
    are retained, even when a tied superset is not inclusion-minimal.
    """
    ids,xs,ys = _prepare(rows, candidates, targets)
    if len(candidates)>12:
        raise ValueError('at most 12 candidates')
    costs = dict.fromkeys(candidates,1) if costs is None else costs
    if not isinstance(costs,dict) or set(costs)!=set(candidates) or any(type(v) is not int or v<0 for v in costs.values()):
        raise ValueError('nonnegative integer costs required for each candidate')
    full = _evaluate(ids,xs,ys,range(len(candidates)))
    if not full['sufficient']:
        return dict(status='INSUFFICIENT',minimum_cost=None,plans=[],evaluated_subsets=1,full=full)
    subsets = sorted((sum(costs[candidates[i]] for i in s),s) for k in range(len(candidates)+1) for s in combinations(range(len(candidates)),k))
    best=None; plans=[]; evaluated=0
    for cost,s in subsets:
        if best is not None and cost>best: break
        r=_evaluate(ids,xs,ys,s); evaluated+=1
        if r['sufficient']:
            best=cost; plans.append([candidates[i] for i in s])
    return dict(status='SUFFICIENT',minimum_cost=best,plans=plans,evaluated_subsets=evaluated,full=full)
