"""Scoped, dependency-versioned observations for a verified finite acquisition plan.

Inputs must come from a trusted adapter at a coherent execution boundary. This
module does not authenticate receipts, prove revision discipline, or authorize effects.
"""
from .adaptive import verify_plan, next_step
from .certificate import _digest, _encode, _names

SCHEMA = 'rac.observation.v1'
CONTEXT = {'request', 'resource', 'incarnation'}


class FreshnessSession:
    """A verified pre-action plan and a declared, complete dependency contract."""
    def __init__(self, plan, rows, features, policies, scope, costs, dependencies, context):
        verify_plan(plan, rows, features, policies, scope, costs, 'pre_action')
        if type(context) is not dict or set(context) != CONTEXT or any(type(v) is not str or not v.strip() for v in context.values()):
            raise ValueError('request, resource and incarnation required')
        if type(dependencies) is not dict or set(dependencies) != set(features):
            raise ValueError('exact dependency declaration required')
        for f in features:
            _names(dependencies[f])
        # Copy inputs so the verified contract cannot be changed via caller aliases.
        import json
        self._args = json.loads(_encode([plan, rows, features, policies, scope, costs]))
        self._deps = {f: sorted(dependencies[f]) for f in features}
        self._context = dict(context)
        self._keys = set(k for ds in self._deps.values() for k in ds)
        self._binding = _digest({'schema':SCHEMA, 'plan':plan, 'dependencies':self._deps, 'context':context})

    @property
    def binding(self):
        return self._binding

    @property
    def context(self):
        return dict(self._context)

    def _versions(self, versions, keys):
        if type(versions) is not dict or set(versions) != set(keys) or any(type(v) is not int or v < 0 for v in versions.values()):
            raise ValueError('exact nonnegative integer version vector required')

    def receipt(self, feature, value, versions):
        """Create a receipt from a trusted same-snapshot value and version vector."""
        self._versions(versions, self._keys)
        if type(feature) is not str or feature not in self._deps or value is None:
            raise ValueError('unknown feature or missing value')
        import json
        return {'schema':SCHEMA, 'binding':self._binding, 'feature':feature,
                'value':json.loads(_encode(value)), 'versions':{k:versions[k] for k in self._deps[feature]}}

    def step(self, receipts, versions):
        """Discard stale observations, classify a coherent partial projection, or acquire.

        The adapter must supply current versions and obtain requested observations
        under the same snapshot/transaction as any eventual use of the classification.
        """
        self._versions(versions, self._keys)
        if type(receipts) is not list:
            raise ValueError('receipt list required')
        observed, stale, seen = {}, [], set()
        for r in receipts:
            if type(r) is not dict or set(r) != {'schema','binding','feature','value','versions'} or r['schema'] != SCHEMA or r['binding'] != self._binding:
                raise ValueError('receipt schema or binding mismatch')
            f = r['feature']
            if type(f) is not str or f not in self._deps or f in seen or r['value'] is None:
                raise ValueError('unknown, duplicate or missing receipt')
            seen.add(f)
            self._versions(r['versions'], self._deps[f])
            _encode(r['value'])
            if any(r['versions'][k] > versions[k] for k in self._deps[f]):
                raise ValueError('version rollback or future receipt')
            if any(r['versions'][k] != versions[k] for k in self._deps[f]):
                stale.append(f)
            else:
                observed[f] = r['value']
        plan, rows, features, policies, scope, costs = self._args
        result = next_step(plan, rows, features, policies, scope, costs, 'pre_action', observed)
        return {**result, 'fresh_features':sorted(observed), 'stale_features':sorted(stale),
                'binding':self._binding, 'authorization':False}
