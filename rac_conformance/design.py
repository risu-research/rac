"""Entry point to the finite design engine.

A verified report is not authorization, proof of catalogue coverage, or a
logging/deletion recommendation. No live services are accessed.
"""
from .certificate import _digest, _encode, SCOPE_KEYS
from .projection import project
from .refinement import refine, verify_refinement, _input

SCHEMA = 'rac-design-input-1'
REPORT = 'rac-design-report-1'


def example():
    """A synthetic document interface: method hides operation and exact object."""
    rows = []
    for action in ('read', 'delete'):
        for target, kind in (('doc-a', 'public'), ('doc-b', 'public'), ('doc-c', 'private')):
            rows.append({'id': f'{action}:{target}',
                         'fields': {'method': 'POST', 'action': action,
                                    'visibility': kind, 'object': target},
                         'targets': {'decision': 'DENY' if action == 'delete' and kind == 'private' else 'ALLOW',
                                     'binding': [action, target]}})
    return {'schema': SCHEMA, 'scope': {'system': 'example-document-interface',
            'revision': '1', 'policy_revision': '1', 'observation_schema': '1',
            'domain': 'six synthetic declared cases'}, 'current': ['method'],
            'problem': {'costs': {'method': 1, 'action': 1, 'visibility': 4, 'object': 2},
                        'obligations': [
                            {'name': 'policy', 'phase': 'pre_action', 'available': ['method', 'action', 'visibility'],
                             'targets': ['decision'], 'cases': rows},
                            {'name': 'binding', 'phase': 'retrospective', 'available': ['method', 'action', 'object'],
                             'targets': ['binding'], 'cases': rows}]}}


def _validate(manifest):
    if type(manifest) is not dict or set(manifest) != {'schema', 'scope', 'current', 'problem'} or manifest['schema'] != SCHEMA:
        raise ValueError('expected rac-design-input-1 with scope, current, problem')
    scope = manifest['scope']
    if type(scope) is not dict or set(scope) != SCOPE_KEYS or any(type(v) is not str or not v.strip() for v in scope.values()):
        raise ValueError('scope requires system, revision, policy_revision, observation_schema and domain strings')
    # Strict finite JSON including values outside the selected projection.
    digest = _digest(manifest)
    names, costs, _, _ = _input(manifest['problem'])
    current = manifest['current']
    if type(current) is not list or any(type(f) is not str or f not in names for f in current) or len(set(current)) != len(current):
        raise ValueError('current must list unique declared cost blocks')
    return digest, costs


def _report(manifest, certificate, digest, costs):
    def evaluate(selected):
        return [{'name': o['name'], 'phase': o['phase'],
                 **project(o['cases'], [f for f in o['available'] if f in selected], o['targets'])}
                for o in manifest['problem']['obligations']]
    current = sorted(manifest['current'])
    baseline = evaluate(current)
    sufficient = all(o['sufficient'] for o in baseline)
    selected = certificate['selected']
    status = ('NO_SUFFICIENT_DESIGN' if selected is None else
              'CURRENT_SUFFICIENT' if sufficient else 'REDESIGN_REQUIRED')
    return {'schema': REPORT, 'manifest_sha256': digest, 'scope': manifest['scope'],
            'status': status, 'authorization': False,
            'current': {'selected': current, 'cost': sum(costs[f] for f in current), 'obligations': baseline},
            'proposed': None if selected is None else {'selected': selected, 'cost': certificate['cost'],
                      'obligations': evaluate(selected)}, 'certificate': certificate}


def check_design(manifest):
    digest, costs = _validate(manifest)
    certificate = refine(manifest['problem'])
    if not verify_refinement(manifest['problem'], certificate):
        raise RuntimeError('internal refinement verification failed')
    return _report(manifest, certificate, digest, costs)


def verify_design(manifest, report):
    """Validate a report against independently supplied input; never synthesize."""
    digest, costs = _validate(manifest)
    if type(report) is not dict or not verify_refinement(manifest['problem'], report.get('certificate')):
        return False
    expected = _report(manifest, report['certificate'], digest, costs)
    try:
        return _encode(report) == _encode(expected)
    except (TypeError, ValueError):
        return False
