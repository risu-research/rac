"""A new finite observation problem using Python's actual ZIP member API.
Only temporary synthetic archives are read; no extraction or third-party archive.
"""
import itertools
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import warnings
from zipfile import ZipFile
from rac_conformance.design import check_design, verify_design


def run():
    names = ('public.txt', 'private.txt')
    rows = []
    designs = []
    for order in itertools.product((0, 1), repeat=2):
        layout = [(name, occurrence) for name, first in zip(names, order)
                  for occurrence in (first, 1-first)]
        with TemporaryDirectory() as tmp:
            archive = Path(tmp) / 'sample.zip'
            with warnings.catch_warnings():
                warnings.filterwarnings('ignore', message='Duplicate name:', category=UserWarning)
                with ZipFile(archive, 'w') as z:
                    for name, occurrence in layout:
                        z.writestr(name, f'{name}:{occurrence}')
            with ZipFile(archive) as z:
                members = z.infolist()
                cases = []
                for position, (name, occurrence) in enumerate(layout):
                    expected = f'{name}:{occurrence}'
                    actual = z.read(members[position]).decode()
                    if actual != expected:
                        raise RuntimeError('explicit member differs from frozen ground truth')
                    cases.append(dict(id=str(position), fields=dict(name=name, ordinal=position % 2),
                                      targets=dict(policy='ALLOW' if name == names[0] else 'DENY', binding=expected)))
                    for method, selector in [('name', name), ('member', members[position])]:
                        observed = z.read(selector).decode()
                        rows.append(dict(order=list(order), expected=expected, actual=observed,
                                         method=method, exact=observed == expected,
                                         policy_preserved=observed.split(':')[0] == name))
                for target in ('policy', 'binding'):
                    manifest = dict(schema='rac-design-input-1', scope=dict(system='zipfile',revision='fixed-archive',
                        policy_revision='1',observation_schema='1',domain=str(order)), current=['name'],
                        problem=dict(costs=dict(name=1,ordinal=1),obligations=[dict(name=target,phase='pre_action',
                        available=['name','ordinal'],targets=[target],cases=cases)]))
                    report = check_design(manifest)
                    if not verify_design(manifest, report):
                        raise RuntimeError('certificate rejected')
                    designs.append(dict(order=list(order), target=target,
                        current_errors=report['current']['obligations'][0]['min_errors'],
                        selected=report['proposed']['selected'],cost=report['proposed']['cost']))
    counts = {method:dict(reads=sum(r['method']==method for r in rows),
              exact=sum(r['method']==method and r['exact'] for r in rows),
              policy_preserved=sum(r['method']==method and r['policy_preserved'] for r in rows))
              for method in ('name','member')}
    if counts != {'name':{'reads':16,'exact':8,'policy_preserved':16},
                  'member':{'reads':16,'exact':16,'policy_preserved':16}}:
        raise RuntimeError('unexpected baseline outcome')
    for d in designs:
        if d['target']=='policy': expected=(0,['name'],1)
        else: expected=(2,['name','ordinal'],2)
        if (d['current_errors'],d['selected'],d['cost'])!=expected:
            raise RuntimeError('unexpected design')
    return dict(counts=counts, designs=designs, rows=rows,
                scope='fixed synthetic archives; ordinal is within-name insertion order, not stable across revisions')

if __name__ == '__main__':
    print(json.dumps(run(), indent=2, sort_keys=True))
