"""Reanalyse a supplied frozen G5 contract file; no network or source reconstruction."""
import argparse, hashlib, json, re
from pathlib import Path
from collections import Counter
EXPECTED = {'azure': (159, 414, 9, 168), 'github': (18, 87, 8, 26),
            'cloudflare': (1, 3466, 1, 2)}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def load(path):
    def unique(pairs):
        out = {}
        for k, v in pairs:
            require(k not in out, 'duplicate JSON key')
            out[k] = v
        return out
    return json.loads(Path(path).read_text(encoding='utf-8'), object_pairs_hook=unique, parse_constant=lambda v: (_ for _ in ()).throw(ValueError('nonfinite JSON')))


def policy(identity):
    # Separate implementation: character-class transition via regular expression.
    words = re.split(r'[^a-zA-Z0-9]+', re.sub(r'(?<=[a-z0-9])(?=[A-Z])', ' ', identity))
    require(identity.isascii(), 'non-ASCII identity outside the frozen tokenizer domain')
    return 'DENY' if {'delete', 'remove', 'cancel'} & {w.lower() for w in words} else 'ALLOW'


def census(contracts, cases):
    require(set(contracts) == set(EXPECTED), 'unexpected corpus family')
    expected_rows = {}
    result = {}
    witnesses = []
    for family, parents in sorted(contracts.items()):
        c = Counter()
        for parent, spec in sorted(parents.items()):
            domain = spec['domain']; denied = spec['denied']
            require(bool(domain) and len(set(domain)) == len(domain), 'invalid membership list')
            require(len(set(denied)) == len(denied) and set(denied) <= set(domain), 'invalid denied set')
            groups = {'ALLOW': [], 'DENY': []}
            for j, identity in enumerate(domain):
                subject = identity.split('=', 1)[1] if family == 'github' else identity
                label = policy(subject)
                require((identity in denied) == (label == 'DENY'), f'label mismatch: {family}/{parent}/{j}')
                groups[label].append(identity)
                expected_rows[f'{family}/{parent}/{j}'] = {'fields': {'platform': family, 'parent': [family,parent], 'operation': identity}, 'decisions': {'P_DEL': label}}
            mixed = bool(groups['ALLOW'] and groups['DENY'])
            c.update(parents=1, memberships=len(domain), mixed=int(mixed), minimum_classes=1+int(mixed), allow=len(groups['ALLOW']), deny=len(groups['DENY']), homogeneous_multi=int(not mixed and len(domain)>1))
            if mixed:
                witnesses.append({'family':family,'parent':parent,'allow':min(groups['ALLOW']),'deny':min(groups['DENY'])})
        require(tuple(c[k] for k in ('parents','memberships','mixed','minimum_classes')) == EXPECTED[family], f'corpus count mismatch: {family}')
        result[family] = dict(c)
    observed = {}
    for row in cases:
        require(row['id'] not in observed, 'duplicate derived case ID')
        observed[row['id']] = {k: row[k] for k in ('fields','decisions')}
    require(observed == expected_rows, 'derived cases differ from independent census')
    require(result['azure']['homogeneous_multi']==56 and result['cloudflare']['deny']==450, 'positive control mismatch')
    require(len(witnesses)==18 and len(observed)==3967, 'unexpected corpus total')
    return {'families':result,'labels_matched':len(observed),'mixed_witnesses':witnesses,
            'scope':'frozen extracted contracts; no upstream extraction or original G6 runtime executed'}


def git_blob(path):
    b = Path(path).read_bytes()
    return hashlib.sha1(b'blob '+str(len(b)).encode('ascii')+b'\0'+b).hexdigest()


def check_runner(path, manifest):
    path = Path(path)
    errors = []
    for name, expected in sorted(manifest['files'].items()):
        p = path / name
        if not p.is_file(): errors.append({'path':name,'problem':'missing'})
        elif git_blob(p) != expected: errors.append({'path':name,'problem':'blob mismatch'})
    return {'status':'ENTRY_POINTS_MATCH' if not errors else 'MISMATCH', 'checked':len(manifest['files']), 'errors':errors,
            'scope':'listed entry points only; not an execution or complete checkout attestation'}


FROZEN_CANONICAL_SHA256 = '3fc0e6047014c4ede15bc6141565bdb0db4ecd54d38dc8b63be5d63696c40ad7'

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('contracts',nargs='?',type=Path)
    p.add_argument('--check-original-runner',type=Path)
    a=p.parse_args()
    if bool(a.contracts)==bool(a.check_original_runner):p.error('choose contracts or --check-original-runner')
    if a.check_original_runner:
        r=check_runner(a.check_original_runner,load(Path(__file__).with_name('original_runner.json')))
        print(json.dumps(r,sort_keys=True,indent=2));return int(bool(r['errors']))
    c=load(a.contracts)
    raw=json.dumps(c,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
    require(hashlib.sha256(raw).hexdigest()==FROZEN_CANONICAL_SHA256,'not the preserved G5 contract content')
    rows=[]
    for family, parents in sorted(c.items()):
        for parent,spec in sorted(parents.items()):
            for j,identity in enumerate(spec['domain']):
                rows.append(dict(id=f'{family}/{parent}/{j}',fields=dict(platform=family,parent=[family,parent],operation=identity),decisions={'P_DEL':policy(identity.split('=',1)[1] if family=='github' else identity)}))
    result=census(c,rows)
    from rac_conformance import analyze
    projection=analyze(rows,['parent'],['P_DEL'])
    require(projection['groups']==178 and projection['minimum_refinement_groups']==196,'core projection mismatch')
    result['core_projection']={k:projection[k] for k in ('groups','minimum_refinement_groups','min_vector_errors')}
    result['source_reconstruction']='NOT_RUN'
    print(json.dumps(result,sort_keys=True,indent=2));return 0

if __name__=='__main__':raise SystemExit(main())
