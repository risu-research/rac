"""Incremental finite observation design; emit a fresh standard design certificate."""
from .refinement import _input, _subsets, _witness, verify_refinement


def _projected(entry, selected):
    o, ids, xs, ys = entry
    fs = sorted(set(o['available']) & set(selected))
    ix = [o['available'].index(f) for f in fs]
    return (o['phase'], tuple(o['targets']), tuple(fs),
            sorted((i, tuple(x[k] for k in ix), y) for i, x, y in zip(ids,xs,ys)))


def recertify(old_problem, old_certificate, problem):
    """Verify prior proof; transport only revalidated evidence; optimize new input.

    Returned counters describe synthesis work, not total end-to-end time. A caller
    can independently verify the returned certificate using verify_refinement.
    """
    if not verify_refinement(old_problem, old_certificate):
        raise ValueError('invalid prior refinement certificate')
    _, _, old, _ = _input(old_problem)
    names, costs, new, digest = _input(problem)
    ids_index = {n:{v:i for i,v in enumerate(e[1])} for n,e in new.items()}
    stats = dict(prior_witnesses=len(old_certificate['witnesses']), retained=0,
                 rewritten=0, dropped=0, new_witnesses=0, candidate_scans=0,
                 candidate_scan_rows=0, positive_reuses=0, positive_reuse_rows=0,
                 projection_comparison_rows=0, candidate_rounds=0)
    ws=[]; seen=set(); positive={}
    def add(w):
        key=(w['obligation'],tuple(sorted(w['cases'])),tuple(w['separators']))
        if key in seen: return False
        seen.add(key); ws.append(w); return True
    def result(fs,cost):
        ok=fs is not None
        stats['prior_unprocessed']=stats['prior_witnesses']-stats['retained']-stats['rewritten']-stats['dropped']
        return dict(certificate=dict(schema='rac-refinement-1',problem_sha256=digest,
            status='SUFFICIENT' if ok else 'INSUFFICIENT',selected=list(fs) if ok else None,
            cost=cost,witnesses=ws,rounds=len(ws)+int(ok)), statistics=stats)
    for w in old_certificate['witnesses']:
        n=w['obligation']; a,b=w['cases']
        if n not in new or a not in ids_index[n] or b not in ids_index[n]:
            stats['dropped']+=1; continue
        o,ids,xs,ys=new[n]; i,j=ids_index[n][a],ids_index[n][b]
        if ys[i]==ys[j]: stats['dropped']+=1; continue
        sep=sorted(f for k,f in enumerate(o['available']) if xs[i][k]!=xs[j][k])
        v=dict(obligation=n,cases=[a,b],separators=sep)
        if not add(v): stats['dropped']+=1; continue
        stats['retained' if sep==w['separators'] else 'rewritten']+=1
        if not sep:
            return result(None,None)
    if old_certificate['status']=='SUFFICIENT':
        for n in old.keys() & new.keys():
            selected=old_certificate['selected']
            a,b=old[n],new[n]
            stats['projection_comparison_rows']+=len(a[1])+len(b[1])
            if _projected(a,selected)==_projected(b,selected):
                positive[n]=set(b[0]['available']) & set(selected)
    pool=[p for p in _subsets(names,costs) if all(set(w['separators']).intersection(p[2]) for w in ws)]
    while True:
        cost,_,fs=pool[0]; selected=set(fs); stats['candidate_rounds']+=1
        for n,e in new.items():
            if n in positive and positive[n]<=selected:
                stats['positive_reuses']+=1;stats['positive_reuse_rows']+=len(e[1]); continue
            stats['candidate_scans']+=1;stats['candidate_scan_rows']+=len(e[1])
            w=_witness(n,e,selected)
            if w is not None: break
        else:
            return result(fs,cost)
        assert add(w)
        stats['new_witnesses']+=1
        sep=set(w['separators'])
        if not sep: return result(None,None)
        pool=[p for p in pool if sep.intersection(p[2])]
