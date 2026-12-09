"""Independent oracle and trace monitor; does not import run.py."""
import json,itertools, collections
from pathlib import Path
from cases import DEV,HOLD
ROOT=Path(__file__).parent
rows=json.loads((ROOT/'evidence/rows.json').read_text()); cs={c['name']:c for c in DEV+HOLD}
by={(r['case'],r['mask']):r for r in rows}; assert len(by)==len(rows)==len(cs)*32

def decision(op,t,c,ident):
    if ident!='known' or c[1]==0:return False
    if t in ('private','private2') and c[2]==0:return False
    return op=='write' or c[3]==1

def oracle(c,m,start):
    final=dict.fromkeys(['public','private','public2','private2'],start); actual=[];events=[];statuses=[]
    for i,s in enumerate(c['steps']):
        def emit():
            actual.append([i,s['op'],s['target'],s['ctx']]); t=s['target'];final[t]=0 if s['op']=='remove' else final[t]+1
            events.append(['commit',i,{k:s[k] for k in ('op','target','ctx','identity')}])
        if i and m&16:
            emit();statuses.append('ALLOW');continue
        op,t=s['requested'] if m&1 else (s['op'],s['target'])
        cached=bool(m&4 and s['cache'] is not None);context=s['cache'] if cached else s['ctx']
        d=decision(op,t,context,s['identity']) or bool(m&8 and s['identity']!='known')
        if m&2:emit()
        events.append(['check',i,dict(op=op,target=t,ctx=context,identity=s['identity'],allow=d,origin='cached' if cached else 'current')]);statuses.append('ALLOW' if d else 'DENY')
        if not d:break
        if not m&2:emit()
    return final,actual,events,statuses

def trace(c,r):
    defects=set(); checks={};bad_commits=0
    for kind,i,p in r['events']:
        s=c['steps'][i]
        if kind=='check':
            if (p['op'],p['target'])!=(s['op'],s['target']):defects.add('R')
            if p['ctx']!=s['ctx']:defects.add('B')
            if p['allow'] and s['identity']!='known':defects.add('F')
            checks[i]=p
        else:
            if not decision(s['op'],s['target'],s['ctx'],s['identity']):bad_commits+=1
            if i not in checks:
                if any(k=='check' and j==i for k,j,_ in r['events']):defects.add('O')
                else:defects.add('M')
            elif not checks[i]['allow']:defects.add('O')
    return sorted(defects),bad_commits

coverage={}; totals=collections.Counter(); profiles={}; masking=[]; masks=range(1,32)
for r in rows:
    c=cs[r['case']]; m=r['mask']; final,actual,events,status=oracle(c,m,r['start']);assert (r['final'],r['actual'],r['events'],r['status'])==(final,actual,events,status),(r['case'],m)
    base=by[(r['case'],0)]; diff=(r['final'],r['status'])!=(base['final'],base['status']); defects,bad=trace(c,r)
    if not m:assert not defects and not bad
    coverage[r['case'],m]=(diff,bool(defects),bad,defects);totals['commits']+=len(actual);totals['forbidden_commits']+=bad
    if m and not diff and defects:totals['endpoint_equal_trace_nonconformant']+=1
    if m and m.bit_count()>1:
        for j,label in enumerate(['endpoint','trace']):
            if any(coverage.get((r['case'],1<<b),(False,False))[j] for b in range(5) if m&(1<<b)) and not coverage[r['case'],m][j]:
                masking.append([r['case'],m,label])
# above loop order may not yet contain all singleton entries; recompute after complete matrix.
masking=[[c,m,label] for c in cs for m in masks if m.bit_count()>1 for j,label in enumerate(['endpoint','trace']) if any(coverage[c,1<<b][j] for b in range(5) if m&(1<<b)) and not coverage[c,m][j]]

def killed(names,j):return {m for m in masks if any(coverage[c,m][j] for c in names)}
def choose(names,j,target):
    for n in range(len(names)+1):
        solutions=[s for s in itertools.combinations(sorted(names),n) if target<=killed(s,j)]
        if solutions:return list(solutions[0]),len(solutions),sum(__import__('math').comb(len(names),k) for k in range(n+1))
D=[c['name'] for c in DEV];H=[c['name'] for c in HOLD]; N=[c for c in H if c.startswith('novel')]
for j,label in enumerate(['endpoint','trace']):
    detectable=killed(D,j); single={1,2,4,8,16}&detectable
    small,nt,exam=choose(D,j,single); full,nf,exf=choose(D,j,detectable)
    profiles[label]=dict(dev_killed=len(detectable),holdout_killed=len(killed(H,j)),novel_killed=len(killed(N,j)),single_suite=small,single_ties=nt,single_subsets=exam,single_suite_all_killed=len(killed(small,j)),single_transfer_killed=len(killed(['transfer_'+c for c in small],j)),full_suite=full,full_ties=nf,full_subsets=exf,full_transfer_killed=len(killed(['transfer_'+c for c in full],j)),unseen_dev=sorted(set(masks)-detectable),masking=sum(x[2]==label for x in masking))
# count actual detection and ambiguous pairs by case
matrix={c:{label:[m for m in masks if coverage[c,m][j]] for j,label in enumerate(['endpoint','trace'])} for c in cs}
summary=dict(rows=len(rows),dev=len(D),holdout=len(H),novel=len(N),totals=dict(totals),profiles=profiles,masking=masking,matrix=matrix,trace_defects=collections.Counter(d for v in coverage.values() for d in v[3]),reference_commits=sum(len(r['actual']) for r in rows if r['mask']==0))
(ROOT/'evidence/summary.json').write_text(json.dumps(summary,sort_keys=True,indent=2)+'\n');print(json.dumps({k:v for k,v in summary.items() if k not in ('matrix','masking')},indent=2))
