"""Counterexample-guided shared static observation design over finite obligations."""
import hashlib
from itertools import combinations
from .core import canonical
from .projection import _prepare, project


def _input(problem):
    if not isinstance(problem,dict) or set(problem)!={'costs','obligations'}:
        raise ValueError('expected costs and obligations')
    costs=problem['costs']; obs=problem['obligations']
    if not isinstance(costs,dict) or len(costs)>16 or any(type(k) is not str or not k or type(v) is not int or v<0 for k,v in costs.items()):
        raise ValueError('up to 16 named blocks with nonnegative integer costs')
    if not isinstance(obs,list) or not obs: raise ValueError('nonempty obligations required')
    names=sorted(costs); prepared={}
    for o in obs:
        if not isinstance(o,dict) or set(o)!={'name','phase','available','targets','cases'}: raise ValueError('invalid obligation')
        n=o['name']; phase=o['phase']; av=o['available']
        if type(n) is not str or not n or n in prepared or phase not in ('pre_action','retrospective'):
            raise ValueError('unique obligation name and declared phase required')
        ids,xs,ys=_prepare(o['cases'],av,o['targets'])
        if not set(av)<=set(names): raise ValueError('unknown available block')
        prepared[n]=(o,ids,xs,ys)
    return names,costs,prepared,hashlib.sha256(canonical(problem).encode('utf-8')).hexdigest()


def _subsets(names,costs):
    return sorted((sum(costs[f] for f in fs),len(fs),fs) for k in range(len(names)+1) for fs in combinations(names,k))


def _witness(n,entry,selected):
    o,ids,xs,ys=entry; av=o['available']; idx=[i for i,f in enumerate(av) if f in selected]; seen={}
    for j,(x,y) in enumerate(zip(xs,ys)):
        key=tuple(x[i] for i in idx)
        if key not in seen: seen[key]=j; continue
        i=seen[key]
        if ys[i]!=y:
            return {'obligation':n,'cases':[ids[i],ids[j]],'separators':sorted(f for k,f in enumerate(av) if xs[i][k]!=x[k])}
    return None


def refine(problem):
    """One exact optimum; ties ordered by cardinality then lexical order."""
    names,costs,prepared,digest=_input(problem)
    pool=_subsets(names,costs); witnesses=[]; rounds=0
    while True:
        cost,_,fs=pool[0]; selected=set(fs); rounds+=1
        w=next((w for n,e in prepared.items() if (w:=_witness(n,e,selected)) is not None),None)
        if w is None:
            return {'schema':'rac-refinement-1','problem_sha256':digest,'status':'SUFFICIENT','selected':list(fs),'cost':cost,'witnesses':witnesses,'rounds':rounds}
        witnesses.append(w); sep=set(w['separators'])
        if not sep:
            return {'schema':'rac-refinement-1','problem_sha256':digest,'status':'INSUFFICIENT','selected':None,'cost':None,'witnesses':witnesses,'rounds':rounds}
        pool=[p for p in pool if sep.intersection(p[2])]


def verify_refinement(problem, certificate):
    """Check witnesses and lower bound without invoking the synthesis algorithm."""
    try:
        names,costs,prepared,digest=_input(problem); c=certificate
        if not isinstance(c,dict) or set(c)!={'schema','problem_sha256','status','selected','cost','witnesses','rounds'} or c['schema']!='rac-refinement-1' or c['problem_sha256']!=digest: return False
        ws=c['witnesses']; constraints=[]
        if not isinstance(ws,list) or type(c['rounds']) is not int or c['rounds']<1: return False
        for w in ws:
            if not isinstance(w,dict) or set(w)!={'obligation','cases','separators'}: return False
            o,ids,xs,ys=prepared[w['obligation']]; pair=w['cases']
            if not isinstance(pair,list) or len(pair)!=2 or pair[0]==pair[1]: return False
            i,j=(ids.index(v) for v in pair)
            if ys[i]==ys[j]: return False
            actual=sorted(f for k,f in enumerate(o['available']) if xs[i][k]!=xs[j][k])
            if w['separators']!=actual: return False
            constraints.append(set(actual))
        if c['status']=='INSUFFICIENT':
            return c['selected'] is None and c['cost'] is None and c['rounds']==len(ws) and bool(constraints) and not constraints[-1] and all(constraints[:-1])
        if c['status']!='SUFFICIENT' or c['rounds']!=len(ws)+1: return False
        fs=c['selected']
        if not isinstance(fs,list) or fs!=sorted(set(fs)) or not set(fs)<=set(names) or type(c['cost']) is not int or c['cost']!=sum(costs[f] for f in fs): return False
        if not all(s.intersection(fs) for s in constraints): return False
        for o,_,_,_ in prepared.values():
            if not project(o['cases'],[f for f in o['available'] if f in fs],o['targets'])['sufficient']: return False
        # Check exact cost lower bound, not the claimed search history or tie choice.
        for k in range(len(names)+1):
            for sub in combinations(names,k):
                if sum(costs[f] for f in sub)<c['cost'] and all(s.intersection(sub) for s in constraints): return False
        return True
    except (ValueError,TypeError,KeyError,IndexError,AttributeError):
        return False
