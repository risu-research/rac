"""Experimental checkpoint-relative proofs, with an independent stateful verifier.

A trusted complete checkpoint and authoritative ordered edits are required. A
chain commitment is not a detached snapshot digest or proof of source completeness.
"""
from collections import Counter
from copy import deepcopy
from hashlib import sha256
from itertools import combinations
from .core import canonical
from .projection import _prepare
from .refinement import _input, verify_refinement
from .session import Session


def _hash(value):
    return sha256(canonical(value).encode('utf-8')).hexdigest()


def checkpoint(problem):
    return _hash(['rac-transition-checkpoint-1', problem])


def advance(parent, revision, edits):
    return _hash(['rac-transition-step-1', parent, revision, edits])


class TransitionIssuer:
    """Single-owner producer; detached export remains available through Session."""
    def __init__(self, problem):
        self._session = Session(problem)
        self.commitment = checkpoint(problem)

    def step(self, edits):
        revision = self._session.revision + 1
        parent = self.commitment
        digest = advance(parent, revision, edits)
        self._session.apply(revision-1, edits)
        c = self._session._certify(digest)
        self.commitment = digest
        return dict(schema='rac-transition-1', parent=parent, revision=revision,
                    commitment=digest, status=c['status'], selected=c['selected'],
                    cost=c['cost'], witnesses=c['witnesses'])


class TransitionVerifier:
    """Independently track counts, not issuer indexes or optimization state.

    accept() receives authoritative edits separately from the candidate proof.
    Rejected proof or edit leaves verified state unchanged. Single-threaded,
    in-memory; restart from a verified checkpoint, not from a naked chain hash.
    """
    def __init__(self, problem, certificate):
        if not verify_refinement(problem, certificate):
            raise ValueError('invalid checkpoint certificate')
        _, costs, obs, _ = _input(problem)
        self._costs = dict(costs)
        self._meta = {n:(tuple(e[0]['available']),tuple(e[0]['targets'])) for n,e in obs.items()}
        self._rows = {(n,r['id']):(canonical(r),x,y) for n,e in obs.items()
                      for r,x,y in zip(e[0]['cases'],e[2],e[3])}
        self._sizes = {n:len(e[1]) for n,e in obs.items()}
        self.commitment = checkpoint(problem)
        self.revision = 0
        self._selected = None if certificate['selected'] is None else tuple(certificate['selected'])
        self._groups = self._build(self._selected, {}) if self._selected is not None else {}
        self.last_work = {'projection_rows':len(self._rows) if self._selected is not None else 0,'witnesses':len(certificate['witnesses']),'rebuilt':True}

    def _key(self, ident, row, selected):
        n=ident[0]; av=self._meta[n][0]
        return n,tuple(v for f,v in zip(av,row[1]) if f in selected)

    def _build(self, selected, changes):
        groups = {}
        def add(i,r):
            if r is not None: groups.setdefault(self._key(i,r,selected),Counter())[r[2]] += 1
        for i,r in self._rows.items(): add(i,changes.get(i,r))
        for i,r in changes.items():
            if i not in self._rows: add(i,r)
        return groups

    def _parse(self, edits):
        if not isinstance(edits,list) or not edits: raise ValueError('nonempty edits required')
        changes={}; sizes=dict(self._sizes)
        for e in edits:
            if not isinstance(e,dict) or set(e)!={'obligation','id','before','after'}: raise ValueError('invalid edit')
            n,i=e['obligation'],e['id']; k=(n,i)
            if type(n) is not str or n not in self._meta or type(i) is not str or not i or k in changes: raise ValueError('invalid edit identity')
            old=self._rows.get(k); new=e['after']
            if canonical(e['before'])!=(old[0] if old else 'null') or (old is None and new is None): raise ValueError('before mismatch')
            if new is None: changes[k]=None
            else:
                if not isinstance(new,dict) or new.get('id')!=i: raise ValueError('after identity mismatch')
                av,ts=self._meta[n]; _,xs,ys=_prepare([new],av,ts)
                changes[k]=(canonical(new),xs[0],ys[0])
            sizes[n]+=int(new is not None)-int(old is not None)
        if min(sizes.values())<1: raise ValueError('empty obligation')
        return changes,sizes

    def _lower_bound(self, cost, constraints):
        names=sorted(self._costs)
        for k in range(len(names)+1):
            for s in combinations(names,k):
                if sum(self._costs[f] for f in s)<cost and all(w.intersection(s) for w in constraints): return False
        return True

    def accept(self, edits, proof):
        try:
            if not isinstance(proof,dict) or set(proof)!={'schema','parent','revision','commitment','status','selected','cost','witnesses'}: return False
            if proof['schema']!='rac-transition-1' or proof['parent']!=self.commitment or type(proof['revision']) is not int or proof['revision']!=self.revision+1: return False
            digest=advance(self.commitment,proof['revision'],edits)
            if proof['commitment']!=digest: return False
            changes,sizes=self._parse(edits)
            ws=proof['witnesses']; constraints=[]
            if not isinstance(ws,list): return False
            for w in ws:
                if not isinstance(w,dict) or set(w)!={'obligation','cases','separators'}: return False
                n=w['obligation']; pair=w['cases']
                if n not in self._meta or not isinstance(pair,list) or len(pair)!=2 or any(type(i) is not str for i in pair) or pair[0]==pair[1]: return False
                a,b=(changes.get((n,i),self._rows.get((n,i))) for i in pair)
                if a is None or b is None or a[2]==b[2]: return False
                sep=sorted(f for f,x,y in zip(self._meta[n][0],a[1],b[1]) if x!=y)
                if w['separators']!=sep: return False
                constraints.append(set(sep))
            selected=proof['selected']; cost=proof['cost']; rebuild=False; work=0; updates={}
            if proof['status']=='INSUFFICIENT':
                if selected is not None or cost is not None or not constraints or all(constraints): return False
                selected=None; groups={};rebuild=True
            elif proof['status']=='SUFFICIENT':
                if not isinstance(selected,list) or any(type(f) is not str for f in selected) or selected!=sorted(set(selected)) or not set(selected)<=self._costs.keys() or type(cost) is not int or cost!=sum(self._costs[f] for f in selected): return False
                if not all(w.intersection(selected) for w in constraints) or not self._lower_bound(cost,constraints): return False
                selected=tuple(selected)
                if selected!=self._selected:
                    groups=self._build(selected,changes); work=sum(sizes.values());rebuild=True
                    if any(len(c)>1 for c in groups.values()): return False
                else:
                    groups=self._groups
                    for i,new in changes.items():
                        for r,sign in ((self._rows.get(i),-1),(new,1)):
                            if r is None: continue
                            key=self._key(i,r,selected)
                            if key not in updates: updates[key]=groups.get(key,Counter()).copy()
                            c=updates[key]; c[r[2]]+=sign; work+=1
                            if c[r[2]]==0: del c[r[2]]
                    if any(len(c)>1 or any(v<0 for v in c.values()) for c in updates.values()): return False
            else: return False
        except (TypeError,ValueError,KeyError,IndexError,AttributeError,OverflowError):
            return False
        # Commit only after every check succeeds. Untouched buckets were already verified.
        for k,r in changes.items():
            if r is None: del self._rows[k]
            else: self._rows[k]=r
        for k,c in updates.items():
            if c: groups[k]=c
            else: groups.pop(k,None)
        self._groups=groups;self._selected=selected;self._sizes=sizes
        self.commitment=digest;self.revision=proof['revision']
        self.last_work={'projection_rows':work,'witnesses':len(ws),'rebuilt':rebuild}
        return True
