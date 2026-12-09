"""Experimental in-process recertification for authoritative, ordered row edits.

The session owns its input. No external snapshot completeness or persistence claim.
Exported certificates retain the design certificate format and require independent verification.
"""
from collections import OrderedDict
from copy import deepcopy
import hashlib
from .core import canonical
from .projection import _prepare
from .refinement import _input, _subsets


class _Partition:
    def __init__(self, indices):
        self.indices = indices
        self.groups = {}
        self.conflicts = set()

    def change(self, ident, row, add):
        x, y = row
        key = tuple(x[i] for i in self.indices)
        if add:
            self.groups.setdefault(key, {}).setdefault(y, set()).add(ident)
        else:
            g = self.groups[key]
            g[y].remove(ident)
            if not g[y]: del g[y]
            if not g: del self.groups[key]
        if len(self.groups.get(key, {})) > 1: self.conflicts.add(key)
        else: self.conflicts.discard(key)

    def pair(self):
        if not self.conflicts: return None
        g = self.groups[min(self.conflicts)]
        a,b = sorted(g)[:2]
        return min(g[a]), min(g[b])


class Session:
    """Single-owner, single-threaded session with bounded lazy projection indexes.

    apply() takes complete before/after rows (None for insert/delete) and a revision
    lease. All validation happens before mutation; a failed validation is atomic.
    Changes to schema/obligation availability require a fresh Session.
    """
    def __init__(self, problem, max_indexes=32):
        if type(max_indexes) is not int or not 1 <= max_indexes <= 256:
            raise ValueError('max_indexes must be 1..256')
        p = deepcopy(problem)
        self._names,self._costs,prepared,_ = _input(p)
        self._meta = {n:{k:v for k,v in e[0].items() if k!='cases'} for n,e in prepared.items()}
        self._raw = {n:{r['id']:r for r in e[0]['cases']} for n,e in prepared.items()}
        self._rows = {n:dict(zip(e[1],zip(e[2],e[3]))) for n,e in prepared.items()}
        self._pool = _subsets(self._names,self._costs)
        self._indexes = OrderedDict()
        self._limit = max_indexes
        self._revision = 0
        self._witnesses = []
        self._stats = dict(index_build_rows=0,index_update_rows=0,index_hits=0,index_misses=0,evictions=0,edits=0,solves=0)

    @property
    def revision(self): return self._revision

    def statistics(self): return {**self._stats,'resident_indexes':len(self._indexes)}

    def snapshot(self):
        return deepcopy(self._snapshot())

    def _snapshot(self):
        return dict(costs=self._costs,obligations=[{**m,'cases':list(self._raw[n].values())} for n,m in self._meta.items()])

    def apply(self, expected_revision, edits):
        if type(expected_revision) is not int or expected_revision != self._revision: raise ValueError('revision mismatch')
        if not isinstance(edits,list) or not edits: raise ValueError('nonempty edit list required')
        pending=[]; seen=set(); counts={n:len(r) for n,r in self._raw.items()}
        for e in edits:
            if not isinstance(e,dict) or set(e)!={'obligation','id','before','after'}: raise ValueError('invalid edit')
            n,i=e['obligation'],e['id']
            if type(n) is not str or n not in self._raw or type(i) is not str or not i or (n,i) in seen: raise ValueError('invalid or repeated edit identity')
            seen.add((n,i)); before,after=e['before'],deepcopy(e['after']); actual=self._raw[n].get(i)
            if canonical(before)!=canonical(actual) or (actual is None and after is None): raise ValueError('before image mismatch or empty edit')
            new=None
            if after is not None:
                if not isinstance(after,dict) or after.get('id')!=i: raise ValueError('after identity mismatch')
                m=self._meta[n]; _,xs,ys=_prepare([after],m['available'],m['targets']); canonical(after);new=(xs[0],ys[0])
            counts[n]+=int(after is not None)-int(actual is not None)
            pending.append((n,i,after,new))
        if min(counts.values())<1: raise ValueError('obligations must remain nonempty')
        for n,i,after,new in pending:
            old=self._rows[n].get(i)
            for (name,_),idx in self._indexes.items():
                if name!=n: continue
                if old is not None: idx.change(i,old,False);self._stats['index_update_rows']+=1
                if new is not None: idx.change(i,new,True);self._stats['index_update_rows']+=1
            if new is None: del self._raw[n][i];del self._rows[n][i]
            else: self._raw[n][i]=after;self._rows[n][i]=new
        self._revision+=1;self._stats['edits']+=len(pending)

    def _pair(self,n,fs):
        av=self._meta[n]['available']; indices=tuple(i for i,f in enumerate(av) if f in fs); key=(n,indices)
        if key in self._indexes:
            self._stats['index_hits']+=1;self._indexes.move_to_end(key)
        else:
            self._stats['index_misses']+=1; idx=_Partition(indices)
            for i,r in self._rows[n].items(): idx.change(i,r,True)
            self._stats['index_build_rows']+=len(self._rows[n]);self._indexes[key]=idx
            if len(self._indexes)>self._limit: self._indexes.popitem(last=False);self._stats['evictions']+=1
        return self._indexes[key].pair()

    def _witness(self,n,a,b):
        rows=self._rows[n]
        if a not in rows or b not in rows: return None
        x,y=rows[a];u,v=rows[b]
        if y==v:return None
        return dict(obligation=n,cases=[a,b],separators=sorted(f for f,i,j in zip(self._meta[n]['available'],x,u) if i!=j))

    def certify(self):
        """Return a standard detached design certificate; digest export is full-snapshot work."""
        return self._certify()

    def _certify(self, transition_digest=None):
        self._stats['solves']+=1
        ws=[];seen=set()
        def add(w):
            key=(w['obligation'],tuple(sorted(w['cases'])))
            if key not in seen: ws.append(w);seen.add(key)
        def finish(fs,cost):
            self._witnesses=deepcopy(ws)
            return dict(schema='rac-refinement-1',problem_sha256=(hashlib.sha256(canonical(self._snapshot()).encode()).hexdigest() if transition_digest is None else transition_digest),status='SUFFICIENT' if fs is not None else 'INSUFFICIENT',selected=list(fs) if fs is not None else None,cost=cost,witnesses=ws,rounds=len(ws)+int(fs is not None))
        for w in self._witnesses:
            w=self._witness(w['obligation'],*w['cases'])
            if w is None:continue
            add(w)
            if not w['separators']:return finish(None,None)
        pool=[p for p in self._pool if all(set(w['separators']).intersection(p[2]) for w in ws)]
        while True:
            cost,_,fs=pool[0]; selected=set(fs)
            for n in self._meta:
                pair=self._pair(n,selected)
                if pair is not None:
                    w=self._witness(n,*pair);assert w is not None;break
            else:return finish(fs,cost)
            add(w);sep=set(w['separators'])
            if not sep:return finish(None,None)
            pool=[p for p in pool if sep.intersection(p[2])]
