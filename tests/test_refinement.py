import copy,itertools,random,unittest
from rac_conformance.refinement import refine,verify_refinement


def obligation(name, available, rows, phase='pre_action', targets=('label',)):
    return dict(name=name,phase=phase,available=list(available),targets=list(targets),cases=rows)


def row(i, fields, label):
    return dict(id=str(i),fields=fields,targets={'label':label})


def oracle(p):
    names=sorted(p['costs']); valid=[]
    for k in range(len(names)+1):
        for s in itertools.combinations(names,k):
            if all(all(not all(a['fields'][f]==b['fields'][f] for f in o['available'] if f in s) or all(a['targets'][t]==b['targets'][t] for t in o['targets']) for a,b in itertools.combinations(o['cases'],2)) for o in p['obligations']):
                valid.append((sum(p['costs'][f] for f in s),len(s),s))
    return min(valid) if valid else None


class Refinement(unittest.TestCase):
    def simple(self):
        return dict(costs={'x':1,'y':2,'z':2},obligations=[obligation('one',['x','y'],[row(0,{'x':0,'y':0},'A'),row(1,{'x':1,'y':1},'B')]),obligation('two',['y','z'],[row(0,{'y':0,'z':0},'A'),row(1,{'y':1,'z':1},'B')])])
    def test_reoptimise_not_add_only(self):
        p=self.simple(); old=refine({**p,'obligations':p['obligations'][:1]});new=refine(p)
        self.assertEqual(old['selected'],['x']);self.assertEqual(new['selected'],['y']);self.assertEqual(new['cost'],2);self.assertTrue(verify_refinement(p,new))
    def test_phase_conflict(self):
        rows=[row(0,{'x':0,'y':0},'A'),row(1,{'x':0,'y':1},'B')]; p=dict(costs={'x':1,'y':1},obligations=[obligation('early',['x'],rows)])
        c=refine(p);self.assertEqual(c['status'],'INSUFFICIENT');self.assertEqual(c['witnesses'][-1]['separators'],[]);self.assertTrue(verify_refinement(p,c));self.assertFalse(verify_refinement({**p,'obligations':[obligation('early',['x','y'],rows,'retrospective')]},c))
    def test_mutations(self):
        p=self.simple();c=refine(p)
        for key,value in [('cost',0),('selected',['x']),('selected',['x','y']),('problem_sha256','0'*64),('witnesses',[]),('status','INSUFFICIENT')]:
            d=copy.deepcopy(c);d[key]=value;self.assertFalse(verify_refinement(p,d),key)
        for key,value in [('cases',['0','0']),('separators',['x','z']),('obligation','missing')]:
            d=copy.deepcopy(c);d['witnesses'][0][key]=value;self.assertFalse(verify_refinement(p,d),key)
        # A feasible but more costly solution cannot pass by adjusting its claimed cost.
        d=copy.deepcopy(c);d['selected']=['x','y'];d['cost']=3;self.assertFalse(verify_refinement(p,d))
        d=copy.deepcopy(p);d['obligations'][0]['cases'][0]['targets']['label']='C';self.assertFalse(verify_refinement(d,c))
    def test_empty_constant_zero_cost(self):
        p=dict(costs={'x':0},obligations=[obligation('a',[],[row(0,{},'A')])]);c=refine(p);self.assertEqual(c['selected'],[]);self.assertTrue(verify_refinement(p,c))
    def test_seeded_oracle(self):
        rng=random.Random(808)
        for trial in range(180):
            names=['a','b','c','d'];costs={f:rng.randrange(4) for f in names};obs=[]
            for n in range(1+rng.randrange(3)):
                av=[f for f in names if rng.randrange(4)>0];rows=[];labels={}
                for i in range(2+rng.randrange(7)):
                    fields={f:rng.randrange(2) for f in names};key=tuple(fields[f] for f in av)
                    label=labels.setdefault(key,rng.randrange(3)) if trial%3 else rng.randrange(3)
                    rows.append(row(i,fields,label))
                obs.append(obligation(str(n),av,rows,'pre_action' if n%2 else 'retrospective'))
            p=dict(costs=costs,obligations=obs);c=refine(p);e=oracle(p)
            self.assertTrue(verify_refinement(p,c));self.assertEqual(None if c['cost'] is None else (c['cost'],len(c['selected']),tuple(c['selected'])),e)
    def test_invalid(self):
        p=self.simple()
        for mutate in [lambda q:q['costs'].update(x=True),lambda q:q['obligations'][0].update(available=['x','bad']),lambda q:q['obligations'][1].update(name='one'),lambda q:q['obligations'][0].update(phase='unknown'),lambda q:q['obligations'][0]['cases'][0]['fields'].update(x=None)]:
            q=copy.deepcopy(p);mutate(q)
            with self.assertRaises(ValueError):refine(q)
            self.assertFalse(verify_refinement(q,refine(p)))
