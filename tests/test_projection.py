import itertools, random, unittest
from rac_conformance.projection import project,minimum_projections

class ProjectionTests(unittest.TestCase):
    def test_distinct_targets(self):
        rows=[dict(id=str(i),fields=dict(a=i%2,b=i//2),targets=dict(policy=i%2,binding=[i%2,i//2])) for i in range(4)]
        self.assertTrue(project(rows,['a'],['policy'])['sufficient'])
        self.assertEqual(project(rows,['a'],['binding'])['min_errors'],2)
        self.assertEqual(minimum_projections(rows,['a','b'],['policy','binding'])['plans'],[['a','b']])
    def test_validation(self):
        r=dict(id='x',fields={'a':None},targets={'t':0})
        for rows,fs,ts in [([r],['a'],['t']),([r,r],[],['t']),([r],[],[]),([r],[],['missing'])]:
            with self.assertRaises(ValueError):project(rows,fs,ts)
        with self.assertRaises(ValueError):minimum_projections([r],[],['t'],{'a':1})
    def test_typed_and_impossible(self):
        rows=[dict(id='a',fields={'x':True},targets={'t':1}),dict(id='b',fields={'x':1},targets={'t':True})]
        self.assertTrue(project(rows,['x'],['t'])['sufficient'])
        self.assertEqual(minimum_projections(rows,[],['t'])['status'],'INSUFFICIENT')
    def test_zero_cost_ties(self):
        rows=[dict(id=str(i),fields={'x':i,'y':0},targets={'t':i}) for i in range(2)]
        self.assertEqual(minimum_projections(rows,['x','y'],['t'],{'x':1,'y':0})['plans'],[['x'],['x','y']])
    def test_pairwise_oracle(self):
        rng=random.Random(7007); fs=['a','b','c']; ts=['t','u']
        for _ in range(120):
            rows=[dict(id=str(i),fields={f:rng.randrange(2) for f in fs},targets={t:rng.randrange(3) for t in ts}) for i in range(8)]
            costs={f:rng.randrange(4) for f in fs}; valid=[]
            for n in range(4):
                for s in itertools.combinations(fs,n):
                    pairs=sum(all(x['fields'][f]==y['fields'][f] for f in s) and x['targets']!=y['targets'] for x,y in itertools.combinations(rows,2))
                    actual=project(rows,list(s),ts); self.assertEqual(actual['opposite_pairs'],pairs); self.assertEqual(actual['sufficient'],pairs==0)
                    if not pairs: valid.append((sum(costs[f] for f in s),list(s)))
            result=minimum_projections(rows,fs,ts,costs); best=min((c for c,s in valid),default=None)
            self.assertEqual(result['minimum_cost'],best); self.assertEqual(sorted(result['plans']),sorted(s for c,s in valid if c==best))
