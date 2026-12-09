import copy,itertools,random,unittest
from rac_conformance.adaptive import optimize,verify_plan,next_step
S=dict(system='test',revision='1',policy_revision='1',observation_schema='1',domain='finite')
F=['x','y','z']; P=['p']; C={'x':1,'y':4,'z':2}
def rows(labels):
    return [dict(id=str(i),fields=dict(zip(F,v)),decisions={'p':label}) for i,(v,label) in enumerate(zip(itertools.product(range(2),repeat=3),labels))]
def args(r, f=F,c=C,scope=S):return r,f,P,scope,c,'pre_action'

# Separate exhaustive tree enumeration. No optimizer grouping, caching or pruning.
def oracle(cohort, available, costs):
    if len({r['decisions']['p'] for r in cohort})==1:return [0]
    results=[]
    for f in available:
        vals=sorted({r['fields'][f] for r in cohort})
        if len(vals)<2:continue
        alternatives=[oracle([r for r in cohort if r['fields'][f]==v],[x for x in available if x!=f],costs) for v in vals]
        for combination in itertools.product(*alternatives):results.append(len(cohort)*costs[f]+sum(combination))
    return results

class Adaptive(unittest.TestCase):
    def setUp(self):
        self.r=rows(['DENY' if i==7 else 'ALLOW' for i in range(8)])
        self.a=args(self.r);self.plan=optimize(*self.a)
    def test_optimal_all_boolean_functions(self):
        rng=random.Random(303)
        for labels in itertools.product(['ALLOW','DENY'],repeat=8):
            r=rows(labels);costs={f:rng.randrange(0,5) for f in F};a=args(r,c=costs)
            t=optimize(*a); self.assertEqual(t['total_cost'],min(oracle(r,F,costs)));self.assertTrue(verify_plan(t,*a)['verified'])
    def test_all_paths(self):
        total=0
        for r in self.r:
            observed={}
            for _ in range(4):
                q=next_step(self.plan,*self.a,observed)
                if q['status']=='CATALOGUE_DECISION':break
                self.assertEqual(q['status'],'ACQUIRE');f=q['feature'];self.assertNotIn(f,observed);observed[f]=r['fields'][f]
            self.assertEqual(q['decision'],r['decisions']);self.assertFalse(q['authorization']);total+=q['spent']
        self.assertEqual(total,self.plan['total_cost'])
    def test_budget_outside_and_constant(self):
        self.assertEqual(next_step(self.plan,*self.a,{},0)['status'],'HOLD_BUDGET')
        self.assertEqual(next_step(self.plan,*self.a,{'x':99})['status'],'HOLD_OUTSIDE_CATALOGUE')
        self.assertEqual(next_step(self.plan,*self.a,{'x':0})['status'],'CATALOGUE_DECISION')
        r=rows(['ALLOW']*8);a=args(r);t=optimize(*a);self.assertEqual(t['total_cost'],0);self.assertEqual(next_step(t,*a,{})['status'],'CATALOGUE_DECISION')
    def test_insufficient(self):
        a=args(self.r,['x'],{'x':1});t=optimize(*a);self.assertEqual(t['status'],'INSUFFICIENT');self.assertTrue(verify_plan(t,*a)['verified']);self.assertEqual(next_step(t,*a,{})['status'],'HOLD_INSUFFICIENT');self.assertEqual(next_step(t,*a,{'x':0})['status'],'CATALOGUE_DECISION')
    def test_tampering(self):
        for key,value in [('total_cost',0),('worst_cost',0),('case_count',7),('phase','retrospective'),('tree',{'decision':['ALLOW']}),('projection_sha256','0'*64)]:
            with self.subTest(key=key):
                with self.assertRaises(ValueError):verify_plan({**self.plan,key:value},*self.a)
        for mode in ('missing','duplicate','extra','repeat'):
            t=copy.deepcopy(self.plan);b=t['tree']['branches']
            if mode=='missing':b.pop()
            elif mode=='duplicate':b.append(copy.deepcopy(b[0]))
            elif mode=='extra':b.append({'value':99,'next':{'decision':['ALLOW']}})
            else:b[0]['next']=copy.deepcopy(t['tree'])
            with self.assertRaises(ValueError):verify_plan(t,*self.a)
        with self.assertRaises(ValueError):verify_plan(self.plan,*args(self.r,scope={**S,'revision':'2'}))
        with self.assertRaises(ValueError):verify_plan(self.plan,*args(self.r[:-1]))
    def test_nonoptimal_valid_not_certified_optimal(self):
        # A correct but more expensive ordering is accepted as valid, not optimal.
        c={'x':4,'y':1,'z':2};t=optimize(*args(self.r,c=c));a=self.a
        def measure(node,cohort):
            if 'decision' in node:return [0]*len(cohort)
            f=node['feature'];return [C[f]+v for b in node['branches'] for v in measure(b['next'],[r for r in cohort if r['fields'][f]==b['value']])]
        costs=measure(t['tree'],self.r);t={**t,'costs':C,'total_cost':sum(costs),'worst_cost':max(costs)}
        self.assertGreater(t['total_cost'],self.plan['total_cost']);self.assertFalse(verify_plan(t,*a)['optimality_verified'])
    def test_invalid(self):
        for c in ({'x':1}, {**C,'x':True},{**C,'x':-1}):
            with self.assertRaises(ValueError):optimize(*args(self.r,c=c))
        with self.assertRaises(ValueError):next_step(self.plan,*self.a,{'x':None})
        with self.assertRaises(ValueError):next_step(self.plan,*self.a,{},True)
if __name__=='__main__':unittest.main()
