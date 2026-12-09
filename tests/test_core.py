import unittest,itertools,random,json
from rac_conformance import analyze,plan,compare,assess
from rac_conformance.core import REQUIREMENTS

def row(i, x, y, a, b=None):
    return {'id':str(i),'fields':{'x':x,'y':y},'decisions':{'A':a,**({'B':b} if b else {})}}

class Core(unittest.TestCase):
    def test_min_error_and_witness(self):
        rows=[row(1,0,0,'ALLOW'),row(2,0,1,'DENY'),row(3,1,1,'ALLOW')]
        a=analyze(rows,['x'],['A']);self.assertEqual(a['min_vector_errors'],1);self.assertEqual(a['opposite_pairs'],1);self.assertIsNotNone(a['witness'])
        self.assertTrue(analyze(rows,['x','y'],['A'])['sufficient'])
    def test_cost(self):
        rows=[row(1,0,0,'ALLOW'),row(2,1,1,'DENY')]
        self.assertEqual(plan(rows,['x','y'],['A'],{'x':3,'y':1})['plans'],[['y']])
        self.assertEqual(plan(rows,['x','y'],['A'],{'x':1,'y':1})['plans'],[['x'],['y']])
        self.assertEqual(plan(rows,['x','y'],['A'],{'x':3,'y':1},required=['x'])['plans'],[['x']])
    def test_impossible(self):
        self.assertEqual(plan([row(1,0,0,'ALLOW'),row(2,0,0,'DENY')],['x','y'],['A'])['status'],'INSUFFICIENT')
    def test_constant(self):
        self.assertEqual(plan([row(1,0,0,'ALLOW')],['x','y'],['A'])['plans'],[[]])
    def test_unknown_duplicate_invalid(self):
        for rows in [[row(1,None,0,'ALLOW')],[row(1,0,0,'ALLOW'),row(1,1,1,'ALLOW')],[row(1,0,0,'HOLD')],[]]:
            with self.assertRaises(ValueError):analyze(rows,['x'],['A'])
        with self.assertRaises(ValueError):plan([row(1,0,0,'ALLOW')],['x'],['A'],{'x':-1})
    def test_json_types_distinct(self):
        self.assertTrue(analyze([row(1,True,0,'ALLOW'),row(2,1,0,'DENY')],['x'],['A'])['sufficient'])
    def test_revision(self):
        a=[row(1,0,0,'ALLOW'),row(2,1,0,'DENY')];b=[row(1,0,0,'DENY'),row(2,1,0,'DENY')]
        r=compare(a,b,['x'],['A']);self.assertEqual(r['changed_case_count'],1);self.assertTrue(r['before']['sufficient'] and r['after']['sufficient']);self.assertFalse(r['pooled_without_version']['sufficient']);self.assertEqual(r['reuse_status'],'REVALIDATE')
        self.assertEqual(compare(a,a,['x'],['A'])['reuse_status'],'UNCHANGED_IN_DECLARED_COHORT')
        self.assertEqual(compare(a,a[:1],['x'],['A'])['reuse_status'],'REVALIDATE')
    def test_evidence(self):
        a={k:[True] for k in REQUIREMENTS};self.assertEqual(assess(a)['verdict'],'CONFORM')
        for k in REQUIREMENTS:
            for value,expected in [([], 'HOLD'),([False],'NONCONFORM'),([True,False],'CONFLICT')]:
                self.assertEqual(assess({**a,k:value})['verdict'],expected)
        with self.assertRaises(ValueError):assess({'timing':[1]})
    def test_independent_bruteforce(self):
        rng=random.Random(26095)
        # Exhaustive decision-function oracle over small domains, separate from grouping implementation.
        for _ in range(120):
            rows=[row(i,rng.randrange(2),rng.randrange(2),rng.choice(['ALLOW','DENY']),rng.choice(['ALLOW','DENY'])) for i in range(6)]
            costs={'x':rng.randrange(1,4),'y':rng.randrange(1,4)}
            expected=[]
            for fs in [[],['x'],['y'],['x','y']]:
                obs=[tuple(r['fields'][f] for f in fs) for r in rows];ks=sorted(set(obs));truth=[tuple(r['decisions'][p] for p in ['A','B']) for r in rows]
                labels=list(itertools.product(['ALLOW','DENY'],repeat=2))
                err=min(sum(dict(zip(ks,vs))[k]!=v for k,v in zip(obs,truth)) for vs in itertools.product(labels,repeat=len(ks)))
                self.assertEqual(analyze(rows,fs,['A','B'])['min_vector_errors'],err)
                if err==0:expected.append((sum(costs[f] for f in fs),fs))
            actual=plan(rows,['x','y'],['A','B'],costs)
            self.assertEqual(actual['minimum_cost'],min((c for c,_ in expected),default=None))
            self.assertEqual(sorted(actual['plans']),sorted(f for c,f in expected if c==actual['minimum_cost']))
if __name__=='__main__':unittest.main()
