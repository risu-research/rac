import itertools, unittest, copy
from rac_conformance.adaptive import optimize
from rac_conformance.freshness import FreshnessSession


def fixture(policy='P2'):
    rows=[{'id':str(i),'fields':dict(action=a,public=u,owned=o), 'decisions':{'P':'ALLOW' if a=='read' or (a=='publish' and u and (policy=='P1' or o)) else 'DENY'}} for i,(a,u,o) in enumerate(itertools.product(('read','publish','delete'),(0,1),(0,1)))]
    f=['action','public','owned'];p=['P'];s=dict(system='fixture',revision='r1',policy_revision=policy,observation_schema='v1',domain='12 worlds');c=dict(action=0,public=1,owned=1)
    d={x:[x] for x in f};ctx=dict(request='q1',resource='doc',incarnation='i1')
    plan=optimize(rows,f,p,s,c,'pre_action');return plan,rows,f,p,s,c,d,ctx


class Freshness(unittest.TestCase):
    def setUp(self):
        self.args=fixture();self.s=FreshnessSession(*self.args);self.v=dict(action=0,public=0,owned=0)
    def r(self, **kw):return [self.s.receipt(k,v,self.v) for k,v in kw.items()]
    def test_irrelevant_changes(self):
        r=self.r(action='read',public=1,owned=1)
        x=self.s.step(r,{**self.v,'public':1,'owned':2});self.assertEqual(x['decision'],{'P':'ALLOW'});self.assertEqual(x['stale_features'],['owned','public']);self.assertFalse(x['authorization'])
    def test_relevant_changes(self):
        r=self.r(action='publish',public=1,owned=1)
        x=self.s.step(r,{**self.v,'public':1});self.assertEqual((x['status'],x['feature']),('ACQUIRE','public'))
        r[1]=self.s.receipt('public',0,{**self.v,'public':1});self.assertEqual(self.s.step(r,{**self.v,'public':1})['decision'],{'P':'DENY'})
    def test_aba(self):
        x=self.s.step(self.r(action='publish',public=1,owned=1),{**self.v,'public':2});self.assertEqual(x['status'],'ACQUIRE')
    def test_bindings(self):
        r=self.r(action='read');a=self.args
        for k in a[-1]:
            with self.assertRaises(ValueError):FreshnessSession(*a[:-1],{**a[-1],k:'other'}).step(r,self.v)
        with self.assertRaises(ValueError):FreshnessSession(*fixture('P1')).step(r,self.v)
        with self.assertRaises(ValueError):FreshnessSession(*a[:-2],{**a[-2],'public':['public','owned']},a[-1]).step(r,self.v)
    def test_malformed_and_rollback(self):
        r=self.r(action='read')
        for bad in [r+r,[{**r[0],'versions':{'action':True}}],[{**r[0],'versions':{'action':1}}],[{**r[0],'versions':{}}],[{**r[0],'value':None}],[{**r[0],'schema':'other'}]]:
            with self.assertRaises(ValueError):self.s.step(bad,self.v)
        for v in [{}, {**self.v,'other':0}, {**self.v,'public':-1}, {**self.v,'public':True}]:
            with self.assertRaises(ValueError):self.s.step(r,v)
    def test_missing_dependency_and_phase(self):
        a=self.args
        for deps in [{}, {**a[-2],'public':[]}]:
            with self.assertRaises(ValueError):FreshnessSession(*a[:-2],deps,a[-1])
        p=optimize(*a[1:6],'retrospective')
        with self.assertRaises(ValueError):FreshnessSession(p,*a[1:])
    def test_aliased_inputs(self):
        a=fixture();s=FreshnessSession(*a);a[1][0]['decisions']['P']='DENY';a[-1]['request']='wrong';a[-2]['action'].append('wrong')
        self.assertEqual(s.step([s.receipt('action','read',self.v)],self.v)['decision'],{'P':'ALLOW'})
    def test_outside(self):
        self.assertEqual(self.s.step(self.r(action='unknown'),self.v)['status'],'HOLD_OUTSIDE_CATALOGUE')

if __name__=='__main__':unittest.main()
