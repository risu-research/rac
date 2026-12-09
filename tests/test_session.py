import copy,random,unittest
from rac_conformance.session import Session
from rac_conformance.refinement import refine,verify_refinement

def row(i,x,y):return dict(id=str(i),fields={'x':x,'z':i%2},targets={'y':y})
def problem():return dict(costs={'x':1,'z':2},obligations=[dict(name='a',phase='pre_action',available=['x','z'],targets=['y'],cases=[row(i,i%3,i%3) for i in range(6)])])
def edit(a,b):return dict(obligation='a',id=(a or b)['id'],before=a,after=b)
def signature(c):return c['status'],c['cost'],c['selected']
class Sessions(unittest.TestCase):
    def check(self,s):
        p=s.snapshot();c=s.certify();self.assertTrue(verify_refinement(p,c));self.assertEqual(signature(c),signature(refine(p)));return c
    def test_random_edits(self):
        r=random.Random(10);s=Session(problem(),max_indexes=2);self.check(s)
        for t in range(100):
            rows=s.snapshot()['obligations'][0]['cases'];a=r.choice(rows);b=copy.deepcopy(a);b['targets']['y']=r.randrange(3);b['fields']['x']=r.randrange(3)
            es=[edit(a,b)]
            if t%4==0:es.append(edit(None,row(100+t,t%3,t%3)))
            if t%5==0 and len(rows)>1:es.append(edit(next(v for v in rows if v!=a),None))
            s.apply(s.revision,es);self.check(s)
    def test_atomic(self):
        s=Session(problem());c=self.check(s);p=s.snapshot();a=p['obligations'][0]['cases'][0];b=copy.deepcopy(a);b['targets']['y']=999
        for es in [[edit(a,b),edit(a,b)],[edit(a,b),edit(row(100,1,1),row(100,2,2))],[edit(a,{**b,'id':'bad'})],[edit(a,{**b,'targets':{}})]]:
            with self.assertRaises(ValueError):s.apply(0,es)
            self.assertEqual(s.snapshot(),p);self.assertEqual(s.revision,0);self.assertEqual(s.certify(),c)
    def test_lease_and_isolation(self):
        p=problem();s=Session(p);a=p['obligations'][0]['cases'][0];b=copy.deepcopy(a);b['targets']['y']=999;s.apply(0,[edit(a,b)]);b['targets']['y']=123;p['costs']['x']=100
        with self.assertRaises(ValueError):s.apply(0,[edit(a,b)])
        c=self.check(s);c['witnesses'].clear();self.check(s)
        snap=s.snapshot();snap['costs']['x']=123;self.assertEqual(s.snapshot()['costs']['x'],1)
    def test_delete_conflict(self):
        s=Session(problem());a=row(100,0,99);s.apply(0,[edit(None,a)]);self.assertEqual(self.check(s)['status'],'INSUFFICIENT');s.apply(1,[edit(a,None)]);self.assertEqual(self.check(s)['status'],'SUFFICIENT')
    def test_external_omission(self):
        s=Session(problem());c=self.check(s);p=s.snapshot();p['obligations'][0]['cases'][0]['targets']['y']=99;self.assertFalse(verify_refinement(p,c))
    def test_empty_rejected(self):
        s=Session(problem());p=s.snapshot();self.check(s)
        with self.assertRaises(ValueError):s.apply(0,[edit(a,None) for a in p['obligations'][0]['cases']])
        self.assertEqual(s.snapshot(),p)
