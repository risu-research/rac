import copy,random,unittest
from rac_conformance.refinement import refine,verify_refinement
from rac_conformance.recertification import recertify
from test_refinement import obligation,row,oracle

class Recertification(unittest.TestCase):
    def problem(self):
        return dict(costs={'x':1,'y':2},obligations=[obligation('a',['x','y'],[row(0,{'x':0,'y':0},'A'),row(1,{'x':1,'y':1},'B')])])
    def check(self,p,q):
        c=refine(p); r=recertify(p,c,q); d=r['certificate']; e=oracle(q)
        self.assertTrue(verify_refinement(q,d)); self.assertEqual(None if d['cost'] is None else (d['cost'],len(d['selected']),tuple(d['selected'])),e)
        return r
    def test_unchanged_projection(self):
        p=self.problem();q=copy.deepcopy(p);q['obligations'][0]['cases'].reverse()
        r=self.check(p,q);self.assertEqual(r['statistics']['candidate_scans'],0);self.assertEqual(r['statistics']['positive_reuses'],1)
    def test_price_change(self):
        p=self.problem();q=copy.deepcopy(p);q['costs']['x']=5
        r=self.check(p,q);self.assertEqual(r['certificate']['selected'],['y'])
    def test_availability_change(self):
        p=self.problem();q=copy.deepcopy(p);q['obligations'][0]['available']=[]
        r=self.check(p,q);self.assertEqual(r['certificate']['status'],'INSUFFICIENT');self.assertEqual(r['statistics']['rewritten'],1)
        r=self.check(q,p);self.assertEqual(r['certificate']['status'],'SUFFICIENT');self.assertEqual(r['statistics']['rewritten'],1)
    def test_deleted_pair_or_changed_truth(self):
        p=self.problem();q=copy.deepcopy(p);q['obligations'][0]['cases'].pop();r=self.check(p,q)
        self.assertEqual(r['statistics']['dropped'],1);self.assertEqual(r['certificate']['selected'],[])
        q=copy.deepcopy(p);q['obligations'][0]['cases'][1]['targets']['label']='A';r=self.check(p,q);self.assertEqual(r['statistics']['dropped'],1)
    def test_invalid_prior(self):
        p=self.problem();c=refine(p);c['cost']=0
        with self.assertRaises(ValueError):recertify(p,c,p)
        p2=copy.deepcopy(p);p2['costs']['x']=9
        with self.assertRaises(ValueError):recertify(p2,refine(p),p2)
    def test_same_label_new_case_invalidates_positive(self):
        p=self.problem();q=copy.deepcopy(p);q['obligations'][0]['cases'].append(row(2,{'x':0,'y':1},'B'))
        r=self.check(p,q);self.assertEqual(r['certificate']['selected'],['y']);self.assertEqual(r['statistics']['positive_reuses'],0)
    def test_seeded_transitions(self):
        rng=random.Random(909)
        for trial in range(240):
            names=['a','b','c','d']; obs=[]
            for n in range(2):
                rows=[row(i,{f:rng.randrange(2) for f in names},rng.randrange(3)) for i in range(2+rng.randrange(6))]
                obs.append(obligation(str(n),names,rows))
            p=dict(costs={f:rng.randrange(4) for f in names},obligations=obs);q=copy.deepcopy(p);o=q['obligations'][0]
            mode=trial%8
            if mode==0:q['costs'][rng.choice(names)]=rng.randrange(6)
            elif mode==1:o['available'].remove(rng.choice(names))
            elif mode==2:o['cases'].pop()
            elif mode==3:o['cases'][0]['targets']['label']=rng.randrange(3)
            elif mode==4:o['cases'].append(row(99,{f:rng.randrange(2) for f in names},rng.randrange(3)))
            elif mode==5:q['obligations'].pop()
            elif mode==6:o['cases'][0]['fields'][rng.choice(names)]=rng.randrange(2)
            else:q['obligations'].append(obligation('new',names,copy.deepcopy(o['cases'])))
            self.check(p,q)
