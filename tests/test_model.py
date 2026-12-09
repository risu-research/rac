import unittest,copy,itertools,random
from rac_conformance.model import catalogue,select_cases,audit_labels,compile_design,labelled_input
from rac_conformance.design import check_design,verify_design
from rac_conformance.core import canonical
from rac_conformance.certificate import _digest


def model():
    return {'schema':'rac-model-1','scope':{'system':'test','revision':'1','policy_revision':'1','observation_schema':'1','domain':'finite test'},'factors':{'a':[0,1],'b':[0,1],'c':[0,1]},'exclude':[],'costs':{'a':1,'b':1,'c':1},'current':['a'],'obligations':[{'name':'p','phase':'pre_action','available':['a','b','c'],'targets':['decision']}]}

class ModelTests(unittest.TestCase):
    def test_catalogue_and_exclusions(self):
        m=model(); m['exclude']=[{'a':1,'b':1}]; rows=catalogue(m); self.assertEqual(len(rows),6)
        self.assertEqual(len({r['id'] for r in rows}),6);self.assertFalse(any(r['fields']['a']==r['fields']['b']==1 for r in rows))
        self.assertEqual(rows,catalogue({**m,'factors':dict(reversed(list(m['factors'].items())))}))
    def test_partial_and_witness(self):
        m=model(); rows=catalogue(m); a,b=[r for r in rows if r['fields']['a']==0][:2]
        self.assertEqual(audit_labels(m,'p',{a['id']:{'decision':'ALLOW'}})['status'],'INCONCLUSIVE')
        r=audit_labels(m,'p',{a['id']:{'decision':'ALLOW'},b['id']:{'decision':'DENY'}});self.assertEqual(r['status'],'COUNTEREXAMPLE');self.assertEqual(set(r['witness']),{a['id'],b['id']})
    def test_singleton_and_full_compile(self):
        m=model();m['current']=['a','b','c'];self.assertEqual(audit_labels(m,'p',{})['status'],'COMPLETE_NO_COLLISION')
        with self.assertRaises(ValueError):compile_design(m,{})
        m['current']=['a'];labels={r['id']:{'decision':r['fields']['b']} for r in catalogue(m)};d=compile_design(m,labels);r=check_design(d);self.assertEqual(r['proposed']['selected'],['b']);self.assertTrue(verify_design(d,r))
    def test_selection(self):
        m=model();p=select_cases(m,'p',4);self.assertEqual(p,select_cases(m,'p',4));self.assertEqual(len({x['id'] for x in p['cases']}),4)
        labels={r['id']:{'decision':0} for r in p['cases']};self.assertEqual(audit_labels(m,'p',labels)['paired_fibers'],2)
        for s in ['matched','pairwise','random']:
            self.assertEqual(len(select_cases(m,'p',8,s)['cases']),8)
    def test_invalid(self):
        for change in [{'exclude':[{'a':2}]},{'factors':{'a':[1,1]}},{'factors':{'a':list(range(4097))}},{'current':['a','a']},{'exclude':[{'a':0},{'a':1}]}]:
            with self.assertRaises(ValueError):catalogue({**model(),**change})
        with self.assertRaises(ValueError):audit_labels(model(),'p',{'bad':{'decision':0}})
        with self.assertRaises(ValueError):select_cases(model(),'p',True)
    def test_scope_bound_label_envelope(self):
        m=model();e={"model_sha256":_digest(m),"labels":{}};self.assertEqual(labelled_input(m,e),{})
        m["scope"]["revision"]="2"
        with self.assertRaises(ValueError):labelled_input(m,e)
    def test_independent_pair_oracle(self):
        rng=random.Random(1515)
        for _ in range(100):
            m=model();m['current']=rng.sample(['a','b','c'],rng.randrange(4));rows=catalogue(m);selected=rng.sample(rows,rng.randrange(9));labels={r['id']:{'decision':rng.randrange(2)} for r in selected}
            conflict=missing=False
            for a,b in itertools.combinations(rows,2):
                if any(canonical(a['fields'][f])!=canonical(b['fields'][f]) for f in m['current']):continue
                if a['id'] not in labels or b['id'] not in labels:missing=True
                elif labels[a['id']]!=labels[b['id']]:conflict=True
            expected='COUNTEREXAMPLE' if conflict else 'INCONCLUSIVE' if missing else 'COMPLETE_NO_COLLISION'
            self.assertEqual(audit_labels(m,'p',labels)['status'],expected)
