import copy, random, unittest
from rac_conformance.refinement import refine, verify_refinement
from rac_conformance.transition import TransitionIssuer, TransitionVerifier, advance


def problem():
    return {'costs':{'x':1,'y':2},'obligations':[{'name':'o','phase':'pre_action','available':['x','y'],'targets':['v'],'cases':[{'id':str(i),'fields':{'x':i%2,'y':i//2},'targets':{'v':i%2}} for i in range(4)]}]}

def edit(p,i,after):
    r=next((x for x in p['obligations'][0]['cases'] if x['id']==i),None)
    return [{'obligation':'o','id':i,'before':copy.deepcopy(r),'after':copy.deepcopy(after)}]

def apply(p,es):
    rows=p['obligations'][0]['cases']
    for e in es:
        rows[:]=[r for r in rows if r['id']!=e['id']]
        if e['after'] is not None:rows.append(copy.deepcopy(e['after']))

class TransitionTests(unittest.TestCase):
    def start(self):
        p=problem();return p,TransitionIssuer(p),TransitionVerifier(p,refine(p))
    def test_reuse_and_replay(self):
        p,i,v=self.start();r=copy.deepcopy(p['obligations'][0]['cases'][0]);r['fields']['y']=9;e=edit(p,'0',r);c=i.step(e)
        self.assertTrue(v.accept(e,c));self.assertEqual(v.last_work['projection_rows'],2);self.assertFalse(v.last_work['rebuilt']);self.assertFalse(v.accept(e,c))
    def test_conflict_then_recover(self):
        p,i,v=self.start();r=copy.deepcopy(p['obligations'][0]['cases'][0]);r['fields']={'x':1,'y':0};e=edit(p,'0',r);c=i.step(e)
        self.assertEqual(c['status'],'INSUFFICIENT');self.assertTrue(v.accept(e,c));apply(p,e)
        e=edit(p,'0',problem()['obligations'][0]['cases'][0]);self.assertTrue(v.accept(e,i.step(e)));self.assertTrue(v.last_work['rebuilt'])
    def test_reject_atomic(self):
        p,i,v=self.start();r=copy.deepcopy(p['obligations'][0]['cases'][0]);r['fields']['y']=9;e=edit(p,'0',r);c=i.step(e)
        variants=[{**c,'revision':True},{**c,'parent':'0'*64},{**c,'commitment':'0'*64},{**c,'cost':2},{**c,'selected':[],'cost':0,'witnesses':[]},{**c,'witnesses':[]},{**c,'selected':['x','y'],'cost':3}]
        for bad in variants:self.assertFalse(v.accept(e,bad));self.assertEqual(v.revision,0)
        bad=copy.deepcopy(e);bad[0]['before']['fields']['y']=99
        self.assertFalse(v.accept(bad,{**c,'commitment':advance(v.commitment,1,bad)}));self.assertTrue(v.accept(e,c))
    def test_omission_and_fork(self):
        p,i,v=self.start();r=copy.deepcopy(p['obligations'][0]['cases'][0]);r['fields']['y']=9;e=edit(p,'0',r);c=i.step(e)
        self.assertFalse(v.accept([],c));extra=copy.deepcopy(p['obligations'][0]['cases'][1]);extra['fields']['y']=8
        self.assertFalse(v.accept(e+edit(p,'1',extra),c));self.assertTrue(v.accept(e,c))
    def test_random_differential(self):
        p,i,v=self.start();rng=random.Random(1209)
        for _ in range(150):
            rows=p['obligations'][0]['cases'];k=str(rng.randrange(8));r=next((x for x in rows if x['id']==k),None)
            new=None if r and len(rows)>1 and rng.randrange(4)==0 else {'id':k,'fields':{'x':rng.randrange(3),'y':rng.randrange(3)},'targets':{'v':rng.randrange(2)}}
            e=edit(p,k,new);c=i.step(e);self.assertTrue(v.accept(e,c));apply(p,e);cold=refine(p)
            self.assertEqual((c['status'],c['cost'],c['selected']),(cold['status'],cold['cost'],cold['selected']))
            self.assertTrue(verify_refinement(p,cold))
    def test_invalid_checkpoint(self):
        p=problem();c=refine(p);c['cost']=999
        with self.assertRaises(ValueError):TransitionVerifier(p,c)
