import unittest, copy
from rac_conformance.execution import audit_execution,boundary_reference
from rac_conformance.freshness import FreshnessSession
from test_freshness import fixture

B={'action':'publish','resource':'doc','context':{'rev':1}}
A={'id':'a','resolved':B,'identity':'known','decision':'ALLOW'}
def ev(seq,kind,decision=None,**kw):return dict(id=f'e{seq}',seq=seq,attempt='a',kind=kind,binding=B,identity='known',decision=decision,**{})|kw
C=ev(0,'check','ALLOW');E=ev(1,'effect')

class Execution(unittest.TestCase):
    def audit(self,events,attempts=None,complete=True):return audit_execution([A] if attempts is None else attempts,events,complete=complete)
    def test_positive_and_denial(self):
        self.assertEqual(self.audit([E,C])['verdict'],'CONFORM') # order is sequence, not serialization
        self.assertEqual(self.audit([ev(0,'check','DENY')],[{**A,'decision':'DENY'}])['verdict'],'CONFORM')
        self.assertEqual(self.audit([C],[{**A,'decision':'DENY'}])['verdict'],'NONCONFORM')
        self.assertFalse(self.audit([C,E])['authorization'])
    def test_binding(self):
        for key,value in [('resource','other'),('action','read'),('context',{'rev':2})]:
            for which in ('check','effect'):
                es=[{**x,'binding':{**B,key:value}} if x['kind']==which else x for x in [C,E]]
                self.assertEqual(self.audit(es)['verdict'],'NONCONFORM')
    def test_incomplete_and_absence(self):
        for es in ([],[C],[E],[C,E]):self.assertEqual(self.audit(es,complete=False)['verdict'],'HOLD')
        self.assertEqual(self.audit([],attempts=[])['verdict'],'HOLD')
        self.assertEqual(self.audit([E])['requirements']['coverage'],'FAIL')
        self.assertEqual(self.audit([E],[{**A,'decision':'DENY'}],False)['verdict'],'NONCONFORM')
        self.assertEqual(self.audit([ev(0,'check','DENY'),E],[{**A,'decision':None}],False)['verdict'],'HOLD')
    def test_temporal_order(self):
        self.assertEqual(self.audit([ev(1,'check','ALLOW'),ev(0,'effect')])['requirements']['timing'],'FAIL')
        self.assertEqual(self.audit([C,ev(1,'check','DENY'),ev(2,'effect')])['requirements']['timing'],'FAIL')
    def test_duplicate_and_conflict(self):
        self.assertEqual(self.audit([C,E,E])['verdict'],'CONFORM')
        self.assertEqual(self.audit([C,E,ev(2,'effect')])['requirements']['coverage'],'FAIL')
        self.assertEqual(self.audit([C,{**C,'decision':'DENY'},E])['verdict'],'CONFLICT')
        self.assertEqual(self.audit([C,{**E,'seq':0}])['verdict'],'CONFLICT')
    def test_occurrence_separation(self):
        b={**A,'id':'b'}
        self.assertEqual(self.audit([C,E,{**ev(2,'effect'),'attempt':'b'}],[A,b])['requirements']['coverage'],'FAIL')
        self.assertEqual(self.audit([C,E,{**ev(2,'check','ALLOW'),'attempt':'b'},{**ev(3,'effect'),'attempt':'b'}],[A,b])['verdict'],'CONFORM')
    def test_fail_closed(self):
        for ident in ('unknown','conflict'):
            a={**A,'identity':ident,'decision':'DENY'}
            self.assertEqual(self.audit([E],[a])['requirements']['fail_closed'],'FAIL')
            self.assertEqual(self.audit([ev(0,'check','DENY',identity=ident)],[a])['verdict'],'CONFORM')
    def test_malformed(self):
        for es in ([{**C,'seq':True}],[{**C,'decision':None}],[{**E,'decision':'ALLOW'}],[{**C,'binding':{**B,'context':None}}]):
            with self.assertRaises(ValueError):self.audit(es)
        with self.assertRaises(ValueError):self.audit([C],complete='true')
        with self.assertRaises(ValueError):self.audit([C],attempts=[A,A])
    def test_boundary_reference(self):
        s=FreshnessSession(*fixture());v=dict(action=0,public=0,owned=0)
        r=[s.receipt(k,x,v) for k,x in dict(action='publish',public=1,owned=1).items()]
        def ref(rs,vs=v,a='publish'):return boundary_reference(s,'q1',a,'doc','i1',rs,vs,'P')
        self.assertEqual(ref(r)['decision'],'ALLOW')
        self.assertEqual(ref(r,{**v,'public':1})['decision'],None)
        self.assertEqual(ref(r,a='read')['identity'],'unknown')
        self.assertEqual(ref(r[1:])['identity'],'unknown')
        with self.assertRaises(ValueError):boundary_reference(s,'q2','publish','doc','i1',r,v,'P')
        self.assertEqual(ref(r)['resolved'],ref(list(reversed(r)))['resolved'])
        self.assertNotEqual(ref(r)['resolved'],ref(r[:1]+[s.receipt('public',0,v),r[2]])['resolved'])

if __name__=='__main__':unittest.main()
