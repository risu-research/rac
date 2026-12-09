import unittest, copy
from rac_conformance.coverage import seal, verify_stream, assess, assess_bounded

class Coverage(unittest.TestCase):
    def setUp(self):
        self.s={'system':'fixture','run':'r','revision':'v'}
        self.k='effect';self.e=[{'id':'a','value':1},{'id':'b','value':1},{'id':'c','value':2}]
        self.a,self.p=seal(self.s,self.k,'source','epoch',self.e)
        self.c={'scope':self.s,'kind':self.k,'min':1,'max':1,'match':True,'expected':1}
    def test_full(self):
        self.assertEqual(assess(self.c,self.a,self.p)['verdict'],'FAIL')
        self.assertTrue(verify_stream(self.a,self.p)['closed'])
    def test_partial(self):
        self.assertEqual(assess(self.c,self.a,self.p[:1])['verdict'],'HOLD')
        self.assertEqual(assess_bounded(self.c,self.a,self.p[:1])['verdict'],'FAIL')
    def test_partial_bad_payload(self):
        c={**self.c,'max':None}
        self.assertEqual(assess(c,self.a,self.p[-1:])['verdict'],'FAIL')
    def test_count_only(self):
        c={**self.c,'min':3,'max':3,'match':False}
        self.assertEqual(assess_bounded(c,self.a,[])['verdict'],'PASS')
        self.assertEqual(assess_bounded(c,self.a,[])['coverage'],'OPEN')
    def test_missing_payload(self):
        c={**self.c,'max':3}
        self.assertEqual(assess_bounded(c,self.a,[])['verdict'],'HOLD')
    def test_empty(self):
        a,p=seal(self.s,self.k,'source','epoch',[])
        self.assertEqual(assess(self.c,a,p)['verdict'],'FAIL')
        self.assertEqual(assess(self.c,a,p)['coverage'],'CLOSED')
        self.assertEqual(assess(self.c,{**a,'root':'0'*64},p)['coverage'],'INVALID')
    def test_duplicate(self):
        self.assertFalse(verify_stream(self.a,self.p[:1]*3)['closed'])
        self.assertTrue(verify_stream(self.a,list(reversed(self.p))+self.p)['closed'])
    def test_context(self):
        for k,v in [('epoch','other'),('source','other'),('kind','other'),('count',4),('scope',{**self.s,'run':'other'})]:
            self.assertEqual(assess(self.c,{**self.a,k:v},self.p)['coverage'],'INVALID')
    def test_tamper(self):
        for change in ('payload','index','sibling'):
            p=copy.deepcopy(self.p)
            if change=='payload':p[0]['event']['value']=True
            elif change=='index':p[0]['index']=1
            else:p[0]['path'][0]='0'*64
            self.assertEqual(assess_bounded(self.c,self.a,p)['verdict'],'HOLD')
    def test_no_anchor(self):
        self.assertEqual(assess_bounded(self.c,None,self.p)['coverage'],'UNANCHORED')
    def test_duplicate_ids_rejected(self):
        with self.assertRaises(ValueError):seal(self.s,self.k,'source','epoch',[self.e[0]]*2)
    def test_input_mutation(self):
        self.e[0]['value']=5;self.s['run']='other'
        self.assertTrue(verify_stream(self.a,self.p)['closed'])
