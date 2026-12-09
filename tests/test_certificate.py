import copy,itertools,json,random,unittest
from rac_conformance.core import analyze
from rac_conformance.certificate import certify,verify_certificate,audit_transfer

S={'system':'fixture','revision':'1','policy_revision':'1','observation_schema':'1','domain':'finite-fixture'}
F=['x']; P=['p']
def row(i,x,p):return {'id':str(i),'fields':{'x':x},'decisions':{'p':p}}
A=[row(1,0,'ALLOW'),row(2,1,'DENY'),row(3,0,'ALLOW')]
B=[row(4,0,'DENY'),row(5,1,'DENY'),row(6,2,'ALLOW')]
T={**S,'revision':'2'}
class Certificates(unittest.TestCase):
    def test_positive_and_negative(self):
        for rows in (A,A+[row(4,0,'DENY')]):
            c=certify(rows,F,P,S);v=verify_certificate(c,rows,F,P,S)
            self.assertEqual(v['status'],'SUFFICIENT' if len(rows)==3 else 'INSUFFICIENT')
            self.assertEqual(v['min_vector_errors'],len(rows)-3)
    def test_order_and_unselected_projection(self):
        c=certify(A,F,P,S)
        altered=copy.deepcopy(A[::-1]);altered[0]['fields']['irrelevant']='not bound'
        self.assertEqual(c,certify(altered,F,P,S))
        self.assertTrue(verify_certificate(c,altered,F,P,S)['verified'])
    def test_tampering(self):
        c=certify(A,F,P,S)
        mutations=[('status','INSUFFICIENT'),('case_count',True),('projection_sha256','0'*64),('min_vector_errors',1),('opposite_pairs',1),('schema','other'),('extra',1)]
        for k,v in mutations:
            with self.assertRaises(ValueError):verify_certificate({**c,k:v},A,F,P,S)
        for mutate in (lambda x:x['groups'].pop(),lambda x:x['groups'][0]['vectors'][0]['case_ids'].pop(),lambda x:x['groups'][0]['vectors'][0].update(decision=['DENY']),lambda x:x['scope'].update(revision='2'),lambda x:x['min_errors_by_policy'].update(p=True)):
            d=copy.deepcopy(c);mutate(d)
            with self.assertRaises(ValueError):verify_certificate(d,A,F,P,S)
        for rows,features,policies,scope in [(A[1:],F,P,S),(A+[row(7,2,'DENY')],F,P,S),([row(1,1,'ALLOW'),*A[1:]],F,P,S),([row(1,0,'DENY'),*A[1:]],F,P,S),(A,[],P,S),(A,F,P,T)]:
            with self.assertRaises(ValueError):verify_certificate(c,rows,features,policies,scope)
    def test_input_validation(self):
        for rows in ([],A+[A[0]],[row(1,None,'ALLOW')],[row(1,float('nan'),'ALLOW')],[row(1,{1:'x'},'ALLOW')],[row(1,0,'HOLD')]):
            with self.assertRaises(ValueError):certify(rows,F,P,S)
        for scope in ({}, {**S,'extra':'x'},{**S,'revision':''}):
            with self.assertRaises(ValueError):certify(A,F,P,scope)
        self.assertEqual(certify([row(1,True,'ALLOW'),row(2,1,'DENY')],F,P,S)['status'],'SUFFICIENT')
    def test_transfer(self):
        c=certify(A,F,P,S)
        def check(rows,scope=T):return audit_transfer(c,A,S,certify(rows,F,P,scope),rows,scope,F,P)
        r=check(B);self.assertEqual((r['status'],r['agree'],r['disagree'],r['uncovered']),('REVALIDATE_CONFLICT',1,1,1));self.assertEqual(r['target_status'],'SUFFICIENT')
        self.assertEqual(check([row(9,0,'ALLOW')])['status'],'TABLE_MATCHES_TARGET')
        self.assertEqual(check([row(9,2,'ALLOW')])['status'],'EXTEND_TABLE')
        self.assertEqual(check([row(9,2,'ALLOW'),row(10,2,'DENY')])['status'],'TARGET_INSUFFICIENT')
        self.assertEqual(check(B,{**T,'observation_schema':'other'})['status'],'INCOMPARABLE_SCOPE')
        n=A+[row(4,0,'DENY')];self.assertEqual(audit_transfer(certify(n,F,P,S),n,S,certify(B,F,P,T),B,T,F,P)['status'],'SOURCE_INSUFFICIENT')
    def test_small_independent_oracle(self):
        rng=random.Random(2002)
        for _ in range(160):
            rows=[{'id':str(i),'fields':{'x':rng.randrange(3),'y':rng.randrange(2)},'decisions':{p:rng.choice(['ALLOW','DENY']) for p in ['p','q']}} for i in range(6)]
            for fs in ([],['x'],['y'],['x','y']):
                pol=['p','q']; c=certify(rows,fs,pol,S);v=verify_certificate(c,rows,fs,pol,S)
                oracle=sum(all(a['fields'][f]==b['fields'][f] for f in fs) and a['decisions']!=b['decisions'] for a,b in itertools.combinations(rows,2))
                self.assertEqual(v['opposite_pairs'],oracle);self.assertEqual(v['status']=='SUFFICIENT',oracle==0)
                baseline=analyze(rows,fs,pol);self.assertEqual(c['min_vector_errors'],baseline['min_vector_errors']);self.assertEqual(c['min_errors_by_policy'],baseline['min_errors_by_policy'])
if __name__=='__main__':unittest.main()
