import json
from audit import oracle,load,canonical,D
from engine import PUB

def main():
    x=load('extension');base=load('rows');assert len(x['rows'])==192 and len(x['bounds'])==16 and len(x['pairs'])==8
    result={'base_refreshes':0,'policy_refreshes':0,'correct':0,'boundary_wrong':0,'boundary_prohibited':0,'pairs_same_action_proof':0,'pairs_opposite_truth':0}
    for r in base:
        if r['mode']=='refresh':result['base_refreshes']+=r['used']['body']['epoch']!=r['packet']['body']['epoch']
    for boundary,rows in ((False,x['rows']),(True,x['bounds'])):
        for r in rows:
            e,p,a,u,o,t=r['case'];now=[e if boundary else e+(t!='none'),u^(t=='public'),o^(t=='owner')];assert now==r['now']
            truth=oracle(p,a,*now[1:]);old=oracle(p,a,u,o)
            assert r['refreshed']==(a=='publish' and now[0]!=e)
            for key in ('original','used'):
                pkt=r[key];b=pkt['body'];PUB.verify(bytes.fromhex(pkt['sig']),canonical(b));assert all(b[k]==v for k,v in r['ctx'].items());assert b['epoch']==(now[0] if key=='used' and r['refreshed'] else e);assert b['allow']==((truth if key=='used' and r['refreshed'] else old)=='ALLOW')
            assert r['decision']==(old if boundary else truth);assert r['published']==int(a=='publish' and r['decision']=='ALLOW')
            if boundary:result['boundary_wrong']+=truth!=r['decision'];result['boundary_prohibited']+=truth=='DENY' and r['published']==1
            else:result['correct']+=truth==r['decision'];result['policy_refreshes']+=r['refreshed']
    for row in x['pairs']:
        a,b=row['worlds']; assert a['state'][1]==0 and b['state'][1]==1
        for w in (a,b):
            for name in ('action_proof','decision_proof'):
                pkt=w[name];PUB.verify(bytes.fromhex(pkt['sig']),canonical(pkt['body']));assert all(pkt['body'][k]==v for k,v in row['ctx'].items())
            assert w['decision_proof']['body']['allow']==(oracle(row['ctx']['policy'],'publish',*w['state'][1:])=='ALLOW')
        assert a['action_proof']==b['action_proof'];result['pairs_same_action_proof']+=1;result['pairs_opposite_truth']+=a['decision_proof']['body']['allow']!=b['decision_proof']['body']['allow']
    (D/'extension_summary.json').write_bytes(canonical(result)+b'\n');print(result)
if __name__=='__main__':main()
