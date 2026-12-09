import itertools,sqlite3,tempfile,json
from pathlib import Path
from engine import *
D=Path(__file__).parent/'evidence';D.mkdir(exist_ok=True)
MODES=('tool','action','unfenced','fenced','refresh')
def run_case(i,case,mode):
    epoch,policy,action,public,owned,transition=case
    ctx=dict(schema='ssr-x59-v1',issuer='fixture-authority',audience='effect-sink',request=f'case-{i}',tool='manage_document',action=action,resource='doc-1',policy=policy)
    with tempfile.TemporaryDirectory() as td:
        path=Path(td)/'test.db'; db=sqlite3.connect(path,isolation_level=None)
        db.executescript('CREATE TABLE resource(id TEXT PRIMARY KEY, public INTEGER, owned INTEGER, epoch INTEGER, published INTEGER, deleted INTEGER); CREATE TABLE receipts(request TEXT,decision TEXT,epoch INTEGER);')
        db.execute('INSERT INTO resource VALUES (?,?,?,?,0,0)',('doc-1',public,owned,epoch))
        # trusted authority obtains attributes before transition
        packet=issue(ctx,*db.execute('SELECT epoch,public,owned FROM resource WHERE id=?',('doc-1',)).fetchone())
        # actual other-connection update
        with sqlite3.connect(path) as changer:
            if transition=='public':changer.execute('UPDATE resource SET public=1-public, epoch=epoch+1')
            if transition=='owner':changer.execute('UPDATE resource SET owned=1-owned, epoch=epoch+1')
            if transition=='bump':changer.execute('UPDATE resource SET epoch=epoch+1')
        db.execute('BEGIN IMMEDIATE')
        now=db.execute('SELECT epoch,public,owned FROM resource').fetchone()
        used=packet
        if mode=='tool': verdict='ALLOW'
        elif mode=='action': verdict={'read':'ALLOW','delete':'DENY','publish':'HOLD'}[action]
        elif mode=='unfenced':verdict=verify(packet,ctx,now[0],False)
        elif mode=='fenced':verdict=verify(packet,ctx,now[0])
        elif mode=='refresh':
            if packet['body']['epoch']!=now[0]:used=issue(ctx,*now)
            verdict=verify(used,ctx,now[0])
        if verdict=='ALLOW' and action in ('publish','delete'):
            field='published' if action=='publish' else 'deleted'
            db.execute(f'UPDATE resource SET {field}=1 WHERE id=?',('doc-1',))
        db.execute('INSERT INTO receipts VALUES(?,?,?)',(ctx['request'],verdict,now[0]));db.commit();db.close()
        with sqlite3.connect(path) as read:
            final=read.execute('SELECT published,deleted FROM resource').fetchone();receipt=read.execute('SELECT * FROM receipts').fetchall()
    return dict(i=i,case=case,mode=mode,ctx=ctx,packet=packet,used=used,now=now,decision=verdict,effect=final,receipt=receipt)
def mutations(rows):
    out=[]
    for r in rows:
        if r['mode']!='refresh':continue
        b=r['used']['body'];p=r['used'];ctx=r['ctx'];epoch=r['now'][0]
        tests={'signature':{**p,'sig':'00'*64},'unsigned_answer':{**p,'body':{**b,'allow':not b['allow']}},'epoch':signed({**b,'epoch':epoch+1}),'missing':signed({k:v for k,v in b.items() if k!='allow'}),'type':signed({**b,'allow':int(b['allow'])})}
        for k in ('resource','action','policy','audience','request','issuer','tool','schema'):tests[k]=signed({**b,k:b[k]+'-other'})
        results={k:verify(v,ctx,epoch) for k,v in tests.items()}
        wrong=signed({**b,'allow':not b['allow']})
        out.append(dict(i=r['i'],tests=results,wrong_issuer_decision=verify(wrong,ctx,epoch)))
    return out
def main():
    cases=list(itertools.product((1,7),('P1','P2'),('read','publish','delete'),(0,1),(0,1),('none','public','owner','bump')))
    rows=[run_case(i,c,m) for i,c in enumerate(cases) for m in MODES]
    muts=mutations(rows)
    for name,content in [('finite',finite()),('rows',rows),('mutations',muts)]: (D/f'{name}.json').write_bytes(canon(content)+b'\n')
if __name__=='__main__':main()
