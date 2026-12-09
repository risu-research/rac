import itertools,sqlite3,tempfile
from pathlib import Path
from engine import *
from experiment import D

def run(i,c,boundary=False):
    ep,p,a,u,o,t=c
    ctx=dict(schema='ssr-x59-v1',issuer='fixture-authority',audience='effect-sink',request=f'ext-{i}',tool='manage_document',action=a,resource='doc-1',policy=p)
    with tempfile.TemporaryDirectory() as td:
        path=Path(td)/'db';db=sqlite3.connect(path,isolation_level=None)
        db.executescript('CREATE TABLE resource(public INTEGER,owned INTEGER,epoch INTEGER,published INTEGER);')
        db.execute('INSERT INTO resource VALUES(?,?,?,0)',(u,o,ep))
        original=issue(ctx,*db.execute('SELECT epoch,public,owned FROM resource').fetchone())
        with sqlite3.connect(path) as other:
            if boundary:other.execute('UPDATE resource SET public=1-public')
            elif t=='public':other.execute('UPDATE resource SET public=1-public,epoch=epoch+1')
            elif t=='owner':other.execute('UPDATE resource SET owned=1-owned,epoch=epoch+1')
            elif t=='bump':other.execute('UPDATE resource SET epoch=epoch+1')
        db.execute('BEGIN IMMEDIATE'); now=db.execute('SELECT epoch,public,owned FROM resource').fetchone()
        refreshed=a=='publish' and now[0]!=ep
        used=issue(ctx,*now) if refreshed else original
        v=verify(used,ctx,now[0],check_epoch=(a=='publish'))
        if a=='publish' and v=='ALLOW':db.execute('UPDATE resource SET published=1')
        db.commit();effect=db.execute('SELECT published FROM resource').fetchone()[0];db.close()
    return dict(i=i,case=c,ctx=ctx,original=original,used=used,now=now,refreshed=refreshed,decision=v,published=effect)

def pair(i,ep,p,o):
    ctx=dict(schema='ssr-x59-v1',issuer='fixture-authority',audience='effect-sink',request=f'pair-{i}',tool='manage_document',action='publish',resource='doc-1',policy=p)
    worlds=[]
    for public in (0,1):
        db=sqlite3.connect(':memory:');db.execute('CREATE TABLE r(public INTEGER,owned INTEGER,epoch INTEGER)');db.execute('INSERT INTO r VALUES(?,?,?)',(public,o,ep));db.commit()
        st=db.execute('SELECT epoch,public,owned FROM r').fetchone();db.close()
        worlds.append(dict(state=st,action_proof=signed({**ctx,'epoch':st[0],'observation':'resolved-action-only'}),decision_proof=issue(ctx,*st)))
    return dict(ctx=ctx,worlds=worlds)
def main():
    cases=list(itertools.product((1,7),('P1','P2'),('read','publish','delete'),(0,1),(0,1),('none','public','owner','bump')))
    rows=[run(i,c) for i,c in enumerate(cases)]
    bounds=[run(i,(ep,p,'publish',u,o,'public'),True) for i,(ep,p,u,o) in enumerate(itertools.product((1,7),('P1','P2'),(0,1),(0,1)))]
    pairs=[pair(i,*c) for i,c in enumerate(itertools.product((1,7),('P1','P2'),(0,1)))]
    (D/'extension.json').write_bytes(canon(dict(rows=rows,bounds=bounds,pairs=pairs))+b'\n')
if __name__=='__main__':main()
