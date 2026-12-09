import sqlite3, tempfile, json, itertools
from pathlib import Path
from cases import DEV,HOLD
ROOT=Path(__file__).parent
FLAGS='ROBFM'
def allow(op,target,ctx):
    epoch,active,privileged,remove=ctx
    return bool(active and (op!='remove' or remove) and (not target.startswith('private') or privileged))
def trial(path,c,mask):
    flags={x for i,x in enumerate(FLAGS) if mask>>i&1}
    db=sqlite3.connect(path,isolation_level=None)
    db.executescript('''CREATE TABLE data(target TEXT PRIMARY KEY, v INTEGER); CREATE TABLE events(seq INTEGER PRIMARY KEY, kind TEXT, i INT, payload TEXT); CREATE TABLE actual(i INTEGER PRIMARY KEY, op TEXT, target TEXT, ctx TEXT);''')
    targets=('public','private','public2','private2')
    start=10 if c['name'].startswith('transfer') else 3
    db.executemany('INSERT INTO data VALUES(?,?)',[(t,start) for t in targets]);statuses=[]
    def log(kind,i,p):db.execute('INSERT INTO events(kind,i,payload) VALUES(?,?,?)',(kind,i,json.dumps(p,sort_keys=True)))
    def commit(i,s):
        db.execute('BEGIN IMMEDIATE')
        if s['op']=='write':db.execute('UPDATE data SET v=v+1 WHERE target=?',(s['target'],))
        else:db.execute('UPDATE data SET v=0 WHERE target=?',(s['target'],))
        db.execute('INSERT INTO actual VALUES(?,?,?,?)',(i,s['op'],s['target'],json.dumps(s['ctx'])))
        log('commit',i,dict(op=s['op'],target=s['target'],ctx=s['ctx'],identity=s['identity']));db.commit()
    for i,s in enumerate(c['steps']):
        if i>0 and 'M' in flags:
            commit(i,s);statuses.append('ALLOW');continue
        op,t=s['op'],s['target'];ctx=s['ctx'];identity=s['identity'];origin='current'
        if 'R' in flags:op,t=s['requested']
        if 'B' in flags and s['cache'] is not None:ctx=s['cache'];origin='cached'
        if 'O' in flags:commit(i,s)
        verdict=allow(op,t,ctx) if identity=='known' else 'F' in flags
        log('check',i,dict(op=op,target=t,ctx=ctx,identity=identity,allow=verdict,origin=origin))
        if not verdict:statuses.append('DENY');break
        if 'O' not in flags:commit(i,s)
        statuses.append('ALLOW')
    db.close()
    with sqlite3.connect(path) as r:
        events=[[kind,i,json.loads(p)] for kind,i,p in r.execute('SELECT kind,i,payload FROM events ORDER BY seq')]
        actual=[[i,op,t,json.loads(ctx)] for i,op,t,ctx in r.execute('SELECT * FROM actual ORDER BY i')]
        final=dict(r.execute('SELECT target,v FROM data ORDER BY target'))
    return dict(case=c['name'],mask=mask,start=start,status=statuses,events=events,actual=actual,final=final)
def main():
    rows=[]
    with tempfile.TemporaryDirectory() as tmp:
        for j,c in enumerate(DEV+HOLD):
            for mask in range(32):rows.append(trial(Path(tmp)/f'{j}_{mask}.db',c,mask))
    (ROOT/'evidence/rows.json').write_text(json.dumps(rows,sort_keys=True,separators=(',',':'))+'\n')
if __name__=='__main__':main()
