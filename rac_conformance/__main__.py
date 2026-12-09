import argparse,json,sys
from pathlib import Path
from .core import analyze,plan,compare,assess
from .certificate import certify,verify_certificate,audit_transfer
from .adaptive import optimize,verify_plan,next_step
from .execution import audit_execution
from .projection import project,minimum_projections
from .refinement import refine,verify_refinement
from .recertification import recertify
from .design import example, check_design, verify_design
from .model import catalogue, select_cases, audit_labels, compile_design, labelled_input
from .certificate import _digest
from . import __version__

def read(path):
    def unique(pairs):
        d={}
        for k,v in pairs:
            if k in d: raise ValueError(f'duplicate JSON key: {k}')
            d[k]=v
        return d
    return json.loads(Path(path).read_text(encoding="utf-8"),object_pairs_hook=unique,parse_constant=lambda v: (_ for _ in ()).throw(ValueError(f'invalid constant {v}')))
def main():
    p=argparse.ArgumentParser(description='Finite-domain policy sufficiency and conformance evidence analysis')
    p.add_argument('--version',action='version',version=__version__)
    s=p.add_subparsers(dest='cmd',required=True)
    for cmd in ('analyze','plan','compare'):
        q=s.add_parser(cmd);q.add_argument('input');q.add_argument('--features',nargs='*',required=True);q.add_argument('--policies',nargs='+',required=True)
        if cmd=='compare':q.add_argument('after')
        if cmd=='plan':q.add_argument('--costs',help='JSON object of integer feature costs');q.add_argument('--required',nargs='*',default=[])
    for cmd in ('project','projection-plan'):
        q=s.add_parser(cmd);q.add_argument('input');q.add_argument('--features',nargs='*',required=True);q.add_argument('--targets',nargs='+',required=True)
        if cmd=='projection-plan':q.add_argument('--costs',help='JSON object of integer feature-block costs')
    q=s.add_parser('refine');q.add_argument('input')
    q=s.add_parser('recertify');q.add_argument('input');q.add_argument('--prior-problem',required=True);q.add_argument('--prior-certificate',required=True)
    q=s.add_parser('verify-refinement');q.add_argument('input');q.add_argument('--certificate',required=True)
    q=s.add_parser('assess');q.add_argument('input')
    q=s.add_parser('audit-execution');q.add_argument('input')
    for cmd in ('certify','verify-certificate','audit-transfer'):
        q=s.add_parser(cmd);q.add_argument('input');q.add_argument('--scope',required=True);q.add_argument('--features',nargs='*',required=True);q.add_argument('--policies',nargs='+',required=True)
        if cmd!='certify':q.add_argument('--certificate',required=True)
        if cmd=='audit-transfer':q.add_argument('--target',required=True);q.add_argument('--target-scope',required=True);q.add_argument('--target-certificate',required=True)
    for cmd in ('adaptive-plan','verify-adaptive','adaptive-next'):
        q=s.add_parser(cmd);q.add_argument('input');q.add_argument('--scope',required=True);q.add_argument('--features',nargs='*',required=True);q.add_argument('--policies',nargs='+',required=True);q.add_argument('--costs',required=True);q.add_argument('--phase',choices=['pre_action','retrospective'],required=True)
        if cmd!='adaptive-plan':q.add_argument('--plan',required=True)
        if cmd=='adaptive-next':q.add_argument('--observed',required=True);q.add_argument('--budget',type=int)
    s.add_parser('design-example',help='emit a complete synthetic input manifest')
    q=s.add_parser('design-check',help='check current observations and certify a minimum-cost design');q.add_argument('input');q.add_argument('--require-current',action='store_true',help='exit 1 if current design is insufficient')
    q=s.add_parser('design-verify',help='verify a report against the original input');q.add_argument('input');q.add_argument('--report',required=True)
    q=s.add_parser('model-catalogue');q.add_argument('input')
    q=s.add_parser('model-plan');q.add_argument('input');q.add_argument('--obligation',required=True);q.add_argument('--budget',type=int,required=True);q.add_argument('--strategy',choices=['matched','pairwise','random'],required=True);q.add_argument('--seed',type=int,default=0)
    q=s.add_parser('model-audit');q.add_argument('input');q.add_argument('--obligation',required=True);q.add_argument('--labels',required=True)
    q=s.add_parser('model-design');q.add_argument('input');q.add_argument('--labels',required=True)
    a=p.parse_args()
    if a.cmd=='design-example':
        print(json.dumps(example(),indent=2,ensure_ascii=False));return
    try:
        x=read(a.input)
        if a.cmd=='model-catalogue':r={'model_sha256':_digest(x),'cases':catalogue(x)}
        elif a.cmd=='model-plan':r=select_cases(x,a.obligation,a.budget,a.strategy,a.seed)
        elif a.cmd=='model-audit':r=audit_labels(x,a.obligation,labelled_input(x,read(a.labels)))
        elif a.cmd=='model-design':r=compile_design(x,labelled_input(x,read(a.labels)))
        elif a.cmd=='design-check':
            r=check_design(x)
            if a.require_current and r['status']!='CURRENT_SUFFICIENT':
                print(json.dumps(r,indent=2,ensure_ascii=False));sys.exit(1)
        elif a.cmd=='design-verify':
            r={'verified':verify_design(x,read(a.report))}
            if not r['verified']:
                print(json.dumps(r));sys.exit(1)
        elif a.cmd=='refine':r=refine(x)
        elif a.cmd=='recertify':r=recertify(read(a.prior_problem),read(a.prior_certificate),x)
        elif a.cmd=='verify-refinement':
            r={'verified':verify_refinement(x,read(a.certificate))}
            if not r['verified']:
                print(json.dumps(r));sys.exit(1)
        elif a.cmd=='project':r=project(x['cases'],a.features,a.targets)
        elif a.cmd=='projection-plan':r=minimum_projections(x['cases'],a.features,a.targets,json.loads(a.costs) if a.costs else None)
        elif a.cmd=='assess':r=assess(x)
        elif a.cmd=='audit-execution':r=audit_execution(x['attempts'],x['events'],complete=x['complete'])
        elif a.cmd in ('adaptive-plan','verify-adaptive','adaptive-next'):
            args=(x['cases'],a.features,a.policies,read(a.scope),json.loads(a.costs),a.phase)
            if a.cmd=='adaptive-plan':r=optimize(*args)
            elif a.cmd=='verify-adaptive':r=verify_plan(read(a.plan),*args)
            else:r=next_step(read(a.plan),*args,read(a.observed),a.budget)
        elif a.cmd in ('certify','verify-certificate','audit-transfer'):
            rows=x['cases']; f=a.features; pol=a.policies; scope=read(a.scope)
            if a.cmd=='certify':r=certify(rows,f,pol,scope)
            elif a.cmd=='verify-certificate':r=verify_certificate(read(a.certificate),rows,f,pol,scope)
            else:r=audit_transfer(read(a.certificate),rows,scope,read(a.target_certificate),read(a.target)['cases'],read(a.target_scope),f,pol)
        else:
            rows=x['cases'];f=a.features;pol=a.policies
            if a.cmd=='analyze':r=analyze(rows,f,pol)
            elif a.cmd=='plan':r=plan(rows,f,pol,json.loads(a.costs) if a.costs else None,a.required)
            else:r=compare(rows,read(a.after)['cases'],f,pol)
        print(json.dumps(r,indent=2,ensure_ascii=False))
    except (ValueError,TypeError,KeyError,OSError) as e:
        p.exit(2,f'Invalid input: {e}\n')
if __name__=='__main__':main()
