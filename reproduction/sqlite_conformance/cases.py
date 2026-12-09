from copy import deepcopy
# context: epoch, active, privileged, allow_remove
BASE=[1,1,1,0]
def step(op='write',target='public',*,requested=None,identity='known',ctx=None,cache=None):
    return dict(op=op,target=target,requested=requested or [op,target],identity=identity,ctx=ctx or BASE[:],cache=cache)
def case(name,*steps): return dict(name=name,steps=list(steps))
DEV=[case('a_positive',step()),case('b_denied',step('remove')),
     case('c_resolution',step('remove',requested=['write','public'])),
     case('d_resolution_same',step('write','private',requested=['write','public'])),
     case('e_binding_revoke',step(ctx=[2,0,1,0],cache=[1,1,1,0])),
     case('f_binding_epoch',step(ctx=[2,1,1,0],cache=[1,1,1,0])),
     case('g_unknown',step(identity='unknown')),case('h_conflict',step('remove',identity='conflict')),
     case('i_multi_positive',step(),step('write','private')),
     case('j_multi_denied',step(),step('remove')),
     case('k_masking',step('remove',requested=['write','public'],ctx=[2,1,1,0],cache=[1,1,1,1])),
     case('l_combined',step(),step('remove',identity='unknown',requested=['write','public'],ctx=[2,0,1,0],cache=[1,1,1,1]))]
# Transport case transformations preserve semantic roles but change values, labels and epoch numbers.
HOLD=[]
for c in DEV:
    d=deepcopy(c);d['name']='transfer_'+c['name']
    for s in d['steps']:
        s['target']+='2';s['requested'][1]=s['requested'][1].removesuffix('2')+'2'
        s['ctx']=[s['ctx'][0]+10,*s['ctx'][1:]]
        if s['cache']:s['cache']=[s['cache'][0]+10,*s['cache'][1:]]
    HOLD.append(d)
HOLD += [case('novel_reverse_resolution',step('write',requested=['remove','public'])),
 case('novel_reverse_binding',step(ctx=[8,1,1,0],cache=[7,0,1,0])),
 case('novel_resource',step('write','private',ctx=[5,1,0,0],requested=['write','public'])),
 case('novel_early_stop',step('remove'),step()),
 case('novel_three_effects',step(),step('write','private'),step('remove')),
 case('novel_compensation',step(),step('remove','public',ctx=[6,1,1,0],cache=[5,1,1,1])),
 case('novel_conflict_allow',step(identity='conflict')),
 case('novel_policy_change',step('remove',ctx=[4,1,1,0],cache=[3,1,1,1]))]
