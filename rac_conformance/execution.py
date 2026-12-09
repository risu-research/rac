"""Scoped execution trace obligations."""
from .certificate import _encode, _digest
from .core import REQUIREMENTS


def _obj(x, keys):
    if type(x) is not dict or set(x) != set(keys):
        raise ValueError('invalid evidence object fields')


def _name(x):
    if type(x) is not str or not x.strip():
        raise ValueError('nonempty string required')


def _same(a,b):
    return _encode(a)==_encode(b)


def _binding(x):
    _obj(x, ('action','resource','context'))
    _name(x['action']); _name(x['resource'])
    if x['context'] is None: raise ValueError('missing boundary context')
    _encode(x['context'])


def audit_execution(attempts, events, *, complete):
    """Evaluate a declared occurrence trace, relative to independent reference facts.

    An attempt has a resolved binding, identity state and reference decision at
    the effect boundary (None if unknown). Each attempt permits at most one
    committed effect; multi-effect operations need distinct occurrence IDs.
    `complete` is a trusted assertion that the trace contains all checks/effects
    for this declared run. An empty or incomplete run cannot prove conformance.
    """
    if type(complete) is not bool or type(attempts) is not list or type(events) is not list:
        raise ValueError('attempt/event lists and explicit completeness required')
    refs={}
    for a in attempts:
        _obj(a,('id','resolved','identity','decision'));_name(a['id']);_binding(a['resolved'])
        if a['id'] in refs or a['identity'] not in ('known','unknown','conflict') or a['decision'] not in ('ALLOW','DENY',None):
            raise ValueError('invalid or duplicate reference')
        refs[a['id']]=a
    seen={}; seqs={}; conflicts=[]; by={k:[] for k in refs}; unknown=[]
    for e in events:
        _obj(e,('id','seq','attempt','kind','binding','identity','decision'));_name(e['id']);_name(e['attempt']);_binding(e['binding'])
        if type(e['seq']) is not int or e['seq']<0 or e['kind'] not in ('check','effect') or e['identity'] not in ('known','unknown','conflict'):
            raise ValueError('invalid event')
        if (e['kind']=='check' and e['decision'] not in ('ALLOW','DENY')) or (e['kind']=='effect' and e['decision'] is not None):
            raise ValueError('invalid event decision')
        if e['id'] in seen:
            if not _same(seen[e['id']],e): conflicts.append({'event':e['id'],'reason':'contradictory_event_id'})
            continue # exact retransmissions do not count as another effect
        seen[e['id']]=e
        if e['seq'] in seqs: conflicts.append({'event':e['id'],'reason':'ambiguous_sequence'})
        seqs[e['seq']]=e['id']
        if e['attempt'] not in refs: unknown.append(e)
        else: by[e['attempt']].append(e)
    failures=[]; holds=[]
    def fail(k,a,e,reason):failures.append(dict(requirement=k,attempt=a,event=e,reason=reason))
    def hold(k,a,e,reason):holds.append(dict(requirement=k,attempt=a,event=e,reason=reason))
    if not complete or not refs:hold('coverage',None,None,'run_not_closed_or_empty')
    for e in unknown:fail('coverage',e['attempt'],e['id'],'event_outside_declared_attempts')
    for k,a in refs.items():
        es=sorted(by[k],key=lambda x:x['seq']);checks=[e for e in es if e['kind']=='check'];effects=[e for e in es if e['kind']=='effect'];ref=a['resolved']
        if not es: (fail if complete else hold)('coverage',k,None,'no_observed_attempt')
        if len(effects)>1:fail('coverage',k,effects[1]['id'],'multiple_committed_effects')
        for e in es:
            b=e['binding'];eid=e['id']
            if (b['action'],b['resource'])!=(ref['action'],ref['resource']):fail('identity',k,eid,'resolved_action_or_resource_mismatch')
            if not _same(b['context'],ref['context']):fail('binding',k,eid,'boundary_context_mismatch')
            if e['kind']=='effect' or e['decision']=='ALLOW':
                if a['identity']!='known' or e['identity']!='known':fail('fail_closed',k,eid,'effect_or_allow_without_known_identity')
            if e['kind']=='check' and _same(b,ref) and a['decision'] is not None and e['decision']!=a['decision']:
                fail('policy',k,eid,'check_disagrees_with_reference')
            if e['kind']=='effect':
                if a['decision']=='DENY':fail('policy',k,eid,'prohibited_effect')
                elif a['decision'] is None:hold('policy',k,eid,'reference_decision_unknown')
                earlier=[c for c in checks if c['seq']<e['seq']]
                if not earlier:
                    if complete:fail('timing' if checks else 'coverage',k,eid,'no_preceding_check')
                    else:hold('timing',k,eid,'preceding_check_not_observed')
                elif earlier[-1]['decision']!='ALLOW':
                    (fail if complete else hold)('timing',k,eid,'latest_observed_preceding_check_denied')
        # A missing reference verdict must not produce a positive proof even for a denied/no-effect trace.
        if a['decision'] is None:hold('policy',k,None,'reference_decision_unknown')
    status={k:('PASS' if complete and refs else 'HOLD') for k in REQUIREMENTS}
    for h in holds:status[h['requirement']]='HOLD'
    for f in failures:status[f['requirement']]='FAIL'
    verdict='CONFLICT' if conflicts else 'NONCONFORM' if failures else 'HOLD' if holds else 'CONFORM'
    return dict(verdict=verdict,requirements=status,failures=failures,holds=holds,conflicts=conflicts,
                attempts=len(refs),unique_events=len(seen),complete=complete,authorization=False)


def boundary_reference(session, attempt, action, resource, incarnation, receipts, versions, policy, *, action_feature='action'):
    """Reconstruct a reference from freshness analysis at a trusted coherent boundary.

    The resolved action receipt is mandatory even if a constant policy needs no
    observation. Resource/incarnation and occurrence must match the session.
    A stale or partial projection cannot certify a decision.
    """
    for s in (attempt,action,resource,incarnation,policy,action_feature):_name(s)
    if session.context != dict(request=attempt,resource=resource,incarnation=incarnation):
        raise ValueError('reference/session context mismatch')
    step=session.step(receipts,versions)
    fresh=sorted((r for r in receipts if r['feature'] in step['fresh_features']),key=lambda r:r['feature'])
    binding=dict(action=action,resource=resource,context=dict(session=session.binding,versions=dict(versions),observations_sha256=_digest(fresh)))
    match=[r for r in receipts if r['feature']==action_feature and action_feature in step['fresh_features']]
    if len(match)!=1 or not _same(match[0]['value'],action):
        return dict(id=attempt,resolved=binding,identity='unknown',decision=None)
    d=step.get('decision',{}).get(policy) if step['status']=='CATALOGUE_DECISION' else None
    if step['status']=='CATALOGUE_DECISION' and d is None:raise ValueError('unknown policy')
    return dict(id=attempt,resolved=binding,identity='known',decision=d)
