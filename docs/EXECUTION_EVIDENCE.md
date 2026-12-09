# Integrated retrospective execution contract 

Install the runtime or use a source checkout. The workflow answers whether the
observed timeline satisfies a scoped request's causal authorisation requirements, exact
binding, per-approval maximum, and total effect interval. It is not a live authorizer.

```python
from rac_conformance.coverage import seal
from rac_conformance.relations import KIND
from rac_conformance.evidence_contract import digest
from rac_conformance.multiproof import compact
from rac_conformance.proof_cache import ProofCache
from rac_conformance.workflow import assess

scope = dict(system='demo', run='r1', revision='v1')
binding = dict(request='r1', resource='cell-A', generation='g1',
               version='v1', action='update')
# Producer side, illustrative trusted capture only. In deployment the verifier must
# independently obtain the current anchor and request, not trust the sender's choices.
events = [
    dict(id='a', value=dict(type='approve', parents=[], binding=binding, approval=None)),
    dict(id='e', value=dict(type='effect', parents=['a'], binding=binding, approval='a')),
]
anchor, proofs = seal(scope, KIND, 'capture', 'snapshot-1', events)
request = dict(relation=dict(scope=scope, source='capture', epoch='snapshot-1', max_uses=1),
               anchor_sha256=digest(anchor), binding=binding, min=1, max=1, indices=[0,1])
cache = ProofCache(8)
result = assess(request, anchor, dict(encoding='frontier', payload=compact(anchor, proofs)), cache)
assert result['verdict'] == 'PASS'
```

For individual proofs use `encoding='individual', payload=proofs`. For a cache-dependent
proof use `encoding='cache', payload=sender_cache.encode(anchor, proofs)` with a separate
receiver cache. If the receiver rejects or lacks the cache, retry the same trusted request
with a full frontier or individual proof. The exact requested indices are part of the
trusted request; an empty or partial selection is permitted but does not imply closure.
The result binds a request digest and anchor digest; it is not a signed receipt. Duplicate
transport of the same occurrence is not counted twice. An open timeline can prove a
witnessed violation but cannot pass the joint contract. Graph conflicts are separate.

`min`/`max` apply to **all** `effect` events in this single-request timeline, not all
Merkle leaves. An approval and a matching effect may both be wrong relative to the
original request; the independent binding prevents that false conclusion. A per-approval
limit is not a total request limit. A safety PASS with zero effects does not establish
completion. Do not use this API for multi-request timelines without a separate scope
and closure model. The workflow uses conservative causal reasoning. The total-count shortcut for a single event kind is not used for mixed event kinds.

Trusted inputs: capture completeness and meaning of the event types, causal edges,
current anchor selection, expected binding and request. The caller must partition
caches by trust/disclosure domain. No signature/key management, freshness oracle,
anti-rollback persistent state, live atomic effect coupling, or distributed consistency
is added. The implementation assumes single-threaded cache use; staging a cache copy
is a correctness-first choice with unmeasured memory cost. Maximum timeline size is 512.
