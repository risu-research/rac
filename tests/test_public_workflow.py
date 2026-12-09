import unittest
from rac_conformance.coverage import seal
from rac_conformance.relations import KIND
from rac_conformance.evidence_contract import digest
from rac_conformance.multiproof import compact
from rac_conformance.workflow import assess
from rac_conformance.proof_cache import ProofCache

class PublicWorkflow(unittest.TestCase):
    def setUp(self):
        self.scope=dict(system='demo',run='r1',revision='v1')
        self.binding=dict(request='r1',resource='cell-A',generation='g1',version='v1',action='update')
        self.events=[dict(id='a',value=dict(type='approve',parents=[],binding=self.binding,approval=None)),dict(id='e',value=dict(type='effect',parents=['a'],binding=self.binding,approval='a'))]
    def run_case(self, events, indices=None):
        anchor, proofs=seal(self.scope,KIND,'capture','snapshot-1',events)
        indices=list(range(len(events))) if indices is None else indices
        request=dict(relation=dict(scope=self.scope,source='capture',epoch='snapshot-1',max_uses=1),anchor_sha256=digest(anchor),binding=self.binding,min=1,max=1,indices=indices)
        selected=[proofs[i] for i in indices]
        result=assess(request,anchor,dict(encoding='frontier',payload=compact(anchor,selected)),ProofCache(8))
        return result['verdict']
    def test_complete(self):self.assertEqual(self.run_case(self.events),'PASS')
    def test_partial(self):self.assertEqual(self.run_case(self.events,[0]),'HOLD')
    def test_missing_effect(self):self.assertEqual(self.run_case(self.events[:1]),'FAIL')
    def test_wrong_request_binding(self):
        from copy import deepcopy
        x=deepcopy(self.events)
        for e in x:e['value']['binding']['resource']='other'
        self.assertEqual(self.run_case(x),'FAIL')
