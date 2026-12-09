"""Regression checks for the installed evidence delivery API."""
import copy
import unittest
from rac_conformance.coverage import seal, verify_stream
from rac_conformance.multiproof import compact, expand
from rac_conformance.proof_cache import ProofCache
from rac_conformance.evidence_contract import digest

class EvidenceTransport(unittest.TestCase):
    def setUp(self):
        self.scope = dict(system='fixture', run='request', revision='v1')
        self.events = [dict(id=str(i), value='data-' + str(i)*100) for i in range(5)]
        self.anchor, self.proofs = seal(self.scope, 'effect', 'capture', 'epoch-1', self.events)

    def test_sparse_round_trip(self):
        subset = [self.proofs[0], self.proofs[3]]
        self.assertEqual(expand(self.anchor, compact(self.anchor, subset)), subset)

    def test_every_subset(self):
        for mask in range(32):
            subset = [p for i,p in enumerate(self.proofs) if mask & (1 << i)]
            self.assertEqual(expand(self.anchor, compact(self.anchor, subset)), subset)

    def test_changed_leaf(self):
        payload = compact(self.anchor, self.proofs[:2])
        payload['leaves'][0][1]['value'] = 'wrong'
        with self.assertRaises(ValueError): expand(self.anchor, payload)

    def test_unexpected_frontier(self):
        payload = compact(self.anchor, self.proofs[:2])
        payload['frontier'].append('0'*64)
        with self.assertRaises(ValueError): expand(self.anchor, payload)

    def test_cache_reuse(self):
        sender, receiver = ProofCache(8), ProofCache(8)
        sender.remember(self.anchor, self.proofs)
        receiver.remember(self.anchor, self.proofs)
        payload = sender.encode(self.anchor, self.proofs[:2])
        self.assertEqual(receiver.accept(self.anchor, payload), self.proofs[:2])
        self.assertFalse(verify_stream(self.anchor, self.proofs[:2])['closed'])

    def test_cache_miss_and_recovery(self):
        sender, receiver = ProofCache(8), ProofCache(8)
        sender.remember(self.anchor, self.proofs)
        with self.assertRaises(ValueError): receiver.accept(self.anchor, sender.encode(self.anchor, self.proofs))
        receiver.remember(self.anchor, expand(self.anchor, compact(self.anchor, self.proofs)))
        self.assertEqual(receiver.accept(self.anchor, sender.encode(self.anchor, self.proofs)), self.proofs)

    def test_stale_anchor(self):
        cache = ProofCache(8)
        cache.remember(self.anchor, self.proofs)
        payload = cache.encode(self.anchor, self.proofs)
        new_anchor, _ = seal(self.scope,'effect','capture','epoch-2',self.events)
        with self.assertRaises(ValueError): cache.accept(new_anchor,payload)
        payload['anchor'] = digest(new_anchor)
        with self.assertRaises(ValueError): cache.accept(new_anchor,payload)

    def test_fresh_anchor_body_reuse(self):
        cache = ProofCache(8)
        cache.remember(self.anchor,self.proofs)
        new_anchor,new_proofs = seal(self.scope,'effect','capture','epoch-2',self.events)
        self.assertEqual(cache.accept(new_anchor,cache.encode(new_anchor,new_proofs)),new_proofs)

    def test_failure_does_not_change_cache(self):
        cache = ProofCache(8)
        cache.remember(self.anchor,self.proofs[:2])
        before = copy.deepcopy(cache.__dict__)
        payload = cache.encode(self.anchor,self.proofs)
        payload['frontier'].append('0'*64)
        with self.assertRaises(ValueError): cache.accept(self.anchor,payload)
        self.assertEqual(cache.__dict__,before)
