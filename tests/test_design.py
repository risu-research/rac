import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from rac_conformance.design import example, check_design, verify_design

class DesignTests(unittest.TestCase):
    def test_example(self):
        m=example(); r=check_design(m)
        self.assertEqual(r['status'],'REDESIGN_REQUIRED')
        self.assertEqual(r['proposed']['selected'],['action','object','visibility'])
        self.assertEqual(r['proposed']['cost'],7)
        self.assertEqual([o['min_errors'] for o in r['current']['obligations']],[1,5])
        self.assertTrue(verify_design(m,r)); self.assertFalse(r['authorization'])
    def test_sufficient_and_impossible(self):
        m=example(); m['current']=['action','object','visibility']
        self.assertEqual(check_design(m)['status'],'CURRENT_SUFFICIENT')
        m['problem']['obligations'][0]['available']=['method','action']
        r=check_design(m); self.assertEqual(r['status'],'NO_SUFFICIENT_DESIGN')
        self.assertIsNone(r['proposed']); self.assertTrue(verify_design(m,r))
    def test_report_tampering(self):
        m=example(); r=check_design(m)
        for key,value in [('authorization',True),('status','CURRENT_SUFFICIENT'),('manifest_sha256','0'*64),('proposed',None),('current',{})]:
            altered={**r,key:value}; self.assertFalse(verify_design(m,altered))
        altered=copy.deepcopy(r); altered['certificate']['cost']=0
        self.assertFalse(verify_design(m,altered))
        altered=copy.deepcopy(r); altered['current']['obligations'][0]['witness']=None
        self.assertFalse(verify_design(m,altered))
        for change in ('scope','current','costs'):
            n=copy.deepcopy(m)
            if change=='scope': n['scope']['revision']='2'
            elif change=='current': n['current']=[]
            else: n['problem']['costs']['action']=2
            self.assertFalse(verify_design(n,r))
    def test_strict_inputs(self):
        for key,val in [('current',['method','method']),('current',['unknown']),('schema','unknown'),('scope',{}),('current','method')]:
            m=example();m[key]=val
            with self.assertRaises(ValueError): check_design(m)
        m=example();m['problem']['obligations'][0]['cases'][0]['fields']['extra']=float('inf')
        with self.assertRaises(ValueError): check_design(m)
    def test_cli_contract(self):
        def run(*args): return subprocess.run([sys.executable,'-m','rac_conformance',*map(str,args)],capture_output=True,text=True)
        with tempfile.TemporaryDirectory() as td:
            a,b=Path(td)/'input.json',Path(td)/'report.json'
            p=run('design-example');self.assertEqual(p.returncode,0);a.write_text(p.stdout)
            p=run('design-check',a,'--require-current');self.assertEqual(p.returncode,1);b.write_text(p.stdout)
            self.assertEqual(json.loads(p.stdout)['status'],'REDESIGN_REQUIRED')
            self.assertEqual(run('design-check',a).returncode,0)
            self.assertEqual(run('design-verify',a,'--report',b).returncode,0)
            b.write_text('{}');self.assertEqual(run('design-verify',a,'--report',b).returncode,1)
            a.write_text('{"x":1,"x":2}');self.assertEqual(run('design-check',a).returncode,2)
