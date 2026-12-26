"""Strict40 static compiler contracts; never exec generated source or launch."""
import ast,inspect,unittest
from tests.deploy import current115_product_test_continued_supervisor as sup
from tests.deploy import current115_product_test_phase2_preliminary_installer as inst

def _call_name(n):
    if isinstance(n,ast.Name):return n.id
    if isinstance(n,ast.Attribute):return n.attr
    return None

def _calls(tree,name):
    return sorted((x for x in ast.walk(tree) if isinstance(x,ast.Call) and _call_name(x.func)==name),key=lambda x:x.lineno)

def _one(tree,name):
    found=_calls(tree,name)
    if len(found)!=1:raise AssertionError((name,len(found)))
    return found[0]

def _function(tree,name):
    found=[x for x in ast.walk(tree) if isinstance(x,ast.FunctionDef) and x.name==name]
    if len(found)!=1:raise AssertionError((name,len(found)))
    return found[0]

class Strict40CompilerContractTest(unittest.TestCase):
    def test_registered_work_before_exact_prep_and_cleanup(self):
        identity,source=sup.compile_continued_sources(identity_preliminary=True,evidence_only=False)
        compile(identity,"<strict40 static identity>","exec");compile(source,"<strict40 static customer>","exec")
        tree=ast.parse(source)
        scratch=next(x for x in tree.body if isinstance(x,ast.ClassDef) and x.name=="Scratch")
        init=_function(scratch,"__init__");cleanup=_function(scratch,"cleanup")
        register=_one(init,"register_preliminary_work")
        self.assertEqual([ast.unparse(x) for x in register.args],["self.work"])
        entry=_function(tree,"actual_request_only");prepare=_one(entry,"prepare_identity_images_before_clock")
        self.assertEqual([ast.unparse(x) for x in prepare.args],["s.work"])
        self.assertLess(register.lineno,prepare.lineno)
        marker=[x for x in ast.walk(entry) if isinstance(x,ast.Assign) and any(ast.unparse(v)=="s.preliminary_native_prep_attempted" for v in x.targets)]
        self.assertEqual(len(marker),1);self.assertIs(marker[0].value.value,True)
        self.assertLess(marker[0].lineno,prepare.lineno)
        self.assertIn("self.preliminary_native_prep_attempted = False",ast.unparse(init))
        reap=_one(cleanup,"retire_preliminary_child");empty=_one(cleanup,"verify_preliminary_child_absent");custody=_one(cleanup,"verify_preliminary_custody_absent");retire=_one(cleanup,"retire_prepared_identity_images")
        self.assertLess(reap.lineno,empty.lineno);self.assertLess(empty.lineno,custody.lineno);self.assertLess(custody.lineno,retire.lineno)
        self.assertEqual([ast.unparse(v) for v in retire.args],["self.prepared_identity_images"])
        self.assertEqual([(v.arg,ast.unparse(v.value)) for v in retire.keywords],[("work","self.work")])
        self.assertLess(retire.lineno,_one(cleanup,"remove_labeled").lineno)
        self.assertLess(retire.lineno,_one(cleanup,"rmtree").lineno)
        self.assertIn("need(self.prepared_identity_images is not None or self.preliminary_native_prep_attempted is False)",ast.unparse(cleanup))
        self.assertIn("need(retire_prepared_identity_images(self.prepared_identity_images, work=self.work) is True)",ast.unparse(cleanup))
        self.assertFalse(any(_calls(x,"retire_prepared_identity_images") for x in ast.walk(cleanup) if isinstance(x,ast.Try)))
        directory_loop=next(x for x in ast.walk(cleanup) if isinstance(x,ast.For) and ast.unparse(x.target)=="(created, path)")
        self.assertEqual(ast.unparse(directory_loop.body[0]),"need(not failed)")
        index=cleanup.body.index(directory_loop)
        self.assertEqual(ast.unparse(cleanup.body[index-1]),"need(not failed)")

    def test_profile_exact_leaf_injection_and_no_generic_change(self):
        text=inspect.getsource(sup._main);tree=ast.parse(text)
        imports=[x for x in ast.walk(tree) if isinstance(x,ast.ImportFrom) and x.module=="tests.deploy.current115_product_test_phase2_strict40_native_resources"]
        self.assertEqual(len(imports),1)
        self.assertEqual({(x.name,x.asname) for x in imports[0].names},{("prepare_images_before_clock","prepare_identity_images_before_clock"),("retire_prepared_images","retire_prepared_identity_images")})
        self.assertIn('c["verify_preliminary_custody_absent"]=verify_preliminary_custody_absent',text)
        for preliminary,evidence in ((False,False),(False,True)):
            i,customer=sup.compile_continued_sources(identity_preliminary=preliminary,evidence_only=evidence)
            compile(i,"<other static identity>","exec");compile(customer,"<other static customer>","exec")
            self.assertNotIn("preliminary_native_prep_attempted",customer);self.assertNotIn("prepare_identity_images_before_clock",customer)
            self.assertNotIn("verify_preliminary_custody_absent",customer)
        self.assertIn("prepare_evidence_images_before_clock()",customer)

    def test_separate_installer_guards_down_and_root_removal(self):
        source=inst.compile_preliminary_installer();compile(source,"<strict40 static installer>","exec")
        tree=ast.parse(source)
        directory=_one(tree,"_owned_preliminary_installer_directory")
        absent=_one(tree,"verify_preliminary_installer_absent")
        down=[x for x in _calls(tree,"dc") if any(isinstance(v,ast.Constant) and v.value=="down" for v in x.args)]
        self.assertEqual(len(down),1);confirm=_one(tree,"confirm_down")
        self.assertLess(directory.lineno,absent.lineno);self.assertLess(absent.lineno,down[0].lineno);self.assertLess(down[0].lineno,confirm.lineno)
        self.assertTrue(any(absent in list(ast.walk(v)) and down[0] in list(ast.walk(v)) for v in ast.walk(tree) if isinstance(v,ast.Try) and v.finalbody and absent in [n for stmt in v.finalbody for n in ast.walk(stmt)]))
        self.assertNotIn("tempfile.TemporaryDirectory(",source)
        self.assertNotIn("_owned_evidence_installer_directory",source)
        self.assertNotIn("verify_fresh_evidence_installer_absent",source)
        guard=ast.parse(inspect.getsource(inst._owned_preliminary_installer_directory))
        register=_one(guard,"register_preliminary_installer_root");yielded=next(x for x in ast.walk(guard) if isinstance(x,ast.Yield))
        verify=_one(guard,"verify_preliminary_installer_absent");removable=_one(guard,"verify_removable");remove=_one(guard,"_remove_owned_root")
        self.assertLess(register.lineno,yielded.lineno);self.assertLess(yielded.lineno,verify.lineno);self.assertLess(verify.lineno,remove.lineno);self.assertLess(removable.lineno,remove.lineno)

if __name__=="__main__":unittest.main()
