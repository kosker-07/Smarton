"""Pure parser and source recipe set checks; no actual activation."""
import unittest
from tests.deploy import current115_product_test_post_start_a01_final_recipe_compiler as m
class Case(unittest.TestCase):
    def test_exact_git_tree_row(self):
        path=sorted(m.profile.RECIPE_SOURCES)[0];h="a"*40
        row=("100644 blob "+h+"\t"+path+"\n").encode()
        self.assertEqual(m._tree_line(row,path),h)
        for bad in (row.replace(b"100644",b"120000"),row.replace(b"blob",b"tree"),row+b"x",row.replace(path.encode(),b"other.py")):
            with self.assertRaises(Exception):m._tree_line(bad,path)
    def test_one_exact_workflow_wrapper_only(self):
        h="a"*40;name=".github/workflows/roky-a01-recipe-aaaaaaaa.yml";raw=b"A"+bytes([0])+name.encode()+bytes([0])
        self.assertEqual(m._wrapper_diff(raw,h),name)
        for bad in (raw+b"M"+bytes([0])+b"README.md"+bytes([0]),raw.replace(b"A",b"M",1),raw.replace(b"aaaaaaaa",b"bbbbbbbb")):
            with self.assertRaises(Exception):m._wrapper_diff(bad,h)
    def test_compiler_is_pinned(self):
        self.assertIn("tests/deploy/current115_product_test_post_start_a01_final_recipe_compiler.py",m.profile.RECIPE_SOURCES)
        for bad in ("x","HEAD","0"*39,"0"*40+"\n"):
            self.assertFalse(m._sha(bad))
if __name__=="__main__":unittest.main()
