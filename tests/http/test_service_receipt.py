"""Exercise exact service harness collector without importing psycopg/DB."""
import ast
from pathlib import Path
import unittest

class ServiceCollector(unittest.TestCase):
    def test_false_result_not_pass(self):
        path=Path(__file__).resolve().parents[1]/"postgres/w07_service_harness.py"
        source=ast.parse(path.read_text())
        nodes=[n for n in source.body if isinstance(n, ast.FunctionDef) and n.name in {"record","check"}]
        env={"CHECKS":[]}
        exec(compile(ast.Module(body=nodes,type_ignores=[]),str(path),"exec"),env)
        env["check"]("false_case",lambda:{"pass":False,"status":200})
        env["check"]("missing_predicate",lambda:{"status":200})
        env["check"]("truthy_not_bool",lambda:{"pass":1})
        env["check"]("true_case",lambda:{"pass":True})
        self.assertEqual([x["pass"] for x in env["CHECKS"]], [False,False,False,True])
