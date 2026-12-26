"""Static lexical/structure gate. Not PostgreSQL execution or full grammar.

No SQL is installed or run by this test. Actual dormant PG parse/install must
be separately approved and prove zero state/privileges before adoption.
"""
import re
import unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
PATH="internal/db/current115_product_stepup_transaction_v1.proposal.sql"

def lex(text,allow_dollar=True):
    i=0;depth=0;parts=[];bodies=[];buf=[]
    while i<len(text):
        ch=text[i]
        if text.startswith("--",i):
            end=text.find("\n",i);i=len(text) if end<0 else end
            buf.append(" ");continue
        if ch=="'":
            j=i+1
            while j<len(text):
                if text[j]=="'":
                    if j+1<len(text) and text[j+1]=="'":j+=2;continue
                    break
                j+=1
            if j==len(text):raise ValueError("unterminated string")
            i=j+1;buf.append(" Q ");continue
        if ch=="$" and allow_dollar:
            m=re.match(r"\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$",text[i:])
            if m:
                tag=m.group(0);end=text.find(tag,i+len(tag))
                if end<0:raise ValueError("unterminated body")
                bodies.append(text[i+len(tag):end]);i=end+len(tag);buf.append(" BODY ");continue
        if ch=="(":depth+=1
        elif ch==")":
            depth-=1
            if depth<0:raise ValueError("unbalanced parentheses")
        if ch==";" and depth==0:
            stmt="".join(buf).strip()
            if stmt:parts.append(stmt)
            buf=[];i+=1;continue
        buf.append(ch);i+=1
    if depth:raise ValueError("unbalanced parentheses")
    if "".join(buf).strip():parts.append("".join(buf).strip())
    return parts,bodies

def validate_source(source):
    parts,bodies=lex(source)
    for body in bodies:lex(body,allow_dollar=False)
    names=lambda pattern:re.findall(pattern,source,re.M)
    tables=names(r"^CREATE TABLE (.*?)\(")
    functions=names(r"^CREATE FUNCTION (.*?)\(")
    if len(parts)!=24 or len(bodies)!=10 or parts[0]!="BEGIN" or parts[-1]!="COMMIT" or parts.count("BEGIN")!=1 or parts.count("COMMIT")!=1:
        raise ValueError("transaction structure")
    if len(tables)!=3 or len(set(tables))!=3 or len(functions)!=7 or len(set(functions))!=7:
        raise ValueError("duplicate definitions")
    constraints=[line for line in source.splitlines() if "CHECK(" in line and "~" in line]
    if len(constraints)!=11 or not all("{64}$')" in line for line in constraints):
        # Exact number is pinned to these state/claim/consume digest fields.
        raise ValueError("incomplete digest constraints")
    if source.count("FOREIGN KEY(tenant_id,subject,request_key,oidc_state_sha")!=3:
        raise ValueError("scope foreign keys")
    if source.count("AS $f$ SELECT false $f$")!=2:
        raise ValueError("hard gates")
    if re.search(r"^\s*GRANT\b",source,re.M|re.I):
        raise ValueError("grant present")
    return parts,bodies

class ProductStepupSQLStructureTests(unittest.TestCase):
    def setUp(self):self.source=(ROOT/PATH).read_text()
    def test_one_transaction_unique_complete_definitions(self):
        parts,bodies=validate_source(self.source)
        self.assertEqual(len(parts),24)
        self.assertEqual(len(bodies),10)
    def test_corrupt_duplicate_and_truncated_rejected(self):
        with self.assertRaises(ValueError):validate_source(self.source+"\nCOMMIT;")
        with self.assertRaises(ValueError):validate_source(self.source.replace("CREATE TABLE current115_product_stepup_v1.claimed","CREATE TABLE current115_product_stepup_v1.state",1))
        with self.assertRaises(ValueError):validate_source(self.source.replace("CHECK(claim_sha~'^[a-f0-9]{64}$')","CHECK(claim_sha~'^[a-f0-9]{64}",1))
    def test_fixed_lock_scope_and_atomic_rollback_shape(self):
        self.assertEqual(self.source.count("pg_try_advisory_xact_lock_shared"),3)
        self.assertEqual(self.source.count("pg_try_advisory_xact_lock(hashtextextended('smarton_metadata:"),3)
        finish=self.source.split("CREATE FUNCTION current115_product_stepup_v1.finish_stepup",1)[1]
        self.assertLess(finish.index("INSERT INTO current115_product_stepup_v1.consumed"),finish.index("INSERT INTO current115_metadata_admission_v1.review_decision"))
        self.assertIn("EXCEPTION WHEN OTHERS THEN RETURN false",finish)
        self.assertNotIn("INSERT INTO current115_metadata_admission_v1.enrollment",self.source)
