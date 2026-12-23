import json
import unittest
from hashlib import sha256
from internal.runtime.a14_aggregate_repository import checked

def valid():
    return dict(schemaVersion=1,kind='A13_validated_aggregates',metric='sessions',total=0,propertyLocalDate='2026-12-22',observedAtEpoch=1798040000,
                sourceReceiptSHA256='a'*64,sourceArtifactSHA256='b'*64,independentVerdictSHA256='c'*64,verifiedTestSHA256='d'*64)
def check(obj):
    b=json.dumps(obj,sort_keys=True).encode()
    return checked(sha256(b).hexdigest(),b)
class Tests(unittest.TestCase):
    def test_real_zero_not_missing(self):
        self.assertIsNotNone(check(valid()))
    def test_no_fake_metric_or_raw_fields(self):
        for patch in (dict(total=-1),dict(total=True),dict(total=1.2),dict(total=None),dict(metric='campaignConversions'),dict(rawProperty='123'),dict(schemaVersion=True),dict(propertyLocalDate='2026-2-2'),dict(verifiedTestSHA256='b'*64),dict(observedAtEpoch=0)):
            self.assertIsNone(check({**valid(),**patch}),patch)
    def test_exact_hash_and_duplicate_key(self):
        b=json.dumps(valid()).encode()
        self.assertIsNone(checked('e'*64,b))
        bad=b[:-1]+b', "total": 5}'
        self.assertIsNone(checked(sha256(bad).hexdigest(),bad))
if __name__=='__main__':unittest.main()
