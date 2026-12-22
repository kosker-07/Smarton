import unittest
from capacity_metrics import summarize,ConnectionMeter

class MetricsTest(unittest.TestCase):
    def test_nearest_rank(self):
        self.assertEqual(summarize([3,1,2,100]),{"n":4,"p50_ms":2,"p95_ms":100,"max_ms":100})
    def test_invalid(self):
        for values in ([],[-1],[float("nan")],[True]):
            with self.assertRaises(ValueError):summarize(values)
    def test_exact_connection_release(self):
        class Raw:
            closed=False
            def close(self):self.closed=True
            def __enter__(self):return self
            def __exit__(self,*_):self.close()
        meter=ConnectionMeter()
        a=meter.connect("reader",Raw);b=meter.connect("worker",Raw)
        with a: pass
        a.close();b.close()
        result=meter.evidence()
        self.assertEqual(result["opened"],2)
        self.assertEqual(result["peak_open"],2)
        self.assertEqual(result["open_at_end"],0)
        self.assertEqual(result["opened_by_role"],{"reader":1,"worker":1})
