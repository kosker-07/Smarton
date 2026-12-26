"""Final observer hard HOLD before any actual live or browser observation."""
import unittest
from unittest.mock import patch
from tests.deploy import current115_product_test_post_start_a01_final_observer as m
class Cases(unittest.TestCase):
    def test_no_reads_before_final_gate(self):
        with patch.object(m.profile,"observe_final_intent") as intent,patch.object(m,"_observe_transport_and_current") as transport,patch.object(m,"_read_public_locator") as locator:
            with self.assertRaises(ValueError):m.observe_final_reviewer_session(5,3,4)
            intent.assert_not_called();transport.assert_not_called();locator.assert_not_called()
if __name__=="__main__":unittest.main()
