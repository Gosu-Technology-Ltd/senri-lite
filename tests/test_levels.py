import unittest

from gate import levels


class LevelsTest(unittest.TestCase):
    def test_orders(self):
        self.assertEqual(levels.SEVERITIES, ("info", "low", "medium", "high", "critical"))
        self.assertEqual(levels.TLPS[0], "TLP:CLEAR")
        self.assertEqual(levels.TLPS[-1], "TLP:RED")
        self.assertEqual(len(levels.TLPS), 5)

    def test_max(self):
        self.assertEqual(levels.max_sev("low", "high"), "high")
        self.assertEqual(levels.max_tlp("TLP:GREEN", "TLP:RED"), "TLP:RED")
        self.assertEqual(levels.max_tlp("TLP:AMBER", "TLP:AMBER+STRICT"), "TLP:AMBER+STRICT")

    def test_rank_orders(self):
        self.assertLess(levels.sev_rank("info"), levels.sev_rank("critical"))
        self.assertLess(levels.tlp_rank("TLP:AMBER"), levels.tlp_rank("TLP:AMBER+STRICT"))

    def test_unknown_raises(self):
        with self.assertRaises(ValueError):
            levels.sev_rank("severe")
        with self.assertRaises(ValueError):
            levels.tlp_rank("TLP:PURPLE")
        with self.assertRaises(ValueError):
            levels.max_sev("low", "severe")
        with self.assertRaises(ValueError):
            levels.max_tlp()


if __name__ == "__main__":
    unittest.main()
