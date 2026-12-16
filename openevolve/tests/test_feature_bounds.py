"""
Tests for fixed feature bounds: a bounded dimension bins against its
configured bounds, not against the values seen so far.
"""

import unittest
from openevolve.config import Config, load_config
from openevolve.database import Program, ProgramDatabase


def _db(bounds):
    config = Config()
    config.database.in_memory = True
    config.database.feature_dimensions = ["success_rate", "family"]
    config.database.feature_bins = {"success_rate": 5, "family": 12}
    config.database.feature_bounds = bounds
    return ProgramDatabase(config.database)


def _prog(i, success, family):
    return Program(
        id=f"p{i}",
        code=f"rules {i}",
        language="json",
        metrics={"combined_score": success, "success_rate": success, "family": family},
    )


class TestFeatureBounds(unittest.TestCase):
    def test_category_is_its_own_bin(self):
        db = _db({"success_rate": [0, 1], "family": [0, 12]})
        for family in range(12):
            coords = db._calculate_feature_coords(_prog(family, 0.5, family))
            self.assertEqual(coords, [2, family])

    def test_new_values_dont_move_bins(self):
        db = _db({"success_rate": [0, 1], "family": [0, 12]})
        first = db._calculate_feature_coords(_prog(0, 0.3, 3))
        for i, family in enumerate([1, 11, 4, 0]):
            db._calculate_feature_coords(_prog(i + 1, 0.9 if i % 2 else 0.1, family))
        self.assertEqual(db._calculate_feature_coords(_prog(9, 0.3, 3)), first)
        self.assertEqual(first, [1, 3])

    def test_bounds_clamp(self):
        db = _db({"success_rate": [0, 1], "family": [0, 12]})
        self.assertEqual(db._calculate_feature_coords(_prog(0, 1.0, 12)), [4, 11])
        self.assertEqual(db._calculate_feature_coords(_prog(1, -0.5, -1)), [0, 0])

    def test_huge_values_take_the_end_bins(self):
        db = _db({"success_rate": [0, 1], "family": [0, 12]})
        self.assertEqual(db._calculate_feature_coords(_prog(0, 1e308, 1e308)), [4, 11])
        self.assertEqual(db._calculate_feature_coords(_prog(1, -1e308, -1e308)), [0, 0])
        self.assertEqual(db._calculate_feature_coords(_prog(2, float("inf"), float("-inf"))), [4, 0])

    def test_interior_values_near_huge_bounds_and_nan(self):
        # Bounds near float max: an interior value doesn't overflow on the
        # way to its bin, and NaN takes the first bin.
        db = _db({"success_rate": [0, 1.7e308], "family": [0, 12]})
        self.assertEqual(db._calculate_feature_coords(_prog(0, 1e308, 3)), [2, 3])
        self.assertEqual(db._calculate_feature_coords(_prog(1, float("nan"), float("nan"))), [0, 0])

    def test_bins_are_exact(self):
        # Every category lands in its own bin, whatever the bin count, and
        # huge bounds don't overflow on the way.
        for n in range(1, 40):
            db = _db({"success_rate": [0, 1], "family": [0, n]})
            db.feature_bins_per_dim["family"] = n
            for c in range(n):
                self.assertEqual(db._calculate_feature_coords(_prog(c, 0.5, c))[1], c, (n, c))
        db = _db({"success_rate": [-1e308, 1e308], "family": [0, 12]})
        self.assertEqual(db._calculate_feature_coords(_prog(0, 0.0, 0))[0], 2)
        self.assertEqual(db._calculate_feature_coords(_prog(1, 8e307, 0))[0], 4)

    def test_unbounded_dimension_still_scales(self):
        db = _db({"family": [0, 12]})
        db._calculate_feature_coords(_prog(0, 0.2, 1))
        db._calculate_feature_coords(_prog(1, 0.4, 1))
        # Min-max over the two values seen: 0.4 is the top of the range.
        self.assertEqual(db._calculate_feature_coords(_prog(2, 0.4, 1)), [4, 1])

    def test_numpy_metrics_bin_exactly(self):
        import numpy as np

        db = _db({"success_rate": [0, 1], "family": [0, 2**63 - 1]})
        db.feature_bins_per_dim["family"] = 12
        self.assertEqual(db._calculate_feature_coords(_prog(0, np.float32(0.5), np.int64(2**62))), [2, 6])

    def test_bounds_must_be_finite_and_ordered(self):
        from openevolve.config import DatabaseConfig

        for bad in ([0, float("inf")], [float("nan"), 1], [1, 1], [2, 1], [0], ["0", 1], [True, 2]):
            with self.assertRaises(ValueError, msg=bad):
                DatabaseConfig(feature_bounds={"family": bad})
        DatabaseConfig(feature_bounds={"family": [0, 12], "success_rate": [0.0, 1.0]})

    def test_mixed_and_exact_types(self):
        import numpy as np
        from decimal import Decimal
        from fractions import Fraction
        from openevolve.config import DatabaseConfig

        db = _db({"success_rate": [16777215, 16777217], "family": [0, 1]})
        db.feature_bins_per_dim["family"] = 5
        self.assertEqual(db._calculate_feature_coords(_prog(0, np.float32(16777216), Fraction(3, 5))), [2, 3])
        self.assertEqual(db._calculate_feature_coords(_prog(1, float("inf"), Decimal("0.6"))), [4, 3])
        self.assertEqual(db._calculate_feature_coords(_prog(2, float("-inf"), Decimal("NaN"))), [0, 0])
        self.assertEqual(db._calculate_feature_coords(_prog(4, Decimal("sNaN"), Decimal("-Infinity"))), [0, 0])
        self.assertEqual(db._calculate_feature_coords(_prog(5, Decimal("Infinity"), 0))[0], 4)
        below_half = np.nextafter(np.longdouble(0.5), np.longdouble(0))
        if below_half != np.longdouble(float(below_half)):  # wider than binary64 here
            db10 = _db({"success_rate": [0, 1], "family": [0, 1]})
            db10.feature_bins_per_dim["success_rate"] = 10
            self.assertEqual(db10._calculate_feature_coords(_prog(6, below_half, 0))[0], 4)
        class Third(float):  # a type wider than float, as longdouble can be
            def as_integer_ratio(self):
                return 1, 3

        db3 = _db({"success_rate": [0, 1], "family": [0, 1]})
        db3.feature_bins_per_dim["success_rate"] = 3
        self.assertEqual(db3._calculate_feature_coords(_prog(7, Third(1 / 3), 0))[0], 1)
        # NumPy rounds 16777219 to float32 16777220 when comparing them.
        db = _db({"success_rate": [16777219, 16777229], "family": [0, 1]})
        db.feature_bins_per_dim["success_rate"] = 10
        self.assertEqual(db._calculate_feature_coords(_prog(3, np.float32(16777220), 0))[0], 1)
        DatabaseConfig(feature_bounds={"a": [np.int64(0), np.int64(12)], "b": [np.float64(2**53), 2**53 + 1],
                                       "c": [0, 10**309]})

    def test_config_loads_bounds(self):
        import tempfile, os

        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as f:
            f.write("database:\n  feature_dimensions: [success_rate, family]\n  feature_bounds:\n    family: [0, 12]\n")
            path = f.name
        try:
            cfg = load_config(path)
        finally:
            os.unlink(path)
        self.assertEqual(cfg.database.feature_bounds, {"family": [0, 12]})


if __name__ == "__main__":
    unittest.main()
