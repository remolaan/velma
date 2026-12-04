#!/usr/bin/env python3
"""Run: python3 -m unittest discover -s tools"""
import random
import unittest

import pan_correlate as pc
import pan_models as pm
import pan_story as ps


def row(t, src="a", port="80", elapsed=0, zone="INTERNET", sid="1"):
    return dict(t=t, end=t + elapsed, elapsed=elapsed, src=src, dst="d", dport=port,
                bytes=100, szone=zone, sid=sid)


def found(rows, threats=None):
    rows = sorted(rows, key=lambda r: r["t"])
    return {f["category"]: f for f in pc.correlate(rows, threats)["findings"]}


ALERT = dict(t=0, src="a", dst="d", sid="1", sub="vulnerability",
             name="SQL Injection", cat="", sev="high")


class Correlation(unittest.TestCase):
    def test_scan_threshold(self):
        self.assertIn("recon", found([row(i, port=str(i)) for i in range(15)]))
        self.assertNotIn("recon", found([row(i, port=str(i)) for i in range(14)]))

    def test_floods(self):
        self.assertIn("ddos", found([row(i // 10, src=str(i % 5), port="53") for i in range(300)]))
        self.assertIn("appflood", found([row(i, elapsed=120) for i in range(20)]))

    def test_inbound_periodic_is_not_c2(self):
        self.assertIn("c2", found([row(i * 60, zone="LAN") for i in range(8)]))
        self.assertNotIn("c2", found([row(i * 60) for i in range(8)]))

    def test_session_linking(self):
        self.assertEqual(found([row(0)], [dict(ALERT)])["webexploit"]["linked"], 1)
        self.assertEqual(found([row(0, sid="9")], [dict(ALERT)])["webexploit"]["linked"], 0)

    def test_blended_needs_threat_log(self):
        rows = [row(i, port=str(i)) for i in range(9)]
        low = dict(ALERT, name="Generic", sev="low")
        self.assertIn("blended", found(rows, [low]))
        self.assertNotIn("blended", found(rows))


class Models(unittest.TestCase):
    def test_isolation_forest_ranks_outlier_first(self):
        rng = random.Random(1)
        X = [[rng.gauss(0, 1), rng.gauss(0, 1)] for _ in range(100)] + [[9, 9]]
        scores = pm.isolation_scores(X)
        self.assertEqual(scores.index(max(scores)), 100)

    def test_random_forest_learns_interaction(self):
        rng = random.Random(2)
        X = [[rng.uniform(-1, 1), rng.uniform(-1, 1)] for _ in range(300)]
        y = [int((a > 0) != (b > 0)) for a, b in X]
        forest, _ = pm.forest_fit(X[:200], y[:200])
        right = sum((pm.forest_predict(forest, x) >= .5) == bool(v)
                    for x, v in zip(X[200:], y[200:]))
        self.assertGreater(right, 85)

    def test_constant_features(self):
        self.assertEqual(len(pm.isolation_scores([[1, 1]] * 5)), 5)


class Story(unittest.TestCase):
    def test_port_ranges(self):
        self.assertEqual(ps.port_ranges({"1", "2", "3", "7", "0", ""}), ["1-3", "7"])

    def test_unreliable_ml_type_is_not_named(self):
        self.assertFalse(ps.reliable({"tested": True, "examples": 3, "precision": 0, "recall": 0}))
        self.assertFalse(ps.reliable({"tested": False, "examples": 1}))

    def test_chapters_and_motive(self):
        rows = [row(i, port="3389") for i in range(60)] + [row(2000, port="80")]
        self.assertEqual([c["kind"] for c in ps.chapters(rows)], ["login", "web"])
        self.assertIn("RDP", ps.motive(rows, set(), "")[0])
        self.assertEqual(ps.motive([row(0)], set(), "")[0], "Unclear")


if __name__ == "__main__":
    unittest.main()
