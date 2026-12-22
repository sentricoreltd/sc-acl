"""Tests for sc-acl. Run: python -m unittest discover -s tests"""
import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout
from importlib.machinery import SourceFileLoader

HERE = os.path.dirname(os.path.abspath(__file__))
acl = SourceFileLoader("sc_acl", os.path.join(HERE, "..", "sc-acl")).load_module()
DAY1 = os.path.join(HERE, "day1-eve.json")
DAY2 = os.path.join(HERE, "day2-mixed.json")
T = 1798000000.0
SCAN = ["ET SCAN Suspicious inbound to MSSQL port 1433",
        "ET SCAN Potential VNC Scan 5900-5920"]


def eve(ts, src, sig, sev=3, port=1433, dst="192.0.2.80"):
    return {"timestamp": ts, "event_type": "alert", "src_ip": src,
            "dest_ip": dst, "dest_port": port,
            "alert": {"signature": sig, "severity": sev}}


def run(*args):
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = acl.main(list(args))
    return rc, buf.getvalue()


class Grouping(unittest.TestCase):
    def test_one_host_one_window(self):
        al = [acl.normalise(eve(T + i * 60, "198.51.100.1", SCAN[i % 2])) for i in range(4)]
        g = acl.make_groups(al, 300)
        self.assertEqual(len(g), 1)
        self.assertEqual((g[0]["count"], g[0]["sigs"]), (4, set(SCAN)))

    def test_window_splits_and_hosts_split(self):
        al = [acl.normalise(eve(T, "198.51.100.1", SCAN[0])),
              acl.normalise(eve(T + 400, "198.51.100.1", SCAN[0])),
              acl.normalise(eve(T + 10, "198.51.100.2", SCAN[0]))]
        self.assertEqual(len(acl.make_groups(al, 300)), 3)

    def test_inputs(self):
        w = acl.normalise({"timestamp": "2026-12-23T04:26:40.000+0000",
                           "agent": {"ip": "192.0.2.11"},
                           "rule": {"id": "5710", "level": 5, "description": "sshd: bad user"},
                           "data": {"srcip": "198.51.100.9"}})
        self.assertEqual((w["src"], w["sev"], w["ts"]), ("198.51.100.9", "low", T))
        m = acl.normalise({"tool": "sc-mww", "rule": "MODBUS-WRITE-BURST", "ts": T,
                           "src": "192.0.2.11", "dst": "192.0.2.50", "severity": "medium"})
        self.assertEqual(m["sig"], "MODBUS-WRITE-BURST")
        o = acl.normalise({"tool": "sc-oec", "incident": "WRITER-THEN-DRIFT",
                           "severity": "high", "ts": T, "key": {"plc": "192.0.2.50"}})
        self.assertEqual((o["src"], o["sev"]), ("192.0.2.50", "high"))
        self.assertIsNone(acl.normalise({"event_type": "flow"}))


class Clustering(unittest.TestCase):
    def test_similar_groups_join_and_become_frequent(self):
        cl = acl.Clusterer(min_size=3)
        labels = []
        for h in range(5):
            g = acl.make_groups([acl.normalise(eve(T, "198.51.100.%d" % h, s)) for s in SCAN], 300)[0]
            labels.append(cl.place(g)["label"])
        self.assertEqual(labels, [acl.LOOK] * 3 + [acl.FREQ] * 2)
        self.assertEqual(len(cl.clusters), 1)
        self.assertEqual(acl.core(cl.clusters[0]), set(SCAN))

    def test_partial_overlap_threshold(self):
        self.assertEqual(acl.jaccard({"a", "b"}, {"a", "b", "c"}), 2 / 3)
        cl = acl.Clusterer(threshold=0.8, min_size=1)
        for sigs in (["a", "b", "c"], ["a", "b"]):
            g = acl.make_groups([acl.normalise(eve(T, "198.51.100.1", s)) for s in sigs], 300)[0]
            cl.place(g)
        self.assertEqual(len(cl.clusters), 2)    # 0.67 < 0.8: separate


class NeverHidden(unittest.TestCase):
    def setUp(self):
        self.cl = acl.Clusterer(min_size=2)
        for h in range(4):
            g = acl.make_groups([acl.normalise(eve(T, "198.51.100.%d" % h, s)) for s in SCAN], 300)[0]
            self.cl.place(g)

    def group(self, sigs, sev=3):
        return acl.make_groups([acl.normalise(eve(T, "198.51.100.200", s, sev)) for s in sigs], 300)[0]

    def test_high_alert_in_frequent_cluster_is_shown(self):
        d = self.cl.place(self.group(SCAN, sev=1))
        self.assertEqual(d["label"], acl.LOOK)
        self.assertIn("high", d["reason"])

    def test_never_seen_is_shown(self):
        d = self.cl.place(self.group(["ET EXPLOIT Modbus write to PLC"]))
        self.assertEqual(d["label"], acl.LOOK)
        self.assertIn("new pattern", d["reason"])

    def test_frequent_is_quiet(self):
        self.assertEqual(self.cl.place(self.group(SCAN))["label"], acl.FREQ)


class StateAcrossRuns(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.state = os.path.join(self.dir, "state.json")

    def tearDown(self):
        shutil.rmtree(self.dir)

    def test_day1_learns_day2_is_quiet_except_new_and_high(self):
        rc, out = run("-s", self.state, "--format", "json", DAY1)
        self.assertEqual(rc, 0)
        day1 = [json.loads(l) for l in out.splitlines()]
        self.assertEqual(len(day1), 5)                     # all rare on day 1
        self.assertTrue(all(d["label"] == acl.LOOK for d in day1))

        rc, out = run("-s", self.state, "--format", "json", DAY2)
        day2 = [json.loads(l) for l in out.splitlines()]
        self.assertEqual(sorted(d["src"] for d in day2),
                         ["192.0.2.11", "198.51.100.66", "198.51.100.77"])
        rc, out = run("-s", self.state, "--all", "--format", "json", DAY2)
        self.assertEqual(sum(json.loads(l)["label"] == acl.FREQ
                             for l in out.splitlines()), 3)  # the 3 scanners; new and high still shown
        with open(self.state) as fh:
            st = json.load(fh)
        self.assertEqual(st["clusters"][0]["groups"], 13)  # 5 + 4 + 4 across runs

    def test_report(self):
        run("-s", self.state, DAY1)
        rc, out = run("-s", self.state, "--report", DAY2)
        self.assertIn("## Top clusters", out)
        self.assertIn("cluster 1 [frequent/low-importance] size 9 groups", out)
        self.assertIn("## Look at this (3)", out)
        self.assertIn("3 frequent group(s) folded", out)


if __name__ == "__main__":
    unittest.main()
