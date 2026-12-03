import random
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from vigil.anomaly import IsolationForest, c
from vigil.correlate import UnionFind, correlate
from vigil.evaluate import evaluate, load_truth
from vigil.events import Event
from vigil.intel import Indicator, ThreatIntel
from vigil.parsers import parse_auth, parse_firewall, parse_web, parse_windows
from vigil.pipeline import analyze
from vigil.rules import Engine, Rule, compile_filter
from vigil.scoring import label
from vigil.simulate import generate

T0 = datetime(2026, 11, 28, 1, 0, tzinfo=timezone.utc)


def ev(sec, **kw):
    kw.setdefault("source", "auth")
    kw.setdefault("action", "login")
    e = Event(T0 + timedelta(seconds=sec), **kw)
    return e


def run(rule: Rule, events):
    for i, e in enumerate(events):
        e.seq = i
    return Engine([rule]).run(events)


class ParserTests(unittest.TestCase):
    def test_auth(self):
        lines = ["Nov 28 01:25:00 bastion01 sshd[4242]: Failed password for invalid user admin from 203.0.113.77 port 51234 ssh2",
                 "Nov  2 09:01:00 db01 sshd[11]: Accepted publickey for backup from 10.0.0.5 port 40000 ssh2",
                 "garbage line"]
        out = list(parse_auth(lines, 2026))
        self.assertEqual(len(out), 2)
        self.assertEqual((out[0].user, out[0].outcome, out[0].src_ip), ("admin", "failure", "203.0.113.77"))
        self.assertEqual((out[1].ts.day, out[1].outcome), (2, "success"))

    def test_web(self):
        line = '203.0.113.9 - - [28/Nov/2026:15:00:07 +0000] "GET /p?id=1%27%20OR%20%271%27=%271 HTTP/1.1" 500 312 "-" "sqlmap/1.8"'
        e = next(parse_web([line]))
        self.assertEqual((e.status, e.outcome, e.user_agent), (500, "failure", "sqlmap/1.8"))

    def test_windows_and_dash_accounts(self):
        line = '{"TimeCreated":"2026-11-28T01:44:30Z","EventID":4720,"Computer":"dc01","TargetUserName":"svc-x","SubjectUserName":"deploy","IpAddress":"-"}'
        e = next(parse_windows([line, "{bad json"]))
        self.assertEqual((e.action, e.user, e.actor, e.src_ip), ("account_created", "svc-x", "deploy", None))

    def test_firewall(self):
        text = "timestamp,src_ip,dst_ip,dst_port,proto,action\n2026-11-28T01:10:00Z,203.0.113.77,10.0.0.10,22,tcp,blocked\n"
        e = next(parse_firewall(text))
        self.assertEqual((e.dst_port, e.outcome), (22, "blocked"))


class RuleTests(unittest.TestCase):
    def test_filter_operators(self):
        f = compile_filter({"source": "web", "status_gte": 400, "url_regex": "admin", "host_not_in": ["test"]})
        self.assertTrue(f(Event(T0, "web", "http_request", status=404, url="/admin", host="web01")))
        self.assertFalse(f(Event(T0, "web", "http_request", status=200, url="/admin", host="web01")))
        self.assertFalse(f(Event(T0, "web", "http_request", status=404, url="/admin", host="test")))

    def test_threshold_fires_exactly_at_threshold_and_aggregates(self):
        rule = Rule("B", "brute", "threshold", 6, [], "Exploitation", filter={"outcome": "failure"},
                    group_by=["src_ip"], window_s=60, threshold=5)
        events = [ev(i, outcome="failure", src_ip="1.2.3.4") for i in range(4)]
        self.assertEqual(run(rule, events), [])
        events = [ev(i, outcome="failure", src_ip="1.2.3.4") for i in range(30)]
        alerts = run(rule, events)
        self.assertEqual(len(alerts), 1)                 # one alert, not 26
        self.assertEqual(alerts[0].count, 30)

    def test_threshold_window_expires(self):
        rule = Rule("B", "brute", "threshold", 6, [], "Exploitation", filter={"outcome": "failure"},
                    group_by=["src_ip"], window_s=60, threshold=5)
        events = [ev(i * 20, outcome="failure", src_ip="1.2.3.4") for i in range(10)]   # only ~4 per minute
        self.assertEqual(run(rule, events), [])

    def test_groups_are_independent(self):
        rule = Rule("B", "brute", "threshold", 6, [], "Exploitation", filter={"outcome": "failure"},
                    group_by=["src_ip"], window_s=60, threshold=5)
        events = [ev(i, outcome="failure", src_ip=f"1.2.3.{i % 3}") for i in range(12)]   # 4 each
        self.assertEqual(run(rule, events), [])

    def test_distinct_counts_values_not_events(self):
        rule = Rule("S", "scan", "distinct", 5, [], "Reconnaissance", filter={"source": "firewall"},
                    group_by=["src_ip"], distinct_field="dst_port", window_s=60, threshold=10)
        same_port = [ev(i, source="firewall", action="connection", src_ip="9.9.9.9", dst_port=443) for i in range(50)]
        self.assertEqual(run(rule, same_port), [])
        many = [ev(i, source="firewall", action="connection", src_ip="9.9.9.9", dst_port=1000 + i) for i in range(12)]
        self.assertEqual(len(run(rule, many)), 1)

    def test_distinct_counter_decrements_on_expiry(self):
        rule = Rule("S", "scan", "distinct", 5, [], "Reconnaissance", filter={"source": "firewall"},
                    group_by=["src_ip"], distinct_field="dst_port", window_s=10, threshold=5)
        slow = [ev(i * 8, source="firewall", action="connection", src_ip="9.9.9.9", dst_port=i) for i in range(40)]
        self.assertEqual(run(rule, slow), [])

    def test_sequence(self):
        rule = Rule("BS", "brute success", "sequence", 9, [], "Exploitation", filter={"outcome": "failure"},
                    then={"outcome": "success"}, group_by=["src_ip"], window_s=300, threshold=3)
        few = [ev(0, outcome="failure", src_ip="x"), ev(1, outcome="failure", src_ip="x"),
               ev(2, outcome="success", src_ip="x", user="bob")]
        self.assertEqual(run(rule, few), [])
        enough = [ev(i, outcome="failure", src_ip="x") for i in range(3)] + [ev(9, outcome="success", src_ip="x", user="bob")]
        alerts = run(rule, enough)
        self.assertEqual((len(alerts), alerts[0].user), (1, "bob"))


class AlgorithmTests(unittest.TestCase):
    def test_c_function(self):
        self.assertEqual(c(1), 0.0)
        self.assertEqual(c(2), 1.0)
        self.assertAlmostEqual(c(256), 10.24, delta=0.05)

    def test_isolation_forest_scores_outlier_higher(self):
        rng = random.Random(0)
        X = [[rng.gauss(0, 1), rng.gauss(0, 1)] for _ in range(500)]
        f = IsolationForest(seed=1).fit(X)
        self.assertGreater(f.score([8.0, 8.0]), 0.65)
        self.assertLess(f.score([0.0, 0.0]), 0.5)

    def test_union_find(self):
        uf = UnionFind(6)
        uf.union(0, 1); uf.union(1, 2); uf.union(4, 5)
        self.assertEqual(uf.find(0), uf.find(2))
        self.assertNotEqual(uf.find(0), uf.find(4))
        self.assertNotEqual(uf.find(3), uf.find(5))

    def test_intel_longest_prefix(self):
        import ipaddress
        ti = ThreatIntel([Indicator(ipaddress.ip_network("203.0.113.0/24"), 30, "a", "range"),
                          Indicator(ipaddress.ip_network("203.0.113.77/32"), 90, "b", "host")])
        self.assertEqual(ti.lookup("203.0.113.77").confidence, 90)
        self.assertEqual(ti.lookup("203.0.113.5").confidence, 30)
        self.assertIsNone(ti.lookup("10.0.0.1"))
        self.assertIsNone(ti.lookup("not-an-ip"))

    def test_cvss_style_labels(self):
        self.assertEqual([label(x) for x in (95, 75, 45, 10, 0)], ["Critical", "High", "Medium", "Low", "None"])


class EndToEndTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = generate(tempfile.mkdtemp(), seed=11)
        cls.res = analyze(cls.dir)
        cls.ev = evaluate(cls.res.alerts, load_truth(cls.dir))

    def test_quality_floor(self):
        self.assertGreaterEqual(self.ev.precision, 0.85)
        self.assertGreaterEqual(self.ev.expected_recall, 1.0)

    def test_slow_scan_evades_as_designed(self):
        a9 = next(a for a in self.ev.attacks if a.id == "A9")
        self.assertFalse(a9.detected)

    def test_stolen_credentials_need_the_anomaly_detector(self):
        a10 = next(a for a in self.ev.attacks if a.id == "A10")
        self.assertEqual(a10.caught_by, ["ANOMALY-LOGIN"])
        rules_only = analyze(self.dir, use_anomaly=False)
        ev = evaluate(rules_only.alerts, load_truth(self.dir))
        self.assertFalse(next(a for a in ev.attacks if a.id == "A10").detected)

    def test_kill_chain_is_correlated_into_one_incident(self):
        top = self.res.incidents[0]
        rules = {a.rule_id for a in top.alerts}
        self.assertTrue({"PORT-SCAN", "BRUTE-SUCCESS", "ADMIN-GROUP-ADD"} <= rules)
        self.assertEqual(top.stages, ["Reconnaissance", "Exploitation", "Installation"])

    def test_informational_alerts_are_kept_out_of_incidents_and_scoring(self):
        self.assertTrue(self.res.info)
        self.assertTrue(all(a.informational and a.label == "Info" for a in self.res.info))
        self.assertFalse(any(a.informational for a in self.res.alerts))
        self.assertEqual(sum(len(i.alerts) for i in self.res.incidents), len(self.res.alerts))

    def test_alert_text_comes_from_evidence(self):
        by_rule = {a.rule_id: a for a in self.res.alerts}
        self.assertIn("auth success for user 'deploy'", by_rule["BRUTE-SUCCESS"].description)
        self.assertIn("EventID 4732: 'svc-backup2' added to 'Administrators' by 'deploy'",
                      by_rule["ADMIN-GROUP-ADD"].description)
        self.assertIn("Allowed: 22/tcp", by_rule["PORT-SCAN"].description)

    def test_correlation_links_by_entity_and_time(self):
        from vigil.rules import Alert

        def alert(minutes, ip=None, user=None, actor=None):
            t = T0 + timedelta(minutes=minutes)
            return Alert("R", "r", "rule", t, t, t, 5, [], "Exploitation", {}, 1, [],
                         src_ip=ip, user=user, actor=actor, score=50)

        alerts = [alert(0, ip="1.1.1.1"), alert(10, ip="1.1.1.1", user="eve"),   # linked by IP
                  alert(30, actor="eve"),                                         # linked by user
                  alert(600, ip="1.1.1.1"),                                       # same IP, 10 hours later
                  alert(5, ip="2.2.2.2")]                                         # unrelated
        sizes = sorted(len(i.alerts) for i in correlate(alerts))
        self.assertEqual(sizes, [1, 1, 3])
        self.assertEqual(correlate([]), [])


if __name__ == "__main__":
    unittest.main()
