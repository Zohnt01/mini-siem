"""Simulated company network: 9 days of logs plus 10 labeled attacks, seeded.

All IPs are RFC 5737 documentation ranges or private ranges.
"""

from __future__ import annotations

import json
import random
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

START = datetime(2026, 11, 21, tzinfo=timezone.utc)      # a Saturday
DAYS = 9
TRAIN_DAYS = 7

USERS = ["a.chen", "b.okafor", "c.nguyen", "d.kowalski", "e.martin", "f.haddad", "g.silva", "h.ito",
         "i.petrov", "j.brennan", "k.osei", "l.moreau", "m.rossi", "n.kaur", "o.lindqvist", "p.sharma",
         "q.reyes", "r.mehta", "s.oconnor", "t.becker", "u.adeyemi", "v.costa", "w.park", "y.hassan"]
DEVS = {"b.okafor", "d.kowalski", "i.petrov", "p.sharma", "r.mehta", "t.becker"}
ADMIN = "adm.jwalker"
HOST_IP = {"jumpbox-eu1": "10.0.0.10", "prod-web-02": "10.0.0.20", "dc01.corp.local": "10.0.0.30",
           "fs01.corp.local": "10.0.0.35", "prod-db-01": "10.0.0.40"}
BROWSERS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148",
]
PAGES = ["/", "/products", "/products/{id}", "/cart", "/checkout", "/login", "/about", "/contact",
         "/search?q={word}", "/static/app.js", "/static/style.css", "/images/{id}.jpg", "/api/stock/{id}"]
WORDS = ["lamp", "chair", "desk", "cable", "monitor", "mug", "bag", "jacket"]


@dataclass
class Attack:
    id: str
    type: str
    description: str
    start: str
    end: str
    ips: list[str]
    users: list[str]
    techniques: list[str]
    expect: str          # which detector should catch it: "rules", "anomaly", or "evades"


@dataclass
class Logs:
    auth: list[tuple[datetime, str]] = field(default_factory=list)
    web: list[tuple[datetime, str]] = field(default_factory=list)
    windows: list[tuple[datetime, str]] = field(default_factory=list)
    firewall: list[tuple[datetime, str]] = field(default_factory=list)
    attacks: list[Attack] = field(default_factory=list)


class Generator:
    def __init__(self, seed: int):
        self.rng = random.Random(seed)
        self.noise_rng = random.Random(seed + 991)   # own RNG so adding noise doesn't shift the attack timing
        self.logs = Logs()
        self.user_ip = {u: f"10.0.1.{10 + i}" for i, u in enumerate(USERS)}
        self.user_ws = {u: f"WKS-{i + 101:03d}.corp.local" for i, u in enumerate(USERS)}
        self.user_start = {u: self.rng.uniform(7.5, 9.5) for u in USERS}
        self.web_clients = ([f"198.51.100.{i}" for i in range(2, 254)] +
                            [f"192.0.2.{i}" for i in range(2, 120)])

    def ssh(self, ts, host, user, ip, ok, invalid=False, key=False):
        method = "publickey" if key else "password"
        line = (f"{ts:%b} {ts.day:>2} {ts:%H:%M:%S} {host} sshd[{self.rng.randint(1000, 65000)}]: "
                f"{'Accepted' if ok else 'Failed'} {method} for {'invalid user ' if invalid else ''}{user} "
                f"from {ip} port {self.rng.randint(32768, 60999)} ssh2")
        self.logs.auth.append((ts, line))

    def win(self, ts, eid, computer, target, ip=None, subject=None, logon_type=None, group=None):
        rec = {"TimeCreated": ts.strftime("%Y-%m-%dT%H:%M:%SZ"), "EventID": eid, "Computer": computer,
               "TargetUserName": target, "SubjectUserName": subject or "-", "IpAddress": ip or "-"}
        if logon_type:
            rec["LogonType"] = logon_type
        if group:
            rec["GroupName"] = group
        self.logs.windows.append((ts, json.dumps(rec)))

    def http(self, ts, ip, url, status, ua, method="GET"):
        size = self.rng.randint(300, 48000) if status < 400 else self.rng.randint(150, 600)
        self.logs.web.append((ts, f'{ip} - - [{ts:%d/%b/%Y:%H:%M:%S +0000}] "{method} {url} HTTP/1.1" '
                                  f'{status} {size} "-" "{ua}"'))

    def fw(self, ts, src, dst, port, action="allowed", proto="tcp"):
        self.logs.firewall.append((ts, f"{ts.strftime('%Y-%m-%dT%H:%M:%SZ')},{src},{dst},{port},{proto},{action}"))

    def at(self, day: datetime, hours: float) -> datetime:
        return day + timedelta(seconds=int(hours * 3600))

    def normal_day(self, day: datetime):
        r = self.rng
        weekday = day.weekday() < 5
        for u in USERS:
            if not weekday and r.random() > 0.08:
                continue
            start = self.user_start[u] + r.gauss(0, 0.35) if weekday else r.uniform(10, 16)
            t = self.at(day, start)
            ip, ws = self.user_ip[u], self.user_ws[u]
            if u == "f.haddad" and day.weekday() == 2:
                fails = 6                    # post-reset typos every Wednesday, stays under thresholds
            else:
                fails = r.randint(1, 3) if r.random() < 0.06 else 0
            for k in range(fails, 0, -1):
                self.win(t - timedelta(seconds=25 * k), 4625, ws, u, ip, logon_type=2)
            self.win(t, 4624, ws, u, ip, logon_type=2)
            end = start + r.uniform(7.5, 9.5) if weekday else start + r.uniform(0.5, 2)
            for _ in range(r.randint(1, 3)):
                host = r.choice(["fs01.corp.local", "dc01.corp.local"])
                tt = self.at(day, r.uniform(start + 0.2, end))
                self.win(tt, 4624, host, u, ip, logon_type=3)
                for port in r.sample([88, 389, 445, 135], r.randint(1, 3)):
                    self.fw(tt, ip, HOST_IP[host], port)
            if u in DEVS and weekday:
                for _ in range(r.randint(1, 4)):
                    tt = self.at(day, r.uniform(start + 0.3, end))
                    if r.random() < 0.04:
                        self.ssh(tt - timedelta(seconds=12), "jumpbox-eu1", u, ip, ok=False)
                    self.ssh(tt, "jumpbox-eu1", u, ip, ok=True)
                    self.fw(tt, ip, HOST_IP["jumpbox-eu1"], 22)
                    if r.random() < 0.4:
                        self.ssh(tt + timedelta(minutes=2), "prod-db-01", u, HOST_IP["jumpbox-eu1"], ok=True, key=True)
            for _ in range(r.randint(15, 40) if weekday else r.randint(0, 5)):
                tt = self.at(day, r.uniform(start, end))
                self.fw(tt, ip, f"192.0.2.{r.randint(130, 250)}", r.choice([443, 443, 443, 80]))

        # nightly backup and CI deploys: off-hours but normal
        self.ssh(self.at(day, 2 + r.uniform(0, 0.15)), "prod-db-01", "backup", "10.0.0.5", ok=True, key=True)
        if weekday:
            for h in (11, 15):
                self.ssh(self.at(day, h + r.uniform(0, 0.5)), "jumpbox-eu1", "deploy", "10.0.0.60", ok=True, key=True)
            t = self.at(day, 8.4 + r.uniform(0, 0.3))
            self.win(t, 4624, "dc01.corp.local", ADMIN, "10.0.1.200", logon_type=10)

        # storefront traffic, daytime-weighted
        hours = list(range(24))
        weights = [1, 1, 1, 1, 1, 2, 3, 5, 7, 8, 9, 9, 10, 9, 9, 8, 8, 9, 10, 10, 8, 6, 3, 2]
        for _ in range(r.randint(600, 800) if weekday else r.randint(350, 450)):
            h = r.choices(hours, weights)[0]
            ts = day + timedelta(hours=h, seconds=r.randint(0, 3599))
            ip = r.choice(self.web_clients)
            page = r.choice(PAGES).format(id=r.randint(1, 400), word=r.choice(WORDS))
            status = r.choices([200, 304, 404, 302], [90, 4, 3, 3])[0]
            self.http(ts, ip, page, status, r.choice(BROWSERS), "POST" if page in ("/checkout", "/login") and r.random() < 0.5 else "GET")
            self.fw(ts, ip, HOST_IP["prod-web-02"], 443)
        # crawler, once a day
        t = self.at(day, 4 + r.uniform(0, 1))
        for i in range(60):
            page = r.choice(PAGES).format(id=r.randint(1, 400), word=r.choice(WORDS))
            self.http(t + timedelta(seconds=4 * i), "198.51.100.250", page, 200 if r.random() > 0.05 else 404,
                      "Mozilla/5.0 (compatible; SiteAuditBot/2.1)")

    def background_noise(self, day: datetime):
        """Internet noise: SSH guessing, web probes, blocked inbound to admin ports.
        Stays under the attack thresholds; some of it trips the informational rules.
        """
        r = self.noise_rng
        attack_ips = {"203.0.113.77", "203.0.113.50", "203.0.113.91", "203.0.113.140",
                      "203.0.113.141", "203.0.113.150", "203.0.113.23", "203.0.113.200"}
        pool = [f"203.0.113.{i}" for i in range(2, 255) if f"203.0.113.{i}" not in attack_ips]
        jumpbox = HOST_IP["jumpbox-eu1"]

        for _ in range(r.randint(6, 14)):            # SSH guessing, 1-4 tries per IP
            ip, t = r.choice(pool), self.at(day, r.uniform(0, 24))
            for k in range(r.randint(1, 4)):
                tt = t + timedelta(seconds=k * r.randint(4, 40))
                u = r.choice(["root", "admin", "ubuntu", "pi", "oracle", "test", "user", "git", "ftpuser"])
                self.fw(tt, ip, jumpbox, 22)
                self.ssh(tt, "jumpbox-eu1", u, ip, ok=False, invalid=u != "root")

        probes = ["/.env", "/wp-login.php", "/.git/config", "/phpmyadmin/", "/admin.php", "/actuator/env",
                  "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", "/cgi-bin/luci", "/.aws/credentials",
                  "/server-status", "/xmlrpc.php", "/boaform/admin/formLogin"]
        agents = ["Mozilla/5.0 zgrab/0.x", "python-requests/2.31.0", "Go-http-client/1.1",
                  "Mozilla/5.0 (compatible; CensysInspect/1.1)", "curl/8.4.0"]
        for _ in range(r.randint(3, 7)):             # web probes
            ip, t, ua = r.choice(pool), self.at(day, r.uniform(0, 24)), r.choice(agents)
            for k, path in enumerate(r.sample(probes, r.randint(2, 6))):
                tt = t + timedelta(seconds=k * r.randint(1, 15))
                self.http(tt, ip, path, r.choice([404, 404, 404, 403]), ua)
                self.fw(tt, ip, HOST_IP["prod-web-02"], 443)

        for _ in range(r.randint(10, 22)):           # denied inbound to admin ports
            ip, t = r.choice(pool), self.at(day, r.uniform(0, 24))
            for k, port in enumerate(r.sample([23, 445, 3389, 5900, 1433, 6379], r.randint(1, 4))):
                self.fw(t + timedelta(seconds=k * r.randint(1, 90)), ip, HOST_IP["prod-web-02"], port, "blocked")

    def onboarding(self):
        """IT creates a new hire's account. Legit, but trips NEW-ACCOUNT."""
        t = START + timedelta(days=3, hours=10, minutes=15)     # Tuesday
        self.win(t, 4720, "dc01.corp.local", "kim.lee", subject=ADMIN)
        self.win(t + timedelta(seconds=40), 4732, "dc01.corp.local", "kim.lee", subject=ADMIN, group="Remote Desktop Users")

    def label(self, id, type, desc, start, end, ips, users, techniques, expect):
        self.logs.attacks.append(Attack(id, type, desc, start.isoformat(), end.isoformat(),
                                        ips, users, techniques, expect))

    def attacks(self):
        r = self.rng
        d = lambda days, h, m=0, s=0: START + timedelta(days=days, hours=h, minutes=m, seconds=s)  # noqa: E731

        # A1-A3: scan -> brute force -> DC logon -> persistence, one source IP
        ip = "203.0.113.77"
        t0 = d(7, 1, 10)
        ports = r.sample(range(1, 10000), 149) + [22]
        for i, p in enumerate(ports):
            self.fw(t0 + timedelta(milliseconds=300 * i), ip, HOST_IP["jumpbox-eu1"], p,
                    "allowed" if p == 22 else "blocked")
        self.label("A1", "port_scan", "TCP port scan of jumpbox-eu1 (150 ports in 45s)", t0, t0 + timedelta(seconds=45),
                   [ip], [], ["T1046"], "rules")

        t1 = d(7, 1, 25)
        names = ["root", "admin", "deploy", "ubuntu", "deploy", "test"]
        for i in range(40):
            u = names[i % len(names)]
            self.ssh(t1 + timedelta(seconds=6 * i), "jumpbox-eu1", u, ip, ok=False, invalid=u in ("admin", "ubuntu", "test"))
        t_ok = t1 + timedelta(seconds=250)
        self.ssh(t_ok, "jumpbox-eu1", "deploy", ip, ok=True)
        self.label("A2", "brute_force_success", "SSH brute force against jumpbox-eu1, succeeds as 'deploy'", t1, t_ok,
                   [ip], ["deploy"], ["T1110.001", "T1078"], "rules")

        t2 = d(7, 1, 41)
        self.win(t2, 4624, "dc01.corp.local", "deploy", ip, logon_type=10)
        self.win(t2 + timedelta(minutes=3, seconds=30), 4720, "dc01.corp.local", "svc-backup2", subject="deploy")
        self.win(t2 + timedelta(minutes=4, seconds=10), 4732, "dc01.corp.local", "svc-backup2", subject="deploy", group="Administrators")
        self.label("A3", "persistence", "RDP to dc01 as 'deploy'; creates svc-backup2 and adds it to Administrators",
                   t2, t2 + timedelta(minutes=5), [ip], ["deploy", "svc-backup2"], ["T1078", "T1136.001", "T1098"], "rules")

        # A4: brute force, never succeeds
        ip = "203.0.113.50"
        t = d(7, 22)
        for i in range(60):
            u = r.choice(["root", "admin", "oracle", "test", "postgres"])
            self.ssh(t + timedelta(seconds=3 * i), "jumpbox-eu1", u, ip, ok=False, invalid=u != "root")
        self.label("A4", "brute_force", "SSH brute force on root and default accounts, no success", t,
                   t + timedelta(seconds=180), [ip], [], ["T1110.001"], "rules")

        # A5: password spray on the DC
        ip = "203.0.113.91"
        t = d(8, 9)
        targets = r.sample(USERS, 21) + ["administrator"]
        for i, u in enumerate(targets):
            self.win(t + timedelta(seconds=30 * i), 4625, "dc01.corp.local", u, ip, logon_type=3)
        self.label("A5", "password_spray", "Password spray against 22 domain accounts on dc01", t,
                   t + timedelta(seconds=30 * len(targets)), [ip], [], ["T1110.003"], "rules")

        # A6: sqlmap
        ip = "203.0.113.140"
        t = d(7, 15)
        payloads = ["/products?id=1%27%20OR%20%271%27=%271", "/products?id=1%20UNION%20SELECT%20null,version()--",
                    "/products?id=1%20AND%20SLEEP(5)", "/search?q=x%27%20UNION%20SELECT%20table_name%20FROM%20information_schema.tables--",
                    "/products?id=1;%20DROP%20TABLE%20users", "/login?user=admin%27--"]
        for i in range(35):
            self.http(t + timedelta(seconds=7 * i), ip, r.choice(payloads), r.choice([200, 500, 500]), "sqlmap/1.8#stable")
        self.label("A6", "sql_injection", "sqlmap against prod-web-02", t,
                   t + timedelta(seconds=245), [ip], [], ["T1190"], "rules")

        # A7: path traversal
        ip = "203.0.113.141"
        t = d(8, 11)
        for i, u in enumerate(["/download?file=../../../../etc/passwd", "/static/..%2f..%2f..%2fetc%2fpasswd",
                               "/images/%2e%2e/%2e%2e/windows/win.ini", "/download?file=....//....//etc/passwd"] * 3):
            self.http(t + timedelta(seconds=5 * i), ip, u, r.choice([400, 404, 403]), BROWSERS[0])
        self.label("A7", "path_traversal", "Path traversal against prod-web-02 (/etc/passwd, win.ini)", t,
                   t + timedelta(seconds=60), [ip], [], ["T1190"], "rules")

        # A8: gobuster
        ip = "203.0.113.150"
        t = d(7, 20)
        words = ["admin", "backup", "old", "test", "dev", "api", "config", ".git/config", ".env", "wp-admin",
                 "phpmyadmin", "server-status", "uploads", "private", "db", "dump.sql", "backup.zip", "console"]
        for i in range(400):
            path = "/" + r.choice(words) + r.choice(["", "/", ".php", ".bak", ".old", "1", "2"])
            self.http(t + timedelta(milliseconds=225 * i), ip, path, r.choices([404, 403, 301], [92, 5, 3])[0], "gobuster/3.6")
        self.label("A8", "web_scan", "gobuster wordlist scan of prod-web-02", t,
                   t + timedelta(seconds=90), [ip], [], ["T1595.003"], "rules")

        # A9: slow scan, stays under PORT-SCAN's 25 ports/60s
        ip = "203.0.113.23"
        t = d(8, 2)
        for i, p in enumerate(r.sample(range(1, 10000), 100)):
            self.fw(t + timedelta(seconds=70 * i + r.randint(0, 20)), ip, HOST_IP["prod-web-02"], p, "blocked")
        self.label("A9", "slow_port_scan", "Slow port scan, ~1 port per 70s, under the PORT-SCAN threshold", t,
                   t + timedelta(seconds=70 * 100), [ip], [], ["T1046"], "evades")

        # A10: valid creds at 03:12, no failures (anomaly-only)
        ip = "203.0.113.200"
        t = d(8, 3, 12)
        for k, host in enumerate([self.user_ws["c.nguyen"], "dc01.corp.local", "fs01.corp.local", self.user_ws["g.silva"]]):
            self.win(t + timedelta(minutes=5 * k), 4624, host, "c.nguyen", ip, logon_type=3)
        self.label("A10", "credential_misuse", "c.nguyen's password used at 03:12 UTC from a new IP, 4 hosts",
                   t, t + timedelta(minutes=15), [ip], ["c.nguyen"], ["T1078"], "anomaly")


def generate(out_dir: str | Path, seed: int = 7) -> Path:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    g = Generator(seed)
    for k in range(DAYS):
        g.normal_day(START + timedelta(days=k))
        g.background_noise(START + timedelta(days=k))
    g.onboarding()
    g.attacks()

    def write(name, records, header=None):
        lines = [line for _, line in sorted(records, key=lambda x: x[0])]
        text = ((header + "\n") if header else "") + "\n".join(lines) + "\n"
        (out / name).write_text(text, encoding="utf-8")

    write("auth.log", g.logs.auth)
    write("web_access.log", g.logs.web)
    write("windows_security.jsonl", g.logs.windows)
    write("firewall.csv", g.logs.firewall, "timestamp,src_ip,dst_ip,dst_port,proto,action")
    (out / "ground_truth.json").write_text(json.dumps([asdict(a) for a in g.logs.attacks], indent=2), encoding="utf-8")
    (out / "meta.json").write_text(json.dumps({
        "year": START.year, "seed": seed, "start": START.isoformat(),
        "train_until": (START + timedelta(days=TRAIN_DAYS)).isoformat(),
    }, indent=2), encoding="utf-8")
    return out
