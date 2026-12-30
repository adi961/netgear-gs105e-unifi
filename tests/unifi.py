#!/usr/bin/env python3
"""Adoption by a stand-in controller that follows dragoman's description of the protocol. `make -C firmware test`.

Runs in network namespaces of its own; the switch gets 192.168.0.239 from the emulator and the controller is
192.168.0.10, on port 2."""

import http.server
import json
import os
import pathlib
import random
import re
import select
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest

if "GS105E_NS" not in os.environ:
    if len(sys.argv) == 1:               # all of them at once: each in a network of its own, and mostly waiting
        names = re.findall(r"^    def (test_\w+)", pathlib.Path(__file__).read_text(), re.M)
        runs = [(n, subprocess.Popen([sys.executable, __file__, f"Adoption.{n}"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)) for n in names]
        bad = 0
        for name, run in runs:
            text = run.communicate()[0]
            bad += run.returncode != 0
            print(f"{name}: {'ok' if run.returncode == 0 else 'FAILED' + chr(10) + text}", flush=True)
        sys.exit(bool(bad))
    os.execvpe("unshare", ["unshare", "-rn", sys.executable, *sys.argv], {**os.environ, "GS105E_NS": "1"})

from cryptography.exceptions import InvalidTag  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
LOSS = pathlib.Path(tempfile.gettempdir()) / f"gs105e-loss-{os.getpid()}"
os.environ["GS105E_LOSS"] = str(LOSS)
tap = subprocess.Popen([sys.executable, ROOT / "emulator/tap.py", "192.168.0.10/24", "4001", "4000"], stdout=subprocess.PIPE)
tap.stdout.readline()
os.environ["RTL51_ONE_HOST"] = "1"
os.environ["RTL51_PORT"] = "2=127.0.0.1:4000,peer=127.0.0.1:4001 " + " ".join(f"{p}=127.0.0.1:40{p}0,peer=127.0.0.1:40{p}1" for p in (3, 4, 5))
from emulator import LABEL, WITH_PAGE, Switch, change, flash, login  # noqa: E402
from port22 import Announcements, hangs_up, knock, order  # noqa: E402

DEFAULT = bytes.fromhex("ba86f2bbe107c7c57eb5f2690775c712")
OLD_CHIP = "RTL51_CHIPID" in os.environ         # the one in switches marked VA
KEY = bytes.fromhex("6b2e1f0c9d8a7b6c5d4e3f2a1b0c9d8e")
SETTINGS = 0xF8000


class Controller:
    def __init__(self):
        self.key, self.adopt, self.queue, self.informs, self.ivs, self.last = None, False, [], [], set(), b""
        self.errors = []                 # what was wrong with packets; the test looks at the end
        self.clock = 1797813601677
        self.replay, self.noop, self.damage = None, 5, None
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                code, answer = outer.inform(body)
                self.send_response(code)
                self.send_header("Content-Length", str(len(answer)))
                self.end_headers()
                self.wfile.write(answer)

            def log_message(self, *_):
                pass

        self.server = http.server.ThreadingHTTPServer(("192.168.0.10", 8080), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def inform(self, packet):
        if not (packet[:4] == b"TNBU" and packet[14:16] == b"\0\x09" and int.from_bytes(packet[36:40]) == len(packet) - 40):
            self.errors.append(f"not an inform packet: {packet[:40].hex()}")
            return 400, b""
        if packet[16:32] in self.ivs:
            self.errors.append(f"an IV for the second time: {packet[16:32].hex()}")
        self.ivs.add(packet[16:32])
        for key in (self.key, DEFAULT):
            if not key:
                continue
            try:
                said = json.loads(AESGCM(key).decrypt(packet[16:32], packet[40:], packet[:40]))
                break
            except InvalidTag:
                pass
        else:
            return 400, b""
        self.informs.append((key == DEFAULT, said, len(packet)))
        if key == DEFAULT:
            if self.adopt:
                self.adopt, self.key = False, KEY
                return self.seal(packet, DEFAULT, self.setparam("1111111111111111", f"authkey={KEY.hex()}\n"))
            if self.queue:
                return self.seal(packet, DEFAULT, self.queue.pop(0))
            return 404, b""
        if self.replay:
            return self.seal(packet, key, self.replay)
        return self.seal(packet, key, self.queue.pop(0) if self.queue else {"_type": "noop", "interval": self.noop})

    def setparam(self, version, extra="", **more):
        self.clock += 1000
        return {"_type": "setparam", "cfgversion": version, "blocked_sta": "", "server_time_in_utc": str(self.clock),
                "mgmt_cfg": f"capability=notif\n{extra}cfgversion={version}\nled_enabled=true\n", **more}

    def message(self, kind, **more):
        self.clock += 1000
        return {"_type": kind, "server_time_in_utc": str(self.clock), **more}

    def seal(self, packet, key, message):
        text = json.dumps(message).encode()
        iv = os.urandom(16)
        head = packet[:14] + b"\0\x09" + iv + (1).to_bytes(4) + (len(text) + 16).to_bytes(4)
        sealed = head + AESGCM(key).encrypt(iv, text, head)
        if self.damage:
            sealed, self.damage = self.damage(sealed), None
        return 200, sealed

    def until(self, what, check, seconds=60):
        end = time.monotonic() + seconds
        n = len(self.informs)
        while time.monotonic() < end:
            for default, said, _ in self.informs[n:]:
                if check(default, said):
                    return said
            time.sleep(0.1)
        raise AssertionError(f"{what} did not happen; {len(self.informs) - n} informs")


def system_cfg(lines=350):
    return "".join(f"switch.port.{i % 5 + 1}.some.long.setting.{i}=\"enabled\"\n" for i in range(lines))


VLANS = """switch.managementvlan=1
switch.vlan.1.id=1
switch.vlan.1.mode=untagged
switch.vlan.1.status=enabled
switch.vlan.2.id=30
switch.vlan.2.mode=tagged
switch.vlan.2.status=enabled
switch.vlan.1.port.3.mode=exclude
switch.vlan.2.port.3.mode=untagged
switch.port.3.pvid=30
"""

VLANS_PLAIN = "".join(x + "\n" for x in VLANS.splitlines()[:7])


class Port:
    """What is plugged into one of the ports 3 to 5: raw frames."""

    def __init__(self, n):
        self.n = n
        self.mac = bytes([2, 0, 0, 0, 9, n])
        self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
        self.s.bind(("127.0.0.1", 4001 + 10 * n))
        self.to = ("127.0.0.1", 4000 + 10 * n)

    def raw(self, frame):
        self.s.sendto(frame.ljust(60, b"\0"), self.to)

    def send(self, text, vlan=None, to=b"\xff" * 6):
        tag = b"" if vlan is None else b"\x81\x00" + vlan.to_bytes(2)
        self.raw(to + self.mac + tag + b"\x88\xb5" + text)

    def frames(self, seconds):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            self.s.settimeout(max(0.01, end - time.monotonic()))
            try:
                yield self.s.recv(2000)
            except TimeoutError:
                return

    def got(self, text, seconds=1.5):
        """The VLAN tag (0: none) it arrived with, or None."""
        for f in self.frames(seconds):
            if text in f:
                return int.from_bytes(f[14:16]) & 0xFFF if f[12:14] == b"\x81\x00" else 0
        return None


def ones_sum(data):
    total = sum(struct.unpack(f">{len(data) // 2}H", data.ljust(len(data) + 1 & ~1, b"\0")))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def tcp(mac, to_mac, src, dst, segment):
    """A frame with `segment`, a TCP header and what follows it, with the checksums put right."""
    a, b = bytes(map(int, src.split("."))), bytes(map(int, dst.split(".")))
    head = lambda check: struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(segment), 1, 0, 64, 6, check, a, b)  # noqa: E731
    segment = segment[:16] + ones_sum(a + b + struct.pack(">HH", 6, len(segment)) + segment[:16] + b"\0\0" + segment[18:]).to_bytes(2) + segment[18:]
    return to_mac + mac + b"\x08\x00" + head(ones_sum(head(0))) + segment


def udp(mac, to_mac, src, dst, sport, dport, data):
    head = lambda check: struct.pack(">BBHHHBBH4s4s", 0x45, 0, 28 + len(data), 1, 0, 64, 17, check, bytes(map(int, src.split("."))), bytes(map(int, dst.split("."))))  # noqa: E731
    total = sum(struct.unpack(">10H", head(0)))
    total = (total & 0xFFFF) + (total >> 16)
    return to_mac + mac + b"\x08\x00" + head(~(total + (total >> 16)) & 0xFFFF) + struct.pack(">HHHH", sport, dport, 8 + len(data), 0) + data


class Router(Port):
    """A DHCP and DNS server at 192.168.0.1 that knows one name. It keeps the questions."""

    def __init__(self, n, unifi, lease=3600):
        super().__init__(n)
        self.unifi, self.lease, self.asked, self.hostnames, self.requests, self.nak = unifi, lease, [], [], 0, False
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            try:
                self.s.settimeout(None)
                f = self.s.recv(2000)
            except OSError:
                return
            if f[12:14] == b"\x08\x06" and f[20:22] == b"\0\1" and f[38:42] == bytes([192, 168, 0, 1]):
                self.raw(f[6:12] + self.mac + f[12:20] + b"\0\2" + self.mac + f[38:42] + f[22:32])
            elif f[12:14] == b"\x08\x00" and f[23] == 17 and f[36:38] == b"\0\x43":
                self.dhcp(f[42:])
            elif f[12:14] == b"\x08\x00" and f[23] == 17 and f[36:38] == b"\0\x35":
                self.dns(f)

    def dhcp(self, q):
        o, options = q[240:], {}
        while o and o[0] != 255:
            options[o[0]], o = o[2:2 + o[1]], o[2 + o[1]:]
        self.hostnames.append(options[12].decode())
        kind = 2 if options[53] == b"\1" else 5
        if kind == 5:
            self.requests += 1
            if self.nak:
                kind, self.nak = 6, False
        me = bytes([192, 168, 0, 1])
        a = bytearray(240)
        a[0:3], a[4:8], a[16:20], a[28:34], a[236:240] = b"\2\1\6", q[4:8], bytes([192, 168, 0, 239]), q[28:34], q[236:240]
        a += bytes([53, 1, kind, 54, 4]) + me + b"\x33\4" + self.lease.to_bytes(4) + b"\1\4\xff\xff\xff\0\3\4" + me + b"\6\4" + me + b"\xff"
        self.raw(udp(self.mac, b"\xff" * 6, "192.168.0.1", "255.255.255.255", 67, 68, bytes(a)))

    def dns(self, f):
        q = f[42:]
        self.asked.append(q[12:])
        a = q[:2] + b"\x81\x80\0\1\0\2\0\0\0\0" + q[12:] + b"\xc0\x0c\0\5\0\1\0\0\0\x3c\0\2\xc0\x0c" + \
            b"\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4" + bytes(map(int, self.unifi.split(".")))
        self.raw(udp(self.mac, f[6:12], "192.168.0.1", "192.168.0.239", 53, int.from_bytes(f[34:36]), a))


class Trace:
    """What the firmware wrote to the chip's registers."""

    def __init__(self, test):
        d = tempfile.TemporaryDirectory()
        self.path = pathlib.Path(d.name) / "trace"
        os.environ["RTL51_ARGS"] = f"-trace reg -trace-json -trace-file {self.path}"
        test.addCleanup(d.cleanup)
        test.addCleanup(os.environ.pop, "RTL51_ARGS")

    def writes(self):
        for line in self.path.read_text().splitlines():
            if '"write"' in line:
                try:
                    e = json.loads(line)
                    yield e["addr"], int(e["value"], 0) if isinstance(e["value"], str) else e["value"]
                except ValueError:
                    pass                 # the last one, half written

    def registers(self):
        return dict(self.writes())


class Adoption(unittest.TestCase):
    def setUp(self):
        self.c = Controller()
        self.addCleanup(self.c.close)
        self.addCleanup(lambda: self.assertEqual(self.c.errors, []))

    def told(self):
        """The DHCP server names the controller. Has to come before the start."""
        os.environ["RTL51_CONTROLLER"] = "192.168.0.10"
        self.addCleanup(os.environ.pop, "RTL51_CONTROLLER", None)

    def start(self, s):
        s.up()

    def adopt(self, s):
        self.start(s)
        said = self.c.until("pending", lambda d, m: d)
        self.assertNotIn("netmask", json.dumps(said))      # it would make the controller try SSH
        self.c.adopt = True
        return self.c.until("adoption", lambda d, m: not d and m["cfgversion"] == "1" * 16)

    def test_adoption_config_and_forget(self):
        self.told()
        c = self.c
        with Switch(flash(WITH_PAGE)) as s:
            said = self.adopt(s)
            self.assertEqual((said["mac"], said["default"], said["ip"], said["inform_url"]),
                             ("02:00:00:00:01:05", False, "192.168.0.239", "http://192.168.0.10:8080/inform"))
            self.assertEqual(said["switch_caps"]["feature_caps"], 1056876)
            self.assertEqual([p["up"] for p in said["port_table"]], [True] * 5)
            self.assertEqual([p["is_uplink"] for p in said["port_table"]], [False, True, False, False, False])
            self.assertGreater(said["port_table"][1]["rx_bytes"], 1000)
            c.queue.append(c.setparam("2222222222222222", system_cfg=system_cfg()))
            c.until("config", lambda d, m: m["cfgversion"] == "2" * 16)
            print("inform:", c.informs[-1][2], "bytes; config:", len(system_cfg()))
            old = c.setparam("3333333333333333")
            c.queue += [c.message("cmd", cmd="set-locate"), old]      # the older one last
            old["server_time_in_utc"] = str(c.clock - 5000)
            c.until("locate", lambda d, m: m["locating"])
            s.wait("old message")
            c.queue += [c.message("cmd", cmd="unset-locate"), c.message("upgrade", url="http://192.168.0.10/x", version="9")]
            c.until("no locate", lambda d, m: not m["locating"])
            s.wait("told to upgrade")
            self.assertEqual(json.loads(s.http("GET", "/status")[1])["unifi"], "connected")
            self.assertNotIn(KEY.hex(), s.log())
            c.queue.append(c.message("reboot", reboot_type="soft"))
            s.wait("Loader start", 2)
            said = c.until("an inform after the restart", lambda d, m: not d and m["uptime"] < 40)
            self.assertEqual(said["cfgversion"], "2" * 16)
            c.queue.append(c.message("setdefault"))
            c.key = None if False else c.key
            said = c.until("being forgotten", lambda d, m: d)
            self.assertTrue(said["default"])

    def test_before_adoption_only_a_key_counts(self):
        self.told()
        c = self.c
        with Switch(flash()) as s:
            self.start(s)
            c.queue += [c.message("reboot"), c.setparam("4444444444444444"), c.message("cmd", cmd="set-locate"), c.setparam("5", "authkey=zz\n")]
            c.until("the queue to empty", lambda d, m: not c.queue, 90)
            said = c.until("one more", lambda d, m: True)
            self.assertEqual((said["default"], said["cfgversion"], said["locating"]), (True, "0123456789abcdef", False))
            self.assertEqual(s.log().count("Loader start"), 1)

    def test_vlans_and_ports(self):
        self.told()
        c = self.c
        a, b, d = ports = [Port(n) for n in (3, 4, 5)]
        self.addCleanup(lambda: [p.s.close() for p in ports])

        def reach(sender, text, vlan=None):
            sender.send(text, vlan)
            return [p.got(text) for p in ports if p is not sender]

        def check():
            self.assertEqual(reach(a, b"from the office"), [30, 30])
            self.assertEqual(reach(b, b"from the lan"), [None, 0])
            self.assertEqual(reach(b, b"tagged", 30), [0, 30])
            self.assertEqual(reach(b, b"unknown", 77), [None, None])
            self.assertEqual(reach(a, b"wrong", 1), [None, None])

        with Switch(flash(WITH_PAGE)) as s:
            self.adopt(s)
            self.assertEqual(reach(a, b"flat"), [0, 0])
            self.assertEqual(reach(a, b"flat tagged", 77), [77, 77])
            c.queue.append(c.setparam("a" * 16, system_cfg=VLANS))
            c.until("VLANs", lambda _, m: m["cfgversion"] == "a" * 16)
            s.wait("the new network works")
            check()
            # A restart keeps them
            self.assertEqual(s.http("POST", "/restart", headers={"X-GS105E": "1"})[0], 200)
            s.wait("network: VLANs 02", 2)
            c.until("an inform", lambda _, m: m["uptime"] < 60)
            check()
            # A port off, and on again
            c.queue.append(c.setparam("b" * 16, system_cfg=VLANS + "switch.port.5.status=disabled\n"))
            said = c.until("port off", lambda _, m: m["cfgversion"] == "b" * 16)
            self.assertEqual([(p["enable"], p["up"]) for p in said["port_table"]], [(True, True)] * 4 + [(False, False)])
            self.assertEqual(reach(b, b"to nobody"), [None, None])
            c.queue.append(c.setparam("c" * 16, system_cfg=VLANS))
            c.until("port on", lambda _, m: m["cfgversion"] == "c" * 16 and m["port_table"][4]["up"])
            check()
            # What cannot be done is not confirmed
            many = VLANS + "".join(f"switch.vlan.{n}.id={100 + n}\nswitch.vlan.{n}.mode=tagged\n" for n in range(3, 40))
            c.queue.append(c.setparam("d" * 16, system_cfg=many))
            s.wait("more than 32 VLANs")
            self.assertEqual(c.until("an inform", lambda _, m: True)["cfgversion"], "c" * 16)
            # Forgotten: a plain switch again
            c.queue.append(c.message("setdefault"))
            c.until("being forgotten", lambda default, m: default)
            self.assertEqual(reach(a, b"flat again"), [0, 0])

    def test_forgetting_leaves_no_vlans_in_the_chip(self):
        """The real chip goes on acting on some of these with VLANs switched off; the emulator does not."""
        self.told()
        c = self.c
        trace = Trace(self)
        slots = range(0x0728, 0x0740)
        at = [*range(0x0700, 0x0704), 0x07A9, 0x07AA, *(0x000E + (p << 5) for p in (0, 1, 2, 3, 4, 7)), *slots]
        now = lambda: {a: v for a, v in trace.registers().items() if a in at}  # noqa: E731
        with Switch(flash()) as s:
            self.adopt(s)
            fresh = now()
            self.assertEqual(len(fresh), len(at))
            c.queue.append(c.setparam("2" * 16, system_cfg=VLANS))
            c.until("VLANs", lambda _, m: m["cfgversion"] == "2" * 16)
            self.assertNotEqual(now(), fresh)
            c.queue.append(c.message("setdefault"))
            c.until("being forgotten", lambda default, m: default)
            self.assertEqual(now(), fresh)
            self.assertEqual(trace.registers()[0x07A8] & 1, 0)

    def test_port_settings(self):
        self.told()
        c = self.c
        trace = Trace(self)
        a, b, d = ports = [Port(n) for n in (3, 4, 5)]
        self.addCleanup(lambda: [p.s.close() for p in ports])

        def set_ports(version, lines):
            c.queue.append(c.setparam(version * 16, system_cfg=VLANS_PLAIN + lines))
            said = c.until(f"config {version}", lambda _, m: m["cfgversion"] == version * 16)
            s.wait("the new network works", int(version, 16) - 1)
            time.sleep(1)
            return said["port_table"]

        def reach(sender, text):
            sender.send(text)
            return [p.got(text) for p in ports if p is not sender]

        with Switch(flash(WITH_PAGE)) as s:
            self.adopt(s)
            now = set_ports("2", """switch.port.1.autoneg=disabled
switch.port.1.speed=100
switch.port.1.duplex=enabled
switch.port.3.autoneg=disabled
switch.port.3.speed=10
switch.port.3.duplex=disabled
switch.port.4.autoneg=disabled
switch.port.4.speed=1000
switch.port.4.duplex=enabled
switch.port.5.flowctrl=enabled
switch.port.3.egress_rate_limit_kbps=50000
switch.port.4.egress_rate_limit_kbps=1
switch.port.5.egress_rate_limit_kbps=9999999
switch.port.3.stormctrl.status=enabled
switch.port.3.stormctrl.type=rate
switch.port.3.stormctrl.bcast=100
switch.port.4.stormctrl.mcast=200
switch.port.4.stormctrl.ucast=9000
""")
            self.assertEqual([(p["speed"], p["full_duplex"], p["autoneg"]) for p in now],
                             [(100, True, False), (1000, True, True), (10, False, False), (1000, True, False), (1000, True, True)])
            r = trace.registers()
            self.assertEqual(r[0x2084], 0x0DE1)
            limits = [r[0x38C + 2 * p] | r[0x38D + 2 * p] << 16 for p in range(5)]
            self.assertEqual(limits, [0x1FFFF, 0x1FFFF, 6250, 1, 0x1FFFF])
            if OLD_CHIP:                 # what Netgear's firmware writes on the newer one only
                only_new = {0x301, 0x9DA, 0x121E, 0x1233, 0x1237, 0x1239, 0x123A, 0x1303, 0x1304, 0x13E2, 0x13EB, 0x13F9, 0x1440, 0x1441, 0x1D25, 0x1D32, 0x1D3F, 0x2014, 0x2034, 0x2054, 0x2074, 0x2094}
                done = list(trace.writes())
                self.assertEqual(only_new & {a for a, _ in done[done.index((0x13C2, 0)):]}, set())
            # Port 3: broadcast by meter 20, 100 frames. Port 4: multicast, known or not, by 25 and 26, unknown unicast by 27
            self.assertEqual([r.get(x, 0) for x in (0xA40, 0xA41, 0xA43, 0xA42)], [4, 8, 8, 8])
            self.assertEqual((r[0xA45] & 0xFF, r[0xA4D] >> 8, r[0xA5D] >> 8, r[0xA55] >> 8), (20, 25, 26, 27))
            self.assertEqual([r[0x1400 + 2 * m] for m in (20, 25, 26, 27)], [25, 50, 50, 2250] if OLD_CHIP else [100, 200, 200, 0x1FFF])
            self.assertEqual(r.get(0x1441, 0), 0 if OLD_CHIP else 1 << 4 | 7 << 9)

            set_ports("3", "switch.port.3.isolation=enabled\nswitch.port.4.isolation=enabled\n")
            self.assertEqual(reach(a, b"alone"), [None, 0])
            self.assertEqual(reach(d, b"to both"), [0, 0])
            r = trace.registers()
            self.assertEqual([r.get(x, 0) for x in (0xA40, 0xA41, 0xA43, 0xA42)], [0] * 4)

            now = set_ports("4", "switch.port.4.opmode=mirror\nswitch.port.4.mirror_port=3\n")
            self.assertEqual([p["op_mode"] for p in now], ["switch"] * 3 + ["mirror", "switch"])
            for p in (a, d):                                    # so both are learned
                self.assertEqual(reach(p, b"hello %d" % p.n)[0 if p is d else 1], 0)
            a.send(b"from the watched", to=d.mac)
            self.assertEqual((d.got(b"from the watched"), b.got(b"from the watched")), (0, 0))
            d.send(b"to the watched", to=a.mac)
            self.assertEqual((a.got(b"to the watched"), b.got(b"to the watched")), (0, 0))
            self.assertEqual(reach(b, b"watcher speaks"), [None, None])

            now = set_ports("5", "")                             # and all of it back
            self.assertEqual([(p["speed"], p["full_duplex"], p["autoneg"]) for p in now], [(1000, True, True)] * 5)
            self.assertEqual([reach(p, b"plain %d" % p.n) for p in ports], [[0, 0]] * 3)
            # Of what it cannot do only that is left out: port 3 is switched off all the same. Its page tells
            for n, (lines, why, port) in enumerate((
                ("switch.port.4.opmode=mirror\nswitch.port.4.mirror_port=4\n", "this mirror", 4),
                ("switch.port.4.opmode=mirror\nswitch.port.4.mirror_port=1\nswitch.port.5.opmode=mirror\nswitch.port.5.mirror_port=1\n", "a second mirror", 5),
                ("switch.port.5.opmode=aggregate\nswitch.port.5.lag=2\n", "a second aggregation", 5),
                ("switch.port.4.autoneg=disabled\nswitch.port.4.speed=2500\n", "this speed", 4),
                ("switch.port.4.stormctrl.type=level\nswitch.port.4.stormctrl.bcast=10\n", "storm control in percent", 4),
            ), 6):
                now = set_ports(f"{n:x}", "switch.port.3.status=disabled\n" + lines)
                s.wait(f"port {port:02x} goes without {why}")
                self.assertFalse(now[2]["enable"])
                self.assertEqual([p["op_mode"] for p in now], ["switch"] * 3 + ["mirror" if n == 7 else "switch", "switch"])
                self.assertEqual([p.get("left_out", False) for p in json.loads(s.http("GET", "/status")[1])["ports"]], [p == port for p in range(1, 6)])
            self.assertEqual(trace.registers().get(0x0A40, 0), 0)
            self.assertTrue(set_ports("b", "")[2]["enable"])
            self.assertFalse(any("left_out" in p for p in json.loads(s.http("GET", "/status")[1])["ports"]))
            # With VLANs or an address that make no sense it changes nothing, and does not say it did
            for n, (lines, why) in enumerate({
                "switch.port.4.pvid=5000\n": "this native VLAN",
                "switch.managementvlan=7\n": "without the management VLAN",
            }.items()):
                c.queue.append(c.setparam(f"{n:x}bad".rjust(16, "0"), system_cfg=VLANS_PLAIN + lines))
                s.wait(f"cannot do {why}")
                self.assertEqual(c.until("an inform", lambda _, m: True)["cfgversion"], "b" * 16)

    def test_lights(self):
        self.told()
        c = self.c
        trace = Trace(self)
        with Switch(flash(WITH_PAGE)) as s:
            self.adopt(s)
            self.assertNotIn(0x1B08, dict(x for x in trace.writes() if x[1]))
            c.queue.append(c.message("cmd", cmd="set-locate"))
            c.until("locate", lambda _, m: m["locating"])
            self.assertGreater([v for a, v in trace.writes() if a == 0x1B08].count(0x3FF), 1)
            dark = c.setparam("1" * 16)
            dark["mgmt_cfg"] = dark["mgmt_cfg"].replace("led_enabled=true", "led_enabled=false")
            c.queue += [c.message("cmd", cmd="unset-locate"), dark]
            dark["server_time_in_utc"] = str(c.clock + 1000)
            c.until("no locate", lambda _, m: not m["locating"])
            c.until("dark", lambda _, m: trace.registers()[0x1B08] == 0x2AA)
            time.sleep(2)
            r = trace.registers()
            self.assertEqual((r[0x1B08], r[0x1B0A]), (0x2AA, 0x2AA))

            # Locate while they are off, and off again soon after
            c.clock += 1000                  # `dark` is from there
            uptime = lambda: json.loads(s.http("GET", "/status")[1])["uptime"]  # noqa: E731
            c.queue.append(c.message("cmd", cmd="set-locate"))
            c.until("locate in the dark", lambda _, m: m["locating"])
            time.sleep(1)
            self.assertIn(0x3FF, [v for a, v in trace.writes() if a == 0x1B08][-4:])
            c.queue.append(c.message("cmd", cmd="unset-locate"))
            c.until("no locate", lambda _, m: not m["locating"])
            told, after = c.informs[-2][1]["uptime"], c.informs[-1][1]["uptime"]
            self.assertLess(after - told, 22)            # it does not wait the usual 28 seconds after a command
            self.assertEqual(trace.registers()[0x1B08], 0x2AA)

            # Something is plugged in: they show for 20 seconds
            for version, config in (("3", "switch.port.5.status=disabled\n"), ("4", "")):
                off = c.setparam(version * 16, system_cfg=VLANS_PLAIN + config)
                off["mgmt_cfg"] = off["mgmt_cfg"].replace("led_enabled=true", "led_enabled=false")
                c.queue.append(off)
                c.until("port 5", lambda _, m: m["cfgversion"] == version * 16 and m["port_table"][4]["up"] == (version == "4"))
                self.assertEqual(trace.registers()[0x1B08], 0 if version == "4" else 0x2AA)
            began = uptime()
            while trace.registers()[0x1B08] != 0x2AA:
                self.assertLess(uptime() - began, 25)
                time.sleep(0.3)
            self.assertGreater(uptime() - began, 8)

    def test_loop_protection(self):
        self.told()
        c = self.c
        a, b, d = ports = [Port(n) for n in (3, 4, 5)]
        self.addCleanup(lambda: [p.s.close() for p in ports])
        cables = {}                                           # what comes out of the one goes into the other

        def carry(p):
            while p.s.fileno() >= 0:
                try:
                    frame = p.s.recv(2000)
                except OSError:
                    return
                if p in cables:
                    cables[p].raw(frame)

        for p in ports:
            threading.Thread(target=carry, args=(p,), daemon=True).start()
        off = lambda m: [p["port_idx"] for p in m["port_table"] if p.get("error_disabled")]  # noqa: E731
        up = lambda m: [p["up"] for p in m["port_table"]]  # noqa: E731
        with Switch(flash()) as s:
            self.adopt(s)
            c.queue.append(c.setparam("2" * 16, system_cfg=VLANS + "switch.port.3.keepalive=enabled\nswitch.port.4.keepalive=enabled\n"))
            c.until("protection", lambda _, m: m["cfgversion"] == "2" * 16)
            s.wait("the new network works")
            time.sleep(15)
            self.assertNotIn("loop:", s.log())
            cables[d] = d                                     # not protected
            time.sleep(10)
            self.assertNotIn("loop:", s.log())
            cables.clear()
            cables[a], cables[b] = b, a
            said = c.until("a port off", lambda _, m: off(m))
            self.assertEqual((off(said), up(said)), ([4], [True, True, True, False, True]))
            time.sleep(15)                                    # one of the two is enough
            said = c.until("an inform", lambda _, m: True)
            self.assertEqual(off(said), [4])
            # A new config leaves it off
            c.queue.append(c.setparam("3" * 16, system_cfg=VLANS_PLAIN + "switch.port.4.keepalive=enabled\n"))
            self.assertEqual(off(c.until("the config", lambda _, m: m["cfgversion"] == "3" * 16)), [4])
            # On again by hand: found again with the cable still in, else it stays on
            c.queue.append(c.message("cmd", cmd="port-recovery", port=4))
            c.until("the port on", lambda _, m: up(m)[3] and not off(m))
            cables.clear()
            cables[b] = b
            c.until("a port off", lambda _, m: off(m) == [4])
            cables.clear()
            c.queue.append(c.message("cmd", cmd="port-recovery", port=4))
            c.until("the port on", lambda _, m: up(m)[3] and not off(m))
            time.sleep(20)
            self.assertEqual(off(c.until("an inform", lambda _, m: True)), [])
            # Without the protection nothing is off for it
            cables[b] = b
            c.until("a port off", lambda _, m: off(m) == [4])
            c.queue.append(c.setparam("4" * 16, system_cfg=VLANS_PLAIN))
            self.assertEqual(off(c.until("the config", lambda _, m: m["cfgversion"] == "4" * 16)), [])

    def test_a_loop_that_only_the_storm_tells(self):
        """With a switch in between that keeps our packets; and somebody who just sends a lot is no loop."""
        self.told()
        c = self.c
        with tempfile.TemporaryDirectory() as t:
            subprocess.run(["make", "-C", ROOT / "firmware", f"B={t}", "EXTRA=-DSTORM=30"], check=True, stdout=subprocess.DEVNULL)
            quick = (pathlib.Path(t) / "gs105e-unifi.bin").read_bytes()
        a, b, d = ports = [Port(n) for n in (3, 4, 5)]
        self.addCleanup(lambda: [p.s.close() for p in ports])
        cables = {}

        def carry(p):
            while p.s.fileno() >= 0:
                try:
                    frame = p.s.recv(2000)
                except OSError:
                    return
                if p in cables and frame[:5] != b"\1\x80\xc2\0\0":
                    cables[p].raw(frame)

        def talk():
            while a.s.fileno() >= 0:
                a.send(b"hello")
                for _ in range(flood):
                    b.send(b"a lot")
                time.sleep(0.2)

        flood = 0
        for p in ports:
            threading.Thread(target=carry, args=(p,), daemon=True).start()
        off = lambda m: [p["port_idx"] for p in m["port_table"] if p.get("error_disabled")]  # noqa: E731
        with Switch(flash(quick)) as s:
            self.adopt(s)
            c.queue.append(c.setparam("2" * 16, system_cfg=VLANS_PLAIN + "switch.port.4.keepalive=enabled\nswitch.port.5.keepalive=enabled\n"))
            s.wait("the new network works")
            threading.Thread(target=talk, daemon=True).start()
            flood = 30
            s.wait("loop: storm at ports 08")
            time.sleep(20)
            self.assertEqual(s.log().count("loop: storm"), 1)
            self.assertNotIn("port off", s.log().split("loop: storm")[1])
            flood = 0
            time.sleep(50)                                    # until it looks again
            cables[b], cables[d] = d, b
            s.wait("loop: port off 05", seconds=60)
            self.assertEqual(off(c.until("a port off", lambda _, m: off(m))), [5])

    def test_uplink_with_the_address_taken_twice(self):
        self.told()
        c = self.c
        a = Port(3)
        self.addCleanup(a.s.close)
        us, there = bytes.fromhex("020000000105"), bytes([192, 168, 0, 10])
        with Switch(flash()) as s:
            self.adopt(s)
            c.until("an inform", lambda _, m: True)
            end = time.monotonic() + 150
            while "inform: no answer" not in s.log():         # somebody else says to have the controller's address
                self.assertLess(time.monotonic(), end)
                a.raw(us + a.mac + b"\x08\x06\0\1\x08\0\6\4\0\2" + a.mac + there + us + bytes([192, 168, 0, 239]))
                time.sleep(0.002)
            said = c.until("an inform", lambda _, m: True)
            self.assertEqual([p["port_idx"] for p in said["port_table"] if p["is_uplink"]], [2])

    def test_spanning_tree(self):
        """Against Python's side of the protocol: a better root, a second way to it, one who only knows STP, and a cable
        from one port to another."""
        self.told()
        c = self.c
        a, b, d = ports = [Port(n) for n in (3, 4, 5)]
        self.addCleanup(lambda: [p.s.close() for p in ports])
        us = b"\x80\0" + bytes.fromhex("020000000105")
        cables, heard, got, speaks, agrees, deaf = {}, {}, {p: [] for p in ports}, {}, set(), set()

        def bpdu(p, root, cost, bridge, flags, old=False, age=0):
            body = (b"\0\0\0\0" if old else b"\0\0\2\2") + bytes([flags]) + root + cost.to_bytes(4) + bridge + bytes([0x80, p.n]) + bytes([age, 0, 20, 0, 2, 0, 15, 0]) + (b"" if old else b"\0")
            p.raw(bytes.fromhex("0180c2000000") + p.mac + (len(body) + 3).to_bytes(2) + b"\x42\x42\3" + body)

        def listen(p):
            while p.s.fileno() >= 0:
                try:
                    f = p.s.recv(2000)
                except OSError:
                    return
                if p in cables and not (deaf and f[:6] == bytes.fromhex("0180c2000000")):
                    cables[p].raw(f)
                if f[:6] != bytes.fromhex("0180c2000000"):
                    got[p].append(f)
                    continue
                self.assertEqual((f[14:17], f[17:19], len(f) >= 60), (b"\x42\x42\3", b"\0\0", True))
                heard.setdefault(p, []).append(f[17:14 + int.from_bytes(f[12:14])])
                if p in agrees and f[20] == 2 and f[21] & 2:
                    bpdu(p, f[22:30], 60000, b"\x90\0" + p.mac, 0x40 | 0x30 | 2 << 2)

        def speak():
            while a.s.fileno() >= 0:
                for p, what in list(speaks.items()):
                    bpdu(p, *what)
                time.sleep(1)

        def arrives(sender, text):
            sender.send(text)
            time.sleep(1.5)
            return [any(text in f for f in got[p]) for p in ports]

        states = lambda m: [p["stp_state"] for p in m["port_table"]][2:]  # noqa: E731
        now = lambda: states(c.until("an inform", lambda _, m: True))  # noqa: E731
        config = lambda v, *lines: c.queue.append(c.setparam(str(v) * 16, system_cfg=VLANS_PLAIN + "".join(x + "\n" for x in lines)))  # noqa: E731
        rstp = ("switch.stp.version=rstp", "switch.stp.priority=32768", "switch.stp.status=enabled")
        for p in ports:
            threading.Thread(target=listen, args=(p,), daemon=True).start()
        threading.Thread(target=speak, daemon=True).start()
        with Switch(flash()) as s:
            self.adopt(s)
            # While it is off, its packets pass
            bpdu(a, us, 0, us, 0, True)
            time.sleep(2)
            self.assertTrue(heard.get(b))
            heard.clear()
            # Nobody else speaks it: we are root, and all ports are open after a moment
            config(2, *rstp)
            c.until("spanning tree", lambda _, m: m["cfgversion"] == "2" * 16)
            s.wait("the new network works")
            c.until("open ports", lambda _, m: states(m) == ["forwarding"] * 3)
            self.assertEqual((heard[a][-1][2:4], heard[a][-1][4], heard[a][-1][5:27]), (b"\2\2", 0x3C, us + bytes(4) + us + b"\x80\3"))
            self.assertEqual(arrives(a, b"open"), [False, True, True])
            bpdu(a, us, 0, us, 0, True)
            time.sleep(1)
            self.assertFalse([x for x in heard[b] if x[26:27] == b"\3"])         # no longer
            # A better root at port 3, and a second and longer way to it at port 4
            root = b"\x10\0" + b"\2\0\0\0\7\7"
            speaks[a] = (root, 0, root, 0x3E)
            speaks[b] = (root, 10000, b"\x80\0\2\0\0\0\7\x08", 0x3E)
            c.until("one way closed", lambda _, m: states(m) == ["forwarding", "discarding", "forwarding"])
            self.assertEqual((heard[a][-1][4] & 0x4C, heard[b][-1][4] & 0x4C), (0x48, 0x44))      # root port, alternate; both agree
            self.assertEqual(heard[d][-1][5:27], root + (20000).to_bytes(4) + us + b"\x80\5")
            self.assertEqual(arrives(b, b"closed"), [False, False, False])
            who = lambda p: p.raw(bytes(b"\xff" * 6) + p.mac + b"\x08\x06\0\1\x08\0\6\4\0\1" + p.mac + bytes([192, 168, 0, 77]) + bytes(6) + bytes([192, 168, 0, 239]))  # noqa: E731
            answers = lambda: [any(f[12:14] == b"\x08\x06" and f[21] == 2 and f[38:42] == bytes([192, 168, 0, 77]) for f in got[p]) for p in ports]  # noqa: E731
            who(b)
            time.sleep(1.5)
            self.assertFalse(any(answers()))                          # nor does the switch itself listen there
            who(d)
            time.sleep(1.5)
            self.assertTrue(any(answers()))
            self.assertEqual(arrives(d, b"one way"), [True, False, False])
            # The first way is gone: the second one opens at once
            n = s.log().count("stp: port 04 open")
            del speaks[a]
            s.wait("stp: port 04 open", n + 1, 12)
            self.assertNotIn("stp: port 04 learns", s.log())
            c.until("the other way", lambda _, m: states(m)[1] == "forwarding")
            self.assertEqual(arrives(d, b"other way")[1:], [True, False])
            # A switch below us that agrees opens without waiting; a change it tells of is told to the root
            agrees.add(d)
            bpdu(d, b"\x90\0" + d.mac, 0, b"\x90\0" + d.mac, 0x0E)
            time.sleep(3)
            heard[b].clear()
            bpdu(d, root, 60000, b"\x90\0" + d.mac, 0x39)
            end = time.monotonic() + 6
            while not any(x[4] & 1 for x in heard[b]):
                self.assertLess(time.monotonic(), end)
                time.sleep(0.1)
            # One who only knows STP is spoken to in it
            speaks.clear()
            agrees.clear()
            speaks[a] = (root, 0, root, 0, True)
            time.sleep(8)
            self.assertEqual(heard[d][-1][5:17], root + (20000).to_bytes(4))
            heard[d].clear()
            speaks[d] = (b"\x90\0" + d.mac, 0, b"\x90\0" + d.mac, 0, True)
            time.sleep(4)
            self.assertEqual((heard[d][-1][2:4], len(heard[d][-1])), (b"\0\0", 35))
            speaks.clear()
            # Off at one port: it is open, whatever is said there
            config(3, *rstp, "switch.port.4.stp.port_mode=disabled")
            c.until("the config", lambda _, m: m["cfgversion"] == "3" * 16)
            speaks[a], speaks[b] = (root, 0, root, 0x3E), (root, 10000, b"\x80\0\2\0\0\0\7\x08", 0x3E)
            time.sleep(5)
            self.assertEqual(now(), ["forwarding"] * 3)
            speaks.clear()
            # A cable from port 3 to 4: one of them is closed, and loop protection has nothing to do
            config(4, *rstp, "switch.port.3.keepalive=enabled", "switch.port.4.keepalive=enabled")
            c.until("the config", lambda _, m: m["cfgversion"] == "4" * 16)
            for moment in 0, 0.5, 1, 1.5:                 # it speaks every 2 seconds
                time.sleep(moment)
                cables[a], cables[b] = b, a
                c.until("one end closed", lambda _, m: states(m) == ["forwarding", "discarding", "forwarding"])
                time.sleep(7)
                self.assertEqual(now(), ["forwarding", "discarding", "forwarding"])
                self.assertNotIn("loop:", s.log())
                cables.clear()
                c.until("both open", lambda _, m: states(m) == ["forwarding"] * 3)
            # Something in between keeps spanning tree's packets: then it is for loop protection
            deaf.add(True)
            cables[a], cables[b] = b, a
            s.wait("loop: port off 04")
            cables.clear()
            deaf.clear()
            # Plain STP, and another priority
            heard.clear()
            config(5, "switch.stp.version=stp", "switch.stp.priority=4096", "switch.stp.status=enabled")
            s.wait("stp: port 03 learns")
            c.until("the config", lambda _, m: m["cfgversion"] == "5" * 16 and states(m) == ["forwarding"] * 3)
            self.assertEqual((heard[a][-1][2:4], heard[a][-1][5]), (b"\0\0", 0x10))
            config(6, "switch.stp.version=disabled", "switch.stp.priority=32768", "switch.stp.status=disabled")
            c.until("the config", lambda _, m: m["cfgversion"] == "6" * 16)
            self.assertEqual(now(), ["forwarding"] * 3)
        # Settings of a version without it: the controller is asked for its config again
        f = bytearray(s.flash)
        for at in (SETTINGS, SETTINGS + 0x1000):
            if f[at:at + 4] == b"G5U3":
                end = at + 62 + 242 + 1 + 33               # settings_t up to `sum`; `stp` is in network_t's byte 205
                self.assertEqual(sum(f[at:end + 1]) & 255, 0x5A)
                f[end] = f[end] + (f[at + 267] & 0xF0) & 255
                f[at + 267] &= 0x0F
        with Switch(f) as s:
            c.until("an inform", lambda _, m: m["cfgversion"] == "0123456789abcdef" and not m["default"])

    def test_aggregation(self):
        self.told()
        c = self.c
        a, b, d = ports = [Port(n) for n in (3, 4, 5)]
        self.addCleanup(lambda: [p.s.close() for p in ports])
        us = bytes.fromhex("020000000105")
        other = bytes([2, 0, 0, 0, 9, 9])
        heard, silent = {}, set()
        got = {p: [] for p in ports}

        def partner(p):                                       # LACP as the other side speaks it
            while p.s.fileno() >= 0:
                try:
                    f = p.s.recv(2000)
                except OSError:
                    return
                if f[12:15] != b"\x88\x09\1":
                    got[p].append(f)
                    continue
                heard[p] = f
                self.assertEqual((f[:6], f[16:18], f[36:38], f[56:58], len(f)), (bytes.fromhex("0180c2000002"), b"\1\x14", b"\2\x14", b"\3\x10", 124))
                if p in silent:
                    continue
                me = b"\xff\xff" + other + b"\0\x09\0\xff\0" + bytes([p.n])
                in_step = f[38:52] == me and f[32] & 8
                p.raw(f[:6] + p.mac + b"\x88\x09\1\1\1\x14" + me + bytes([0x3D if in_step else 0x0D]) + bytes(3) + b"\2\x14" + f[18:36] + b"\3\x10" + bytes(66))

        def arrives(sender, text, to=b"\xff" * 6):
            sender.send(text, to=to)
            time.sleep(1.5)
            return [any(text in f for f in got[p]) for p in ports]

        state = lambda m: [x["active"] for x in m["port_table"][2].get("lacp_state", [])]  # noqa: E731
        lines = "".join(f"switch.port.{n}.opmode=aggregate\nswitch.port.{n}.lag=1\n" for n in (3, 4))
        silent |= set(ports)
        for p in ports:
            threading.Thread(target=partner, args=(p,), daemon=True).start()
        with Switch(flash()) as s:
            self.adopt(s)
            c.queue.append(c.setparam("2" * 16, system_cfg=VLANS_PLAIN + lines))
            said = c.until("aggregation", lambda _, m: m["cfgversion"] == "2" * 16)
            self.assertEqual([p["op_mode"] for p in said["port_table"]], ["switch", "switch", "aggregate", "aggregate", "switch"])
            s.wait("the new network works")
            # Nobody speaks LACP: one of the two works by itself, and what comes in at the other one goes nowhere
            s.wait("lag: ports 00, blocked 08")
            self.assertEqual(arrives(d, b"one way"), [True, False, True][:2] + [False])
            self.assertEqual(arrives(b, b"blocked"), [False, False, False])
            self.assertEqual(arrives(a, b"works"), [False, False, True])
            # The other side speaks it at both
            silent.clear()
            s.wait("lag: ports 0c, blocked 00", 1)
            said = c.until("both", lambda _, m: state(m) == [True, True])
            self.assertEqual([f[32] & 0x3C for f in (heard[a], heard[b])], [0x3C, 0x3C])
            self.assertEqual([f[20:26] for f in heard.values()], [us] * 2)
            self.assertEqual(sum(arrives(d, b"once")), 1)                    # not twice
            self.assertEqual(arrives(a, b"not back"), [False, False, True])
            # What is for one device leaves by either, and by the one that is left when the other one is silent
            a.mac = b.mac = other
            arrives(a, b"here I am")
            self.assertEqual(sum(arrives(d, b"to you", other)), 1)
            c.queue.append(c.setparam("3" * 16, system_cfg=VLANS_PLAIN))
            c.until("no aggregation", lambda _, m: m["cfgversion"] == "3" * 16 and m["port_table"][3]["op_mode"] == "switch")
            self.assertEqual(arrives(d, b"to all"), [True, True, False])
            # Port 5 stands by for port 4, and takes over when nobody is behind that any more
            c.queue.append(c.setparam("4" * 16, system_cfg=VLANS_PLAIN + lines.replace("port.3", "port.5")))
            c.until("aggregation with port 5", lambda _, m: m["cfgversion"] == "4" * 16)
            s.wait("lag: ports 08, blocked 10")
            self.assertEqual(heard[d][32] & 0x38, 0)
            self.assertEqual(arrives(a, b"by port 4"), [False, True, False])
            self.assertEqual(arrives(d, b"standing by"), [False, False, False])
            silent.add(b)
            s.wait("lag: ports 10, blocked 08", seconds=200)
            self.assertEqual(arrives(a, b"by port 5"), [False, False, True])
            silent.clear()
            s.wait("lag: ports 08, blocked 10", 2, seconds=60)

    def test_neighbors(self):
        self.told()
        c = self.c
        a, b, d = ports = [Port(n) for n in (3, 4, 5)]
        self.addCleanup(lambda: [p.s.close() for p in ports])
        with Switch(flash()) as s:
            self.adopt(s)
            c.queue.append(c.setparam("2" * 16, system_cfg=VLANS + "resolv.host.1.name=Desk-switch\n"))
            c.until("VLANs", lambda _, m: m["cfgversion"] == "2" * 16)
            for p in ports:
                p.send(b"hello")
            b.send(b"hello", 30)
            for n in range(100):                              # more than are reported
                d.mac = bytes([2, 0, 0, 1, 9, n])
                d.send(b"hello")
            said = c.until("hosts", lambda _, m: len(m["port_table"][4]["mac_table"]) > 1, 90)
            tables = [{(h["mac"], h["vlan"]) for h in p["mac_table"]} for p in said["port_table"]]
            self.assertEqual(tables[2], {("02:00:00:00:09:03", 30)})
            self.assertEqual(tables[3], {("02:00:00:00:09:04", 1), ("02:00:00:00:09:04", 30)})
            self.assertEqual(len(tables[1]), 1)               # this computer, at the uplink
            self.assertGreater(len(tables[4]), 40)
            self.assertLessEqual(sum(map(len, tables)), 64)
            print("inform with", sum(map(len, tables)), "devices:", c.informs[-1][2], "bytes")
            self.assertEqual(said["hostname"], "Desk-switch")
            later = c.until("the next", lambda _, m: m["uptime"] > said["uptime"])
            self.assertGreater(later["port_table"][2]["mac_table"][0]["uptime"], said["port_table"][2]["mac_table"][0]["uptime"])

            # LLDP: what it says at each port, what it hears, and that it does not pass it on
            for p in ports:
                f = next(f for f in p.frames(90) if b"\x88\xcc" in f[12:18] and b"gs105e\x0c" not in f)      # not one from before the name
                self.assertEqual(f[:12], bytes.fromhex("0180c200000e000000000105"))
                self.assertEqual(f[12:14], b"\x88\xcc")
                self.assertIn(b"\x02\x07\x04" + bytes.fromhex("020000000105") + b"\x04\x07\x07Port %d" % p.n, f)
                self.assertIn(b"Desk-switch", f)
            hello = bytes.fromhex("0180c200000e") + a.mac + b"\x88\xcc\x02\x07\x04" + a.mac + b"\x04\x05\x05e\"\\2\x06\x02"
            a.raw(hello + b"\0\x78" + b"\0\0")
            said = c.until("a neighbour", lambda _, m: m["lldp_table"])
            self.assertEqual(said["lldp_table"], [{"local_port_name": "eth0", "is_wired": True, "local_port_idx": 3, "chassis_id": "02:00:00:00:09:03", "port_id": "e__2"}])
            self.assertFalse([f for f in d.frames(1) if a.mac in f and b"\x88\xcc" in f])
            a.raw(hello + b"\0\0" + b"\0\0")                  # says goodbye
            c.until("no neighbour", lambda _, m: not m["lldp_table"])
            # Spanning tree of the switches around passes
            b.raw(bytes.fromhex("0180c2000000") + b.mac + b"\0\x26\x42\x42\x03 bpdu")
            self.assertTrue(any(b" bpdu" in f for f in d.frames(2)))

    def test_the_controller_wakes_it(self):
        self.told()
        c = self.c
        c.noop = 60
        with Switch(flash(WITH_PAGE)) as s:
            said = self.adopt(s)
            to = said["connect_request_ip"], said["connect_request_port"]
            self.assertEqual(to, ("192.168.0.239", 3478))
            time.sleep(5)
            wake = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.addCleanup(wake.close)
            n = len(c.informs)
            for other in (b"\x88\x88\0\0", b"\0\1\0\0" + bytes(16)):          # too short, and something else
                wake.sendto(other, to)
            time.sleep(6)
            self.assertEqual(len(c.informs), n)
            c.queue.append(c.setparam("2" * 16, system_cfg="resolv.host.1.name=Office\n"))
            wake.sendto(b"\x88\x88\0\0" + bytes(16), to)
            c.until("the name", lambda _, m: m["hostname"] == "Office" and m["cfgversion"] == "2" * 16, 15)
            time.sleep(3)
            n = len(c.informs)
            for _ in range(200):                                 # a flood of them
                wake.sendto(b"\x88\x88\0\0" + bytes(16), to)
                time.sleep(0.05)
            self.assertLessEqual(len(c.informs) - n, 14)
            self.assertEqual(json.loads(s.http("GET", "/status")[1])["unifi"], "connected")

    def test_answers_longer_than_the_memory(self):
        self.told()
        c = self.c
        with Switch(flash()) as s:
            self.adopt(s)
            filler = "".join(f"unknown.{i}=" + "x" * (i % 300) + "\n" for i in range(400))
            self.assertGreater(len(filler), 45000)
            config = lambda name: f"resolv.host.1.name={name}\n" + filler + VLANS + "switch.port.4.pvid=30"  # noqa: E731
            # Right up to the end, and then not from the controller: nothing of it may count
            for n, damage in enumerate((lambda p: p[:-1] + bytes([p[-1] ^ 1]), lambda p: p[:-20], lambda p: p + b"x",
                                        lambda p: p[:3000] + bytes([p[3000] ^ 4]) + p[3001:])):
                c.damage = damage
                c.queue.append(c.setparam("a" * 16, system_cfg=config("Wrong")))
                s.wait("unreadable answer", n + 1)
                said = c.until("the next inform", lambda _, m: True)
                self.assertEqual((said["hostname"], said["cfgversion"]), ("gs105e", "1" * 16))
            self.assertNotIn("network: VLANs 02", s.log())
            c.queue.append(c.setparam("2" * 16, system_cfg=config("Office")))
            c.until("the config", lambda _, m: m["hostname"] == "Office" and m["cfgversion"] == "2" * 16)
            self.assertIn("network: VLANs 02", s.log())
            # The same names further in, a value that is no text, and characters written as numbers
            c.queue.append({"x": {"system_cfg": "resolv.host.1.name=Wrong\n", "cfgversion": "b"}, "y": ["mgmt_cfg", "cfgversion=b"],
                            **c.setparam("3" * 16, system_cfg="resolv.host.1.name=\u0041b\u2013\n")})
            c.until("the name", lambda _, m: m["cfgversion"] == "3" * 16 and m["hostname"] == "Ab")
            c.queue.append(c.setparam("4" * 16, system_cfg=None))
            time.sleep(8)
            self.assertEqual(c.until("an inform", lambda _, m: True)["cfgversion"], "3" * 16)

    def test_fixed_address(self):
        self.told()
        c = self.c
        fixed = "netconf.1.ip={}\nnetconf.1.netmask=255.255.255.0\nroute.1.gateway=192.168.0.1\n"
        with Switch(flash()) as s:
            self.adopt(s)
            c.queue.append(c.setparam("2" * 16, system_cfg=VLANS + fixed.format("192.168.0.50")))
            c.until("the address", lambda _, m: m["ip"] == "192.168.0.50" and m["cfgversion"] == "2" * 16)
            s.wait("the new network works")
            c.queue.append(c.message("reboot"))
            s.wait("Loader start", 2)
            c.until("the address after a restart", lambda _, m: m["ip"] == "192.168.0.50" and m["uptime"] < 60)
            c.queue.append(c.setparam("3" * 16, system_cfg=VLANS + fixed.format("10.9.9.9")))       # nothing answers there
            s.wait("back to the old one", seconds=300)
            c.until("the old address", lambda _, m: m["ip"] == "192.168.0.50" and m["cfgversion"] == "2" * 16, 90)
            c.queue.append(c.setparam("4" * 16, system_cfg=VLANS + "netconf.1.ip=0.0.0.0\n"))
            c.until("DHCP again", lambda _, m: m["cfgversion"] == "4" * 16)
            s.wait("dhcp: address", 2)                           # the emulator's server gives it the one it had
            s.wait("the new network works", 2)

    def test_finds_the_controller_by_name(self):
        c = self.c
        os.environ["RTL51_NO_DHCP"] = "1"
        self.addCleanup(os.environ.pop, "RTL51_NO_DHCP")
        router = Router(3, "192.168.0.10", lease=120)
        self.addCleanup(router.s.close)
        with Switch(flash()) as s:
            s.up()
            c.until("pending", lambda default, m: default)
            self.assertEqual(router.asked[0], b"\5unifi\0\0\1\0\1")
            c.adopt = True
            c.until("adoption", lambda default, m: not default)
            c.queue.append(c.setparam("2" * 16, system_cfg="resolv.host.1.name=Office\n"))
            c.until("the name", lambda _, m: m["hostname"] == "Office")
            asked = router.requests
            router.nak = True                                    # the server wants it to ask for another address
            end = time.monotonic() + 90
            while router.nak and time.monotonic() < end:
                time.sleep(0.5)
            s.wait("dhcp: address", 2)
            self.assertGreater(router.requests, asked + 1)
            self.assertEqual((router.hostnames[0], router.hostnames[-1]), ("gs105e", "Office"))
            c.until("informs again", lambda default, m: not default)

    def test_finds_the_controller_that_asks_for_devices(self):
        c = self.c
        phone = Port(3)                                          # an app that asks as well, and is no controller
        self.addCleanup(phone.s.close)
        ask = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(ask.close)
        ask.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        ask.bind(("192.168.0.10", 0))
        with Switch(flash(WITH_PAGE)) as s:
            s.up()
            now = lambda: json.loads(s.http("GET", "/status")[1])["controller"]  # noqa: E731
            self.assertEqual(now(), "192.168.0.1")
            phone.raw(udp(phone.mac, b"\xff" * 6, "10.9.8.7", "255.255.255.255", 5000, 10001, b"\1\0\0\0"))
            time.sleep(1)
            self.assertEqual(now(), "192.168.0.1")               # not of our network
            phone.raw(udp(phone.mac, b"\xff" * 6, "192.168.0.77", "255.255.255.255", 5000, 10001, b"\1\0\0\0"))
            time.sleep(1)
            self.assertEqual(now(), "192.168.0.77")
            stop = time.monotonic() + 120
            while not c.informs and time.monotonic() < stop:
                ask.sendto(b"\1\0\0\0", ("255.255.255.255", 10001))
                time.sleep(1)
            self.assertTrue(c.informs)
            self.assertEqual(now(), "192.168.0.10")
            c.adopt = True
            c.until("adoption", lambda default, m: not default)
            phone.raw(udp(phone.mac, b"\xff" * 6, "192.168.0.77", "255.255.255.255", 5000, 10001, b"\1\0\0\0"))
            time.sleep(1)
            self.assertEqual(now(), "192.168.0.10")              # it stays with the one that adopted it

    def test_asks_for_a_controller(self):
        c = self.c
        there = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(there.close)
        there.bind(("", 10001))
        there.settimeout(60)
        with Switch(flash()) as s:
            s.up()
            question, who = there.recvfrom(100)
            self.assertEqual((question, who), (b"\2\x08\0\0", ("192.168.0.239", 10001)))
            reply = b"\x12\0\4\0\0\0\1" + b"\x13\0\6" + b"\2\0\0\0\x09\1"
            there.sendto(b"\2\x09" + len(reply).to_bytes(2) + reply, who)
            c.until("pending", lambda default, m: default)

    def adopted(self):
        return self.c.until("adoption", lambda default, m: not default)

    def ready(self, s, times=1):
        s.wait("tls: ready", times, 120)
        time.sleep(0.5)

    def test_announces_itself_and_is_adopted(self):
        c = self.c
        heard = Announcements()
        self.addCleanup(heard.s.close)
        self.c.key = KEY
        with Switch(flash(WITH_PAGE)) as s:
            s.up()
            said = heard.next()
            self.assertIn("tls: ready", s.log())             # not before it can be adopted this way
            mac = bytes.fromhex("020000000105")
            want = [(0x02, mac + bytes([192, 168, 0, 239])), (0x01, mac), (0x0A, None), (0x0B, b"gs105e"), (0x0C, b"USMINI"), (0x14, b"USW-Flex-Mini"),
                    (0x03, b"US.m487.boot_2.1.6+762.250807.1735"), (0x16, b"2.1.6.762"), (0x15, b"USMINI"), (0x17, b"\1"), (0x18, b"\0"), (0x2C, b"\3"),
                    (0x19, b"\1"), (0x1A, b"\1"), (0x13, mac), (0x12, b"\0\0\0\1"), (0x1B, b"1.7.3")]
            self.assertEqual([(t, None if t == 0x0A else v) for t, v in said], want)
            later = dict(heard.next())
            self.assertEqual(later[0x12], b"\0\0\0\2")
            self.assertIn(int.from_bytes(later[0x0A]) - int.from_bytes(dict(said)[0x0A]), (10, 11))

            # The page answers while the switch calculates
            seen, stop = [], threading.Event()

            def look():
                while not stop.is_set():
                    seen.append(s.http("GET", "/status")[0])

            looking = threading.Thread(target=look)
            looking.start()
            before = json.loads(s.http("GET", "/status")[1])["uptime"]
            with knock() as k:
                self.assertEqual((k.version(), k.cipher()[0]), ("TLSv1.2", "ECDHE-ECDSA-AES128-GCM-SHA256"))
                stop.set()
                looking.join()
                took = json.loads(s.http("GET", "/status")[1])["uptime"] - before
                print("handshake:", took, "seconds of the switch's own time;", len(seen), "pages meanwhile")
                self.assertLess(took, 25)
                self.assertGreater(len(seen), 3)
                self.assertEqual(set(seen), {200})
                k.sendall(order(KEY))
            said = self.adopted()
            self.assertEqual((said["inform_url"], said["cfgversion"], said["default"]), ("http://192.168.0.10:8080/inform", "0123456789abcdef", False))
            self.assertTrue(all(default is False for default, _, _ in c.informs))       # nobody had told it where to report
            self.assertRaises(ConnectionRefusedError, knock)
            c.queue.append(c.setparam("2" * 16, system_cfg=VLANS))
            c.until("a config", lambda _, m: m["cfgversion"] == "2" * 16)
            s.wait("the new network works")
            self.assertNotIn(KEY.hex(), s.log())
        with Switch(s.flash) as s:
            self.assertEqual(self.adopted()["cfgversion"], "2" * 16)
            self.assertRaises(ConnectionRefusedError, knock)

    def test_failed_connections_leave_room_for_a_good_one(self):
        self.c.key = KEY
        with Switch(flash(WITH_PAGE)) as s:
            s.up()
            self.assertRaises(ConnectionRefusedError, knock)             # it is not ready yet
            self.ready(s)
            strict = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)             # like a controller that does not like the certificate
            strict.check_hostname = False
            self.assertRaises(ssl.SSLCertVerificationError, knock, context=strict)
            self.ready(s, 2)
            newest = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            newest.check_hostname, newest.minimum_version = False, ssl.TLSVersion.TLSv1_3
            self.assertRaisesRegex(ssl.SSLError, "(?i)alert", knock, context=newest)
            for rubbish in (b"SSH-2.0-OpenSSH_9.9\r\n", b"\x16\3\1\xff\xff", b"\x16\3\1\0\5\1\0\0\1\0", b"\x16\3\1\2\0" + bytes(100), bytes(5000)):
                with socket.create_connection(("192.168.0.239", 22), timeout=30) as k:
                    k.sendall(rubbish)
                    self.assertTrue(hangs_up(k))
            idle = socket.create_connection(("192.168.0.239", 22), timeout=30)      # says nothing, and gives way
            self.addCleanup(idle.close)
            knock().close()                                              # hangs up instead of saying anything
            self.ready(s, 3)
            with knock() as k:
                k.sendall(b'{"type":"adopt","authkey":"zz"}')            # and what it says has to make sense
                self.assertTrue(hangs_up(k))
            self.ready(s, 4)
            self.assertFalse(json.loads(s.http("GET", "/status")[1])["adopted"])
            raw, k, ours = knock(chunk=100)                              # its words in many small packets
            words = order(KEY, url="http://unifi.example:8080/inform")
            for at in range(0, len(words), 50):
                k.write(words[at:at + 50])
            raw.sendall(ours.read())
            raw.close()
            self.assertEqual(self.adopted()["inform_url"], "http://192.168.0.10:8080/inform")       # a name: then where it came from
            self.assertEqual(s.log().count("Loader start"), 1)

    def test_a_key_by_inform_while_a_connection_is_open(self):
        self.told()
        c = self.c
        with Switch(flash()) as s:
            self.start(s)
            c.until("pending", lambda default, m: default)
            self.ready(s)
            answer, held = c.inform, threading.Event()

            def slowly(packet):                  # it is asked for the key, and somebody connects before it has it
                held.set()
                time.sleep(2)
                return answer(packet)

            c.inform = slowly
            c.adopt = True
            held.wait(60)
            try:
                with knock() as k:
                    k.sendall(order(bytes([0x77] * 16)))
                    k.recv(100)
            except (ssl.SSLError, OSError):
                pass
            self.adopted()
            said = c.until("another", lambda default, m: not default)
            self.assertEqual(said["default"], False)
            c.inform = answer
            c.queue.append(c.setparam("2" * 16, system_cfg=VLANS + system_cfg()))       # the memory is inform.c's again
            c.until("a config", lambda _, m: m["cfgversion"] == "2" * 16)

    def test_adoption_by_connection_with_lost_packets(self):
        LOSS.touch()
        self.addCleanup(LOSS.unlink)
        self.c.key = KEY
        with Switch(flash()) as s:
            s.up()
            for _ in range(10):                  # as a controller does: with each announcement, until it works
                try:
                    s.wait("tls: ready", s.log().count("tls: a controller") + 1, 120)
                    with knock() as k:
                        k.sendall(order(KEY))
                        k.unwrap()
                except (ssl.SSLError, OSError):
                    pass
                if "adopted" in s.log():
                    break
                time.sleep(2)
            self.adopted()

    def test_names_that_lead_out_of_the_network(self):
        os.environ["RTL51_NO_DHCP"] = "1"
        self.addCleanup(os.environ.pop, "RTL51_NO_DHCP")
        router = Router(3, "198.51.100.7")
        self.addCleanup(router.s.close)
        with Switch(flash(WITH_PAGE)) as s:
            s.up()
            end = time.monotonic() + 20
            while not router.asked and time.monotonic() < end:
                time.sleep(0.2)
            time.sleep(1)
            self.assertEqual(json.loads(s.http("GET", "/status")[1])["controller"], "192.168.0.1")

    def test_damaged_packets(self):
        self.told()
        c = self.c
        r = random.Random(105)
        a = Port(3)
        self.addCleanup(a.s.close)
        me, ip = bytes.fromhex("020000000105"), "192.168.0.239"
        tcp = lambda port, flags: struct.pack(">HHIIBBHHH", 5555, port, 1, 1, 0x50, flags, 1000, 0, 0)  # noqa: E731

        def ipv4(proto, data):
            f = bytearray(udp(a.mac, me, "192.168.0.77", ip, 0, 0, b""))[:34]
            f[16:18], f[23] = (20 + len(data)).to_bytes(2), proto
            return bytes(f) + data

        lldp = bytes.fromhex("0180c200000e") + a.mac + b"\x88\xcc\x02\x07\x04" + a.mac + b"\x04\x05\x05eth2\x06\x02\0\x78\0\0"
        arp = me + a.mac + b"\x08\x06\0\1\x08\0\6\4\0\1" + a.mac + bytes([192, 168, 0, 77]) + bytes(6) + bytes([192, 168, 0, 239])
        dns = b"\0\0\x81\x80\0\1\0\1\0\0\0\0\5unifi\0\0\1\0\1\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4\xc0\xa8\0\x0a"
        kinds = [lldp, arp, ipv4(1, b"\x08\0\0\0abcdefgh"), ipv4(6, tcp(80, 2) + b"\2\4\5\xb4"), ipv4(6, tcp(80, 24) + b"GET / HTTP/1.0\r\n\r\n"),
                 udp(a.mac, me, "192.168.0.1", ip, 53, 53124, dns), udp(a.mac, b"\xff" * 6, "192.168.0.1", "255.255.255.255", 67, 68, bytes(236) + b"\x63\x82\x53\x63\x35\1\2\xff")]
        with Switch(flash(WITH_PAGE)) as s:
            self.adopt(s)
            for n in range(6000):
                f = bytearray(r.choice(kinds))
                for _ in range(r.randrange(4)):
                    f[r.randrange(12, len(f))] = r.choice((0, 1, 255, r.randrange(256)))
                if r.random() < 0.2:
                    f = f[:r.randrange(14, len(f) + 1)]
                if r.random() < 0.2:
                    f += r.randbytes(r.randrange(1400))
                if r.random() < 0.1:
                    f[12:12] = b"\x81\0" + r.randbytes(2)
                a.s.sendto(bytes(f[:1514]), a.to)
                time.sleep(0.003)
            said = c.until("an inform", lambda _, m: True, 90)
            self.assertFalse(said["default"])
            self.assertEqual(s.log().count("Loader start"), 1)
            time.sleep(12)                                       # whatever connection it still thinks it has
            self.assertEqual(s.http("GET", "/status")[0], 200)
            c.until("another inform", lambda _, m: m["uptime"] > said["uptime"], 90)

    def test_a_config_that_locks_it_out_is_undone(self):
        self.told()
        c = self.c
        for bad in ("switch.vlan.1.port.2.mode=exclude\n", "switch.port.2.status=disabled\n"):
            with self.subTest(bad):
                with Switch(flash(WITH_PAGE)) as s:
                    c.key = None
                    c.ivs.clear()                                # another switch, fresh from the factory like the first
                    self.adopt(s)
                    c.queue.append(c.setparam("e" * 16, system_cfg=VLANS + bad))
                    s.wait("network: VLANs 02")
                    # While it is on trial, nothing is saved: a save would keep it for the next start
                    self.assertEqual(change(s, LABEL), 409)
                    s.wait("back to the old one", seconds=300)
                    self.assertEqual(c.until("an inform", lambda _, m: True, 90)["cfgversion"], "1" * 16)
                    self.assertNotIn("the new network works", s.log())
                    self.assertEqual(change(s, LABEL), 200)
                with Switch(s.flash) as s:
                    self.assertEqual(c.until("an inform after a restart", lambda _, m: True, 90)["cfgversion"], "1" * 16)
                    self.assertIn("network: VLANs 00", s.log())

    def test_a_slow_request_gets_its_own_answer(self):
        """While it trickles in, the switch reports to the controller, and writes that text with the same tools."""
        self.told()
        c = self.c
        with Switch(flash(WITH_PAGE)) as s:
            self.adopt(s)
            with socket.create_connection(("192.168.0.239", 80), timeout=30) as page:
                page.sendall(f"GET /status HTTP/1.0\r\nAuthorization: {login(LABEL)['Authorization']}\r\n".encode())
                seen = len(c.informs)
                for n in range(40):                  # a connection that says nothing for 10 seconds is closed
                    time.sleep(1.5)
                    page.sendall(f"X-{n}: wait\r\n".encode())
                    if len(c.informs) > seen + 1:
                        break
                self.assertGreater(len(c.informs), seen + 1)
                page.sendall(b"\r\n")
                answer = b""
                while chunk := page.recv(4096):
                    answer += chunk
            head, _, body = answer.partition(b"\r\n\r\n")
            self.assertEqual(head.split(b"\r\n")[0], b"HTTP/1.0 200 OK")
            self.assertEqual(json.loads(body)["mac"], "02:00:00:00:01:05")
            self.assertNotIn(KEY, answer)

    def test_two_requests_at_once(self):
        """The page asks for the state every three seconds, also in the moment when somebody presses a button."""
        ask = lambda path: f"GET {path} HTTP/1.0\r\nAuthorization: {login(LABEL)['Authorization']}\r\n\r\n".encode()  # noqa: E731
        with Switch(flash(WITH_PAGE)) as s:
            s.up()
            for _ in range(10):
                with socket.create_connection(("192.168.0.239", 80), timeout=20) as first, socket.socket() as second:
                    second.settimeout(20)
                    second.setblocking(False)
                    second.connect_ex(("192.168.0.239", 80))     # before the first one has said anything
                    time.sleep(0.002)
                    first.sendall(ask("/nothing"))
                    self.assertIn(b" 404 ", first.recv(100))
                    second.settimeout(20)
                    select.select([], [second], [], 20)
                    second.sendall(ask("/status"))
                    self.assertIn(b" 200 ", second.recv(100))

    def test_there_is_no_page(self):
        with Switch(flash()) as s:                               # before anybody has connected to another port, too
            s.up()
            with self.assertRaises(ConnectionRefusedError):
                socket.create_connection(("192.168.0.239", 80), timeout=5)

    def test_the_same_connection_asked_for_twice(self):
        """A SYN that comes again is answered with the same number: they may have the first answer already."""
        a = Port(3)
        self.addCleanup(a.s.close)
        with Switch(flash(WITH_PAGE)) as s:
            s.up()
            for _ in range(4):
                a.raw(tcp(a.mac, bytes.fromhex("020000000105"), "192.168.0.77", "192.168.0.239", struct.pack(">HHIIBBHHH", 5555, 80, 1, 0, 0x50, 2, 1000, 0, 0)))
                time.sleep(0.05)
            numbers = [f[38:42] for f in a.frames(1) if f[:6] == a.mac and f[23:24] == b"\x06" and f[47] == 0x12]
            self.assertGreaterEqual(len(numbers), 4)
            self.assertEqual(len(set(numbers)), 1)

    def test_tcp_options_that_lead_in_circles(self):
        """An option 255 bytes long took the place in the header back to where it had been, for ever."""
        a = Port(3)
        self.addCleanup(a.s.close)
        segment = struct.pack(">HHIIBBHHH", 5555, 80, 1, 0, 0xF0, 2, 1000, 0, 0x0303) + bytes([3, 255, 3, 254]) + bytes(36)
        with Switch(flash(WITH_PAGE)) as s:
            s.up()
            self.assertEqual(s.http("GET", "/status")[0], 200)
            for _ in range(3):
                a.raw(tcp(a.mac, bytes.fromhex("020000000105"), "192.168.0.77", "192.168.0.239", segment))
                time.sleep(0.5)
            time.sleep(12)                                       # the half-open connection it may have now
            self.assertEqual(s.http("GET", "/status")[0], 200)

    def test_a_new_management_vlan_means_a_new_address(self):
        """The address came from the DHCP server of the network the switch has just left."""
        c = self.c
        os.environ["RTL51_NO_DHCP"] = "1"
        self.addCleanup(os.environ.pop, "RTL51_NO_DHCP")
        router = Router(3, "192.168.0.10")
        self.addCleanup(router.s.close)
        move = VLANS.replace("managementvlan=1", "managementvlan=30") + "switch.vlan.1.port.2.mode=exclude\nswitch.vlan.2.port.2.mode=untagged\nswitch.port.2.pvid=30\n"
        with Switch(flash()) as s:
            s.up()
            c.until("pending", lambda default, m: default)
            c.adopt = True
            c.until("adoption", lambda default, m: not default)
            asked = router.requests
            c.queue.append(c.setparam("2" * 16, system_cfg=move))
            s.wait("dhcp: address", 2)
            self.assertGreater(router.requests, asked)
            s.wait("the new network works")
            c.until("an inform from there", lambda default, m: not default and m["cfgversion"] == "2" * 16)

    def test_the_bootloader_can_be_reached_whatever_is_set(self):
        """The page is asked for through port 1, which UniFi has switched off, and the switch lives in VLAN 30."""
        self.told()
        c = self.c
        with tempfile.TemporaryDirectory() as d:
            press = pathlib.Path(d) / "press"
            os.environ["RTL51_PRESS"] = str(press)
            self.addCleanup(os.environ.pop, "RTL51_PRESS")
            with Switch(flash()) as s:
                self.adopt(s)
                config = VLANS + "switch.port.1.status=disabled\nswitch.port.4.isolation=enabled\nswitch.vlan.1.port.1.mode=exclude\n"
                c.queue.append(c.setparam("2" * 16, system_cfg=config))
                s.wait("the new network works")
                press.write_text("1")
                s.wait("to the bootloader", seconds=90)
                s.wait("MAC:02.00.00.00.01.05")
                press.unlink()
                self.assertIn(b"Loader Mode", s.http("GET", "/login.cgi")[1])
            with Switch(s.flash) as s:
                said = c.until("the switch as it was", lambda default, m: not default and m["cfgversion"] == "2" * 16, 90)
                self.assertFalse(said["port_table"][0]["enable"])

    def test_a_refused_config_is_tried_again(self):
        """Perhaps only the controller was away. With a firmware that waits seconds instead of minutes."""
        self.told()
        c = self.c
        with tempfile.TemporaryDirectory() as d:
            subprocess.run(["make", "-C", ROOT / "firmware", f"B={d}", "EXTRA=-DTRIAL=25 -DPAUSE=20"], check=True, stdout=subprocess.DEVNULL)
            quick = (pathlib.Path(d) / "gs105e-unifi.bin").read_bytes()
        config = c.setparam("e" * 16, system_cfg=VLANS)
        with Switch(flash(quick)) as s:
            self.adopt(s)
            c.queue.append(config)
            answer, c.inform = c.inform, lambda packet: (503, b"") if s.log().count("network: VLANs 02") == 1 else answer(packet)
            s.wait("back to the old one", seconds=200)
            c.inform = answer
            c.queue.append({**config, "server_time_in_utc": str(c.clock + 1000)})
            c.until("the old one", lambda _, m: m["cfgversion"] == "1" * 16)
            time.sleep(3)
            self.assertEqual(s.log().count("network: VLANs 02"), 1)          # not at once
            end = time.monotonic() + 200
            while "the new network works" not in s.log() and time.monotonic() < end:
                c.clock += 1000
                c.queue[:] = [{**config, "server_time_in_utc": str(c.clock)}]
                time.sleep(1)
            c.until("the new one", lambda _, m: m["cfgversion"] == "e" * 16)

    def test_lost_packets(self):
        self.told()
        c = self.c
        LOSS.touch()
        self.addCleanup(LOSS.unlink)
        with Switch(flash()) as s:
            self.adopt(s)
            for n in range(6):
                end = time.monotonic() + 200
                while c.informs[-1][1]["cfgversion"] != str(n) * 16 and time.monotonic() < end:
                    c.queue[:] = [c.setparam(str(n) * 16, system_cfg=VLANS + system_cfg())]      # as often as it takes
                    time.sleep(1)
                self.assertEqual(c.informs[-1][1]["cfgversion"], str(n) * 16)
            self.assertNotIn("back to the old", s.log())

    def test_reset_button(self):
        self.told()
        c = self.c
        port = Port(3)
        self.addCleanup(port.s.close)
        with tempfile.TemporaryDirectory() as d:
            press = pathlib.Path(d) / "press"
            os.environ["RTL51_PRESS"] = str(press)
            self.addCleanup(os.environ.pop, "RTL51_PRESS")
            with Switch(flash(WITH_PAGE)) as s:
                self.adopt(s)
                c.queue.append(c.setparam("2" * 16, system_cfg=VLANS + "switch.port.4.status=disabled\n"))
                s.wait("the new network works")
                press.write_text("1")
                s.wait("let go for the defaults")
                press.unlink()
                s.wait("back to the defaults")
                press.write_text("1")              # stuck from now on: it must not go round in circles
                s.wait("dhcp: address", 2)
                time.sleep(20)
                self.assertEqual(s.log().count("back to the defaults"), 1)
                got = json.loads(s.http("GET", "/status")[1])
                self.assertIn("network: VLANs 00, ports off 00", s.log().split("back to the defaults")[1])
                self.assertFalse(got["adopted"])
                press.unlink()
                time.sleep(2)
                press.write_text("1")              # and long
                s.wait("to the bootloader", seconds=60)
                s.wait("loader start")
            self.assertNotIn(KEY, s.flash)
            copies = [s.flash[at:at + 12] for at in (0xF8000, 0xF9000) if s.flash[at:at + 4] == b"G5U3"]
            self.assertEqual([c[8:] for c in copies], [bytes(4)])            # one copy is left, without a controller


if __name__ == "__main__":
    try:
        unittest.main(verbosity=2)
    finally:
        tap.kill()
