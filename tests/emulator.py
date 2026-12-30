#!/usr/bin/env python3
"""Runs the firmware in the emulator, behind the real bootloader, and tries it from outside. `make -C firmware test`.

Needs emulator/setup.sh to have run, and in vendor/ a flash dump (fullflash.bin) and Netgear's GS105Ev2_V1.6.0.25.bin.
The dump's bootloader is the one of the switches marked VA. GS105E_LOADER names another one to run behind, as Netgear
ships them: GS105Ev2_loader_V1.4.0.5-VB.bin for the switches marked VB."""

import base64
import http.client
import json
import os
import pathlib
import re
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import uuid

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import image  # noqa: E402

EMULATOR = ROOT / ".cache/rtl51-gs105e"
BUILD = pathlib.Path(os.environ.get("GS105E_BUILD", ROOT / "firmware/build"))
DUMP = (ROOT / "vendor/fullflash.bin").read_bytes()
NETGEAR = (ROOT / "vendor/GS105Ev2_V1.6.0.25.bin").read_bytes()
OURS = (BUILD / "gs105e-unifi.bin").read_bytes()
WITH_PAGE = (ROOT / "firmware/build-web/gs105e-unifi.bin").read_bytes()
MAC = bytes.fromhex("020000000105")
BOOTLOG = 0xFA000
SERIAL = 0xFC006
LABEL = "A56789"                         # the end of the serial number that flash() gives a switch
if "GS105E_LOADER" in os.environ:        # a flash image from 0 on, with nothing where the firmware's common code goes
    loader = pathlib.Path(os.environ["GS105E_LOADER"]).read_bytes().ljust(0x1C000, b"\xff")
    DUMP = loader[:0x1002] + DUMP[0x1002:0x4000] + loader[0x4000:0x1C000] + DUMP[0x1C000:]
# What this firmware may write: the checksum in its header, its settings and its start log
OWN = ((0x1D008, 0x1D00C), (0xF8000, 0xFB000))


class Switch:
    """One run of the emulator. After leaving it, `flash` is what the run left behind."""

    def __init__(self, flash):
        self.flash = bytes(flash)
        self.word = LABEL                # the password that requests have when they bring none, or None
        self.own = True                  # only this firmware writes; False once the bootloader or Netgear's firmware may

    def __enter__(self):
        self.dir = tempfile.TemporaryDirectory()
        d = pathlib.Path(self.dir.name)
        # Netgear's code reads above 1 MB (0x1fc000 for the MAC), where the real chip starts over. The emulator has no
        # such chip, so it gets one of 2 MB with everything twice.
        (d / "in.bin").write_bytes(self.flash * 2)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.log_file = open(d / "log", "wb")
        self.process = subprocess.Popen([EMULATOR, "boot", "-turbo", *os.environ.get("RTL51_ARGS", "").split(), "-http", f"127.0.0.1:{self.port}", "-write-flash", d / "out.bin",
                                         *(x for spec in os.environ.get("RTL51_PORT", "").split() for x in ("-port", spec)), d / "in.bin"],
                                        stdin=subprocess.PIPE, stdout=self.log_file, stderr=subprocess.STDOUT)
        return self

    def __exit__(self, failed, *_):
        self.process.send_signal(2)
        self.process.wait(20)
        self.process.stdin.close()
        self.log_file.close()
        out = pathlib.Path(self.dir.name) / "out.bin"
        before, after = self.flash, out.read_bytes() if out.exists() else b""
        self.dir.cleanup()
        if len(after) != 2 * image.FLASH_SIZE:
            if failed:
                return
            raise AssertionError("the emulator left no flash behind")
        # A byte is what was made of either copy
        self.flash = bytes(b if b != old else a for a, b, old in zip(after[:image.FLASH_SIZE], after[image.FLASH_SIZE:], before))
        if self.own and not failed:
            at = 0
            for a, b in (*OWN, (image.FLASH_SIZE, 0)):
                if before[at:a] != self.flash[at:a]:
                    where = next(i for i in range(at, a) if before[i] != self.flash[i])
                    raise AssertionError(f"the firmware wrote flash that is not its own, at 0x{where:x}")
                at = b

    def log(self):
        text = (pathlib.Path(self.dir.name) / "log").read_bytes().replace(b"\0", b"").decode("latin-1")
        return re.sub(r"(DHCPC is updated[^\n]*\r?\n)+", r"\1", text)

    def wait(self, text, times=1, seconds=40):
        end = time.monotonic() + seconds
        while self.log().count(text) < times:
            if time.monotonic() > end or self.process.poll() is not None:
                raise AssertionError(f"no {text!r} in:\n{self.log()[-2500:]}")
            time.sleep(0.1)

    def http(self, method, path, body=None, headers=None, timeout=20):
        if self.word:
            headers = {**login(self.word), **(headers or {})}
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        try:
            c.request(method, path, body, headers or {})
            r = c.getresponse()
            return r.status, r.read()
        finally:
            c.close()

    def up(self):
        self.wait("dhcp: address")
        return self


def flash(update=OURS, serial=b"3MX1234" + LABEL.encode()):
    f = bytearray(image.to_flash(update, DUMP, MAC))
    f[SERIAL:SERIAL + 21] = serial.ljust(21, b"\xff")
    return bytes(f)


def login(word, user="root"):
    return {"Authorization": "Basic " + base64.b64encode(f"{user}:{word}".encode()).decode()}


def change(s, word, **headers):
    """Sets the page's password; the status code."""
    return s.http("POST", "/password", headers={"X-GS105E": "1", "X-Password": base64.b64encode(word.encode()).decode(), **headers})[0]


class Firmware(unittest.TestCase):
    def test_starts_and_answers(self):
        with Switch(flash(WITH_PAGE)) as s:
            s.up()
            code, body = s.http("GET", "/status")
            self.assertEqual(code, 200)
            got = json.loads(body)
            self.assertEqual((got["mac"], got["ip"], got["dhcp"], len(got["ports"])), ("02:00:00:00:01:05", "192.168.0.239", True, 5))
            self.assertEqual((got["ports"][0]["up"], got["ports"][0]["speed"], got["ports"][1]["up"]), (True, 1000, False))
            self.assertEqual(got["serial"], "3MX1234A56789")
            self.assertIn("gs105e-unifi " + got["version"], s.log())
            for _ in range(20):
                self.assertEqual(s.http("GET", "/status")[0], 200)
            self.assertGreater(json.loads(s.http("GET", "/status")[1])["ports"][0]["rx"], got["ports"][0]["rx"])
            code, page = s.http("GET", "/")
            self.assertEqual((code, page[:15], page[-9:]), (200, b"<!DOCTYPE html>", b"</script>"))
            self.assertEqual(s.http("GET", "/nothing")[0], 404)
            self.assertEqual(s.http("GET", "/", headers={"Referer": "a" * 2100})[0], 431)
            self.assertEqual(s.http("GET", "/status")[0], 200)
            s.wait("guard: this start is good")
        self.assertEqual(s.flash[BOOTLOG:BOOTLOG + 2], b"\x00\xff")
        with Switch(s.flash) as s:                       # now it has shown that it can be reached
            s.wait("guard: this start is good")

    def test_without_network_it_goes_back_to_the_bootloader(self):
        f = flash()
        for n in range(5):
            with Switch(f) as s:
                s.up()
                time.sleep(25)
                self.assertIn(f"failed starts before this one 0{n}", s.log())
                self.assertNotIn("this start is good", s.log())
            f = s.flash
        with Switch(f) as s:
            s.wait("loader start")
            self.assertIn(b"Loader Mode", s.http("GET", "/login.cgi")[1])

    def test_only_its_own_flash_changes(self):
        before = flash(WITH_PAGE)
        with Switch(before) as s:
            s.up().http("GET", "/status")
            s.wait("guard: this start is good")
        changed = [i for i in range(len(before)) if before[i] != s.flash[i]]
        self.assertEqual(changed[0], BOOTLOG)
        self.assertTrue(all(BOOTLOG + 256 <= i < BOOTLOG + 300 for i in changed[1:]), changed)

    def test_restart_needs_the_header(self):
        with Switch(flash(WITH_PAGE)) as s:
            s.up()
            for path in ("/restart", "/bootloader"):
                self.assertEqual(s.http("POST", path)[0], 403)
                self.assertEqual(s.http("GET", path)[0], 404)
            self.assertEqual(s.http("POST", "/restart", headers={"X-GS105E": "1"})[0], 200)
            s.wait("dhcp: address", 2)
            self.assertEqual(s.http("GET", "/status")[0], 200)

    def test_password(self):
        """Without a serial number there is no password at first, and nothing but setting one is possible."""
        long = "ä:" * 10 + "+/"                                       # 32 bytes
        with Switch(flash(WITH_PAGE, serial=b"")) as s:
            s.word = None
            s.up()
            self.assertEqual(s.http("GET", "/")[0], 200)
            for path in ("/restart", "/bootloader", "/defaults"):
                self.assertEqual(s.http("POST", path, headers={"X-GS105E": "1"}), (403, b"Set a password first."))
            self.assertEqual(change(s, ""), 400)
            self.assertFalse(json.loads(s.http("GET", "/status")[1])["password"])
            self.assertEqual(s.http("POST", "/password")[0], 403)
            self.assertEqual(change(s, "x" * 33), 400)
            self.assertEqual(change(s, long), 200)
            for path in ("/", "/status", "/nothing"):
                self.assertEqual(s.http("GET", path)[0], 401)
            self.assertEqual(change(s, "mine"), 401)
            self.assertEqual(s.http("POST", "/bootloader", headers={"X-GS105E": "1"})[0], 401)
            self.assertEqual(s.http("GET", "/status", headers=login(long))[0], 200)
            for wrong in (long[:-1], long + "x", "", "x" * 200):
                self.assertEqual(s.http("GET", "/status", headers=login(wrong))[0], 401)
                time.sleep(2.5)
            s.http("GET", "/status", headers=login("no"))
            self.assertEqual(s.http("GET", "/status", headers=login(long))[0], 401)     # too soon after a wrong one
            time.sleep(3.5)
            for user in ("admin", "", "Root", "root2", "roo"):
                self.assertEqual(s.http("GET", "/status", headers=login(long, user))[0], 401)
                time.sleep(2.5)
            self.assertEqual(s.http("POST", "/restart", headers={"X-GS105E": "1", **login(long)})[0], 200)
            s.wait("dhcp: address", 2)
            self.assertEqual(s.http("GET", "/status")[0], 401)
            got = json.loads(s.http("GET", "/status", headers=login(long))[1])
            self.assertTrue(got["password"])
            self.assertEqual(change(s, "", **login(long)), 400)
            self.assertEqual(s.http("GET", "/status")[0], 401)
            self.assertEqual(change(s, "again", **login(long)), 200)
            self.assertEqual(s.http("POST", "/defaults", headers={"X-GS105E": "1", **login("again")})[0], 200)
            s.wait("dhcp: address", 3)
            self.assertFalse(json.loads(s.http("GET", "/status")[1])["password"])
            self.assertEqual(s.http("POST", "/restart", headers={"X-GS105E": "1"})[0], 403)

    def test_password_on_the_label(self):
        """With a serial number in the flash, where Netgear keeps it, its last six characters are the password."""
        with Switch(flash(WITH_PAGE, serial=b"3MX1234A56789\0")) as s:
            s.word = None
            s.up()
            for path in ("/", "/status"):
                self.assertEqual(s.http("GET", path)[0], 401)
            self.assertEqual(s.http("POST", "/restart", headers={"X-GS105E": "1"})[0], 401)
            for wrong in ("a56789", "56789", "3MX1234A56789", "XA56789", ""):
                self.assertEqual(s.http("GET", "/status", headers=login(wrong))[0], 401)
                time.sleep(2.5)
            got = json.loads(s.http("GET", "/status", headers=login("A56789"))[1])
            self.assertEqual((got["password"], got["own_password"], got["serial"]), (True, False, "3MX1234A56789"))
            self.assertEqual(change(s, "mine", **login("A56789")), 200)
            self.assertEqual(s.http("GET", "/status", headers=login("A56789"))[0], 401)
            time.sleep(2.5)
            self.assertTrue(json.loads(s.http("GET", "/status", headers=login("mine"))[1])["own_password"])
            self.assertEqual(change(s, "", **login("mine")), 200)                # none of one's own: the label's again
            self.assertEqual(s.http("GET", "/status")[0], 401)
            self.assertEqual(s.http("GET", "/status", headers=login("A56789"))[0], 200)
            self.assertNotIn("A56789", s.log())

    def test_requests_another_site_could_send(self):
        with Switch(flash(WITH_PAGE)) as s:
            s.up()
            # The header in the body, where any site's form can put it
            self.assertEqual(s.http("POST", "/restart", b"a=b\r\nX-GS105E: 1\r\n\r\n", {"Content-Type": "text/plain"})[0], 403)
            # A name that its owner has pointed at the switch
            self.assertEqual(s.http("POST", "/restart", headers={"X-GS105E": "1", "Host": "switch.example"})[0], 403)
            self.assertEqual(s.http("GET", "/status", headers={"Host": "switch.example"})[0], 200)
            time.sleep(4)
            self.assertNotIn("restart asked for", s.log())

    def test_without_a_dhcp_server_it_takes_the_address_on_the_label(self):
        os.environ["RTL51_NO_DHCP"] = "1"
        self.addCleanup(os.environ.pop, "RTL51_NO_DHCP")
        with Switch(flash(WITH_PAGE)) as s:
            s.wait("no dhcp server: 192.168.0.239")
            got = json.loads(s.http("GET", "/status")[1])
            self.assertEqual((got["ip"], got["dhcp"]), ("192.168.0.239", False))

    def test_failed_starts_lead_to_the_bootloader(self):
        f = bytearray(flash())
        f[BOOTLOG:BOOTLOG + 6] = b"\x00" + b"\x7f" * 5
        with Switch(f) as s:
            s.wait("loader start")
            self.assertIn("too many failed starts", s.log())
            self.assertIn(b"Loader Mode", s.http("GET", "/login.cgi")[1])
        self.assertEqual(s.flash[0x1D008:0x1D00C], bytes(4))
        with Switch(s.flash) as s:                       # and it stays there, until something is uploaded
            s.wait("loader start")
            s.wait("MAC:02.00.00.00.01.05")
            self.assertNotIn("gs105e-unifi", s.log())
            self.assertEqual(self.upload(s, OURS)[0], 200)
            s.wait("dhcp: address", seconds=120)
            self.assertIn("failed starts before this one 00", s.log())

    def test_the_serial_line_stops_the_bootloader(self):
        """ESC in the first second: the way in when nothing else is left."""
        with Switch(flash()) as s:
            for _ in range(40):
                s.process.stdin.write(b"\x1b")
                s.process.stdin.flush()
                time.sleep(0.05)
            s.wait("loader start")
            s.wait("MAC:02.00.00.00.01.05")
            self.assertNotIn("gs105e-unifi", s.log())
            self.assertIn(b"Loader Mode", s.http("GET", "/login.cgi")[1])

    def test_a_good_start_forgives_failed_ones(self):
        f = bytearray(flash())
        f[BOOTLOG:BOOTLOG + 9] = b"\x7f" * 4 + b"\x00" + b"\x7f" * 4
        with Switch(f) as s:
            s.up()
            self.assertIn("failed starts before this one 04", s.log())

    def test_full_start_log(self):
        f = bytearray(flash(WITH_PAGE))
        f[BOOTLOG:BOOTLOG + 256] = bytes(256)
        with Switch(f) as s:
            s.up().http("GET", "/status")
            s.wait("guard: this start is good")
        self.assertEqual(s.flash[BOOTLOG:BOOTLOG + 256], b"\x00" + b"\xff" * 255)

    def upload(self, s, data):
        """As the form on the bootloader's own page sends a file."""
        mark = uuid.uuid4().hex
        head = f'--{mark}\r\nContent-Disposition: form-data; name="fileField"; filename="fw.bin"\r\nContent-Type: application/octet-stream\r\n\r\n'
        body = head.encode() + data + f"\r\n--{mark}--\r\n".encode()
        s.own = False
        return s.http("POST", "/httpupg.cgi?cmd=fw_upgrade", body, {"Content-Type": f"multipart/form-data; boundary={mark}"}, 240)

    def test_there_and_back_through_the_bootloader(self):
        """Ours, then Netgear's through the bootloader's page: the way back for somebody who has had enough."""
        with Switch(flash(WITH_PAGE)) as s:
            s.up()
            self.assertEqual(s.http("POST", "/bootloader", headers={"X-GS105E": "1"})[0], 200)
            s.wait("loader start")
            s.wait("MAC:02.00.00.00.01.05")
            self.assertIn("Loader warm start", s.log())
            page = s.http("GET", "/httpupg.cgi")[1]
            self.assertTrue(re.search(rb"httpupg\.cgi\?cmd=fw_upgrade", page))
            self.assertEqual(self.upload(s, NETGEAR)[0], 200)
            s.wait("sal_upnp_config_restore", seconds=120)
            self.assertIn(b"NETGEAR GS105Ev2", s.http("GET", "/login.cgi")[1])
        self.assertEqual(image.problems(s.flash), [])
        self.assertEqual(s.flash[:0x1000], DUMP[:0x1000])

    def test_a_look_at_the_bootloader(self):
        """Without an upload the way back is a restart, and nothing is lost."""
        with Switch(flash(WITH_PAGE)) as s:
            s.up()
            self.assertEqual(change(s, "mine"), 200)
            s.word = "mine"
            s.wait("guard: this start is good")
            self.assertEqual(s.http("POST", "/bootloader", headers={"X-GS105E": "1"})[0], 200)
            s.wait("MAC:02.00.00.00.01.05")
            self.assertIn(b"Loader Mode", s.http("GET", "/login.cgi")[1])
        self.assertEqual(image.problems(s.flash), [])
        with Switch(s.flash) as s:                       # switched off and on
            s.word = "mine"
            s.up()
            self.assertTrue(json.loads(s.http("GET", "/status")[1])["own_password"])
            self.assertEqual(s.http("POST", "/bootloader", headers={"X-GS105E": "1"})[0], 200)
            s.wait("MAC:02.00.00.00.01.05")
            self.assertEqual(s.http("POST", "/reboot.cgi", "", {"Content-Type": "application/x-www-form-urlencoded"})[0], 200)      # its own button
            s.wait("dhcp: address", 2)
            self.assertTrue(json.loads(s.http("GET", "/status")[1])["own_password"])
            # And an update of this firmware keeps the settings
            self.assertEqual(s.http("POST", "/bootloader", headers={"X-GS105E": "1"})[0], 200)
            s.wait("MAC:02.00.00.00.01.05", 2)
            self.assertEqual(self.upload(s, WITH_PAGE)[0], 200)
            s.wait("dhcp: address", 3, 120)
            self.assertTrue(json.loads(s.http("GET", "/status")[1])["own_password"])

    def test_installing_it_through_the_bootloader(self):
        """From Netgear's firmware, with its bootloader told to stay, to ours."""
        f = bytearray(flash(NETGEAR))
        f[0x1D008:0x1D00C] = bytes(4)
        with Switch(f) as s:
            s.wait("loader start")
            s.wait("MAC:02.00.00.00.01.05")
            self.assertEqual(self.upload(s, WITH_PAGE)[0], 200)
            s.wait("dhcp: address", seconds=120)
            self.assertEqual(json.loads(s.http("GET", "/status")[1])["mac"], "02:00:00:00:01:05")
            s.wait("guard: this start is good")
        self.assertEqual(image.problems(s.flash), [])
        self.assertEqual(s.flash[:0x1000], DUMP[:0x1000])


class Slices(unittest.TestCase):
    """The same with packets of 200 bytes at most, so an answer takes many."""

    def test_long_answers(self):
        with tempfile.TemporaryDirectory() as d:
            subprocess.run(["make", "-C", ROOT / "firmware", f"B={d}", "EXTRA=-DMSS=200", "WEB=1"], check=True, stdout=subprocess.DEVNULL)
            small = (pathlib.Path(d) / "gs105e-unifi.bin").read_bytes()
        with Switch(flash(WITH_PAGE)) as s:
            want = s.up().http("GET", "/")[1]
        with Switch(flash(small)) as s:
            s.up()
            for _ in range(5):
                self.assertEqual(s.http("GET", "/")[1], want)


if __name__ == "__main__":
    unittest.main(verbosity=2)
