#!/usr/bin/env python3
"""Compares the firmware's cryptography with the `cryptography` package, and its TLS with OpenSSL's.

    crypto.py           all of it
    crypto.py speed     how long the parts of a handshake take on the switch, counted in the emulated processor's cycles

The code is tested twice: built for the PC, and as it is in the switch, on the emulator's processor (emulator/setup.sh)."""

import ctypes
import hashlib
import hmac
import json
import os
import pathlib
import random
import re
import ssl
import subprocess
import sys
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "firmware/src"
BUILD = pathlib.Path(os.environ.get("GS105E_BUILD", ROOT / "firmware/build"))
CORE = ROOT / ".cache/rtl51-core"

P = 2**256 - 2**224 + 2**192 + 2**96 - 1
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
R = 2**256
TABLE, POINT = 16 * 96, 16 * 96 + 7 * 32 + 32        # in p256_t, which lent_t begins with


class PC:
    """The modules as a library."""

    def __init__(self):
        with tempfile.TemporaryDirectory() as d:
            plain = [f"-D{word}=" for word in ("__xdata", "__code", "__banked", "__reentrant")]
            subprocess.run(["cc", "-std=c2x", "-O1", "-Wall", "-Wextra", "-fsanitize=undefined", "-fno-sanitize-recover", "-shared", "-fPIC", *plain, "-I", SRC,
                            ROOT / "tests/pc.c", *(SRC / f"{m}.c" for m in ("gcm", "p256", "sha256", "tls")), "-o", f"{d}/a.so"], check=True)
            self.lib = ctypes.CDLL(f"{d}/a.so")

    def call(self, name, *args):
        """Bytes are passed in memory. What is in it afterwards comes back, behind the result."""
        args = [ctypes.create_string_buffer(a, len(a)) if isinstance(a, bytes) else a for a in args]
        f = getattr(self.lib, name)
        f.restype = ctypes.c_uint8
        return [f(*args), *(a.raw for a in args if isinstance(a, ctypes.Array))]

    def lent(self, at, n):
        return ctypes.string_at(ctypes.addressof(ctypes.c_char.in_dll(self.lib, "lent")) + at, n)


class Switch:
    """The firmware's own code."""

    def __init__(self):
        self.core = subprocess.Popen([CORE, BUILD / "firmware.ihx"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.at = {name: int(at, 16) for at, name in re.findall(r"^[CD]:\s+([0-9A-F]{8})\s+(_\w+)", (BUILD / "firmware.map").read_text(), re.M)}
        self.room = self.at["_inform_buffer"]
        first = int(re.search(r"#define INFORM_FIRST (\d+)", (SRC / "inform.h").read_text())[1])
        self.lent_at = self.room + first
        self.cycles = self.stack = 0

    def say(self, line):
        self.core.stdin.write(line + "\n")
        self.core.stdin.flush()
        return self.core.stdout.readline().split()

    def call(self, name, *args):
        at, values, back = self.room, [], []
        for a in args:
            if isinstance(a, bytes):
                if a:
                    self.say(f"w {at:x} {a.hex()}")
                values.append(at.to_bytes(2, "little"))
                back.append((at, len(a)))
                at += len(a)
            else:
                a = a or 0
                number = a if isinstance(a, int) else a.value
                values.append(number.to_bytes(1 if isinstance(a, ctypes.c_uint8) else 2, "little"))
        for n, v in enumerate(values[1:], 2):
            self.say(f"w {self.at[f'_{name}_PARM_{n}']:x} {v.hex()}")
        first = int.from_bytes(values[0], "little") if values else 0
        result, cycles, stack = (int(x, 16) for x in self.say(f"c {self.at['_' + name]:x} {first:x}"))
        self.cycles += cycles
        self.stack = max(self.stack, stack)
        return [result, *(bytes.fromhex(self.say(f"r {a:x} {n:x}")[0]) if n else b"" for a, n in back)]

    def lent(self, at, n):
        return bytes.fromhex(self.say(f"r {self.lent_at + at:x} {n:x}")[0])

    def took(self):
        cycles, self.cycles = self.cycles, 0
        return cycles


byte, word = ctypes.c_uint8, ctypes.c_uint16


def number(v):
    return v.to_bytes(32, "little")


def public(k):
    q = ec.derive_private_key(k, ec.SECP256R1()).public_key().public_numbers()
    return q.x.to_bytes(32) + q.y.to_bytes(32)


def times(m, k, point=None):
    assert m.call("p256_start", number(k), point)[0]
    while not m.call("p256_step")[0]:
        pass
    return m.lent(POINT, 64)


def inverse(m, k):
    m.call("number_invert_start", number(k))
    while True:
        done, out = m.call("number_invert_step", bytes(32))
        if done:
            return out


def sign(m, key, k, digest):
    """An ECDSA signature: r and s."""
    r = m.call("number_from_point", bytes(32), times(m, k))[1]
    s = m.call("number_sign", bytes(32), digest, number(key), r, inverse(m, k))[1]
    return int.from_bytes(r, "little"), int.from_bytes(s, "little")


def test_hashes(m):
    for n in (0, 1, 55, 56, 63, 64, 65, 119, 120, 1000):
        data = os.urandom(n)
        m.call("sha_start")
        m.call("sha_add", data, word(n))
        assert m.call("sha_end", bytes(32))[1] == hashlib.sha256(data).digest(), n
    for key, n in ((32, 0), (48, 110), (64, 200)):
        key, data = os.urandom(key), os.urandom(n)
        assert m.call("hmac", key, byte(len(key)), data, byte(n), bytes(32))[3] == hmac.digest(key, data, "sha256")


def test_gcm(m, lengths):
    for n in lengths:
        for iv, header in ((16, 40), (12, 13)):
            key, iv, header, plain = os.urandom(16), os.urandom(iv), os.urandom(header), os.urandom(n)
            want = AESGCM(key).encrypt(iv, plain, header)
            start = lambda: m.call("gcm_start", key, iv, byte(len(iv)), header, byte(len(header)))  # noqa: E731, B023
            start()
            assert m.call("gcm_seal", plain + bytes(16), word(n))[1] == want, n
            start()
            assert m.call("gcm_open", want, word(n)) == [1, plain + want[n:]], n
            start()
            pieces = [m.call("gcm_piece", want[at:min(at + 16, n)], byte(min(16, n - at)))[1] for at in range(0, n, 16)]
            assert b"".join(pieces) == plain and m.call("gcm_right", want[n:], word(n))[0] == 1, n
            for at in {0, n // 2, n + 15}:
                bad = bytearray(want)
                bad[at] ^= 1 << random.randrange(8)
                start()
                assert m.call("gcm_open", bytes(bad), word(n)) == [0, bytes(bad)], n


def test_field(m, count):
    """Modulo p, with what is hardest on the carries."""
    edges = [0, 1, 2, P - 1, P, P + 1, R - 1, R - 2, R - P, R - P - 1, 2**224, 2**192 - 1, 2**96, 2**255, R - 2**224, int("55" * 32, 16), int("AA" * 32, 16)]
    pairs = [(a, b) for a in edges for b in edges] + [(random.randrange(R), random.randrange(R)) for _ in range(count)]
    for a, b in pairs:
        for name, right in (("multiply", a * b * pow(R, -1, P)), ("add", a + b), ("subtract", a - b)):
            m.call("field_a", number(a))
            m.call("field_b", number(b))
            m.call("field_" + name)
            got = int.from_bytes(m.call("field_out", bytes(32))[1], "little")
            assert got % P == right % P, f"{name} {a:x} {b:x}: {got:x}"


def test_curve(m, count):
    edges = [1, 2, 3, 15, 16, 17, 255, 256, 2**255, N - 1, N - 2, N - 15, N - 16, N - 17, N >> 1, (N >> 1) + 1, 0x10 << 248]
    for k in edges[:count] + [random.randrange(1, N) for _ in range(count)]:
        assert times(m, k) == public(k), hex(k)
        other = random.randrange(1, N)
        assert times(m, k, public(other)) == public(k * other % N), f"{k:x} {other:x}"
    good = public(7)
    x, y = good[:32], good[32:]
    for bad in (bytes(64), x + bytes([*y[:31], y[31] ^ 1]), y + x, x + b"\xff" * 32, (int.from_bytes(public(1)[:32]) + P).to_bytes(33)[1:] + public(1)[32:], P.to_bytes(32) + y):
        assert not m.call("p256_start", number(5), bad)[0], bad.hex()
    for k, ok in ((0, 0), (1, 1), (N - 1, 1), (N, 0), (N + 1, 0), (R - 1, 0)):
        assert m.call("p256_number_ok", number(k))[0] == ok, hex(k)


def test_signatures(m, count):
    cases = [(1, 1, bytes(32)), (N - 1, N - 1, b"\xff" * 32), (N - 1, 2, N.to_bytes(32))]
    for key, k, digest in cases[:count] + [(random.randrange(1, N), random.randrange(1, N), os.urandom(32)) for _ in range(count)]:
        r, s = sign(m, key, k, digest)
        assert 0 < r < N and 0 < s < N
        ec.derive_private_key(key, ec.SECP256R1()).public_key().verify(utils.encode_dss_signature(r, s), digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))


# --- TLS, on the PC only: tests/unifi.py does it with the whole switch ---

ADOPT = json.dumps({"type": "adopt", "authkey": "00" * 16, "url": "http://192.168.0.10:8080/inform"}).encode()


class Server:
    def __init__(self, m):
        self.lib = m.lib
        self.said = ctypes.addressof(ctypes.c_char.in_dll(m.lib, "said"))

    def flag(self, name, value=None, kind=ctypes.c_bool):
        v = kind.in_dll(self.lib, name)
        if value is not None:
            v.value = value
        return v.value

    def ready(self):
        for _ in range(20000):
            self.lib.tls_poll()
            if self.flag("tls_ready"):
                return
        raise AssertionError("never ready")

    def open(self):
        self.ready()
        self.flag("connected", True)
        self.flag("closed", False)
        self.lib.tls_open()

    def talk(self, data, chunk=1460, steps=3000):
        """What comes back, and whether it hung up."""
        for at in range(0, len(data), chunk):
            self.lib.tls_data(data[at:at + chunk], word(len(data[at:at + chunk])))
        for _ in range(steps):
            self.lib.tls_poll()
            n = self.flag("said_len", None, ctypes.c_uint16)
            if n:
                self.flag("said_len", 0, ctypes.c_uint16)
                return ctypes.string_at(self.said, n), self.flag("closed")
            if self.flag("closed") or not self.flag("connected"):
                break
        return b"", self.flag("closed") or not self.flag("connected")

    def hang_up(self):
        self.flag("connected", False)
        self.lib.tls_poll()


def client(**more):
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
    for name, value in more.items():
        setattr(c, name, value)
    return c


def adopt(server, context=None, texts=(ADOPT,), chunk=1460, change=lambda n, data: data):
    """A whole adoption. `change` may damage what the client sends, by the number of the packet."""
    theirs, ours = ssl.MemoryBIO(), ssl.MemoryBIO()
    c = (context or client()).wrap_bio(theirs, ours)
    server.open()
    n = 0
    up = False
    while True:
        if not up:
            try:
                c.do_handshake()
                up = True
                for text in texts:
                    c.write(text)
            except ssl.SSLWantReadError:
                pass
        out = change(n, ours.read())
        n += 1
        answer, closed = server.talk(out, chunk)
        theirs.write(answer)
        if closed or not (answer or out):
            if not up:
                c.do_handshake()         # says what they had against it
            return c, up


def test_tls(m):
    server = Server(m)
    heard = lambda: ctypes.string_at(m.lib.heard)  # noqa: E731
    believe = ctypes.c_bool.in_dll(m.lib, "take_it")

    believe.value = False       # so that it stays a switch without a controller, however often it is told
    seen = set()
    for chunk in (1460, 1, 7, 536):
        c, up = adopt(server, chunk=chunk)
        assert up and c.version() == "TLSv1.2" and c.cipher()[0] == "ECDHE-ECDSA-AES128-GCM-SHA256" and heard() == ADOPT
        certificate = x509.load_der_x509_certificate(c.getpeercert(True))
        certificate.verify_directly_issued_by(certificate)
        assert certificate.subject.rfc4514_string() == "CN=ui.com"
        seen.add(c.getpeercert(True))
        server.hang_up()
    assert len(seen) == 1                # one certificate for as long as it runs

    adopt(server, texts=(ADOPT[:5], ADOPT[5:40], ADOPT[40:]))
    assert heard() == ADOPT
    server.hang_up()
    no_ems = client()
    no_ems.options |= 1                  # SSL_OP_NO_EXTENDED_MASTER_SECRET
    assert adopt(server, no_ems)[1]
    server.hang_up()

    for wrong in (dict(minimum_version=ssl.TLSVersion.TLSv1_3), dict(maximum_version=ssl.TLSVersion.TLSv1_2, ciphers="AES256-SHA256:ECDHE-RSA-AES128-GCM-SHA256")):
        c = client()
        if "ciphers" in wrong:
            c.set_ciphers(wrong.pop("ciphers"))
        for name, value in wrong.items():
            setattr(c, name, value)
        try:
            adopt(server, c)
            raise AssertionError("agreed on something it does not have")
        except ssl.SSLError as e:
            assert "ALERT" in str(e).upper(), e
        server.hang_up()

    # One bit wrong in each packet and place: never an adoption, never a crash, and the next one works
    r = random.Random(105)
    for n in range(400):
        ctypes.memset(m.lib.heard, 0, 10)

        def change(at, data, n=n):
            if at != n % 3 or not data:
                return data
            data = bytearray(data)
            what = r.randrange(6)
            if what == 0:
                del data[r.randrange(len(data)):]
            elif what == 1:
                data[3:5] = r.randbytes(2)
            elif what == 2:
                data += r.randbytes(r.randrange(5000))
            for _ in range(r.randrange(1, 4) if what > 2 else 0):
                if data:
                    data[r.randrange(len(data))] ^= 1 << r.randrange(8)
            return bytes(data)

        try:
            adopt(server, change=change)
        except ssl.SSLError:
            pass
        assert n % 3 == 0 or heard() in (b"", ADOPT), heard()
        server.hang_up()
    # Whatever it is that is not TLS
    for n in range(2000):
        server.open()
        server.talk(r.choice((b"\x16\3\1", b"\x16\3\3\0\x40\1\0\0\x3c\3\3", b"")) + r.randbytes(r.randrange(200)), steps=3)
        server.hang_up()
    believe.value = True
    assert adopt(server)[1] and heard() == ADOPT
    server.lib.tls_poll()
    assert not server.flag("tls_ready") and not server.flag("tls_busy")


def speed(m):
    clock = 62.5e6 / 4
    say = lambda what, cycles: print(f"{what:55} {cycles / 1000:9.0f} thousand cycles {cycles / clock:7.3f} s")  # noqa: E731
    m.took()
    k, other = random.randrange(1, N), public(random.randrange(1, N))
    m.call("field_a", bytes(32))
    m.call("field_b", bytes(32))
    m.took()
    m.call("field_multiply")
    say("a multiplication modulo p", m.took())
    times(m, k)
    say("a point times a number", m.took())
    inverse(m, k)
    say("an inverse modulo n", m.took())
    m.call("number_sign", bytes(32), bytes(32), number(k), number(k), number(k))
    say("a signature, the rest of it", m.took())
    m.call("sha_start")
    m.took()
    m.call("sha_add", bytes(64), word(64))
    say("SHA-256 of 64 bytes", m.took())
    m.call("hmac", bytes(48), byte(48), bytes(110), byte(110), bytes(32))
    say("HMAC of 110 bytes", m.took())
    m.call("gcm_start", bytes(16), bytes(12), byte(12), bytes(13), byte(13))
    m.call("gcm_open", bytes(516), word(500))
    say("AES-GCM of 500 bytes", m.took())
    print(f"the stack got {m.stack - 0x78} bytes deep")


if __name__ == "__main__":
    if sys.argv[1:] == ["speed"]:
        speed(Switch())
        sys.exit()
    pc, switch = PC(), Switch()
    test_hashes(pc)
    test_gcm(pc, [*range(70), 1000, 4096, 16000 - 40])
    test_field(pc, 2000)
    test_curve(pc, 100)
    test_signatures(pc, 100)
    test_tls(pc)
    print("on the PC: agrees with cryptography and OpenSSL")
    test_hashes(switch)
    test_gcm(switch, [0, 1, 15, 16, 17, 100])
    test_field(switch, 300)
    test_curve(switch, 4)
    test_signatures(switch, 2)
    print("on the switch's processor: agrees with cryptography")
