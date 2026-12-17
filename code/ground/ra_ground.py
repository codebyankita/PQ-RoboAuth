"""PQ-RoboAuth ground side: fleet root key, epoch trees, tickets, commands, and a ctypes
binding to the robot module (the same C source that is built for the Cortex-M4).
"""
import ctypes
import hashlib
import hmac
import os
import struct
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, '..')
ALG = {1: 'ed25519', 2: 'ml-dsa-44', 3: 'slh-dsa-sha2-128s'}
SIG_BYTES = {1: 64, 2: 2420, 3: 7856}
PK_BYTES = {1: 32, 2: 1312, 3: 32}
SK_BYTES = {1: 64, 2: 2560, 3: 64}
CODES = ['OK', 'FORMAT', 'FLEET', 'SIG', 'EPOCH', 'ROBOT', 'PATH', 'FULL', 'UNKNOWN', 'REVOKED', 'NOT_YET',
         'EXPIRED', 'SCOPE', 'HAZARD', 'REPLAY', 'RATE', 'TAG', 'CLOCK', 'TOKEN', 'BUSY', 'INDEX', 'CONFLICT', 'PERSIST']
VERSION = 1
CLASSES = 32
# Robot-side hazard of each command class (provisioned with the robot). Example policy:
# 0 telemetry request, 1 mode change, 2 velocity set-point, 3 navigation goal, 4 gripper,
# 5 arm motion, 6 emergency stop (hazard 0: always allowed if in scope), 7 power-off.
HAZARD_BASE = bytes([0, 1, 1, 1, 2, 2, 0, 3] + [3] * (CLASSES - 8))
HDR, LEAF, CMD_HDR, TAG = 64, 84, 12, 16
BOOT_ID, MAX_TICKETS, ANN = 16, 4096, 44


def H(b):
    return hashlib.sha256(b).digest()


class RootKey:
    """Fleet root. Ed25519 via `cryptography`, ML-DSA-44 / SLH-DSA-SHA2-128s via PQClean."""
    _libs = {}

    def __init__(self, alg=2):
        self.alg = alg
        if alg == 1:
            self._sk = Ed25519PrivateKey.generate()
            self.pk = self._sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            # Monocypher-format secret key (seed || pk) for the robot-side signing benchmark
            seed = self._sk.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                          serialization.NoEncryption())
            self.sk_raw = seed + self.pk
        else:
            lib, pre = self._lib(alg)
            pk = ctypes.create_string_buffer(PK_BYTES[alg])
            sk = ctypes.create_string_buffer(SK_BYTES[alg])
            assert getattr(lib, pre + 'crypto_sign_keypair')(pk, sk) == 0
            self.pk, self.sk_raw = pk.raw, sk.raw

    @classmethod
    def _lib(cls, alg):
        name, pre = {2: ('libmldsa.so', 'PQCLEAN_MLDSA44_CLEAN_'),
                     3: ('libslhdsa.so', 'PQCLEAN_SPHINCSSHA2128SSIMPLE_CLEAN_')}[alg]
        if alg not in cls._libs:
            cls._libs[alg] = ctypes.CDLL(os.path.join(ROOT, 'third_party', name))
        return cls._libs[alg], pre

    def sign(self, msg):
        if self.alg == 1:
            return self._sk.sign(msg)
        lib, pre = self._lib(self.alg)
        sig = ctypes.create_string_buffer(SIG_BYTES[self.alg])
        n = ctypes.c_size_t(0)
        assert getattr(lib, pre + 'crypto_sign_signature')(sig, ctypes.byref(n), msg, ctypes.c_size_t(len(msg)),
                                                           self.sk_raw) == 0
        return sig.raw


# ------------------------------------------------------------------ tickets and trees
@dataclass
class Ticket:
    robot_id: bytes
    ticket_id: int
    operator_id: int
    scope: int
    max_hazard: int
    rate: int
    t_start: int
    t_end: int
    rev_secret: bytes = field(default_factory=lambda: os.urandom(32))
    salt: bytes = field(default_factory=lambda: os.urandom(16))

    def body(self):
        rh = H(b'RAR1' + struct.pack('<I', self.ticket_id) + self.rev_secret)
        b = (b'RAT1' + self.robot_id + struct.pack('<IIIBBH', self.ticket_id, self.operator_id, self.scope,
                                                   self.max_hazard, self.rate, 0)
             + struct.pack('<II', self.t_start, self.t_end) + rh + self.salt)
        assert len(b) == LEAF
        return b

    def leaf_hash(self, index):
        return H(b'\x00' + struct.pack('<I', index) + self.body())


def pad_leaf(i):
    return H(b'\x02' + struct.pack('<I', i))


class Epoch:
    """One signed epoch: a Merkle tree over all tickets issued for the fleet."""

    def __init__(self, root: RootKey, fleet_id, epoch, e_start, e_end, tickets):
        self.tickets = list(tickets)
        n = max(1, len(self.tickets))
        self.depth = (n - 1).bit_length()
        width = 1 << self.depth
        lvl = [t.leaf_hash(i) for i, t in enumerate(self.tickets)] + [pad_leaf(i) for i in range(len(self.tickets), width)]
        self.levels = [lvl]
        while len(lvl) > 1:
            lvl = [H(b'\x01' + lvl[i] + lvl[i + 1]) for i in range(0, len(lvl), 2)]
            self.levels.append(lvl)
        self.mroot = lvl[0]
        self.fleet_id, self.epoch = fleet_id, epoch
        self.hdr = (b'RAE1' + fleet_id + struct.pack('<IIIIBB', epoch, e_start, e_end, len(self.tickets), self.depth,
                                                       VERSION) + b'\0\0' + self.mroot)
        assert len(self.hdr) == HDR
        self.sig = root.sign(self.hdr)

    def path(self, i):
        out = b''
        for d in range(self.depth):
            out += self.levels[d][(i >> d) ^ 1]
        return out


def prefilter_tag(k_robot, robot_id, hdr):
    """Per-robot tag that lets a header skip the robot's admission bucket."""
    return hmac.new(k_robot, b'RAE2' + robot_id + H(hdr), hashlib.sha256).digest()[:16]


class Authority:
    """Ground-side check of authenticated boot announcements. Accepts an announcement only if its tag
    verifies under K_r and its time is newer than the last accepted one for that robot."""

    def __init__(self, fleet_id, keys):
        self.fleet_id, self.keys, self.last, self.boot = fleet_id, dict(keys), {}, {}

    def announce(self, msg):
        if len(msg) != ANN:
            return 'FORMAT'
        robot, boot_id, tm, tag = msg[:8], msg[8:24], struct.unpack('<I', msg[24:28])[0], msg[28:]
        k = self.keys.get(robot)
        if k is None:
            return 'UNKNOWN'
        want = hmac.new(k, b'RAB1' + self.fleet_id + robot + boot_id + msg[24:28], hashlib.sha256).digest()[:16]
        if not hmac.compare_digest(want, tag):
            return 'TAG'
        if tm <= self.last.get(robot, -1):
            return 'REPLAY'
        self.last[robot], self.boot[robot] = tm, boot_id
        return 'OK'


def session_key(k_robot, ep: Epoch, index, boot_id):
    """Authority-side derivation: K_s = HMAC(K_r, "RAK1" || fleet || epoch || boot_id || L_i)."""
    t = ep.tickets[index]
    return hmac.new(k_robot, b'RAK1' + ep.fleet_id + struct.pack('<I', ep.epoch) + boot_id + t.leaf_hash(index),
                    hashlib.sha256).digest()


def canonical(fleet_id, epoch, robot_id, boot_id, hdr, data):
    return b'RAC1' + bytes([VERSION]) + fleet_id + struct.pack('<I', epoch) + robot_id + boot_id + hdr + data


def make_cmd(ks, ep: Epoch, robot_id, boot_id, ticket_id, counter, cls, hazard, data=b''):
    hdr = struct.pack('<IIBBH', ticket_id, counter, cls, hazard, len(data))
    tag = hmac.new(ks, canonical(ep.fleet_id, ep.epoch, robot_id, boot_id, hdr, data), hashlib.sha256).digest()[:TAG]
    return hdr + data + tag


# ------------------------------------------------------------------ robot binding
class Persist(ctypes.Structure):
    _fields_ = [('magic', ctypes.c_uint32), ('seq', ctypes.c_uint32), ('highest_epoch', ctypes.c_uint32),
                ('boot_counter', ctypes.c_uint32), ('time_floor', ctypes.c_uint32), ('n_revoked', ctypes.c_uint32),
                ('revoked', ctypes.c_uint8 * (MAX_TICKETS // 8))]


class Robot:
    """One boot of the robot module. Pass the same Persist object to a new Robot to model a reboot
    with trusted persistence; pass persist=None to model a robot without it. boot_id is always a fresh
    16-byte random value (the platform TRNG)."""
    STATE = 8192

    def __init__(self, robot_id, fleet_id, root_pk, k_robot, alg=2, persist=None, now=0, nonce=None):
        self.L = ctypes.CDLL(os.path.join(ROOT, 'onboard', f'libra_alg{alg}.so'))
        L = self.L
        L.ra_boot.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
                              ctypes.c_char_p, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint32]
        L.ra_epoch.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint32]
        L.ra_announce.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_char_p]
        L.ra_ticket.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint32, ctypes.c_uint32]
        L.ra_command.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint32, ctypes.c_uint32]
        L.ra_revoke.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_char_p]
        self.s = ctypes.create_string_buffer(self.STATE)
        self.persist = persist
        self.boot_id = nonce if nonce is not None else os.urandom(BOOT_ID)
        L.ra_boot(self.s, robot_id, fleet_id, root_pk, k_robot, HAZARD_BASE,
                  ctypes.byref(persist) if persist is not None else None, self.boot_id, now)

    def epoch(self, ep: Epoch, now, hdr=None, sig=None, pre=None):
        return CODES[self.L.ra_epoch(self.s, hdr or ep.hdr, sig or ep.sig, pre, now)]

    def announce(self, now):
        out = ctypes.create_string_buffer(ANN)
        self.L.ra_announce(self.s, now, out)
        return out.raw

    def nv_fault(self, on):
        ctypes.c_int.in_dll(self.L, 'ra_nv_fault_inject').value = 1 if on else 0

    def ticket(self, ep: Epoch, i, now, body=None, path=None, index=None):
        p = path if path is not None else ep.path(i)
        return CODES[self.L.ra_ticket(self.s, body or ep.tickets[i].body(), p or b'\0', i if index is None else index,
                                      now)]

    def command(self, msg, now):
        return CODES[self.L.ra_command(self.s, msg, len(msg), now)]

    def revoke(self, tid, secret):
        return CODES[self.L.ra_revoke(self.s, tid, secret)]
