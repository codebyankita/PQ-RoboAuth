"""Systematic protocol and attack suite for PQ-RoboAuth, run against the robot C module (host build
of the same source that is compiled for the Cortex-M4) for each root algorithm.

Every case has an identifier, a category, the input that was presented, the expected robot result
and the actual result. Writes results/attacks.json and results/attacks.csv.
"""
import csv
import json
import os
import random
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ra_ground as g  # noqa: E402

FLEET = b'FLEET001'
A, B = b'ROBOT-A1', b'ROBOT-B2'
T0, T1 = 1000, 1000 + 8 * 3600


def flip(b, i=10):
    b = bytearray(b)
    b[i % len(b)] ^= 1
    return bytes(b)


def run(alg):
    random.seed(alg)
    root = g.RootKey(alg)
    kA, kB = os.urandom(32), os.urandom(32)
    out = []

    def case(cid, cat, name, got, want):
        ok = got == want
        out.append({'id': cid, 'category': cat, 'case': name, 'root': g.ALG[alg], 'expected': want, 'got': got,
                    'pass': ok})
        if not ok:
            print(f'  FAIL {g.ALG[alg]} {cid} {name}: got {got}, want {want}')

    tickets = [g.Ticket(A, 11, 501, scope=0b0111_1111, max_hazard=2, rate=20, t_start=T0, t_end=T1),
               g.Ticket(A, 12, 502, scope=0b1001_0000, max_hazard=3, rate=5, t_start=T0 + 3600, t_end=T0 + 7200),
               g.Ticket(B, 13, 501, scope=0b0111_1111, max_hazard=2, rate=20, t_start=T0, t_end=T1),
               g.Ticket(A, 14, 503, scope=0b1000_0000, max_hazard=2, rate=5, t_start=T0, t_end=T1)]
    tickets += [g.Ticket(os.urandom(8), 100 + i, 600 + i, 0xFF, 1, 10, T0, T1) for i in range(5)]
    ep = g.Epoch(root, FLEET, 7, T0, T1, tickets)

    # ------------------------------------------------------------------ epoch installation
    nv = g.Persist()
    r = g.Robot(A, FLEET, root.pk, kA, alg, persist=nv, now=T0)
    now = T0 + 10
    case('E01', 'epoch', 'Forged root signature', r.epoch(ep, now, sig=flip(ep.sig)), 'SIG')
    case('E02', 'epoch', 'Header altered (Merkle root byte)', r.epoch(ep, now, hdr=flip(ep.hdr, 40)), 'SIG')
    other = g.Epoch(root, b'FLEET999', 8, T0, T1, tickets)
    case('E03', 'epoch', 'Validly signed header for another fleet', r.epoch(other, now), 'FLEET')
    badv = bytearray(ep.hdr); badv[29] = 9; badv = bytes(badv)
    case('E04', 'epoch', 'Validly signed header with unknown version', r.epoch(ep, now, hdr=badv, sig=root.sign(badv)),
         'FORMAT')
    badd = bytearray(ep.hdr); badd[28] = ep.depth + 1; badd = bytes(badd)
    case('E05', 'epoch', 'Validly signed header, depth inconsistent with ticket count',
         r.epoch(ep, now, hdr=badd, sig=root.sign(badd)), 'FORMAT')
    case('E06', 'epoch', 'Valid header', r.epoch(ep, now), 'OK')
    case('E07', 'epoch', 'Replay of the installed header', r.epoch(ep, now + 1), 'EPOCH')
    old = g.Epoch(root, FLEET, 6, T0, T1, tickets)
    case('E08', 'epoch', 'Rollback to an older validly signed epoch', r.epoch(old, now + 2), 'EPOCH')
    # admission control: a fresh robot, a burst of forged headers with rising epoch numbers
    rd = g.Robot(A, FLEET, root.pk, kA, alg, persist=g.Persist(), now=T0)
    codes = []
    for k in range(4):
        e = g.Epoch(root, FLEET, 20 + k, T0, T1, tickets)
        codes.append(rd.epoch(e, T0 + 5, sig=flip(e.sig)))
    case('E09', 'epoch', 'Four forged headers in one burst: 4th is not verified', codes[3] if codes[:3] == ['SIG'] * 3 else
         'BAD', 'BUSY')
    case('E10', 'epoch', 'Valid header during the same burst (availability cost)', rd.epoch(ep, T0 + 6), 'BUSY')
    case('E11', 'epoch', 'Valid header after one refill period', rd.epoch(ep, T0 + 70), 'OK')
    # sustained attack: the attacker spends every refilled token on a forged header
    rs2 = g.Robot(A, FLEET, root.pk, kA, alg, persist=g.Persist(), now=T0)
    fe = g.Epoch(root, FLEET, 40, T0, T1, tickets)
    for _ in range(3):
        rs2.epoch(fe, T0 + 5, sig=flip(fe.sig))
    legit = []
    for k in range(1, 61):
        rs2.epoch(fe, T0 + 5 + 60 * k, sig=flip(fe.sig))
        legit.append(rs2.epoch(ep, T0 + 35 + 60 * k))
    rs2.epoch(fe, T0 + 3665, sig=flip(fe.sig))        # attacker takes the next token as well
    case('E12', 'epoch', 'Valid header without prefilter, 60 tries in 1 h of continuous refill attack',
         'BUSY' if legit == ['BUSY'] * 60 else 'BAD', 'BUSY')
    case('E13', 'epoch', "Valid header with robot B's prefilter tag during the attack",
         rs2.epoch(ep, T0 + 3666, pre=g.prefilter_tag(kB, B, ep.hdr)), 'BUSY')
    case('E14', 'epoch', 'Valid prefilter tag, forged signature (tag does not replace the signature)',
         rs2.epoch(ep, T0 + 3667, sig=flip(ep.sig), pre=g.prefilter_tag(kA, A, ep.hdr)), 'SIG')
    case('E15', 'epoch', 'Valid header with valid prefilter tag during the attack',
         rs2.epoch(ep, T0 + 3668, pre=g.prefilter_tag(kA, A, ep.hdr)), 'OK')
    big = bytearray(ep.hdr); big[24:28] = struct.pack('<I', 5000); big[28] = 13; big = bytes(big)
    case('E16', 'epoch', 'Validly signed header with 5000 tickets (above 4096)',
         rs2.epoch(ep, T0 + 3703, hdr=big, sig=root.sign(big)), 'FORMAT')

    # ------------------------------------------------------------------ ticket installation
    t = now + 5
    case('T01', 'ticket', 'Ticket naming another robot', r.ticket(ep, 2, t), 'ROBOT')
    body = bytearray(tickets[0].body()); body[20] = 0xFF
    case('T02', 'ticket', 'Scope bitmap widened', r.ticket(ep, 0, t, body=bytes(body)), 'PATH')
    body = bytearray(tickets[0].body()); body[24] = 9
    case('T03', 'ticket', 'Hazard ceiling raised', r.ticket(ep, 0, t, body=bytes(body)), 'PATH')
    case('T04', 'ticket', 'Corrupted Merkle path', r.ticket(ep, 0, t, path=flip(ep.path(0))), 'PATH')
    case('T05', 'ticket', 'Valid leaf presented at another index', r.ticket(ep, 0, t, index=1), 'PATH')
    case('T06', 'ticket', 'Index beyond the ticket count', r.ticket(ep, 0, t, index=len(tickets)), 'INDEX')
    alt = g.Epoch(root, FLEET, 99, T0, T1, [tickets[3], tickets[0]] + tickets[4:])
    case('T07', 'ticket', 'Leaf and path from another tree', r.ticket(ep, 0, t, path=alt.path(1), index=1), 'PATH')
    case('T08', 'ticket', 'Valid ticket', r.ticket(ep, 0, t), 'OK')
    case('T09', 'ticket', 'Valid ticket with a future window', r.ticket(ep, 1, t), 'OK')
    case('T10', 'ticket', 'Valid ticket for class 7 (power-off)', r.ticket(ep, 3, t), 'OK')
    ksA = g.session_key(kA, ep, 0, r.boot_id)
    ksA2 = g.session_key(kA, ep, 1, r.boot_id)
    ksA3 = g.session_key(kA, ep, 3, r.boot_id)
    mk = lambda ks, tid, ctr, cls, hz, data=b'', robot=A, boot=None, e=ep: g.make_cmd(ks, e, robot, boot or r.boot_id,
                                                                                    tid, ctr, cls, hz, data)
    case('T11', 'ticket', 'Command before re-install (counter 5)', r.command(mk(ksA, 11, 5, 1, 1), t), 'OK')
    case('T12', 'ticket', 'Duplicate install of the same ticket', r.ticket(ep, 0, t), 'OK')
    case('T13', 'ticket', 'Counter 5 again after duplicate install (state kept)', r.command(mk(ksA, 11, 5, 1, 1), t),
         'REPLAY')
    dup = [g.Ticket(A, 77, 501, 0b10, 1, 10, T0, T1), g.Ticket(A, 77, 502, 0xFF, 3, 10, T0, T1)]
    epd = g.Epoch(root, FLEET, 50, T0, T1, dup)
    rdp = g.Robot(A, FLEET, root.pk, kA, alg, persist=g.Persist(), now=T0)
    rdp.epoch(epd, T0 + 1); rdp.ticket(epd, 0, T0 + 1)
    case('T14', 'ticket', 'Second leaf reusing an installed ticket id (wider scope)', rdp.ticket(epd, 1, T0 + 2),
         'CONFLICT')

    # ------------------------------------------------------------------ commands
    now = t + 1
    c = mk(ksA, 11, 10, 1, 1, b'\x10' * 24)
    case('C01', 'command', 'Valid command', r.command(c, now), 'OK')
    case('C02', 'command', 'Identical replay', r.command(c, now), 'REPLAY')
    base = mk(ksA, 11, 11, 1, 1, b'\x22' * 8)
    def alter(off, val):
        m = bytearray(base); m[off] = val; return bytes(m)
    case('C03', 'command', 'Counter field altered, tag kept', r.command(alter(4, 99), now), 'TAG')
    case('C04', 'command', 'Class field altered, tag kept', r.command(alter(8, 3), now), 'TAG')
    case('C05', 'command', 'Hazard field lowered, tag kept', r.command(alter(9, 0), now), 'TAG')
    case('C06', 'command', 'Payload byte altered, tag kept', r.command(alter(14, 0), now), 'TAG')
    case('C07', 'command', 'Ticket id switched to another installed ticket', r.command(alter(0, 14), now), 'TAG')
    case('C08', 'command', 'Random tag', r.command(base[:-16] + os.urandom(16), now), 'TAG')
    case('C09', 'command', 'Command bound to robot B presented to A', r.command(mk(ksA, 11, 12, 1, 1, robot=B), now),
         'TAG')
    ep_other = g.Epoch(root, FLEET, 8, T0, T1, tickets)
    case('C10', 'command', 'Command bound to another epoch number',
         r.command(g.make_cmd(ksA, ep_other, A, r.boot_id, 11, 13, 1, 1), now), 'TAG')
    case('C11', 'command', 'Command bound to another boot id (random)',
         r.command(mk(ksA, 11, 14, 1, 1, boot=os.urandom(g.BOOT_ID)), now), 'TAG')
    case('C12', 'command', "Another operator's session key", r.command(mk(ksA2, 11, 15, 1, 1), now), 'TAG')
    case('C13', 'command', 'Class outside the ticket scope', r.command(mk(ksA, 11, 16, 7, 0), now), 'SCOPE')
    case('C14', 'command', 'Declared hazard above ceiling', r.command(mk(ksA, 11, 17, 1, 3), now), 'HAZARD')
    case('C15', 'command', 'Power-off (class base 3) declared hazard 0', r.command(mk(ksA3, 14, 1, 7, 0), now),
         'HAZARD')
    case('C16', 'command', 'Velocity 350 cm/s declared hazard 1 (data rule gives 3)',
         r.command(mk(ksA, 11, 18, 2, 1, struct.pack('<H', 350)), now), 'HAZARD')
    case('C17', 'command', 'Velocity 100 cm/s declared hazard 1', r.command(mk(ksA, 11, 19, 2, 1, struct.pack('<H', 100)),
                                                                          now), 'OK')
    case('C18', 'command', 'Counter rollback (lower than last accepted)', r.command(mk(ksA, 11, 3, 1, 1), now), 'REPLAY')
    r.command(mk(ksA, 11, 30, 1, 1), now)
    case('C19', 'command', 'Out-of-order delivery (29 after 30)', r.command(mk(ksA, 11, 29, 1, 1), now), 'REPLAY')
    case('C20', 'command', 'Unknown ticket id', r.command(mk(ksA, 99, 1, 1, 1), now), 'UNKNOWN')
    case('C21', 'command', 'Ticket used before its window', r.command(mk(ksA2, 12, 1, 4, 2), now), 'NOT_YET')
    case('C22', 'command', 'Truncated command', r.command(c[:20], now), 'FORMAT')
    case('C23', 'command', 'Length field inconsistent with size', r.command(flip(c, 10), now), 'FORMAT')
    tt = now + 5
    codes = [r.command(mk(ksA, 11, 100 + i, 1, 1), tt) for i in range(21)]
    case('C24', 'command', '21st command in one second (limit 20)', codes[-1] if codes[:-1] == ['OK'] * 20 else 'BAD',
         'RATE')
    case('C25', 'command', 'Rate window resets next second', r.command(mk(ksA, 11, 200, 1, 1), tt + 1), 'OK')
    case('C26', 'command', 'Ticket inside its window', r.command(mk(ksA2, 12, 1, 4, 2), T0 + 3700), 'OK')
    case('C27', 'command', 'Ticket after its window', r.command(mk(ksA2, 12, 2, 4, 2), T0 + 7300), 'EXPIRED')
    gt = [g.Ticket(A, 801, 501, 0b10, 1, 40, T0, T1), g.Ticket(A, 802, 502, 0b10, 1, 40, T0, T1)]
    epg = g.Epoch(root, FLEET, 60, T0, T1, gt)
    rg = g.Robot(A, FLEET, root.pk, kA, alg, persist=g.Persist(), now=T0)
    rg.epoch(epg, T0 + 1); rg.ticket(epg, 0, T0 + 1); rg.ticket(epg, 1, T0 + 1)
    kg = [g.session_key(kA, epg, i, rg.boot_id) for i in (0, 1)]
    codes = [rg.command(g.make_cmd(kg[i % 2], epg, A, rg.boot_id, 801 + i % 2, 1 + i // 2, 1, 1), T0 + 2)
             for i in range(51)]
    case('C29', 'command', '51st command in one second over two tickets (robot-wide limit 50)',
         codes[-1] if codes[:-1] == ['OK'] * 50 else 'BAD', 'RATE')
    case('K01', 'clock', 'Clock moved backwards within a boot', r.command(mk(ksA, 11, 300, 1, 1), T0 + 7000), 'CLOCK')

    # random commands against a live ticket
    rr = g.Robot(A, FLEET, root.pk, kA, alg, persist=g.Persist(), now=T0)
    rr.epoch(ep, T0 + 1); rr.ticket(ep, 0, T0 + 1)
    acc = 0
    for i in range(2000):
        m = struct.pack('<IIBBH', 11, 1000 + i, random.randrange(4), 1, 8) + os.urandom(8 + 16)
        acc += rr.command(m, T0 + 2) == 'OK'
    case('C28', 'command', '2000 random commands on a live ticket: number accepted', acc, 0)

    # ------------------------------------------------------------------ revocation
    now = T0 + 7400
    case('R01', 'revocation', 'Revocation token with wrong preimage', r.revoke(11, os.urandom(32)), 'TOKEN')
    case('R02', 'revocation', 'Revocation token with right preimage', r.revoke(11, tickets[0].rev_secret), 'OK')
    case('R03', 'revocation', 'Command after revocation', r.command(mk(ksA, 11, 400, 1, 1), now), 'REVOKED')
    case('R04', 'revocation', 'Revoked ticket re-installed in the same boot', r.ticket(ep, 0, now), 'REVOKED')

    # revocation beyond the earlier 16-entry list, persistence across reboot, and fail-closed writes
    many_r = [g.Ticket(A, 900 + i, 700, 0b10, 1, 10, T0, T1) for i in range(40)]
    epr = g.Epoch(root, FLEET, 70, T0, T1, many_r)
    nvr = g.Persist()
    rv = g.Robot(A, FLEET, root.pk, kA, alg, persist=nvr, now=T0)
    rv.epoch(epr, T0 + 1)
    codes = []
    for i in range(20):
        codes += [rv.ticket(epr, i, T0 + 2), rv.revoke(900 + i, many_r[i].rev_secret)]
    case('R05', 'revocation', 'Twenty tickets revoked in one epoch', 'OK' if codes == ['OK'] * 40 else 'BAD', 'OK')
    rv2 = g.Robot(A, FLEET, root.pk, kA, alg, persist=nvr, now=T0 + 10)
    rv2.epoch(epr, T0 + 11)
    codes = [rv2.ticket(epr, i, T0 + 12) for i in range(20)]
    case('R06', 'revocation', 'All twenty re-installed after reboot',
         'REVOKED' if codes == ['REVOKED'] * 20 else 'BAD', 'REVOKED')
    case('R07', 'revocation', 'Unrevoked ticket of the same epoch after reboot', rv2.ticket(epr, 20, T0 + 13), 'OK')
    kv = g.session_key(kA, epr, 20, rv2.boot_id)
    rv2.nv_fault(True)
    case('R08', 'persistence', 'Revocation whose persistent write fails', rv2.revoke(920, many_r[20].rev_secret),
         'PERSIST')
    case('R09', 'persistence', 'Any command after a failed write (fail closed)',
         rv2.command(g.make_cmd(kv, epr, A, rv2.boot_id, 920, 1, 1, 1), T0 + 14), 'PERSIST')
    case('R10', 'persistence', 'Ticket install after a failed write', rv2.ticket(epr, 21, T0 + 14), 'PERSIST')
    rv3 = g.Robot(A, FLEET, root.pk, kA, alg, persist=nvr, now=T0 + 20)
    newer = g.Epoch(root, FLEET, 71, T0, T1, many_r)
    case('R11', 'persistence', 'Newer epoch whose commit fails is not installed', rv3.epoch(newer, T0 + 21), 'PERSIST')
    rv3.nv_fault(False)
    rv4 = g.Robot(A, FLEET, root.pk, kA, alg, persist=nvr, now=T0 + 30)
    case('R12', 'persistence', 'Highest epoch unchanged after the failed commit (old epoch still installs)',
         rv4.epoch(epr, T0 + 31), 'OK')

    # ------------------------------------------------------------------ boot announcement (ground side)
    auth = g.Authority(FLEET, {A: kA, B: kB})
    a1 = r.announce(T0 + 20)
    case('A01', 'announce', 'Authenticated boot announcement', auth.announce(a1), 'OK')
    case('A02', 'announce', 'Replay of the same announcement', auth.announce(a1), 'REPLAY')
    case('A03', 'announce', 'Announcement with altered boot id', auth.announce(a1[:8] + os.urandom(16) + a1[24:]),
         'TAG')
    case('A04', 'announce', 'Announcement of A relabelled as robot B', auth.announce(B + a1[8:]), 'TAG')

    # ------------------------------------------------------------------ reboot with trusted persistence
    recorded = mk(ksA2, 12, 7, 4, 2)                 # valid before reboot, never delivered
    r2 = g.Robot(A, FLEET, root.pk, kA, alg, persist=nv, now=now + 10)
    case('B01', 'reboot', 'Boot id changes on reboot', 'NEW' if r2.boot_id != r.boot_id else 'SAME', 'NEW')
    case('A05', 'announce', 'Announcement of the new boot (newer time)', auth.announce(r2.announce(now + 10)), 'OK')
    case('A06', 'announce', 'Old-boot announcement after the new one', auth.announce(r.announce(T0 + 30)), 'REPLAY')
    case('B02', 'reboot', 'Re-install the current epoch after reboot', r2.epoch(ep, now + 11), 'OK')
    case('B03', 'reboot', 'Revoked ticket re-installed after reboot', r2.ticket(ep, 0, now + 12), 'REVOKED')
    case('B04', 'reboot', 'Re-install a ticket whose window has ended', r2.ticket(ep, 1, now + 13), 'EXPIRED')
    r3 = g.Robot(A, FLEET, root.pk, kA, alg, persist=nv, now=now + 20)
    t15 = g.Ticket(A, 15, 504, scope=0b0000_0010, max_hazard=2, rate=10, t_start=T0, t_end=T1 + 7200)
    ep9 = g.Epoch(root, FLEET, 9, T0, T1 + 7200, [t15] + tickets[1:])     # authority omits revoked ticket 11
    case('B05', 'reboot', 'Install a newer epoch', r3.epoch(ep9, now + 21), 'OK')
    case('B06', 'reboot', 'Install ticket under the newer epoch', r3.ticket(ep9, 0, now + 22), 'OK')
    ks9 = g.session_key(kA, ep9, 0, r3.boot_id)
    pre = g.make_cmd(ks9, ep9, A, r3.boot_id, 15, 1, 1, 1)
    case('B07', 'reboot', 'Fresh command after reboot (counter restarts at 1)', r3.command(pre, now + 23), 'OK')
    r4 = g.Robot(A, FLEET, root.pk, kA, alg, persist=nv, now=now + 30)
    r4.epoch(ep9, now + 31); r4.ticket(ep9, 0, now + 31)
    case('B08', 'reboot', 'Replay of a command recorded before the reboot', r4.command(pre, now + 32), 'TAG')
    case('B09', 'reboot', 'Rollback to an older epoch after power loss', r4.epoch(ep, now + 33), 'EPOCH')
    r5 = g.Robot(A, FLEET, root.pk, kA, alg, persist=nv, now=now - 500)
    case('B10', 'reboot', 'Robot clock behind the committed time floor after reboot', r5.epoch(ep9, now - 499), 'CLOCK')

    # ------------------------------------------------------------------ reboot without persistence
    n1 = g.Robot(A, FLEET, root.pk, kA, alg, persist=None, now=T0)
    n1.epoch(ep, T0 + 1); n1.ticket(ep, 0, T0 + 1)
    k1 = g.session_key(kA, ep, 0, n1.boot_id)
    rec = g.make_cmd(k1, ep, A, n1.boot_id, 11, 1, 1, 1)
    case('N01', 'no-NV', 'Command in the first boot', n1.command(rec, T0 + 2), 'OK')
    n2 = g.Robot(A, FLEET, root.pk, kA, alg, persist=None, now=T0 + 5)
    n2.epoch(ep, T0 + 6); n2.ticket(ep, 0, T0 + 6)
    case('N02', 'no-NV', 'Replay of first-boot command after reboot (new nonce)', n2.command(rec, T0 + 7), 'TAG')
    n3 = g.Robot(A, FLEET, root.pk, kA, alg, persist=None, now=T0 + 8)
    case('N03', 'no-NV', 'Older epoch accepted after reboot (known limit without NV)', n3.epoch(old, T0 + 9), 'OK')
    n3.ticket(old, 0, T0 + 9)
    case('N04', 'no-NV', 'First-boot command under the rolled-back epoch', n3.command(rec, T0 + 10), 'TAG')

    # ------------------------------------------------------------------ slot policy
    many = [g.Ticket(A, 500 + i, 700 + i, 0b10, 1, 10, T0, T0 + 100 if i == 0 else T1) for i in range(10)]
    eps = g.Epoch(root, FLEET, 30, T0, T1, many)
    rs = g.Robot(A, FLEET, root.pk, kA, alg, persist=g.Persist(), now=T0)
    rs.epoch(eps, T0 + 1)
    codes = [rs.ticket(eps, i, T0 + 2) for i in range(8)]
    case('S01', 'slots', 'Eight tickets fill the table', 'OK' if codes == ['OK'] * 8 else 'BAD', 'OK')
    case('S02', 'slots', 'Ninth ticket while all slots are live', rs.ticket(eps, 8, T0 + 3), 'FULL')
    case('S03', 'slots', 'Ninth ticket after one slot expired (reclaimed)', rs.ticket(eps, 8, T0 + 101), 'OK')
    rs.revoke(501, many[1].rev_secret)
    case('S04', 'slots', 'Tenth ticket reclaims a revoked slot', rs.ticket(eps, 9, T0 + 102), 'OK')
    case('S05', 'slots', 'Revoked ticket cannot return after its slot is reclaimed', rs.ticket(eps, 1, T0 + 103),
         'REVOKED')

    # ------------------------------------------------------------------ rollover
    ep2 = g.Epoch(root, FLEET, 10, T0, T1 + 3600, tickets[2:])
    case('O01', 'rollover', 'Next epoch accepted', r4.epoch(ep2, now + 40), 'OK')
    case('O02', 'rollover', 'Old-epoch ticket command after rollover', r4.command(g.make_cmd(ks9, ep9, A, r4.boot_id, 15, 2, 1, 1), now + 41),
         'UNKNOWN')
    case('O03', 'rollover', 'Old-epoch ticket against the new root', r4.ticket(ep9, 0, now + 42), 'PATH')
    return out, None


def main():
    res, rows = {}, []
    for alg in (1, 2, 3):
        cases, _ = run(alg)
        res[g.ALG[alg]] = {'cases': cases, 'n': len(cases), 'passed': sum(c['pass'] for c in cases),
                           'must_reject': sum(c['expected'] not in ('OK', 'NEW', 0) for c in cases)}
        rows += cases
        print(g.ALG[alg], res[g.ALG[alg]]['passed'], '/', res[g.ALG[alg]]['n'])
    with open(os.path.join(g.ROOT, 'results', 'attacks.json'), 'w') as fh:
        json.dump(res, fh, indent=1)
    with open(os.path.join(g.ROOT, 'results', 'attacks.csv'), 'w', newline='') as fh:
        w = csv.DictWriter(fh, fieldnames=['id', 'category', 'case', 'root', 'expected', 'got', 'pass'])
        w.writeheader(); w.writerows(rows)


if __name__ == '__main__':
    main()
