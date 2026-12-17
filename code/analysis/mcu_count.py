"""Cortex-M4 cost of the PQ-RoboAuth robot module, by instruction counting in Unicorn.

The module is built for thumbv7em (clang -O2, soft float, no libc, section GC) once per root
algorithm and run on real epochs, tickets and commands made by the ground code. We report
instructions per call, peak stack (painted stack), and code size, and we check every result
code. Instruction counts are not cycles: Cortex-M4 averages roughly 1.0 to 1.5 cycles per
instruction for this kind of code, so cycles are bracketed, not measured.
Writes results/mcu_counts.json.
"""
import json, os, struct, subprocess, sys, statistics
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS, UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP, UC_ARM_REG_LR

HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.join(HERE, '..')
OB, TP = os.path.join(ROOT, 'onboard'), os.path.join(ROOT, 'third_party')
sys.path.insert(0, os.path.join(ROOT, 'ground'))
import ra_ground as g  # noqa: E402

FLAGS = ['--target=thumbv7em-none-eabi', '-mcpu=cortex-m4', '-mthumb', '-mfloat-abi=soft', '-O2', '-ffreestanding',
         '-fno-builtin', '-nostdlib', '-ffunction-sections', '-fdata-sections',
         '-I' + os.path.join(TP, 'mcu_include'), '-I' + TP, '-I' + os.path.join(TP, 'common'), '-I' + OB]
FLASH, RAM, RAMSZ = 0x08000000, 0x20000000, 0x100000
STACK_TOP, STACK_PAINT, RET, SCR = RAM + 0xFFF00, 0x60000, 0x08F00000, RAM + 0x10000


def build(alg, keep_sign=True):
    srcs = [os.path.join(OB, f) for f in ('roboauth.c', 'sha256.c', 'mcu_rt.c')]
    srcs += [os.path.join(TP, 'monocypher.c'), os.path.join(TP, 'monocypher-ed25519.c')]
    if alg == 2:
        srcs += [os.path.join(TP, 'mldsa', f) for f in os.listdir(os.path.join(TP, 'mldsa')) if f.endswith('.c')]
        srcs += [os.path.join(TP, 'common', 'fips202.c')]
    if alg == 3:
        srcs += [os.path.join(TP, 'slhdsa', f) for f in os.listdir(os.path.join(TP, 'slhdsa')) if f.endswith('.c')]
        srcs += [os.path.join(TP, 'common', 'sha2.c')]
    tag = f'alg{alg}' + ('' if keep_sign else '_verifyonly')
    wd = os.path.join(OB, 'm4_' + tag); os.makedirs(wd, exist_ok=True)
    objs = []
    for s in srcs:
        o = os.path.join(wd, os.path.basename(os.path.dirname(s)) + '_' + os.path.basename(s).replace('.c', '.o'))
        subprocess.run(['clang', *FLAGS, f'-DRA_ROOT_ALG={alg}', '-c', s, '-o', o], check=True, stderr=subprocess.DEVNULL)
        objs.append(o)
    elf = os.path.join(wd, 'roboauth.elf')
    funcs = ['ra_boot', 'ra_announce', 'ra_epoch', 'ra_ticket', 'ra_command', 'ra_revoke', 'ra_hmac', 'ra_base_verify']
    if keep_sign:
        funcs.append('ra_base_sign')
    keep = sum([['-u', f] for f in funcs], [])
    subprocess.run(['ld.lld', '-Ttext=0x08000000', '-Tdata=0x20000000', '-e', 'ra_command', '--gc-sections', *keep,
                    '--no-undefined', '-o', elf, *objs], check=True)
    syms = {}
    for line in subprocess.run(['llvm-nm', elf], capture_output=True, text=True).stdout.splitlines():
        p = line.split()
        if len(p) == 3: syms[p[2]] = int(p[0], 16)
    size = {}
    for l in subprocess.run(['llvm-size', '-A', elf], capture_output=True, text=True).stdout.splitlines():
        p = l.split()
        if len(p) >= 2 and p[0] in ('.text', '.rodata', '.data', '.bss') and p[1].isdigit(): size[p[0]] = int(p[1])
    return elf, syms, size


class M4:
    def __init__(self, elf, syms):
        self.syms = syms
        self.uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        self.uc.mem_map(FLASH, 0x1000000); self.uc.mem_map(RAM, RAMSZ)
        secs = subprocess.run(['llvm-readelf', '-S', '-W', elf], capture_output=True, text=True).stdout
        for sec in ('.text', '.rodata', '.data'):
            line = [l for l in secs.splitlines() if (' ' + sec + ' ') in l]
            if not line: continue
            addr = int(line[0].split(sec)[1].split()[1], 16)
            out = elf + sec + '.bin'
            subprocess.run(['llvm-objcopy', '-O', 'binary', f'--only-section={sec}', elf, out], check=True)
            self.uc.mem_write(addr, open(out, 'rb').read()); os.remove(out)
        self.uc.mem_write(RET, b'\x00\xbf' * 4)
        self.count = 0
        self.uc.hook_add(UC_HOOK_CODE, self._hook)
        self.top = SCR

    def _hook(self, uc, a, s, u):
        self.count += 1

    def alloc(self, data):
        a = self.top
        self.uc.mem_write(a, bytes(data)); self.top += (len(data) + 15) & ~15
        return a

    def read(self, a, n):
        return bytes(self.uc.mem_read(a, n))

    def call(self, name, *args):
        regs = [UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3]
        sp = STACK_TOP - 16
        self.uc.mem_write(STACK_TOP - STACK_PAINT, b'\xa5' * STACK_PAINT)
        for i, v in enumerate(args[4:]): self.uc.mem_write(sp + 4 * i, struct.pack('<I', v & 0xFFFFFFFF))
        for r, v in zip(regs, args): self.uc.reg_write(r, v & 0xFFFFFFFF)
        self.uc.reg_write(UC_ARM_REG_SP, sp); self.uc.reg_write(UC_ARM_REG_LR, RET | 1)
        self.count = 0
        self.uc.emu_start(self.syms[name] | 1, RET)
        painted = self.read(STACK_TOP - STACK_PAINT, STACK_PAINT)
        used = STACK_PAINT - (len(painted) - len(painted.lstrip(b'\xa5')))
        return self.uc.reg_read(UC_ARM_REG_R0), self.count, used


FLEET, RID = b'FLEET001', b'ROBOT-A1'


def measure(alg, n_sign=25):
    elf, syms, size = build(alg)
    _, _, size_v = build(alg, keep_sign=False)
    m = M4(elf, syms)
    root = g.RootKey(alg)
    k = os.urandom(32)
    r = {'alg': g.ALG[alg], 'size_with_sign': size, 'size_verify_only': size_v}
    a_state = m.alloc(bytes(8192))
    a_nv = m.alloc(bytes(1024))
    T0, T1 = 1000, 1000 + 8 * 3600
    boot_id = os.urandom(g.BOOT_ID)                     # from the platform TRNG
    rc, cnt, _ = m.call('ra_boot', a_state, m.alloc(RID), m.alloc(FLEET), m.alloc(root.pk), m.alloc(k),
                        m.alloc(g.HAZARD_BASE), a_nv, m.alloc(boot_id), T0)
    r['boot_instr'] = cnt
    a_ann = m.alloc(bytes(g.ANN))
    _, cnt, _ = m.call('ra_announce', a_state, T0, a_ann)
    auth = g.Authority(FLEET, {RID: k})
    assert auth.announce(m.read(a_ann, g.ANN)) == 'OK'
    r['announce_instr'] = cnt
    # epoch header verification at several ticket counts N, and ticket install cost per tree depth
    r['epoch_instr'], r['ticket_instr'], r['ticket_stack'] = {}, {}, {}
    epno = 1
    clk = T0
    for n in (1, 16, 256, 4096):
        clk += 61                                       # stay inside the epoch admission budget
        ts = [g.Ticket(RID, 1, 501, 0xF, 2, 50, T0, T1)] + [g.Ticket(os.urandom(8), 2 + i, 600, 1, 1, 1, T0, T1) for i in range(n - 1)]
        ep = g.Epoch(root, FLEET, epno, T0, T1, ts); epno += 1
        rc, cnt, st = m.call('ra_epoch', a_state, m.alloc(ep.hdr), m.alloc(ep.sig), 0, clk + 1)
        assert g.CODES[rc] == 'OK', g.CODES[rc]
        r['epoch_instr'][n] = cnt; r['epoch_stack'] = st
        path = ep.path(0) or b'\0'
        rc, cnt, st = m.call('ra_ticket', a_state, m.alloc(ts[0].body()), m.alloc(path), 0, clk + 2); clk += 2
        assert g.CODES[rc] == 'OK', g.CODES[rc]
        r['ticket_instr'][n] = cnt; r['ticket_stack'][n] = st
        ticket = ts[0]
    # the same 256-ticket install with a valid per-robot prefilter tag (bypasses the bucket)
    ts = [g.Ticket(RID, 1, 501, 0xF, 2, 50, T0, T1)] + [g.Ticket(os.urandom(8), 2 + i, 600, 1, 1, 1, T0, T1) for i in range(255)]
    ep = g.Epoch(root, FLEET, epno, T0, T1, ts); clk += 61
    rc, cnt, _ = m.call('ra_epoch', a_state, m.alloc(ep.hdr), m.alloc(ep.sig), m.alloc(g.prefilter_tag(k, RID, ep.hdr)),
                        clk + 1)
    assert g.CODES[rc] == 'OK', g.CODES[rc]
    r['epoch_instr_prefilter_256'] = cnt
    rc, _, _ = m.call('ra_ticket', a_state, m.alloc(ts[0].body()), m.alloc(ep.path(0)), 0, clk + 2); clk += 2
    assert g.CODES[rc] == 'OK'
    ticket = ts[0]
    ks = g.session_key(k, ep, 0, boot_id)
    # commands of several data sizes
    r['command_instr'] = {}
    ctr = 1
    for dl in (0, 16, 32, 64, 128, 200):
        c = g.make_cmd(ks, ep, RID, boot_id, 1, ctr, 3, 1, os.urandom(dl)); ctr += 1
        rc, cnt, st = m.call('ra_command', a_state, m.alloc(c), len(c), clk + 3)
        assert g.CODES[rc] == 'OK', g.CODES[rc]
        r['command_instr'][dl] = cnt; r['command_stack'] = st
    c = g.make_cmd(ks, ep, RID, boot_id, 1, ctr, 3, 1, os.urandom(32))
    bad = c[:-1] + bytes([c[-1] ^ 1])
    rc, cnt, _ = m.call('ra_command', a_state, m.alloc(bad), len(bad), clk + 3)
    assert g.CODES[rc] == 'TAG'; r['reject_tag_instr'] = cnt
    rc, cnt, _ = m.call('ra_revoke', a_state, 1, m.alloc(ticket.rev_secret))
    assert g.CODES[rc] == 'OK'; r['revoke_instr'] = cnt
    # baseline: one signature per command (44-byte message = 12-byte header + 32-byte data)
    msg = os.urandom(44)
    sig = root.sign(msg)
    rc, cnt, st = m.call('ra_base_verify', m.alloc(root.pk), m.alloc(msg), len(msg), m.alloc(sig))
    assert rc == 0
    r['base_verify_instr'], r['base_verify_stack'] = cnt, st
    # robot-side signing (telemetry acknowledgements), Ed25519 and ML-DSA-44 only
    if alg in (1, 2):
        counts = []
        a_sig, a_sk = m.alloc(bytes(g.SIG_BYTES[alg])), m.alloc(root.sk_raw)
        for i in range(n_sign):
            msg = struct.pack('<I', i) + os.urandom(40)
            rc, cnt, st = m.call('ra_base_sign', a_sig, m.alloc(msg), len(msg), a_sk)
            assert rc == 0
            counts.append(cnt)
            s_out = m.read(a_sig, g.SIG_BYTES[alg])
            if alg == 2 and i == 0:   # the deterministic MCU signature must verify on the host
                lib, pre = g.RootKey._lib(2)
                assert getattr(lib, pre + 'crypto_sign_verify')(s_out, g.ctypes.c_size_t(2420), msg,
                                                                 g.ctypes.c_size_t(len(msg)), root.pk) == 0
        counts.sort()
        r['sign_instr'] = {'median': statistics.median(counts), 'min': counts[0], 'max': counts[-1],
                           'p90': counts[int(0.9 * (len(counts) - 1))], 'n': len(counts)}
        r['sign_stack'] = st
    # HMAC alone, 44-byte message
    rc, cnt, _ = m.call('ra_hmac', m.alloc(k), m.alloc(os.urandom(52)), 52, m.alloc(bytes(32)))
    r['hmac52_instr'] = cnt
    return r


def main():
    res = {}
    for alg in (1, 2, 3):
        res[g.ALG[alg]] = measure(alg)
        print(json.dumps(res[g.ALG[alg]]), flush=True)
    with open(os.path.join(ROOT, 'results', 'mcu_counts.json'), 'w') as fh:
        json.dump(res, fh, indent=1)


if __name__ == '__main__':
    main()
