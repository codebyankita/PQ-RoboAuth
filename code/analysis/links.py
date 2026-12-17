"""Link-budget model: bytes on air and airtime per authenticated command, for four robot radio
links, plus the session break-even point of PQ-RoboAuth against per-command signatures.

Everything here is arithmetic from public framing rules and the measured instruction counts in
results/mcu_counts.json; no radio was used. Assumptions are written next to each link.
Writes results/links.json.
"""
import json, math, os

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')
MCU = json.load(open(os.path.join(ROOT, 'results', 'mcu_counts.json')))

HDR, DATA = 12, 32            # command header and a typical 32-byte setpoint/waypoint payload
SCHEMES = {                   # per-command authenticator bytes
    'mavlink2-style shared-key (13 B, classical, no operator identity)': 13,
    'PQ-RoboAuth (16 B HMAC tag)': 16,
    'Ed25519 per command': 64,
    'ML-DSA-44 per command': 2420,
    'SLH-DSA-SHA2-128s per command': 7856,
}


def lora_airtime(pl, sf=7, bw=125e3, cr=1, preamble=8, crc=1, implicit=0):
    """Semtech SX127x time-on-air formula (datasheet / AN1200.13)."""
    tsym = (2 ** sf) / bw
    de = 1 if tsym > 0.016 else 0
    n = 8 + max(math.ceil((8 * pl - 4 * sf + 28 + 16 * crc - 20 * implicit) / (4 * (sf - 2 * de))) * (cr + 4), 0)
    return (preamble + 4.25) * tsym + n * tsym


LINKS = {
    # IEEE 802.15.4 O-QPSK 2.4 GHz: 250 kbit/s, 127-byte PSDU; 6 B PHY + 13 B MAC header/FCS overhead
    # assumed per frame, so 114 B of payload. ACKs, CSMA backoff and turnaround are ignored.
    '802.15.4 (250 kbit/s)': dict(payload=114, overhead=19, rate=250e3),
    # SiK telemetry radio at its default 64 kbit/s air rate carrying MAVLink v2 frames
    # (10 B header + 2 B CRC, payload up to 255 B). SiK's own framing is ignored.
    'SiK/MAVLink (64 kbit/s)': dict(payload=255, overhead=12, rate=64e3),
    # Raw LoRa PHY (no LoRaWAN MAC): SX127x, BW 125 kHz, CR 4/5, 8-symbol preamble, explicit header,
    # payload CRC on, low-data-rate optimisation off (Tsym < 16 ms). Max PHY payload 255 B per packet.
    'LoRa SF7/125 kHz': dict(payload=255, lora=dict(sf=7)),
    'LoRa SF10/125 kHz': dict(payload=255, lora=dict(sf=10)),
}


FRAG = 4   # application fragment header (message id, index, count) on every frame of a fragmented message


def on_air(total, link):
    if total <= link['payload']:
        frames, sizes = 1, [total]
    else:
        cap = link['payload'] - FRAG
        frames = math.ceil(total / cap)
        sizes = [link['payload']] * (frames - 1) + [total - cap * (frames - 1) + FRAG]
    if 'lora' in link:
        return frames, sum(sizes), sum(lora_airtime(s, **link['lora']) for s in sizes)
    b = total + frames * link['overhead']
    return frames, b, b * 8 / link['rate']


def verify_instr(scheme):
    if 'RoboAuth' in scheme: return MCU['ml-dsa-44']['command_instr']['32']
    if 'Ed25519' in scheme: return MCU['ed25519']['base_verify_instr']
    if 'ML-DSA' in scheme: return MCU['ml-dsa-44']['base_verify_instr']
    if 'SLH' in scheme: return MCU['slh-dsa-sha2-128s']['base_verify_instr']
    return MCU['ml-dsa-44']['hmac52_instr']      # MAVLink-style: one SHA-256-based MAC


def main():
    out = {'assumptions': {'header_bytes': HDR, 'data_bytes': DATA, 'cpi_range': [1.0, 1.5],
                           'clock_hz': {'nRF52840-class M4F': 64e6, 'STM32F4-class M4F': 168e6}},
           'per_command': {}, 'session': {}, 'fleet': {}}
    for sch, tag in SCHEMES.items():
        row = {'auth_bytes': tag, 'msg_bytes': HDR + DATA + tag, 'verify_instr': verify_instr(sch), 'links': {}}
        for ln, link in LINKS.items():
            f, b, t = on_air(HDR + DATA + tag, link)
            row['links'][ln] = {'frames': f, 'bytes_on_air': b, 'airtime_ms': round(1e3 * t, 3)}
        for cn, hz in out['assumptions']['clock_hz'].items():
            row[cn + ' verify_ms'] = [round(row['verify_instr'] * c / hz * 1e3, 3) for c in (1.0, 1.5)]
        out['per_command'][sch] = row
    # session: one epoch header + signature + ticket (leaf + path for a 256-robot fleet) up front
    m = MCU['ml-dsa-44']
    setup_bytes = 64 + 2420 + 84 + 4 + 8 * 32         # header, signature, ticket, index, 8-level path
    setup_instr = m['epoch_instr']['256'] + m['ticket_instr']['256']
    per_ra = HDR + DATA + 16
    rows = []
    for n in (1, 2, 5, 10, 20, 50, 100, 200, 500, 1000, 5000):
        rows.append({'n': n,
                     'roboauth_bytes_per_cmd': round(setup_bytes / n + per_ra, 1),
                     'mldsa_bytes_per_cmd': HDR + DATA + 2420, 'ed25519_bytes_per_cmd': HDR + DATA + 64,
                     'roboauth_instr_per_cmd': round(setup_instr / n + m['command_instr']['32']),
                     'mldsa_instr_per_cmd': m['base_verify_instr'],
                     'ed25519_instr_per_cmd': MCU['ed25519']['base_verify_instr']})
    out['session']['setup_bytes'], out['session']['setup_instr'] = setup_bytes, setup_instr
    out['session']['rows'] = rows
    # break-even session lengths (smallest n where RoboAuth is no worse)
    def be(per_other):
        return math.ceil(setup_bytes / (per_other - per_ra)) if per_other > per_ra else None
    out['session']['breakeven_bytes_vs_mldsa'] = be(HDR + DATA + 2420)
    out['session']['breakeven_bytes_vs_ed25519'] = be(HDR + DATA + 64)
    ci = m['command_instr']['32']
    out['session']['breakeven_instr_vs_mldsa'] = math.ceil(setup_instr / (m['base_verify_instr'] - ci))
    out['session']['breakeven_instr_vs_ed25519'] = math.ceil(setup_instr / (MCU['ed25519']['base_verify_instr'] - ci))
    # several tickets held by one robot (k operators or roles), N = 256
    out['multi_ticket'] = {}
    for k in (1, 2, 4, 8):
        b = 64 + 2420 + k * (84 + 4 + 32 * 8)
        out['multi_ticket'][k] = {'setup_bytes': b, 'individual_signed_tickets_bytes': k * (84 + 2420),
                                  'breakeven_bytes_vs_ed25519': math.ceil(b / (HDR + DATA + 64 - per_ra)),
                                  'breakeven_bytes_vs_mldsa': math.ceil(b / (HDR + DATA + 2420 - per_ra)),
                                  'setup_instr': m['epoch_instr']['256'] + k * m['ticket_instr']['256']}
    # fleet issuance: per-robot certificates vs one tree
    for n in (1, 16, 256, 4096):
        d = (n - 1).bit_length()
        out['fleet'][n] = {'issuer_signatures_tree': 1, 'issuer_signatures_individual': n,
                           'robot_download_tree': 64 + 2420 + 84 + 4 + 32 * d,
                           'robot_download_individual': 84 + 2420,
                           'broadcast_bytes_tree': 64 + 2420 + n * (84 + 4 + 32 * d),
                           'broadcast_bytes_individual': n * (84 + 2420)}
    # Energy per command on a LoRa SF7 link (estimate, not measured): radio TX energy from the SX1276
    # datasheet (VDD 3.3 V; 29 mA at +13 dBm on RFO, 120 mA at +20 dBm on PA_BOOST) and robot compute energy
    # from the STM32F407 datasheet (39.8 mA typical at 168 MHz, run from flash with ART, peripherals off).
    V, I_TX, I_RX = 3.3, {'+13 dBm': 0.029, '+20 dBm': 0.120}, 0.0108   # RX: LnaBoost off, band 1
    NJ_PER_CYCLE = V * 0.0398 / 168e6 * 1e9
    out['energy'] = {'assumptions': {'vdd': V, 'i_tx_A': I_TX, 'i_rx_A': I_RX, 'mcu_run_A_168MHz': 0.0398,
                                     'nJ_per_cycle': round(NJ_PER_CYCLE, 4), 'cpi': [1.0, 1.5]}, 'per_command_mJ': {}}
    for sch in SCHEMES:
        t = out['per_command'][sch]['links']['LoRa SF7/125 kHz']['airtime_ms'] / 1e3
        ins = out['per_command'][sch]['verify_instr']
        out['energy']['per_command_mJ'][sch] = {
            'robot_rx': round(V * I_RX * t * 1e3, 3),
            'sender_tx_13dBm': round(V * I_TX['+13 dBm'] * t * 1e3, 3), 'sender_tx_20dBm': round(V * I_TX['+20 dBm'] * t * 1e3, 3),
            'compute': [round(ins * c * NJ_PER_CYCLE * 1e-6, 4) for c in (1.0, 1.5)]}
    # LoRa duty cycle: EU868 sub-band 868.0-868.6 MHz at 1 percent: commands per hour at SF7
    out['lora_duty'] = {}
    for sch in SCHEMES:
        t = out['per_command'][sch]['links']['LoRa SF7/125 kHz']['airtime_ms'] / 1e3
        out['lora_duty'][sch] = round(36.0 / t, 1)
    json.dump(out, open(os.path.join(ROOT, 'results', 'links.json'), 'w'), indent=1)
    for sch, row in out['per_command'].items():
        print(sch[:30].ljust(30), row['msg_bytes'], {k[:8]: v['airtime_ms'] for k, v in row['links'].items()},
              row['STM32F4-class M4F verify_ms'])
    print({k: v for k, v in out['session'].items() if k != 'rows'})
    print(out['lora_duty'])


if __name__ == '__main__':
    main()
