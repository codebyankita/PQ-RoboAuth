"""Assert every headline number quoted in the PQ-RoboAuth paper against the result files."""
import json, math, os
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'results')
m = json.load(open(os.path.join(R, 'mcu_counts.json')))
l = json.load(open(os.path.join(R, 'links.json')))
a = json.load(open(os.path.join(R, 'attacks.json')))
tv = json.load(open(os.path.join(R, 'test_vector.json')))
md, ed, sl = m['ml-dsa-44'], m['ed25519'], m['slh-dsa-sha2-128s']
ms = lambda ins, c: ins * c / 168e6 * 1e3
br = lambda ins, nd: [round(ms(ins, c), nd) for c in (1, 1.5)]
# robot-side cost (Table 5)
assert md['command_instr']['32'] == 17552 and md['command_instr']['200'] == 27250 and md['reject_tag_instr'] == 17490
assert md['base_verify_instr'] == 2019182 and ed['base_verify_instr'] == 1875886 and sl['base_verify_instr'] == 7141434
assert round(md['base_verify_instr'] / md['command_instr']['32']) == 115
assert round(sl['base_verify_instr'] / md['command_instr']['32']) == 407
assert round(sl['base_verify_instr'] / md['base_verify_instr'], 1) == 3.5
assert md['epoch_instr']['256'] == 2020967 and md['epoch_stack'] == 36116
assert md['epoch_instr_prefilter_256'] == 2041862
assert round(md['epoch_instr_prefilter_256'] - md['epoch_instr']['256'], -2) == 20900
assert round(100 * (md['epoch_instr_prefilter_256'] - md['epoch_instr']['256']) / md['base_verify_instr']) == 1
assert md['ticket_instr']['1'] == 26211 and md['ticket_instr']['256'] == 84716 and md['ticket_instr']['4096'] == 113964
assert round((md['ticket_instr']['4096'] - md['ticket_instr']['1']) / 12, -2) == 7300
assert md['revoke_instr'] == 3945 and md['command_stack'] == 1012 and md['ticket_stack']['256'] == 1036
assert md['boot_instr'] == 9194 and md['announce_instr'] == 14251
assert md['base_verify_stack'] == 36076 and md['sign_stack'] == 51852 and ed['sign_instr']['median'] == 675540
assert ed['base_verify_stack'] == 2172 and sl['base_verify_stack'] == 2000 and ed['sign_stack'] == 1596
assert md['sign_instr']['median'] == 5630137 and md['sign_instr']['max'] == 18229821 and md['sign_instr']['min'] == 2838503
assert md['size_verify_only'] == {'.text': 22244, '.rodata': 1512, '.bss': 2064}
assert br(md['command_instr']['32'], 2) == [0.10, 0.16] and br(md['command_instr']['200'], 2) == [0.16, 0.24]
assert br(md['reject_tag_instr'], 2) == [0.10, 0.16]
assert br(ed['base_verify_instr'], 1) == [11.2, 16.7] and br(md['base_verify_instr'], 1) == [12.0, 18.0]
assert br(sl['base_verify_instr'], 1) == [42.5, 63.8]
assert br(md['boot_instr'], 2) == [0.05, 0.08] and br(md['announce_instr'], 2) == [0.08, 0.13]
assert br(md['epoch_instr']['256'], 1) == [12.0, 18.0] and br(md['epoch_instr_prefilter_256'], 1) == [12.2, 18.2]
assert br(md['ticket_instr']['1'], 2) == [0.16, 0.23] and br(md['ticket_instr']['256'], 2) == [0.50, 0.76]
assert br(md['ticket_instr']['4096'], 2) == [0.68, 1.02] and br(md['revoke_instr'], 2) == [0.02, 0.04]
assert br(ed['sign_instr']['median'], 1) == [4.0, 6.0] and br(md['sign_instr']['median'], 1) == [33.5, 50.3]
assert br(md['sign_instr']['max'], 1) == [108.5, 162.8]
# pqm4 external numbers quoted in Section 8.1 (from the pqm4 benchmarks table, not from our runs)
assert round(2873608 / 2063096, 1) == 1.4 and round(100 * (1 - 1421623 / 2063096)) == 31
# links (Figure 3, Section 8.2)
pc = l['per_command']
get = lambda key: [v for k, v in pc.items() if k.startswith(key)][0]
ml, rob = get('ML-DSA'), get('PQ-RoboAuth')
assert ml['msg_bytes'] == 2464 and rob['msg_bytes'] == 60
L154, SIK, SF7, SF10 = '802.15.4 (250 kbit/s)', 'SiK/MAVLink (64 kbit/s)', 'LoRa SF7/125 kHz', 'LoRa SF10/125 kHz'
assert ml['links'][L154]['frames'] == 23 and round(ml['links'][L154]['airtime_ms']) == 93
assert ml['links'][SIK]['frames'] == 10 and round(ml['links'][SIK]['airtime_ms']) == 323
assert ml['links'][SF7]['frames'] == 10 and round(ml['links'][SF7]['airtime_ms'] / 1e3, 1) == 3.9
assert round(ml['links'][SF10]['airtime_ms'] / 1e3, 1) == 22.5
assert all(v['frames'] == 1 for v in rob['links'].values())
d = l['lora_duty']
dk = lambda key: [v for k, v in d.items() if k.startswith(key)][0]
assert round(dk('PQ-RoboAuth')) == 319 and round(dk('Ed25519')) == 195 and dk('ML-DSA') == 9.2 and dk('SLH') == 2.9
# energy (Table 7)
e = l['energy']['per_command_mJ']
ek = lambda key: [v for k, v in e.items() if k.startswith(key)][0]
er, em, ee, es = ek('PQ-RoboAuth'), ek('ML-DSA'), ek('Ed25519'), ek('SLH')
assert er['robot_rx'] == 4.024 and round(er['sender_tx_13dBm'], 1) == 10.8
assert [round(x, 3) for x in er['compute']] == [0.014, 0.021]
assert round(ee['robot_rx'], 2) == 6.58 and [round(x, 2) for x in ee['compute']] == [1.47, 2.20]
assert round(ee['sender_tx_13dBm'], 1) == 17.7
assert round(em['robot_rx'], 1) == 140.1 and [round(x, 2) for x in em['compute']] == [1.58, 2.37]
assert round(em['sender_tx_13dBm'], 1) == 376.1
assert round(es['robot_rx'], 1) == 448.8 and [round(x, 2) for x in es['compute']] == [5.58, 8.37]
assert round(es['sender_tx_13dBm'], 1) == 1205.2
assert round(em['robot_rx'] / em['compute'][1]) == 59 and round(em['robot_rx'] / em['compute'][0]) == 89
assert round((em['robot_rx'] + em['compute'][0]) / (er['robot_rx'] + er['compute'][0])) == 35
# session, multi-ticket and fleet
s = l['session']
assert s['setup_bytes'] == 2828 and round(s['setup_instr'] / 1e6, 2) == 2.11
assert s['breakeven_bytes_vs_mldsa'] == 2 and s['breakeven_instr_vs_mldsa'] == 2
assert s['breakeven_bytes_vs_ed25519'] == 59 and s['breakeven_instr_vs_ed25519'] == 2
mt = l['multi_ticket']
want = {'1': (2828, 2504, 59, 2, 2.11), '2': (3172, 5008, 67, 2, 2.19), '4': (3860, 10016, 81, 2, 2.36),
        '8': (5236, 20032, 110, 3, 2.70)}
for k, (b, ind, be_e, be_m, ins) in want.items():
    r = mt[k]
    assert (r['setup_bytes'], r['individual_signed_tickets_bytes'], r['breakeven_bytes_vs_ed25519'],
            r['breakeven_bytes_vs_mldsa'], round(r['setup_instr'] / 1e6, 2)) == (b, ind, be_e, be_m, ins), k
    assert r['setup_bytes'] == 64 + 2420 + int(k) * (84 + 4 + 32 * math.ceil(math.log2(256)))
f = l['fleet']
assert [f[str(n)]['robot_download_tree'] for n in (1, 16, 256, 4096)] == [2572, 2700, 2828, 2956]
assert f['4096']['robot_download_tree'] - f['4096']['robot_download_individual'] == 452
assert round(f['256']['broadcast_bytes_tree'] / 1e3, 1) == 90.5 and f['256']['broadcast_bytes_individual'] == 641024
# canonical encoding and announcement sizes (Table 2, Section 4.2)
assert len(bytes.fromhex(tv['canonical_C'])) == 53 + 4 and len(bytes.fromhex(tv['announcement_t1003'])) == 44
assert len(bytes.fromhex(tv['boot_id'])) == 16
# G3 example: one million boots
assert (1e6) ** 2 / 2 ** 129 < 2 ** -89
# protocol suite (Table 10, Appendix B)
for alg, v in a.items():
    assert v['n'] == 100 and v['passed'] == 100, alg
    assert sum(c['expected'] not in ('OK', 'NEW', 0) for c in v['cases']) == 70
    cats = {}
    for c in v['cases']:
        cats[c['category']] = cats.get(c['category'], 0) + 1
    assert cats == {'epoch': 16, 'ticket': 14, 'command': 29, 'clock': 1, 'revocation': 7, 'persistence': 5,
                    'announce': 6, 'reboot': 10, 'no-NV': 4, 'slots': 5, 'rollover': 3}, cats
# test vector (Appendix A)
assert tv['c_module_accepts'] and tv['tag'] == '1808aa2b4d1f1ade63239b13af19308b'
print('all numbers check out')
