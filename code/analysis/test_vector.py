"""Fixed test vector for the session-key derivation and the command tag (Appendix A).
Recomputed by an independent Python implementation and checked against the C module."""
import hashlib, hmac, json, os, struct, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'ground'))
import ra_ground as g

K_r = bytes(range(32))
fleet, robot = b'FLEET001', b'ROBOT-A1'
boot = bytes(range(0x10, 0x20))             # 16-byte boot_id (from the TRNG in a real boot)
epoch = 7
t = g.Ticket(robot, 11, 501, 0x7F, 2, 20, 1000, 29800, rev_secret=bytes([0xAA]) * 32, salt=bytes([0x55]) * 16)
leaf = t.body()
L0 = hashlib.sha256(b'\x00' + struct.pack('<I', 0) + leaf).digest()
Ks = hmac.new(K_r, b'RAK1' + fleet + struct.pack('<I', epoch) + boot + L0, hashlib.sha256).digest()
hdr = struct.pack('<IIBBH', 11, 1, 3, 1, 4)
data = bytes.fromhex('0a0b0c0d')
C = b'RAC1' + bytes([1]) + fleet + struct.pack('<I', epoch) + robot + boot + hdr + data
tag = hmac.new(Ks, C, hashlib.sha256).digest()[:16]
out = {'K_r': K_r.hex(), 'fleet_id': fleet.hex(), 'robot_id': robot.hex(), 'boot_id': boot.hex(), 'epoch': epoch,
       'ticket': leaf.hex(), 'leaf_hash_index0': L0.hex(), 'K_s': Ks.hex(), 'wire_header': hdr.hex(),
       'data': data.hex(), 'canonical_C': C.hex(), 'tag': tag.hex()}
# cross-check with the C module: single-ticket tree, the robot must accept the vector command
root = g.RootKey(1)
ep = g.Epoch(root, fleet, epoch, 1000, 29800, [t])
nv = g.Persist()
r = g.Robot(robot, fleet, root.pk, K_r, 1, persist=nv, now=1000, nonce=boot)
assert r.boot_id == boot
assert r.epoch(ep, 1001) == 'OK' and r.ticket(ep, 0, 1002) == 'OK'
assert r.command(hdr + data + tag, 1003) == 'OK'
out['c_module_accepts'] = True
ann = r.announce(1003)
out['announcement_t1003'] = ann.hex()
out['prefilter_tag'] = g.prefilter_tag(K_r, robot, ep.hdr).hex()
out['epoch_header_ed25519_tree'] = ep.hdr.hex()
json.dump(out, open(os.path.join(g.ROOT, 'results', 'test_vector.json'), 'w'), indent=1)
print(json.dumps(out, indent=1))
