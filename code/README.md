# PQ-RoboAuth: code and results

Reproduces every number in the paper.

```
./build_host.sh                     # host libraries (PQClean signers, robot module for tests)
python3 ground/attacks.py           # 100-case protocol suite x 3 root algorithms -> results/attacks.json, attacks.csv
python3 analysis/mcu_count.py       # Cortex-M4 instruction counts (Unicorn) -> results/mcu_counts.json  (~10 min)
python3 analysis/links.py           # link budget and break-even model -> results/links.json
python3 analysis/test_vector.py     # Appendix A test vector, checked against the C module -> results/test_vector.json
python3 analysis/make_case_table.py # Appendix B rows -> results/appendix_cases.tex
python3 analysis/check_numbers.py   # asserts every headline number quoted in the paper
```

Requirements: gcc, clang + ld.lld + llvm binutils (thumbv7em target), Python 3.10+, `pip install unicorn cryptography`.

| Path | What |
|---|---|
| `onboard/roboauth.c/.h` | Robot-side verifier (C99, no heap) |
| `onboard/sha256.c`, `mcu_rt.c` | SHA-256 and a minimal bare-metal runtime |
| `ground/ra_ground.py` | Fleet root, epoch trees, tickets, commands, ctypes binding |
| `ground/attacks.py` | Attack and correctness suite |
| `analysis/` | M4 counting, link model, number checker |
| `third_party/` | PQClean ML-DSA-44 and SLH-DSA-SHA2-128s (public domain / CC0), Monocypher 4 (BSD-2 / CC0) |

Instruction counts are from emulation of reference C code, not cycles on a board (paper, Sections 7 and 9).
The NV block (`ra_persist`, including the 512-byte revocation bitmap) must be committed atomically and protected against
rollback by the platform. `ra_boot` takes 16 bytes from the platform's hardware random number generator as the boot id.
`ra_nv_fault_inject` is a test hook that makes persistent commits fail (used by cases R08 to R12).

Licence: MIT for our code; third-party code keeps its own licence (see `third_party/LICENCE.md`).
