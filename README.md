# PQ-RoboAuth

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25324687.svg)](https://doi.org/10.5281/zenodo.25324687)

Amortized post-quantum command authorization for microcontroller-class robots.

Ankita Virani, University of Colorado Boulder. Preprint, December 2026.

An offline ML-DSA-44 root signs one 64-byte epoch header per epoch that commits, through an index-bound Merkle
tree, to every command ticket in a fleet. A ticket scopes one operator on one robot by command class, hazard
ceiling, rate, time window and revocation hash. The robot derives a session key from its provisioned master key
and a random 128-bit boot identifier and checks a 16-byte HMAC-SHA256 tag on every command.

## Paper

* PDF in this repository: [`paper/PQ-RoboAuth-paper.pdf`](paper/PQ-RoboAuth-paper.pdf)
* Zenodo (preprint, v1.0): https://doi.org/10.5281/zenodo.25324687 (record: https://zenodo.org/records/25324687)
* All versions on Zenodo (always the latest): https://doi.org/10.5281/zenodo.25324685
* ResearchGate: https://www.researchgate.net/publication/419452072_PQ-RoboAuth_Amortized_Post-Quantum_Command_Authorization_for_Microcontroller-Class_Robots

## Code

* Robot-side C module: [`code/onboard/`](code/onboard/)
* Protocol test suite (100 cases x 3 root algorithms): [`code/ground/attacks.py`](code/ground/attacks.py)
* Cortex-M4 instruction counts, link and energy model, number checker: [`code/analysis/`](code/analysis/)

## Reproduce

```
cd code
./build_host.sh
python3 ground/attacks.py
python3 analysis/mcu_count.py      # about 10 minutes
python3 analysis/links.py
python3 analysis/test_vector.py
python3 analysis/check_numbers.py  # asserts every number quoted in the paper
```

Requirements: gcc, clang + ld.lld + llvm binutils (thumbv7em), Python 3.10+, `pip install unicorn cryptography`.

All robot-side numbers are instruction counts from emulation of reference C code, not cycles measured on a board.

## Cite

Ankita Virani. *PQ-RoboAuth: Amortized Post-Quantum Command Authorization for Microcontroller-Class Robots.*
Preprint, December 2026. DOI: [10.5281/zenodo.25324687](https://doi.org/10.5281/zenodo.25324687)

See also [`CITATION.cff`](CITATION.cff).

## Licence

Code: MIT ([`LICENSE`](LICENSE)). Paper: CC BY 4.0 ([`paper/LICENSE-paper.md`](paper/LICENSE-paper.md)).
Third-party code in `code/third_party/` keeps its own licence.
