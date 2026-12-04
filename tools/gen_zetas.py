#!/usr/bin/env python3
"""Prints the ML-DSA NTT constants used by MLDSA65Verifier.sol.

zetas[k] = 1753^bitrev8(k) mod q (FIPS 204, Appendix B), 4 big-endian bytes each.
"""

Q = 8380417


def bitrev8(k):
    return int(f"{k:08b}"[::-1], 2)


zetas = [pow(1753, bitrev8(k), Q) for k in range(256)]
assert zetas[1:5] == [4808194, 3765607, 3761513, 5178923]  # FIPS 204, Appendix B
print("ZETAS = hex\"" + "".join(f"{z:08x}" for z in zetas) + "\"")
print("INV_N =", pow(256, -1, Q))
