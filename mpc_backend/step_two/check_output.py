#!/usr/bin/env python3
"""Plaintext check for step_two's output shares.

Each party's output file (party_compute --out) is a flat little-endian stream:
    [u64 dim][dim*dim int64 shares of X^T X, row-major][dim int64 shares of X^T y]
dim is written in the clear; the two parties' shares sum mod 2^64 to X^T X and
X^T y in fixed point (scale 2^20). This script reconstructs and decodes them and
solves (X^T X) beta = X^T y -- with no intercept; step_three adds that. Given
make_example's expected_cleartext.txt, it also compares X^T X and X^T y against
it and exits non-zero on a mismatch.

Usage:
    python3 check_output.py party0_out.bin party1_out.bin [expected_cleartext.txt]
"""
import sys

import numpy as np

SCALE = 1 << 20


def read_share(path):
    raw = np.fromfile(path, dtype="<u8")
    dim = int(raw[0])
    if raw.size != 1 + dim * dim + dim:
        raise SystemExit(f"{path}: got {raw.size} words, expected {1 + dim * dim + dim}")
    return dim, raw[1:]


def read_expected(path):
    """Pull the 'Expected X^T X' and 'Expected X^T y' blocks from make_example's file."""
    blocks, cur = {}, None
    for line in open(path):
        line = line.strip()
        if line.startswith("Expected X^T X"):
            cur = "A"
            blocks[cur] = []
        elif line.startswith("Expected X^T y"):
            cur = "b"
            blocks[cur] = []
        elif cur and line and (line[0].isdigit() or line[0] == "-"):
            blocks[cur].append([float(v) for v in line.split()])
        else:
            cur = None
    return np.array(blocks["A"]), np.array(blocks["b"]).ravel()


def main():
    if len(sys.argv) not in (3, 4):
        print(__doc__)
        sys.exit(2)
    dim0, s0 = read_share(sys.argv[1])
    dim1, s1 = read_share(sys.argv[2])
    if dim0 != dim1:
        raise SystemExit(f"dim mismatch: {dim0} vs {dim1}")

    # uint64 addition wraps mod 2^64 -- the additive-share contract.
    vals = (s0 + s1).view("<i8").astype(np.float64) / SCALE
    A = vals[:dim0 * dim0].reshape(dim0, dim0)
    b = vals[dim0 * dim0:]
    beta = np.linalg.solve(A, b)

    np.set_printoptions(precision=6, suppress=True)
    print("X^T X =")
    print(A)
    print("X^T y =")
    print(b)
    print("beta = solve(X^T X, X^T y) =")
    print(beta)

    if len(sys.argv) == 4:
        exp_A, exp_b = read_expected(sys.argv[3])
        err = max(np.abs(A - exp_A).max(), np.abs(b - exp_b).max())
        ok = err < 1e-4
        print(f"max |diff| vs {sys.argv[3]}: {err:.2e} -> {'PASS' if ok else 'FAIL'}")
        sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
