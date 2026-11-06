#!/usr/bin/env python3
"""Split a CSV into two XOR-secret-shares: one for Alice, one for Bob.

This matches the 2PC input model: each logical input is shared so that
*neither* party can read it locally. Alice gets one share, Bob the
other; the two XOR together to the plaintext. step_one then
XORs them on Integer wires inside the MPC circuit.

Output bin layout:

    [row-major int64 LE data]

Col 0 of the (reconstructed) matrix is the int64 id; remaining cols
are payload values scaled by 2**SCALE. The row/column dimensions are
passed to step_one as command-line arguments.

Usage:
    python3 gen_xor_shares.py <input.csv> <output_prefix>

writes <output_prefix>_alice.bin (Alice's share) and
       <output_prefix>_bob.bin   (Bob's share).
"""
import csv
import os
import struct
import sys

SCALE = 20


def csv_to_int64_matrix(path: str):
    rows = []
    with open(path) as f:
        reader = csv.reader(f)
        next(reader)  # header
        for r in reader:
            if not r:
                continue
            row = [int(r[0])]
            for v in r[1:]:
                row.append(int(round(float(v) * (1 << SCALE))))
            rows.append(row)
    if not rows:
        raise ValueError(f"{path}: no data rows after header")
    ncols = len(rows[0])
    for i, r in enumerate(rows):
        if len(r) != ncols:
            raise ValueError(f"{path}: row {i} has {len(r)} cols, expected {ncols}")
    return rows, ncols


def _as_signed64(v: int) -> int:
    v &= (1 << 64) - 1
    if v & (1 << 63):
        v -= (1 << 64)
    return v


def write_bin(path: str, mat, ncols: int):
    with open(path, "wb") as f:
        for row in mat:
            for v in row:
                f.write(struct.pack("<q", _as_signed64(v)))


def main():
    args = [a for a in sys.argv[1:] if a != "--pk"]
    pk = "--pk" in sys.argv[1:]
    if len(args) != 2:
        print("Usage: python3 gen_xor_shares.py [--pk] <input.csv> <output_prefix>")
        print("  --pk: this is the join PK side (input1); warn if the id column "
              "(col 0) has duplicate values.")
        sys.exit(2)

    csv_path, out_prefix = args[0], args[1]
    mat, ncols = csv_to_int64_matrix(csv_path)
    nrows = len(mat)

    # The share generator sees the plaintext, so it can check the PK contract the
    # in-circuit join relies on (input1 ids must be unique). Only meaningful for
    # the PK side, so it is opt-in via --pk.
    if pk:
        ids = [row[0] for row in mat]
        ndup = nrows - len(set(ids))
        if ndup:
            print(f"WARNING: --pk set but the id column (col 0) of {csv_path} has "
                  f"{ndup} duplicate value(s); the one-to-many join requires input1 "
                  f"(PK side) ids to be unique, else results are silently wrong.",
                  file=sys.stderr)

    # Alice's share is random; Bob's share = plaintext ^ Alice's share.
    alice_share = [
        [int.from_bytes(os.urandom(8), "little", signed=True) for _ in range(ncols)]
        for _ in range(nrows)
    ]
    bob_share = [
        [(mat[i][j] ^ alice_share[i][j]) for j in range(ncols)] for i in range(nrows)
    ]

    for i in range(nrows):
        for j in range(ncols):
            assert (alice_share[i][j] ^ bob_share[i][j]) == mat[i][j], (i, j)

    write_bin(out_prefix + "_alice.bin", alice_share, ncols)
    write_bin(out_prefix + "_bob.bin", bob_share, ncols)
    print(f"wrote {out_prefix}_alice.bin and {out_prefix}_bob.bin "
          f"({nrows} rows x {ncols} cols)")


if __name__ == "__main__":
    main()
