#!/usr/bin/env python3
"""Reconstruct β (and per-coefficient SE) from step_three's XOR-share outputs.

step_three writes β, its standard errors, and the full-rank flag as XOR secret
shares — neither party learns them alone. Each beta_share_<party>.bin is:

    [1 byte full_rank share][n interleaved (β, SE) u32 bit-share pairs]

i.e. β_0, SE_0, β_1, SE_1, …, β_{n-1}, SE_{n-1} — one (coefficient, standard
error) pair per coefficient, row-major over the n×2 result table. XOR the two
parties' files per bit to recover the cleartext β and SE.

Usage:
    python3 combine_beta.py beta_share_alice.bin beta_share_bob.bin [--se]

Prints `full_rank: <0|1>` to stderr. By default prints one β coefficient per
line to stdout (so `... > beta.txt` captures just the β floats for
verify_end_to_end.py --mpc-beta); the matching SE goes to stderr. With --se the
stdout/stderr roles swap (SE to stdout, for --mpc-se), so each statistic can be
piped independently.
"""
import argparse
import struct
import sys


def main():
    ap = argparse.ArgumentParser(description="Reconstruct β/SE from XOR shares.")
    ap.add_argument("alice", help="beta_share_alice.bin")
    ap.add_argument("bob", help="beta_share_bob.bin")
    ap.add_argument("--se", action="store_true",
                    help="print SE to stdout (and β to stderr) instead of the default")
    args = ap.parse_args()

    with open(args.alice, "rb") as fa:
        a = fa.read()
    with open(args.bob, "rb") as fb:
        b = fb.read()
    if len(a) != len(b) or len(a) < 1 or (len(a) - 1) % 4 != 0:
        print("share files have mismatched or malformed sizes", file=sys.stderr)
        sys.exit(1)

    words = (len(a) - 1) // 4
    if words % 2 != 0:
        print(f"expected an even word count (n interleaved β/SE pairs), got "
              f"{words}; is this a legacy β-only file?", file=sys.stderr)
        sys.exit(1)
    n = words // 2

    full_rank = a[0] ^ b[0]
    va = struct.unpack("<%dI" % words, a[1:])
    vb = struct.unpack("<%dI" % words, b[1:])

    def f32(i):
        bits = va[i] ^ vb[i]
        return struct.unpack("<f", struct.pack("<I", bits))[0]

    beta = [f32(2 * i) for i in range(n)]
    se = [f32(2 * i + 1) for i in range(n)]

    print("full_rank:", full_rank, file=sys.stderr)
    primary, secondary = (se, beta) if args.se else (beta, se)
    sec_label = "beta" if args.se else "SE"
    for v in primary:
        print(v)
    for v in secondary:
        print(f"{sec_label}: {v}", file=sys.stderr)


if __name__ == "__main__":
    main()
