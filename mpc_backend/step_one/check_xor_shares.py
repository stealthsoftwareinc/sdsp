#!/usr/bin/env python3
"""Plaintext sanity check for step_one.

The 2PC input model: each logical input is XOR-shared into two .bin
files — one for Alice, one for Bob. This script takes both shares of
both inputs (4 files total), XORs each pair to recover the plaintext
inputs, runs the same inner join on id, and verifies that the additive
output shares written by step_one sum mod 2^64 to the joined payload.

Each step_one input .bin is headerless raw row-major int64 data:
    [row-major int64 LE data]
with col 0 = XOR-share of id and cols 1.. = XOR-share of fixed-point
payload (scale = 2**20). Dimensions are provided as script args.

Usage:
    python3 check_xor_shares.py \\
        <input1_alice.bin> <input1_bob.bin> \\
        <input2_alice.bin> <input2_bob.bin> \\
        <input1_rows> <input2_rows> <input1_cols> <input2_cols> \\
        <heldout_index> <alice_out_prefix> <bob_out_prefix>

The two inputs may differ in width. When they have the same width, a single
<input_cols> in place of <input1_cols> <input2_cols> is also accepted.
"""
import struct
import sys

import numpy as np
import pandas as pd

SCALE = 20


def read_headered_i64_matrix(path: str) -> np.ndarray:
    with open(path, "rb") as f:
        header = f.read(16)
        if len(header) != 16:
            raise ValueError(f"{path}: file too short for header")
        nrows, ncols = struct.unpack("<QQ", header)
        data = f.read()

    expected_bytes = nrows * ncols * 8
    if len(data) != expected_bytes:
        raise ValueError(
            f"{path}: expected {expected_bytes} data bytes, got {len(data)}"
        )

    return np.frombuffer(data, dtype="<i8").reshape((nrows, ncols))


def read_raw_i64_matrix(path: str, nrows: int, ncols: int) -> np.ndarray:
    with open(path, "rb") as f:
        data = f.read()

    expected_bytes = nrows * ncols * 8
    if len(data) != expected_bytes:
        raise ValueError(
            f"{path}: expected {expected_bytes} data bytes, got {len(data)}"
        )

    return np.frombuffer(data, dtype="<i8").reshape((nrows, ncols))


def reconstruct_input(alice_share_path: str, bob_share_path: str,
                      nrows: int, ncols: int):
    """XOR Alice's and Bob's shares of one logical input cell-wise.

    Returns (ids, payload_int64) where ids = col 0 and payload = cols 1..
    """
    sa = read_raw_i64_matrix(alice_share_path, nrows, ncols)
    sb = read_raw_i64_matrix(bob_share_path, nrows, ncols)
    if sa.shape != sb.shape:
        raise ValueError(
            f"shape mismatch: {alice_share_path} {sa.shape} vs "
            f"{bob_share_path} {sb.shape}"
        )
    if sa.shape[1] < 2:
        raise ValueError(
            f"{alice_share_path}: need >= 2 cols (id + payload), "
            f"got {sa.shape[1]}"
        )
    full = np.bitwise_xor(sa, sb)
    return full[:, 0].astype(np.int64), full[:, 1:].astype(np.int64)


def build_expected(in1_alice, in1_bob, in2_alice, in2_bob,
                   input1_rows: int, input2_rows: int,
                   input1_cols: int, input2_cols: int):
    ids_a, vals_a = reconstruct_input(
        in1_alice, in1_bob, input1_rows, input1_cols)  # input #1
    ids_b, vals_b = reconstruct_input(
        in2_alice, in2_bob, input2_rows, input2_cols)  # input #2

    a_cols = [f"a_v{i}" for i in range(vals_a.shape[1])]
    b_cols = [f"b_v{i}" for i in range(vals_b.shape[1])]

    a_df = pd.DataFrame(vals_a, columns=a_cols)
    a_df.insert(0, "id", ids_a)
    b_df = pd.DataFrame(vals_b, columns=b_cols)
    b_df.insert(0, "id", ids_b)

    merged = (
        a_df.merge(b_df, on="id", how="inner")
        .sort_values("id")
        .reset_index(drop=True)
    )

    expected = merged.drop(columns=["id"]).to_numpy(dtype=np.int64)
    ids = merged["id"].to_numpy(dtype=np.int64)
    cols = a_cols + b_cols
    return ids, cols, expected


def drop_zero_rows(a: np.ndarray) -> np.ndarray:
    # step_one now emits N = n1 + n2 rows: the one-to-many join rows
    # scattered among all-zero blank rows. Blank rows are no-ops downstream, so
    # verification drops them from both sides.
    if a.shape[0] == 0:
        return a
    return a[np.any(a != 0, axis=1)]


def multiset_equal(a: np.ndarray, b: np.ndarray) -> bool:
    # Rows within a duplicated id come out of the oblivious sort in arbitrary
    # order, so compare the joined rows as a multiset, not positionally.
    if a.shape[0] != b.shape[0]:
        return False
    if a.shape[0] == 0:
        return True
    a2 = a[np.lexsort(a.T[::-1])]
    b2 = b[np.lexsort(b.T[::-1])]
    return np.array_equal(a2, b2)


def main():
    args = sys.argv[1:]
    if len(args) == 10:
        # Same-width form: one <input_cols> for both inputs.
        args = args[:7] + [args[6]] + args[7:]
    if len(args) != 11:
        print(
            "Usage: python3 check_xor_shares.py "
            "<input1_alice.bin> <input1_bob.bin> "
            "<input2_alice.bin> <input2_bob.bin> "
            "<input1_rows> <input2_rows> <input1_cols> <input2_cols> "
            "<heldout_index> <alice_out_prefix> <bob_out_prefix>"
        )
        sys.exit(2)

    (
        in1_alice, in1_bob,
        in2_alice, in2_bob,
        input1_rows, input2_rows, input1_cols, input2_cols,
        heldout_index,
        alice_pre, bob_pre,
    ) = args
    input1_rows = int(input1_rows)
    input2_rows = int(input2_rows)
    input1_cols = int(input1_cols)
    input2_cols = int(input2_cols)
    heldout_index = int(heldout_index)

    ids, cols, expected = build_expected(
        in1_alice, in1_bob, in2_alice, in2_bob,
        input1_rows, input2_rows, input1_cols, input2_cols)

    alice_x = read_headered_i64_matrix(alice_pre + "_X.bin")
    alice_y = read_headered_i64_matrix(alice_pre + "_y.bin")
    bob_x = read_headered_i64_matrix(bob_pre + "_X.bin")
    bob_y = read_headered_i64_matrix(bob_pre + "_y.bin")

    if alice_y.shape[1] != 1 or bob_y.shape[1] != 1:
        raise ValueError("y binary files must each have exactly 1 column")
    if alice_x.shape != bob_x.shape:
        raise ValueError(
            f"alice X shape {alice_x.shape} != bob X shape {bob_x.shape}"
        )
    if alice_y.shape != bob_y.shape:
        raise ValueError(
            f"alice y shape {alice_y.shape} != bob y shape {bob_y.shape}"
        )

    if heldout_index < 0 or heldout_index >= expected.shape[1]:
        raise ValueError("heldout_index out of range")

    # numpy int64 + wraps mod 2^64 — same as the C++ additive-share contract.
    # Blank MPC rows reconstruct to all-zero. Reassemble the joined matrix at the
    # share files' N rows (not the merge's matched-row count).
    actual_x = alice_x + bob_x
    actual_y = alice_y + bob_y

    n_out = actual_x.shape[0]
    actual = np.empty((n_out, expected.shape[1]), dtype=np.int64)
    actual[:, :heldout_index] = actual_x[:, :heldout_index]
    actual[:, heldout_index] = actual_y[:, 0]
    actual[:, heldout_index + 1:] = actual_x[:, heldout_index:]

    exp_nz = drop_zero_rows(expected)
    act_nz = drop_zero_rows(actual)

    if multiset_equal(exp_nz, act_nz):
        print(f"Binary share files are correct (multiset, {exp_nz.shape[0]} joined rows).")
        if exp_nz.shape[0]:
            decoded = exp_nz[np.lexsort(exp_nz.T[::-1])].astype(np.float64) / (1 << SCALE)
            print(pd.DataFrame(decoded, columns=cols).to_string(index=False))
    else:
        print("Binary share files are NOT correct.")
        print(f"  joined-row count: expected {exp_nz.shape[0]}, got {act_nz.shape[0]}")
        act_set = {tuple(r) for r in act_nz.tolist()}
        exp_set = {tuple(r) for r in exp_nz.tolist()}
        only_exp = [r for r in exp_nz.tolist() if tuple(r) not in act_set]
        only_act = [r for r in act_nz.tolist() if tuple(r) not in exp_set]
        if only_exp:
            print("  in expected, missing from actual:", only_exp[:10])
        if only_act:
            print("  in actual, not in expected      :", only_act[:10])
        sys.exit(1)


if __name__ == "__main__":
    main()
