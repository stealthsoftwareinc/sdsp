#!/usr/bin/env python3
"""End-to-end plaintext oracle for the OLS-over-MPC pipeline.

Takes the four XOR-share input .bin files (both parties' shares of both
logical inputs), reconstructs the plaintext inputs, performs the same
one-to-many (PK->FK) join on the id column that step_one does, then
solves the normal equations (X^T X) beta = X^T y in plaintext. This is the
ground-truth beta the full pipeline (step_one -> step_two -> step_three)
should reproduce; diff it against the beta step_three prints.

Why this matches the pipeline:
  * Blank (unmatched) rows that step_one emits are all-zero and contribute
    nothing to X^T X / X^T y, so regressing on just the matched join rows
    yields the identical normal equations.
  * X cells are fixed-point (value * 2**SCALE). In X^T X and X^T y the
    2**(2*SCALE) factor is common to both sides and cancels in the solve,
    so decoding to true floats first gives the same beta (this is exactly
    what step_three_plaintext.py does, modulo a harmless /SCALE on both).
  * step_three always fits an intercept (it borders the normal equations with
    X^T 1 and the matched count m), so we append a constant 1s column too.

Input .bin layout (matches gen_xor_shares.py / step_one):
    headerless row-major little-endian int64;
    col 0   = XOR-share of the 64-bit id,
    cols 1.. = XOR-share of fixed-point payload (value * 2**SCALE).

Joined-payload column order (matches share_io.h): [ input1 payload | input2
payload ], id dropped. The column at --y-column-index becomes y; the rest
are X, in order.

Example -- the README demo (pk.csv = input1/PK, fk.csv = input2/FK,
y = height_cm at joined-payload index 4), run from ols_regression/:
    python3 ../verify_end_to_end.py \\
        --input1-alice input1_alice.bin --input1-bob input1_bob.bin \\
        --input2-alice input2_alice.bin --input2-bob input2_bob.bin \\
        --input1-rows 20 --input2-rows 20 --input1-cols 3 --input2-cols 4 \\
        --y-column-index 4 \\
        --x-labels sun_hours,slope_deg,water_l,seed_g,intercept

Add --mpc-beta beta.txt (one float per line, e.g. combine_beta.py's stdout),
and optionally --mpc-se se.txt, to diff the pipeline's output against this
oracle and get a PASS/FAIL.
"""
import argparse
import sys

import numpy as np


def read_raw_i64(path, nrows, ncols):
    with open(path, "rb") as f:
        data = f.read()
    need = nrows * ncols * 8
    if len(data) != need:
        raise SystemExit(f"{path}: expected {need} bytes ({nrows}x{ncols} int64), "
                         f"got {len(data)}")
    return np.frombuffer(data, dtype="<i8").reshape(nrows, ncols)


def reconstruct(alice_path, bob_path, nrows, ncols):
    """XOR the two shares -> plaintext. Returns (ids_uint64, payload_int64)."""
    sa = read_raw_i64(alice_path, nrows, ncols)
    sb = read_raw_i64(bob_path, nrows, ncols)
    full = np.bitwise_xor(sa, sb)
    ids = full[:, 0].astype(np.uint64)   # 64-bit id bit-pattern
    payload = full[:, 1:].astype(np.int64)
    return ids, payload


def read_betas(path):
    """Pull one float per numeric line; skip headers like 'dim = 5' or 'beta ='."""
    vals = []
    with open(path) as f:
        for line in f:
            tok = line.strip().rstrip(",")
            try:
                vals.append(float(tok))
            except ValueError:
                continue
    return np.array(vals, dtype=np.float64)


def main():
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--input1-alice", required=True)
    ap.add_argument("--input1-bob", required=True)
    ap.add_argument("--input2-alice", required=True)
    ap.add_argument("--input2-bob", required=True)
    ap.add_argument("--input1-rows", type=int, required=True)
    ap.add_argument("--input2-rows", type=int, required=True)
    ap.add_argument("--input1-cols", type=int, required=True, help="incl. id column")
    ap.add_argument("--input2-cols", type=int, required=True, help="incl. id column")
    ap.add_argument("--y-column-index", type=int, required=True,
                    help="0-based column in the joined payload to use as y")
    ap.add_argument("--scale", type=int, default=20, help="fixed-point bits (default 20)")
    ap.add_argument("--x-labels", default=None,
                    help="comma-separated names for the X columns (after y removed)")
    ap.add_argument("--mpc-beta", default=None,
                    help="file with the pipeline's beta (one float/line) to diff against")
    ap.add_argument("--mpc-se", default=None,
                    help="file with the pipeline's SE (one float/line) to diff against "
                         "(e.g. `combine_beta.py --se ...`)")
    ap.add_argument("--atol", type=float, default=1e-2,
                    help="abs tolerance for PASS when --mpc-beta is given (default 1e-2)")
    args = ap.parse_args()

    id1, pay1 = reconstruct(args.input1_alice, args.input1_bob,
                            args.input1_rows, args.input1_cols)
    id2, pay2 = reconstruct(args.input2_alice, args.input2_bob,
                            args.input2_rows, args.input2_cols)

    scale = float(1 << args.scale)
    p1 = pay1.astype(np.float64) / scale   # input1 (PK / table-1) payload
    p2 = pay2.astype(np.float64) / scale   # input2 (FK / table-2) payload

    # step_one precondition: table-1 (PK) ids must be unique.
    ids1 = id1.tolist()
    if len(set(ids1)) != len(ids1):
        print("WARNING: input1 (PK/table-1) ids are NOT unique -- step_one's join "
              "precondition is violated and the MPC result is undefined.",
              file=sys.stderr)

    # One-to-many join: each input2 row whose id is in input1 yields one row
    # [ input1 payload | input2 payload ].
    pk = {}
    for k, row in zip(ids1, p1):
        pk.setdefault(k, row)               # ids assumed unique; first wins
    joined_rows = [np.concatenate([pk[k], p2[j]])
                   for j, k in enumerate(id2.tolist()) if k in pk]
    if not joined_rows:
        raise SystemExit("no rows matched on id -- nothing to regress")
    joined = np.vstack(joined_rows)
    m, ncols = joined.shape
    print(f"matched join rows: {m}   joined payload cols: {ncols}")

    yidx = args.y_column_index
    if not (0 <= yidx < ncols):
        raise SystemExit(f"--y-column-index {yidx} out of range [0,{ncols})")
    y = joined[:, yidx]
    X = np.delete(joined, yidx, axis=1)

    # step_three always fits an intercept (it borders the normal equations with
    # X^T 1 and the matched count m). Mirror that by appending a constant column
    # of 1s over the matched rows; it becomes the last coefficient.
    n_slopes = X.shape[1]
    X = np.column_stack([X, np.ones(X.shape[0])])

    # Normal equations, mirroring step_two/step_three: (X^T X) beta = X^T y.
    A = X.T @ X
    b = X.T @ y
    try:
        beta = np.linalg.solve(A, b)
        method = "solve(X^T X, X^T y)"
    except np.linalg.LinAlgError:
        beta, *_ = np.linalg.lstsq(X, y, rcond=None)
        method = "lstsq fallback (X^T X singular)"
    cond = np.linalg.cond(A)
    print(f"method: {method}   cond(X^T X) = {cond:.3e}")
    if cond > 1e8:
        print("  NOTE: X^T X is ill-conditioned; fixed-point MPC beta may differ "
              "noticeably from this float oracle.", file=sys.stderr)

    labels = (args.x_labels.split(",") if args.x_labels
              else [f"x{i}" for i in range(n_slopes)] + ["intercept"])
    if len(labels) != X.shape[1]:
        raise SystemExit(f"--x-labels has {len(labels)} names, X has {X.shape[1]} cols")

    # Per-coefficient standard errors (single source of truth, shared with
    # step_three.cpp and step_three_plaintext.py): RSS via the normal-equation
    # identity (clamped, matching the circuit), sigma2 = RSS/(N-p),
    # SE_j = sqrt(sigma2 * (A^{-1})_jj).  p = #X columns; here N = m matched rows.
    p = X.shape[1]
    se = np.full(p, np.nan)
    if m > p:
        try:
            rss = max(0.0, float(y @ y) - float(beta @ b))
            sigma2 = rss / (m - p)
            se = np.sqrt(sigma2 * np.diag(np.linalg.inv(A)))
        except np.linalg.LinAlgError:
            print("  NOTE: X^T X singular; cannot compute standard errors.",
                  file=sys.stderr)
    else:
        print(f"  NOTE: N={m} <= p={p}; standard errors undefined (df<=0).",
              file=sys.stderr)

    print("\nexpected beta, SE (ground truth):")
    for lab, v, s in zip(labels, beta, se):
        print(f"  {lab:<32} beta={v: .6f}  SE={s: .6f}")

    if args.mpc_beta:
        mpc = read_betas(args.mpc_beta)
        if mpc.shape != beta.shape:
            raise SystemExit(f"--mpc-beta has {mpc.size} numeric values, "
                             f"expected {beta.size}")
        diff = np.abs(mpc - beta)
        print("\nMPC beta vs oracle:")
        for lab, e, a in zip(labels, beta, mpc):
            print(f"  {lab:<32} oracle={e: .6f}  mpc={a: .6f}  |diff|={abs(a - e):.2e}")
        maxerr = float(diff.max())

        se_maxerr = 0.0
        if args.mpc_se:
            mpc_se = read_betas(args.mpc_se)
            if mpc_se.shape != se.shape:
                raise SystemExit(f"--mpc-se has {mpc_se.size} numeric values, "
                                 f"expected {se.size}")
            print("\nMPC SE vs oracle:")
            for lab, e, a in zip(labels, se, mpc_se):
                print(f"  {lab:<32} oracle={e: .6f}  mpc={a: .6f}  |diff|={abs(a - e):.2e}")
            if np.isnan(se).any():
                # SE is undefined (df<=0 or singular X^T X) — comparing to the MPC
                # output is meaningless, so don't let NaN silently force a FAIL.
                print("  NOTE: oracle SE undefined (NaN); skipping the SE PASS/FAIL gate.",
                      file=sys.stderr)
                se_maxerr = 0.0
            else:
                se_maxerr = float(np.abs(mpc_se - se).max())

        ok = maxerr <= args.atol and se_maxerr <= args.atol
        print(f"\nmax |beta diff| = {maxerr:.2e}"
              + (f"   max |SE diff| = {se_maxerr:.2e}" if args.mpc_se else "")
              + f"  (tol {args.atol:.0e}) -> {'PASS' if ok else 'FAIL'}")
        sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
