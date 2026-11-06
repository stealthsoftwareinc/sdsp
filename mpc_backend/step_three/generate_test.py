#!/usr/bin/env python3
"""Generate fixed-point additive-share test cases for step_three (beta + SE).

Builds a real OLS problem: `dim` covariates X (N x dim, no constant column), an
intercept offset, and y = intercept + X beta + noise. It forms the normal
equations A = X^T X, b = X^T y and the column sums c = X^T 1, and writes
per-party additive shares of:
  - partyK.bin       = [dim, A row-major, b]   (flat int64, scale 2^20) -- the
                       layout step_two emits and step_three / step_three_plaintext
                       consume. (y^T y is NOT stored here; step_three recovers
                       it from the y shares.)
  - partyK_y.bin     = the response y          (step_one `_y.bin` matrix layout,
                       rows = N, cols = 1)
  - partyK_count.bin = [m, c...]               (step_one `_count.bin` layout;
                       m = N, since this synthetic design has no blank rows)
All are split into two random additive shares mod 2^64 (party0 + party1 ==
value), so neither file is the cleartext.

step_three always fits an intercept by bordering the system with c and m, so the
solved model has p = dim + 1 coefficients (intercept last). Having a real X, y
(with noise) gives a positive residual, so the per-coefficient standard errors
SE_j = sqrt(sigma2 * (A2^{-1})_jj), sigma2 = RSS/(N-p), RSS = y^T y - beta . b2
(A2, b2 = the bordered system) are meaningful. The printed beta/SE are computed
from the SAME fixed-point-rounded values the files decode to, so they match
step_three_plaintext.py exactly (and the 2PC step_three up to fp32 error).

Usage: python3 generate_test.py <dim> [--n-obs N] [--seed S]
                 [--party0 f] [--party1 f] [--party0-y f] [--party1-y f]
                 [--party0-count f] [--party1-count f] [--dump-cleartext]
"""
import argparse
import random
import struct

import numpy as np

S = 20
SCALE = 1 << S
MASK64 = (1 << 64) - 1


def to_i64(x: int) -> int:
    x &= MASK64
    if x >= (1 << 63):
        x -= (1 << 64)
    return x


def to_u64(x: int) -> int:
    return x & MASK64


def fx(x: float) -> int:
    return int(round(float(x) * SCALE))


def additive_share(values, rng):
    """Random 2-party additive shares mod 2^64 of each int in `values`."""
    s0, s1 = [], []
    for v in values:
        v_u64 = to_u64(int(v))
        a = rng.getrandbits(64)
        b = (v_u64 - a) & MASK64
        s0.append(to_i64(a))
        s1.append(to_i64(b))
    return s0, s1


def write_flat_i64(path, vals):
    with open(path, "wb") as f:
        for v in vals:
            f.write(struct.pack("<q", v))


def write_matrix_i64(path, rows, cols, data):
    with open(path, "wb") as f:
        f.write(struct.pack("<Q", rows))
        f.write(struct.pack("<Q", cols))
        for v in data:
            f.write(struct.pack("<q", v))


def main():
    ap = argparse.ArgumentParser(
        description="Generate fixed-point additive-share test cases for step_three.")
    ap.add_argument("dim", type=int, help="Number of covariates (no constant column; step_three adds the intercept)")
    ap.add_argument("--n-obs", type=int, default=None,
                    help="Number of observations N (default 4*dim; must be > dim)")
    ap.add_argument("--party0", default="party0.bin", help="Normal-eq share, party 0")
    ap.add_argument("--party1", default="party1.bin", help="Normal-eq share, party 1")
    ap.add_argument("--party0-y", default="party0_y.bin", help="y share, party 0")
    ap.add_argument("--party1-y", default="party1_y.bin", help="y share, party 1")
    ap.add_argument("--party0-count", default="party0_count.bin",
                    help="matched-count (m) share, party 0")
    ap.add_argument("--party1-count", default="party1_count.bin",
                    help="matched-count (m) share, party 1")
    ap.add_argument("--seed", type=int, default=None,
                    help="Optional seed. Omit for a different random case each run.")
    ap.add_argument("--dump-cleartext", action="store_true",
                    help="Print true beta and a few matrix/vector entries")
    args = ap.parse_args()

    dim = args.dim
    if dim <= 0:
        raise ValueError("dim must be positive")
    N = args.n_obs if args.n_obs is not None else 4 * dim
    if N <= dim:
        raise ValueError(f"n-obs ({N}) must be > dim ({dim})")

    rng = np.random.default_rng(args.seed)

    # `dim` = number of covariates (NO constant column). step_three always fits
    # an intercept by bordering, so the solved model has dim+1 coefficients
    # (dim slopes + intercept). The true intercept is a separate offset.
    beta_true = rng.uniform(-2.0, 2.0, size=dim)
    intercept_true = rng.uniform(-2.0, 2.0)
    X = rng.uniform(-1.0, 1.0, size=(N, dim))
    noise = rng.normal(0.0, 0.3, size=N)
    y = intercept_true + X @ beta_true + noise

    A = X.T @ X            # dim x dim
    b = X.T @ y            # dim
    c = X.sum(axis=0)      # dim   (Xᵀ1 column sums = the intercept border)

    # Fixed-point round-trip: compute the reference exactly on the values the
    # files decode to, so it matches step_three_plaintext.py / the 2PC output.
    A_fixed = [[fx(A[i, j]) for j in range(dim)] for i in range(dim)]
    b_fixed = [fx(b[i]) for i in range(dim)]
    y_fixed = [fx(v) for v in y]
    c_fixed = [fx(c[j]) for j in range(dim)]

    A_dec = np.array(A_fixed, dtype=np.float64) / SCALE
    b_dec = np.array(b_fixed, dtype=np.float64) / SCALE
    y_dec = np.array(y_fixed, dtype=np.float64) / SCALE
    c_dec = np.array(c_fixed, dtype=np.float64) / SCALE
    sy = float(y_dec.sum())

    # Bordered (dim+1) system, intercept last:  [[A, c],[cᵀ, N]] β = [b; Σy]
    A2 = np.block([[A_dec, c_dec[:, None]], [c_dec[None, :], np.array([[float(N)]])]])
    b2 = np.concatenate([b_dec, [sy]])
    beta_hat = np.linalg.solve(A2, b2)
    yty = float(y_dec @ y_dec)
    rss = max(0.0, yty - float(beta_hat @ b2))
    p = dim + 1
    sigma2 = rss / (N - p)
    se = np.sqrt(sigma2 * np.diag(np.linalg.inv(A2)))

    # Additive 2-party shares (independent RNG so neither file is cleartext).
    share_rng = random.Random(int(rng.integers(0, 1 << 63)))
    A_flat = [v for row in A_fixed for v in row]
    A0, A1 = additive_share(A_flat, share_rng)
    b0, b1 = additive_share(b_fixed, share_rng)
    y0, y1 = additive_share(y_fixed, share_rng)
    # aux = [ m, colsum(X)... ]; no blank rows in this synthetic design so m == N.
    aux0, aux1 = additive_share([N] + c_fixed, share_rng)

    write_flat_i64(args.party0, [dim] + A0 + b0)
    write_flat_i64(args.party1, [dim] + A1 + b1)
    write_matrix_i64(args.party0_y, N, 1, y0)
    write_matrix_i64(args.party1_y, N, 1, y1)
    write_flat_i64(args.party0_count, aux0)
    write_flat_i64(args.party1_count, aux1)

    print(f"Wrote {args.party0}/{args.party1} (normal eq), "
          f"{args.party0_y}/{args.party1_y} (y), and "
          f"{args.party0_count}/{args.party1_count} (aux: m=N + colsums)")
    print(f"dim={dim} covariates (+intercept), N={N}, fixed-point scale s={S}, SCALE={SCALE}")
    if args.seed is not None:
        print(f"seed={args.seed}")
    print("beta, SE (reference, dim slopes then intercept, from fixed-point inputs):")
    for bj, sj in zip(beta_hat, se):
        print(f"{float(bj): .8f}   {float(sj): .8f}")

    if args.dump_cleartext:
        print("true beta:", [float(v) for v in beta_true])
        print("first row of A (decoded):", [float(v) for v in A_dec[0]])
        print("b (decoded):", [float(v) for v in b_dec])


if __name__ == "__main__":
    main()
