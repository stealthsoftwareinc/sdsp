"""Cleartext step_three oracle: normal equations (+ y and aux shares) -> beta, SE.

Validates the step_three solve in isolation. Reads the SAME per-party share
files step_three consumes:
  - partyK.bin        = [dim, XtX row-major, Xty]   (flat int64, scale 2^20)
  - partyK_y.bin      = the response y              (step_one `_y.bin` layout)
  - partyK_count.bin  = [m, colsum(X)...]           (flat int64: matched count
                        m, then Xt1 column sums scale 2^20)
reconstructs everything and reproduces step_three's statistics exactly, so the
2PC output (combine_beta.py) can be diffed against it.

step_three ALWAYS fits an intercept: it borders the normal equations with the
column sums c = Xt1 and the matched count m, so the solved model is

    A2 = [[A, c],[c^T, m]],   b2 = [b; sum(y)],   beta = A2^{-1} b2   (dim+1)
    RSS    = max(0, yty - beta . b2)
    sigma2 = RSS / (m - p),   p = dim + 1
    SE_j   = sqrt(sigma2 * (A2^{-1})_jj)          (intercept is the last coef)

Usage:
    python3 step_three_plaintext.py party0.bin party1.bin \
        party0_y.bin party1_y.bin party0_count.bin party1_count.bin
"""
import struct
import sys
import numpy as np

S = 20
SCALE = 1 << S


def read_flat(path):
    with open(path, "rb") as f:
        data = f.read()
    if len(data) % 8 != 0:
        raise ValueError(f"{path}: file size is not a multiple of 8 bytes")
    return np.array(struct.unpack("<" + "q" * (len(data) // 8), data), dtype=np.int64)


def read_party_file(path):
    vals = read_flat(path)
    dim = int(vals[0])
    expected = 1 + dim * dim + dim
    if len(vals) != expected:
        raise ValueError(f"{path}: got {len(vals)} int64, expected {expected}")
    A = vals[1:1 + dim * dim].reshape(dim, dim)
    b = vals[1 + dim * dim:]
    return dim, A, b


def read_matrix_file(path):
    """step_one matrix layout: [u64 rows][u64 cols][row-major int64]."""
    with open(path, "rb") as f:
        rows = struct.unpack("<Q", f.read(8))[0]
        cols = struct.unpack("<Q", f.read(8))[0]
        data = f.read()
    n = rows * cols
    if len(data) != n * 8:
        raise ValueError(f"{path}: expected {n} int64 ({rows}x{cols}), got {len(data)//8}")
    vals = np.array(struct.unpack("<" + "q" * n, data), dtype=np.int64)
    return rows, cols, vals.reshape(rows, cols)


def combine_shares(x0, x1):
    return (x0.astype(np.uint64) + x1.astype(np.uint64)).view(np.int64)


def main():
    if len(sys.argv) != 7:
        print(f"usage: python {sys.argv[0]} party0.bin party1.bin "
              "party0_y.bin party1_y.bin party0_count.bin party1_count.bin")
        sys.exit(1)
    p0, p1, yp0, yp1, cp0, cp1 = sys.argv[1:7]

    dim0, A0, b0 = read_party_file(p0)
    dim1, A1, b1 = read_party_file(p1)
    if dim0 != dim1:
        raise ValueError(f"dimension mismatch: {dim0} vs {dim1}")
    dim = dim0

    yr0, yc0, ys0 = read_matrix_file(yp0)
    yr1, yc1, ys1 = read_matrix_file(yp1)
    if (yr0, yc0) != (yr1, yc1) or yc0 != 1:
        raise ValueError("y share shape mismatch / not a single column")

    aux0, aux1 = read_flat(cp0), read_flat(cp1)
    if len(aux0) != dim + 1 or len(aux1) != dim + 1:
        raise ValueError(f"count/aux files must hold 1+dim ({dim+1}) int64")

    A = combine_shares(A0, A1).astype(np.float64) / SCALE
    b = combine_shares(b0, b1).astype(np.float64) / SCALE
    y = combine_shares(ys0[:, 0], ys1[:, 0]).astype(np.float64) / SCALE
    aux = combine_shares(aux0, aux1)
    m = float(aux[0])                                  # matched count (raw)
    c = aux[1:].astype(np.float64) / SCALE             # Xt1 column sums (scale 2^20)
    sy = float(y.sum())

    # Bordered (dim+1) system, intercept last.
    A2 = np.block([[A, c[:, None]], [c[None, :], np.array([[m]])]])
    b2 = np.concatenate([b, [sy]])
    beta = np.linalg.solve(A2, b2)

    yty = float(y @ y)
    rss = max(0.0, yty - float(beta @ b2))
    p = dim + 1
    sigma2 = rss / (m - p)
    se = np.sqrt(sigma2 * np.diag(np.linalg.inv(A2)))

    print("dim =", dim, "(+intercept)")
    print("m   =", int(m))
    print("beta, SE = (dim slopes then intercept)")
    for bj, sj in zip(beta, se):
        print(f"{float(bj): .8f}   {float(sj): .8f}")


if __name__ == "__main__":
    main()
