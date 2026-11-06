# step_three — secure OLS via Cholesky on additive shares

Two-party MPC that takes per-party additive shares of an OLS
normal-equation system `(XᵀX, Xᵀy)` (the output of **step_two**) and solves
for `β` via Cholesky decomposition followed by forward / backward
substitution. The protocol runs in single-precision float (IEEE-754 32-bit)
on garbled circuits, with int64 fixed-point inputs (scale = 2²⁰) converted
to floats inside the circuit.

Shared circuit code (TLS bring-up, `Int64ToFloat`, the Cholesky solver with
the full-rank flag, the share readers) lives in
[`step_three_common.h`](step_three_common.h); [`step_three.cpp`](step_three.cpp)
holds the I/O and `main`.

## Full-rank detection

Cholesky assumes `XᵀX` is symmetric positive definite, i.e. `X` has full
column rank. `solve_beta_cholesky` accumulates a `Bit` flag over the diagonal
pivots — `full_rank` is false iff some pivot `≤ ε` (default `1e-3`), which is
exactly the rank-deficiency (singular `XᵀX`) condition. The `sqrt`/division run
obliviously, so the circuit always completes; when `full_rank` is `0`, `β` is
not trustworthy (it degrades to NaN/inf). step_three does not reveal
`full_rank` to either party: it is written as an XOR share (byte 0 of each
party's output file), and `combine_beta.py` prints `full_rank: <0|1>` when it
recombines the two files.

## Inputs

### Normal equations

Each party's `.bin` is a flat little-endian `int64` stream (step_two layout,
**unchanged** — `yᵀy` is *not* stored here):

```
[0]               = dim (n)
[1 .. n²]         = XᵀX matrix (row-major), shares mod 2⁶⁴
[n² + 1 .. n² + n]= Xᵀy vector, shares mod 2⁶⁴
```

The two parties' files together reconstruct the true `XᵀX` and `Xᵀy` under
modular addition.

### y shares

step_three additionally reads step_one's per-party `<prefix>_y.bin` directly
(routed past step_two), in step_one's matrix layout:

```
[u64 num_rows = N][u64 num_cols = 1][N × int64 y-shares]
```

`N` is read from this header and is public — it is step_one's padded output row
count `n₁ + n₂`, not the number of observations (the matched count `m` arrives
separately, as a share in `<prefix>_count.bin`; see below). `step_three` reconstructs
`y` in-circuit and forms `yᵀy = Σ yᵢ²` for the residual sum of squares — sourcing
`yᵀy` from step_one (rather than re-deriving it in step_two) keeps the
normal-equation layout untouched. `yᵀy`, `Xᵀy` and `XᵀX` are the same
Σ-of-products bilinear form, so they
share the fixed-point scale `2²⁰` and decode with the same `Int64ToFloat(·, 20)`.

## Intercept (always fitted)

step_three **always** fits an intercept. step_two still emits the `dim×dim`
system; step_three borders it into `(dim+1)`:

```
[[XᵀX, Xᵀ1],[1ᵀX, m]] · β = [Xᵀy; 1ᵀy]
```

using the column sums `Xᵀ1` and matched count `m` from `<prefix>_count.bin`
(layout `[m, colsum(X)…]`) and `1ᵀy = Σy` from the y shares. The intercept is the
last coefficient — no constant input column is needed, and step_two is unchanged.

## Standard errors

With `A' = X'ᵀX'` the bordered system, `β = A'⁻¹b'`, matched-row count `m` and
`p = dim + 1` (covariates + intercept):

```
RSS    = max(0, yᵀy − βᵀb')              (A'β = b' collapses βᵀX'ᵀX'β → βᵀb';
                                          clamp guards fp32 cancellation on a tight fit)
σ̂²     = RSS / (m − p)                    (m secret → oblivious in-circuit divide)
SE_j   = sqrt( σ̂² · (A'⁻¹)_jj )
```

`m` (the true observation count) arrives as a share in `<prefix>_count.bin` and
is reconstructed in-circuit — never revealed — so `/(m−p)` is an oblivious divide
rather than a division by the public padded `N`. `diag(A⁻¹)` is read off the
Cholesky factor without forming the full inverse: with `A = L Lᵀ` and `M = L⁻¹`
(lower-triangular, via forward substitution), `(A⁻¹)_jj = Σ_i M_ij² =
‖column j of M‖²`.

## Build

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release \
    -Demp-tool_DIR=/path/to/emp-tool/build \
    -Demp-ot_DIR=/path/to/emp-ot/build \
    -Demp-sh2pc_DIR=/path/to/emp-sh2pc/build
cmake --build build -j
```

`emp-sh2pc::emp-sh2pc` transitively brings in `emp-ot` and `emp-tool`, and the
emp packages don't register themselves with CMake, so all three build trees
from the root README's Prerequisites are passed explicitly (omit them only for
a system install under `/usr/local`). Produces `build/step_three`.

## step_three — solve β + standard errors

### Generate test case

```bash
python3 generate_test.py 4 --seed 1
```

Builds a real OLS system: `dim` covariates `X` (no constant column), an intercept
offset, `y = intercept + Xβ + noise`, forms the normal equations, and writes
per-party random additive shares of the normal equations (`party0.bin` /
`party1.bin`), the responses (`party0_y.bin` / `party1_y.bin`), and the aux file
(`party0_count.bin` / `party1_count.bin` = `[m, colsum(X)…]`, here `m = N`). The
solved model has `dim+1` coefficients (slopes + intercept). `--n-obs N` overrides
the observation count
(default `4·dim`, must exceed `dim`). Prints the reference `β, SE` computed from
the same fixed-point-rounded values the files decode to. Other dims work too
(the dim is read from the file header at runtime).

### Plaintext sanity check (step_three-only oracle)

```bash
python3 step_three_plaintext.py party0.bin party1.bin party0_y.bin party1_y.bin \
    party0_count.bin party1_count.bin
```

Reconstructs `(XᵀX, Xᵀy, y)` and prints `β, SE` in NumPy — the isolated solve
the 2PC output should reproduce.

### Run

```bash
./build/step_three 1 12345 party0.bin party0_y.bin party0_count.bin & \
./build/step_three 2 12345 party1.bin party1_y.bin party1_count.bin
```

Argv: `<party:1|2> <port> <normal_eq_share> <y_share> <count_share> [alice_host] [tls_cert tls_key tls_ca]`.
`count_share` is step_one's `<prefix>_count.bin` (layout `[m, colsum(X)…]`): the
secret matched-row count `m` (SE df) plus the intercept border `Xᵀ1`.
`alice_host` defaults to `127.0.0.1`. The full-rank flag, `β` and `SE` are
written as **XOR shares** to `beta_share_alice.bin` / `beta_share_bob.bin` —
neither party learns them alone. Output layout — the 2n coefficient statistics
are n interleaved `(β_j, SE_j)` pairs (row-major over the n×2 result table), each
value an XOR share (the two parties' bytes/words XOR to the cleartext):

```
[ full_rank : 1 byte ][ (β_0,SE_0), (β_1,SE_1), … , (β_{n-1},SE_{n-1}) ]  (n × u32 fp32 pairs)
```

Reconstruct by XOR-ing the two files per bit (β to stdout, SE to stderr; pass
`--se` to swap so SE goes to stdout):

```bash
python3 ../ols_regression/combine_beta.py beta_share_alice.bin beta_share_bob.bin
```

The program ends with `Number of AND gates: <n>`. Adding the standard errors
roughly doubles the linear-algebra AND count of the β-only build (the explicit
`L⁻¹` is another ≈n³/6 fp32 multiplies + ≈n² divides, plus n sqrts), on top of
the `N` int64→float conversions for the `yᵀy` accumulation.

## Cross-machine

Append Alice's IP as the host argument; step_three listens as ALICE and
connects as BOB. The channel is a plain, unencrypted NetIO unless all three TLS
PEM paths (`cert key ca`) are supplied, which turns on mTLS.

```bash
# host A (Alice):
./build/step_three 1 12345 party0.bin party0_y.bin party0_count.bin
# host B (Bob):
./build/step_three 2 12345 party1.bin party1_y.bin party1_count.bin <A's IP>
```
