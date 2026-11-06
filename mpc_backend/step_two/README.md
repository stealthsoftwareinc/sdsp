# Two-party computation for `X^T X` and `X^T y`

This project implements a minimal end-to-end 2PC protocol in C++ for computing

- `A = X^T X`
- `b = X^T y`

from additively secret-shared inputs, using Beaver-style preprocessing and TCP communication between two processes that can run on different machines.

It is intentionally small and self-contained:

- C++17
- BSD sockets for networking
- no MPC framework dependency
- offline preprocessing from a trusted dealer
- additive sharing over the ring `Z_(2^64)`
- fixed-point arithmetic with 20 fractional bits
- local approximate truncation after each secret matrix product, following the SecureML style

## What is implemented

The online phase computes two products that share the same left multiplicand `X^T`:

- `X^T * X`
- `X^T * y`

So the code uses a **correlated Beaver triple** layout:

- one random mask `A` for `X^T`
- one random mask `B_x` for `X`
- one random mask `B_y` for `y`
- corresponding products `C_x = A * B_x` and `C_y = A * B_y`

This saves one opening of the large `X^T` term versus doing the two matrix products independently.

## Fixed-point convention

All values are stored as raw `uint64_t` ring elements, but interpreted as signed two's-complement fixed-point numbers with

- scale `S = 20`
- `SCALE = 2^20`

So a real number `r` is encoded as approximately `round(r * 2^20)`.

After a matrix product, the result has doubled scale, so each party locally truncates its own share by 20 bits. This matches the non-interactive truncation style used in SecureML.

## File formats

### Input share for `X`

Binary, little-endian:

- `uint64_t rows`
- `uint64_t cols`
- `rows * cols` values in row-major order

This matches

- `m n {m*n uint64_t}`

format.

### Input share for `y`

Binary, little-endian:

- `uint64_t rows`
- `uint64_t cols` where `cols = 1`
- `rows` values

This matches

- `m 1 {m uint64_t}`

format.

So `y` is stored on disk as an `m x 1` column vector, which makes the
header consistent with matrix-style printing/parsing code.

### Triple share file

Binary, little-endian:

- 4-byte ASCII magic: `CBT1`
- `uint64_t version = 1`
- `uint64_t x_rows`
- `uint64_t x_cols`
- share of `A` with shape `(x_cols, x_rows)`  i.e. mask for `X^T`
- share of `B_x` with shape `(x_rows, x_cols)`
- share of `C_x = A * B_x` with shape `(x_cols, x_cols)`
- share of `B_y` with shape `(x_rows)`
- share of `C_y = A * B_y` with shape `(x_cols)`

All matrix payloads are row-major.

`x_rows` and `x_cols` are the capacity of the triple share. They may match the
online `X` shape exactly, or they may be public upper bounds generated ahead of
time. If the online `X` and `y` shares are smaller than the triple capacity,
`party_compute` pads those shares with local zero shares, runs the full Beaver
multiplication against the full triple, and then crops the output back to the
online `X` column count. Do not slice a larger triple file by hand: `C_x` and
`C_y` are products over the full inner dimension, so simple slicing is
not a valid smaller triple.

### Output share file

The output is the normal-equation share layout that step_three reads (as does
`step_three/step_three_plaintext.py`, which additionally takes step_one's
`_y.bin` and `_count.bin` shares):

- `uint64_t dim` (in the clear)
- `dim * dim` values for `A = X^T X` in row-major order
- `dim` values for `b = X^T y`

The Python checkers read the shares as `int64_t`, which is fine (because the on-disk bytes are identical).

## Build

```bash
cmake -S . -B build
cmake --build build -j
```

This produces:

- `build/party_compute`
- `build/dealer_triples`
- `build/make_example`

## Online run

### Party 0

Party 0 listens.

```bash
./build/party_compute \
  --party 0 \
  --port 9000 \
  --x-share example/party0_X.bin \
  --y-share example/party0_y.bin \
  --triples example/party0_triples.bin \
  --out example/party0_out.bin \
  --verbose
```

### Party 1

Party 1 connects to Party 0.

```bash
./build/party_compute \
  --party 1 \
  --host 127.0.0.1 \
  --port 9000 \
  --x-share example/party1_X.bin \
  --y-share example/party1_y.bin \
  --triples example/party1_triples.bin \
  --out example/party1_out.bin \
  --verbose
```

## Dealer preprocessing

To generate correlated Beaver triples for a real dataset with `m` rows and `n` columns:

```bash
./build/dealer_triples \
  --x-rows m \
  --x-cols n \
  --out0 triples_party0.bin \
  --out1 triples_party1.bin
```

Give `triples_party0.bin` to party 0 and `triples_party1.bin` to party 1.
After these files have been distributed, Charlie is not part of the online
`party_compute` run; only Alice and Bob connect to each other.

The dimensions may be exact, or they may be a public upper bound. The
one-to-many join upstream emits one padded row per input row (hiding the match
count), so the post-join `X` has `input1_rows + input2_rows` rows -- size the
capacity to at least that sum, plus the public `X` column count. The online inputs must not
exceed these dimensions. Smaller inputs are handled by zero-padding inside
`party_compute`, with extra work proportional to the triple capacity.

## Small example

Generate a complete test instance:

```bash
./build/make_example --out-dir example
```

This writes:

- `example/party0_X.bin`
- `example/party1_X.bin`
- `example/party0_y.bin`
- `example/party1_y.bin`
- `example/party0_triples.bin`
- `example/party1_triples.bin`
- `example/expected_cleartext.txt`

The plaintext example is:

```text
X =
[ 1.00   2.00 ]
[ 0.50  -1.50 ]
[ 2.00   0.25 ]
[-0.75   1.25 ]

y =
[ 1.50 ]
[-0.50 ]
[ 2.25 ]
[ 0.75 ]
```

Expected decoded outputs:

```text
X^T X =
[ 5.8125  0.8125 ]
[ 0.8125  7.8750 ]

X^T y =
[ 5.1875 ]
[ 5.2500 ]
```

And the solution of `(X^T X) beta = (X^T y)` is approximately:

```text
beta[0] = 0.810979
beta[1] = 0.582994
```

## Example end-to-end test

Terminal 1:

```bash
./build/make_example --out-dir example
./build/party_compute \
  --party 0 \
  --port 9000 \
  --x-share example/party0_X.bin \
  --y-share example/party0_y.bin \
  --triples example/party0_triples.bin \
  --out example/party0_out.bin
```

Terminal 2:

```bash
./build/party_compute \
  --party 1 \
  --host 127.0.0.1 \
  --port 9000 \
  --x-share example/party1_X.bin \
  --y-share example/party1_y.bin \
  --triples example/party1_triples.bin \
  --out example/party1_out.bin
```

Then verify with [`check_output.py`](check_output.py), which reconstructs
`X^T X` and `X^T y` from the two output shares, solves for beta (no intercept —
step_three adds that), and compares against `expected_cleartext.txt`:

```bash
python3 check_output.py example/party0_out.bin example/party1_out.bin example/expected_cleartext.txt
```

It ends with `PASS`, and beta should be close to:

```text
0.810979
0.582994
```

## Security and engineering notes

- This is a semi-honest implementation.
- The preprocessing dealer is trusted.
- Communication is plain TCP with no TLS or authentication.
- The implementation is designed for Linux-like systems with BSD sockets.
- Randomness is taken from `/dev/urandom` when available, with `std::mt19937_64` fallback.
- Arithmetic is modulo `2^64`, so users should keep feature magnitudes, labels, and dataset dimensions in a range where fixed-point overflow is acceptable for their workload.

## Why this structure

In this case, a normal-equation precomputation is simpler than pulling in a full MPC framework. Three ideas shape it:

1. use additive sharing over a fixed-point ring,
2. do matrix Beaver multiplication first and then truncate each output share locally,
3. reuse the same left-mask across `X^T X` and `X^T y` through correlated triples.

That is exactly what this code does.

