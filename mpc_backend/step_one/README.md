# step_one — private payload join → additive shares

Two-party MPC pipeline that runs an oblivious **one-to-many (PK→FK) equi-join**
on a shared 64-bit `id` column and emits the joined payload as 64-bit additive
shares (one share file per party). **Table 1** (the first logical input) is the
unique/PK side; **table 2** (the second input) is the many/FK side — its ids may
repeat, and each matching table-2 row gets its own output row carrying table 1's
payload. Built on [emp-sh2pc](https://github.com/emp-toolkit/emp-sh2pc) (the
BooleanContext `SH2PCSession` API) plus raw
[emp-ot](https://github.com/emp-toolkit/emp-ot) for the payload moves — see the
root [README](../README.md) §Prerequisites for the pinned emp commits.

> **Precondition:** ids in **table 1 must be unique**. Table 2 ids may repeat.
> (Duplicates on both sides would be a many-to-many join, out of scope.) The
> data is secret, so this is a contract, not checked in-circuit.

Each logical input table is **XOR-secret-shared** between the parties — neither
side holds either plaintext. The join keeps the payload off the garbling path
(the **GC-keys / OT-payload hybrid**, see [`hybrid_join.h`](hybrid_join.h)):

- **ids** become garbled composite keys `(id<<1)|src` over the `SH2PCSession`.
  All comparisons and control bits run in the garbled circuit and are exported
  as XOR-shares via `sess.reveal(bit, XOR)` (a free Y2B).
- **payload** never touches the garbler: it stays XOR secret-shared (1 bit per
  wire, not a 128-bit label) and is moved only by string-OT conditional
  swaps/selects over the **same** channel as the garbled circuit — no second
  port, and the OT inherits whatever encryption that channel provides (mTLS when
  PEM paths are given, otherwise none).

This shrinks the live payload state ~100× vs. garbling the payload; the garbled
cost is keys-only. This OT-payload hybrid is the path the orchestrator uses.

## What it does

Each party reads only its own two XOR-share `.bin` files. The two join tables
may have different payload column counts and different row counts.

Pipeline:

1. Reconstruct each row's `id` in the garbled circuit (XOR of the two parties'
   id shares) and form the composite key `(id<<1)|src`; the payload stays
   XOR-shared off-circuit.
2. **Sort-merge join.** Sort the tagged union of both tables (N = n₁+n₂ rows)
   by `(id, src)` — a Batcher network whose compare-swaps are GC key comparisons
   driving OT payload swaps — so each id's block holds the unique table-1 row
   (if any) followed by all table-2 rows with that id. A log-depth segmented
   scan fills table 1's payload down each block; a table-2 row is a *match* iff a
   table-1 row of the same id sits above it.
3. **Blank and emit.** Output all N rows: a matched table-2 row carries
   `(table-1 payload, table-2 payload)`; every other row is blanked to zero.
   Matched-row **positions** stay hidden (blanks are interspersed obliviously),
   but the join **size** m (number of matched rows) is opened to both parties —
   see below.
4. Convert each 64-bit cell of the joined payload from its XOR share to a pair of
   64-bit **additive** shares via a streamed OT-based B2A — Alice + Bob ≡ payload
   (mod 2⁶⁴). Written to disk per party.

The output is **N = n₁ + n₂ rows**, mostly all-zero blanks with the real join
rows (one per matched table-2 row) scattered among them. The downstream forms
`XᵀX`/`Xᵀy` by summing over rows, so blank rows are no-ops and the aggregates
equal those of the exact join. Cost is one payload-carrying bitonic sort,
O(N log²N); no O(n₁·n₂) matching. The join size m (matched-row count) is
reconstructed from its two additive shares and **printed to both parties**; the
*positions* of the matched rows are never revealed.

Compile-time constants in [`share_io.h`](share_io.h): `value_bits = 64` (payload
cell width) and `scale = 20` (fixed-point scale; payload doubles pre-rounded to
`int64_t` via `ldexp(v, 20)`). The `id` width is 64, set at the call site.

## Input bin format

```
[ row-major int64 LE: num_rows × num_cols values ]   (headerless)
```

Col 0 of each share is the `id` share; cols `1..num_cols-1` are the fixed-point
payload share. `num_rows`/`num_cols` are passed as command-line args, not read
from the file. Each logical input is XOR-shared as:

```
L1 = L1_alice ^ L1_bob          (logical input #1, "table 1")
L2 = L2_alice ^ L2_bob          (logical input #2, "table 2")
```

| Party | share of L1           | share of L2           |
|-------|-----------------------|-----------------------|
| Alice | `<prefix1>_alice.bin` | `<prefix2>_alice.bin` |
| Bob   | `<prefix1>_bob.bin`   | `<prefix2>_bob.bin`   |

Both shares of one logical input must have the same shape; the two logical
inputs may differ in width and row count.

## Build

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release \
    -Demp-tool_DIR=/path/to/emp-tool/build \
    -Demp-ot_DIR=/path/to/emp-ot/build \
    -Demp-sh2pc_DIR=/path/to/emp-sh2pc/build
cmake --build build -j
```

Produces `build/step_one`. emp-sh2pc is header-only; the `-D*_DIR` flags
point at the pinned emp **build trees** (root README §Prerequisites). A system
install works too, but a stale old-API `/usr/local` install will not compile.

## Argv

```
step_one <party:1|2> <port> <input1_share> <input2_share> <output_prefix> <y_column_index> <input1_rows> <input2_rows> <input1_cols> <input2_cols> [alice_host] [tls_cert tls_key tls_ca]
```

- `party` — `1` = Alice (listener), `2` = Bob (connector)
- `port` — the network port; the garbled circuit **and** the OT-payload moves share it (no second port)
- `input1_share` / `input2_share` — *this party's* shares of logical inputs #1 / #2
- `output_prefix` — basename for this party's share / matrix outputs
- `y_column_index` — 0-based column of the joined payload to extract as `y`
- `input{1,2}_rows` / `input{1,2}_cols` — public dims (cols include the id column)
- `alice_host` — optional; Alice's address, which Bob connects to (default `127.0.0.1`)
- `tls_*` — optional explicit PEM paths (cert, key, ca); all three ⇒ mTLS, omitted ⇒ plain unencrypted NetIO

### Run (single host)

With the shares of the root README's toy tables (see the next section) —
[`pk.csv`](../pk.csv) as input #1 (20 rows × 3 cols, unique ids) and
[`fk.csv`](../fk.csv) as input #2 (20 rows × 4 cols) — taking joined-payload
column 4 (`height_cm`) as `y`:

```bash
./build/step_one 1 12345 input1_alice.bin input2_alice.bin alice 4 20 20 3 4 &
./build/step_one 2 12345 input1_bob.bin   input2_bob.bin   bob   4 20 20 3 4
```

Both parties print `Join size (matched rows): 10`. The join is one-to-many:
plots 20, 60 and 130 each have two plantings, so each yields two output rows
carrying that plot's payload; the ten plantings whose ids are not plots are
blanked.

### Generating test inputs from a CSV

[`gen_xor_shares.py`](gen_xor_shares.py) splits one CSV (`id,v0,v1,…`; `id`
parsed as int64, payload doubles scaled by `2²⁰`) into the XOR-share pair:

```bash
python3 gen_xor_shares.py --pk ../pk.csv input1    # → input1_alice.bin, input1_bob.bin
python3 gen_xor_shares.py      ../fk.csv input2    # → input2_alice.bin, input2_bob.bin
```

Alice's share is drawn from `os.urandom`; Bob's = `plaintext ^ alice_share`.
`--pk` marks table 1: the script sees the plaintext, so it checks the
precondition above (unique ids) and warns if it is violated.

## Output files

Per party, given prefix `<p>` (e.g. `alice` or `bob`):

| File | Format |
|------|--------|
| `<p>_shares.csv` | text. First line `<num_rows> <num_cols>`; rows are comma-separated `int64_t` shares. Per-cell sum mod 2⁶⁴ across the two parties = the joined-payload cell. |
| `<p>_X.bin` | binary. Header = two `uint64_t` (`num_rows`, `num_cols`). Body = row-major `int64_t`. The joined payload minus the `y` column. |
| `<p>_y.bin` | binary, same header, `num_cols = 1`. The chosen `y` column. |
| `<p>_count.bin` | binary, headerless `int64_t` stream `[m, colsum(X)…]`: an additive share of the matched-row count `m`, then an additive share of each `X` column's sum (`Xᵀ1`, in `_X.bin` column order). step_three uses it for the intercept and the standard errors' degrees of freedom. |

`num_rows = n₁ + n₂` regardless of how many ids match, so the output size leaks
only the public table sizes. The join size m (matched-row count) **is** opened:
the program prints `Join size (matched rows): <m>` to both parties (their two
additive shares of m summed mod 2⁶⁴); the matched rows' *positions* remain
hidden. It then prints `Number of AND gates: <n>` (depends only on the input
shapes), a deterministic sanity check.

## Verification

```bash
python3 check_xor_shares.py \
    input1_alice.bin input1_bob.bin \
    input2_alice.bin input2_bob.bin \
    <input1_rows> <input2_rows> <input1_cols> <input2_cols> \
    <y_column_index> <alice_out_prefix> <bob_out_prefix>
```

For the `pk.csv` / `fk.csv` run above:

```bash
python3 check_xor_shares.py \
    input1_alice.bin input1_bob.bin \
    input2_alice.bin input2_bob.bin \
    20 20 3 4 \
    4 alice bob
```

`check_xor_shares.py` reconstructs ground truth by XOR-ing Alice's and Bob's
shares of each logical input, does the one-to-many join in pandas, and diffs the
summed additive output shares. Because the output carries `n₁ + n₂` rows with
the join rows in a data-independent (scrambled) order, it drops all-zero rows
from both sides and compares the rest as a **multiset**, printing
`... correct (multiset, <k> joined rows).` on success.

The two inputs may have different widths; when they have the same width, a
single `<input_cols>` in place of `<input1_cols> <input2_cols>` also works. To
check the final β rather than step_one's output, use
[`../verify_end_to_end.py`](../verify_end_to_end.py), which works straight from
the four input share bins.
