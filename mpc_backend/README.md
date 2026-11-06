# Secure two-party OLS pipeline

Two computing parties, Alice and Bob, jointly fit an OLS regression — the
coefficient vector `β` from `(X^T X) β = X^T y`, plus per-coefficient standard
errors — over the join of two tables that neither of them sees. Whoever holds a
table XOR-secret-shares it, so each party holds one share of each table (two
input files per party); the tables are joined on a 64-bit `id` column inside the
MPC, and `β` and the standard errors come out as XOR shares too. A third party
(Charlie) acts as a trusted offline dealer for the multiplication triples used
by the online MPC.

The pipeline runs in four stages:

| Stage              | Code lives in   | Purpose                                                                  |
|--------------------|-----------------|--------------------------------------------------------------------------|
| `step_one`     | `step_one/`     | Alice + Bob privately join XOR-shared binary inputs on `id` and produce additive shares of `X, y` |
| `step_two_preprocess` | `ols_regression/charlie.py`, `step_two/` | Charlie/dealer generates correlated Beaver triples for the online phase  |
| `step_two`         | `step_two/`     | Alice + Bob compute shares of `X^T X` and `X^T y` over TCP               |
| `step_three`       | `step_three/`   | Alice + Bob reconstruct `β` + per-coefficient standard errors from the shared normal equations (+ step_one's `y` shares for `yᵀy`) |

The orchestrator [`ols_regression/ols_regression.py`](ols_regression/ols_regression.py) drives all four stages on each party.

## Prerequisites

- **C++17 compiler** — Apple Clang or GCC.
- **CMake** ≥ 3.25 — required to **build emp-toolkit** (emp-tool's `CMakeLists.txt` mandates 3.25). This backend's own components are happy with less (`step_one`/`step_three`: ≥ 3.21, `step_two`: ≥ 3.16). Ubuntu 22.04's apt cmake is 3.22.1 — too old; see the emp-toolkit install note for how to get a newer one.
- **Python** ≥ 3.6 (the orchestrator and `charlie.py` use only the standard library; the `match` statement was rewritten as `if/elif` so 3.6+ is enough). The plaintext checkers — `verify_end_to_end.py`, `step_two/check_output.py`, `step_three/step_three_plaintext.py`, `step_three/generate_test.py`, and `step_one/check_xor_shares.py` (which also needs pandas) — need **NumPy**: `sudo apt-get install -y python3-numpy python3-pandas` or `pip3 install numpy pandas`.
- **emp-toolkit** (`emp-tool`, `emp-ot`, `emp-sh2pc`) — used by `step_one` and `step_three`. As of 2026-06 `emp-toolkit` `main` is the three-layer `runtime`/`ir`/`circuits` rewrite with the C++20 **BooleanContext** API: typed `Int_T`/`UInt_T`/`Float_T` values over an `SH2PCSession`, no global `setup_semi_honest`/`emp::Integer`. This project was ported to that API. Pin the commits it was last built and verified against (2026-06-23) — `emp-toolkit` `main` still moves fast, so don't blindly track the tip:
  ```bash
  # 1. System dependencies (OpenSSL, pkg-config, build tools)
  wget https://raw.githubusercontent.com/emp-toolkit/emp-readme/main/scripts/install.py
  python3 install.py --deps

  # 2. CMake >= 3.25 (emp-tool requires it). Ubuntu 22.04's apt cmake is 3.22 — too old.
  #    NOTE: step 1 (install.py) installs the apt cmake at /usr/bin/cmake, which shadows a
  #    snap install (snap's /snap/bin is last on PATH), so REMOVE the apt cmake first.
  #    Skip this whole step on Ubuntu 24.04+ (apt cmake is 3.28) or if `cmake --version` >= 3.25.
  sudo apt-get remove -y cmake
  sudo snap install cmake --classic
  hash -r                                    # forget the cached /usr/bin/cmake path
  cmake --version                            # sanity-check: must report >= 3.25
  #    (alternative without snap: sudo apt-get install -y python3-pip && sudo pip3 install "cmake>=3.25"
  #     — installs to /usr/local/bin, which precedes /usr/bin so it wins without removing apt cmake)

  # 3. emp-toolkit, pinned by commit (build tool -> ot -> sh2pc, in dependency order),
  #    each configured out-of-source into ./build (in-source builds are rejected).
  #    The emp packages don't register themselves with CMake, so emp-ot and emp-sh2pc
  #    are pointed at their dependencies' build trees explicitly (EMP_HINTS).
  git clone https://github.com/emp-toolkit/emp-tool.git  && git -C emp-tool  checkout 2ea73a31c54091bd15979ff884e24fa77c3f9673
  git clone https://github.com/emp-toolkit/emp-ot.git    && git -C emp-ot    checkout 842da83d4f4835de588fb3438090651c37452986
  git clone https://github.com/emp-toolkit/emp-sh2pc.git && git -C emp-sh2pc checkout c71f9816bcc0755ea55c4dd98624079920d9f4f6
  EMP_HINTS="-Demp-tool_DIR=$PWD/emp-tool/build -Demp-ot_DIR=$PWD/emp-ot/build"
  for d in emp-tool emp-ot emp-sh2pc; do
    cmake -S "$d" -B "$d/build" $EMP_HINTS && cmake --build "$d/build" -j
  done
  ```
  (`install.py`'s `--tool/--ot/--sh2pc` flags clone with `git clone --branch` — which can't take a commit hash — and still use the old in-source `cmake . && make`; hence the explicit clone + checkout + out-of-source build above.)
  emp-sh2pc is header-only. `step_one` and `step_three` resolve all three from these **build trees** — pass `-Demp-tool_DIR=<…>/emp-tool/build -Demp-ot_DIR=<…>/emp-ot/build -Demp-sh2pc_DIR=<…>/emp-sh2pc/build` when configuring each stage (see [Build](#build)); no system install is required. If you'd rather have `find_package` resolve them from `/usr/local`, append `&& sudo cmake --install "$d/build"` to the loop.
- **OpenSSL** (linked transitively by emp-toolkit). On macOS: `brew install openssl`.

`step_two` is self-contained C++17 + BSD sockets and has **no** emp-toolkit dependency.

## Build

For the shipped toy example, the setup script does the full local build, stages
the binaries into `ols_regression/bin/`, and generates the raw XOR-share inputs
that the orchestrator expects. Point it at the emp build trees from
[Prerequisites](#prerequisites) (omit the three variables only if you ran the
optional `sudo cmake --install`):

```bash
EMP_TOOL_DIR=/path/to/emp-tool/build \
EMP_OT_DIR=/path/to/emp-ot/build \
EMP_SH2PC_DIR=/path/to/emp-sh2pc/build \
./setup_example.sh
```

After that, skip to [Run the demo](#run-the-demo).

### Manual build

Each of the three C++ components has its own CMake project. Build them out-of-source, then drop the resulting executables into `ols_regression/bin/` where the orchestrator looks for them.

```bash
# The two emp-sh2pc stages resolve emp from the build trees pinned in
# Prerequisites (otherwise find_package picks up a stale system install).
# Point these at wherever you cloned/built emp-tool/ot/sh2pc; omit if you ran
# the optional `sudo cmake --install` and want /usr/local instead.
EMP="-Demp-tool_DIR=/path/to/emp-tool/build \
     -Demp-ot_DIR=/path/to/emp-ot/build \
     -Demp-sh2pc_DIR=/path/to/emp-sh2pc/build"

# step_one (emp-sh2pc)
cmake -S step_one -B step_one/build $EMP
cmake --build step_one/build -j

# step_three (emp-sh2pc)
cmake -S step_three -B step_three/build $EMP
cmake --build step_three/build -j

# step_two (pure C++17, no emp dependency; produces dealer_triples + party_compute + make_example)
cmake -S step_two -B step_two/build
cmake --build step_two/build -j

# Stage the binaries the orchestrator expects
mkdir -p ols_regression/bin
cp step_one/build/step_one      ols_regression/bin/
cp step_three/build/step_three      ols_regression/bin/
cp step_two/build/dealer_triples        ols_regression/bin/
cp step_two/build/party_compute         ols_regression/bin/
cp step_two/build/make_example          ols_regression/bin/
```

After this, `ls ols_regression/bin/` should show the five executables the
orchestrator needs: `step_one`, `step_two`'s `dealer_triples` +
`party_compute` + `make_example`, and `step_three`.

## Run the demo

The demo runs a one-to-many (PK→FK) join followed by OLS on a small
community-garden dataset shipped at the backend root:

- [`pk.csv`](pk.csv) — table 1 / PK side: 20 garden plots with unique ids
  `10, 20, …, 200` and payload columns `sun_hours, slope_deg`.
- [`fk.csv`](fk.csv) — table 2 / FK side: 20 plantings with payload columns
  `water_l, seed_g, height_cm`. Ten plantings sit on seven plots (plots 20, 60
  and 130 have two each); the other ten carry ids that are not plots, so the
  join blanks them. The first rows show both cases:

```
id,water_l,seed_g,height_cm
15,0.7,2.65,25.1        ← no plot 15: blanked
20,2.0,2.66,35.1        ← plot 20
20,4.6,0.46,32.0        ← plot 20 again (one-to-many)
35,4.6,0.27,23.7        ← no plot 35: blanked
…
```

Table 1 must be the unique/PK side: its ids must be unique (a contract, not
checked in-circuit — the ids are secret). Table 2's ids may repeat.

The joined payload is `[sun_hours slope_deg | water_l seed_g height_cm]`
(table-1 payload then table-2 payload, id dropped), so **`height_cm` is
joined-payload index 4** (`--y-column-index 4`) and
X = `[sun_hours, slope_deg, water_l, seed_g]`; step_three adds the intercept.
`height_cm` was generated as
`4 + 2.5·sun_hours − 0.6·slope_deg + 1.8·water_l + 3.2·seed_g` plus Gaussian
noise (σ = 1), so the fit lands near those coefficients with meaningful standard
errors (10 observations, 5 coefficients, 5 residual degrees of freedom).

### 1. Split each table into XOR shares

The orchestrator runs in XOR-input mode: neither party ever sees a CSV. Whoever
holds a table splits it into two XOR shares, each uniformly random on its own.
From `ols_regression/` (`setup_example.sh` already ran this step):

```bash
python3 ../step_one/gen_xor_shares.py --pk ../pk.csv input1   # table 1 / PK
python3 ../step_one/gen_xor_shares.py      ../fk.csv input2   # table 2 / FK
```

`--pk` marks the PK side: since the splitter sees the plaintext, it checks that
table 1's ids are unique and warns if they are not. Omit it for table 2, whose
ids may repeat.

Each party then holds one share of each table — **two input files per party**:

| Party | share of table 1 (`pk.csv`) | share of table 2 (`fk.csv`) |
|-------|-----------------------------|-----------------------------|
| Alice | `input1_alice.bin`          | `input2_alice.bin`          |
| Bob   | `input1_bob.bin`            | `input2_bob.bin`            |

In this single-host demo all four files sit in `ols_regression/`, but each
party's command below reads only its own two. The share files are headerless raw
binary; the table dimensions are public metadata passed on the command line
(`--input{1,2}-rows` / `--input{1,2}-cols`, counting the id column), not read
from the files.

### 2. Run the pipeline (three terminals)

The join emits one padded output row per input row and blanks the non-matches
instead of revealing where they are, so the post-join `X` has
`input1-rows + input2-rows = 40` rows (not the 10 matched rows); the blank rows
are zero and cancel out of `XᵀX`/`Xᵀy`. (The join *size* is opened: step_one
prints `Join size (matched rows): 10`.) The orchestrator derives the post-join
dimensions from the input metadata (`x-rows = input1-rows + input2-rows`,
`x-cols = (input1-cols-1) + (input2-cols-1) - 1 = 4`), so you don't pass
`--x-rows`/`--x-cols`; they remain optional overrides for sizing a larger public
upper-bound triple.

Open **three terminals**, each `cd`'d into `ols_regression/`.

> **macOS note:** the default Charlie port `5000` collides with the AirPlay Receiver. Either pass an alternate port (e.g. `5001`) or disable AirPlay in System Settings → General → AirDrop & Handoff.

**Terminal 1 — Charlie (triple dealer):**
```bash
python3 charlie.py 5001
```

**Terminal 2 — Alice:**
```bash
python3 ols_regression.py --pid 1 --port 12345 --name alice \
    --input1-share input1_alice.bin --input2-share input2_alice.bin \
    --input1-rows 20 --input2-rows 20 --input1-cols 3 --input2-cols 4 \
    --y-column-index 4 \
    --charlie-ip 127.0.0.1 --charlie-port 5001
```

**Terminal 3 — Bob:**
```bash
python3 ols_regression.py --pid 2 --port 12345 --name bob \
    --input1-share input1_bob.bin --input2-share input2_bob.bin \
    --input1-rows 20 --input2-rows 20 --input1-cols 3 --input2-cols 4 \
    --y-column-index 4 \
    --charlie-ip 127.0.0.1 --charlie-port 5001
```

Each party's output ends with `ols_regression finished successfully.` step_three writes β **and per-coefficient standard errors** as XOR shares to `beta_share_alice.bin` / `beta_share_bob.bin` (neither party learns them alone); reconstruct with `python3 combine_beta.py beta_share_alice.bin beta_share_bob.bin` (β to stdout, SE to stderr; `--se` swaps).

Within fixed-point precision (≈1e-4), β and SE should be (intercept last):

```
              beta        SE
sun_hours    2.4593    0.1443
slope_deg   -0.7534    0.1277
water_l      1.6281    0.2979
seed_g       3.3014    0.5454
intercept    5.1705    2.4035
```

(The estimates differ from the generating coefficients because of the noise;
the plaintext oracle below reproduces exactly this fit.)

### 3. Verify against the plaintext oracle

[`verify_end_to_end.py`](verify_end_to_end.py) reconstructs the plaintext inputs
from all four share bins, repeats the same PK→FK join, and solves the normal
equations `(XᵀX)β = Xᵀy` in plaintext — the ground-truth β the pipeline should
reproduce (blank rows are all-zero and drop out of `XᵀX`/`Xᵀy`).

Print the oracle β on its own:

```bash
python3 ../verify_end_to_end.py \
    --input1-alice input1_alice.bin --input1-bob input1_bob.bin \
    --input2-alice input2_alice.bin --input2-bob input2_bob.bin \
    --input1-rows 20 --input2-rows 20 --input1-cols 3 --input2-cols 4 \
    --y-column-index 4 --x-labels sun_hours,slope_deg,water_l,seed_g,intercept
```

`--x-labels` names every coefficient, including the trailing intercept that
step_three always fits (omit it to get `x0, x1, …, intercept`).

Or diff the pipeline's output automatically: combine step_three's two XOR-share
files into `beta.txt` / `se.txt` (one float per line), then pass `--mpc-beta`
(and optionally `--mpc-se`):

```bash
python3 combine_beta.py beta_share_alice.bin beta_share_bob.bin > beta.txt
python3 combine_beta.py beta_share_alice.bin beta_share_bob.bin --se > se.txt
python3 ../verify_end_to_end.py \
    --input1-alice input1_alice.bin --input1-bob input1_bob.bin \
    --input2-alice input2_alice.bin --input2-bob input2_bob.bin \
    --input1-rows 20 --input2-rows 20 --input1-cols 3 --input2-cols 4 \
    --y-column-index 4 --x-labels sun_hours,slope_deg,water_l,seed_g,intercept \
    --mpc-beta beta.txt --mpc-se se.txt
```

It prints a per-coefficient `|diff|` for β (and SE when `--mpc-se` is given) and a
PASS/FAIL against `--atol` (default `1e-2`). Small differences (≈1e-4 here) are
expected from the 2⁻²⁰ fixed-point encoding and step_three's fp32 arithmetic.

For your own data the only changes are the row/column counts, the
`--y-column-index`, and — for non-integer or composite join keys (e.g. a pair of
string columns) — hashing the key to a 64-bit integer id first, identically in
both tables so they stay joinable. The backend itself only requires a 64-bit
integer id in column 0 of each input CSV.

## Run modes: `--mode`

`--mode` (default `tied`) controls whether triples are produced during the live
Alice/Bob run or ahead of it:

- `tied` (default) - the demo above: all stages in one invocation, with Charlie
  online alongside Alice and Bob.
- `split-preprocess` - locally run `bin/dealer_triples` once, write
  `triples_party0.bin` and `triples_party1.bin`, then exit. It needs only the
  public input dimensions.
- `split-online` - later, run `step_one`/`step_two`/`step_three` from the saved
  triples, with no contact to Charlie (so `--charlie-*` are not needed).

Split mode lets the triple files be generated and distributed before Alice and
Bob come online; the triples are sized the same either way.

**Phase 1 - `split-preprocess`** (run once from `ols_regression/`, wherever
`bin/dealer_triples` is staged). No share files are read yet, so only the public
row/col counts are needed:

```bash
python3 ols_regression.py --mode split-preprocess \
    --input1-rows 20 --input2-rows 20 --input1-cols 3 --input2-cols 4
```

This writes `triples_party0.bin` and `triples_party1.bin`. Send
`triples_party0.bin` to Alice and `triples_party1.bin` to Bob before the online
phase.

**Phase 2 - `split-online`** (later, Alice and Bob only; uses the saved
`triples_party{0,1}.bin`, no Charlie):

```bash
# Alice
python3 ols_regression.py --mode split-online --pid 1 --port 12345 --name alice \
    --input1-share input1_alice.bin --input2-share input2_alice.bin \
    --input1-rows 20 --input2-rows 20 --input1-cols 3 --input2-cols 4 \
    --y-column-index 4

# Bob
python3 ols_regression.py --mode split-online --pid 2 --port 12345 --name bob \
    --input1-share input1_bob.bin --input2-share input2_bob.bin \
    --input1-rows 20 --input2-rows 20 --input1-cols 3 --input2-cols 4 \
    --y-column-index 4
```

The orchestrator uses fixed intermediate filenames, and generated input, triple,
intermediate, and output files are not deleted automatically.

## Distributed run (each party on its own host)

The same orchestrator runs across three hosts when you point Bob at Alice with `--alice-ip` and point both clients at Charlie's IP. Charlie needs no extra configuration: it binds `0.0.0.0`.

**Two machines (the common case):** co-locate Charlie with Alice on host A and
put Bob on host B. Run `charlie.py` on host A; Alice reaches it at
`--charlie-ip 127.0.0.1` while Bob uses `--charlie-ip <A's IP>`. Bob still
connects to Alice at `--alice-ip <A's IP>` on port 12345 (see
[Network requirements](#network-requirements)). Per-host build: clone/build the
pinned emp trees and run the [Manual build](#manual-build) on each machine (the
binaries link emp statically, so the staged `ols_regression/bin/` is
self-contained once built).

**On Charlie's host:**
```bash
python3 charlie.py 5001
```

**On Alice's host** (Alice listens for Bob; she ignores `--alice-ip` so the value is irrelevant):
```bash
python3 ols_regression.py --pid 1 --port 12345 --name alice \
    --input1-share input1_alice.bin --input2-share input2_alice.bin \
    --input1-rows <INPUT1_ROWS> --input2-rows <INPUT2_ROWS> --input1-cols <INPUT1_COLS> --input2-cols <INPUT2_COLS> \
    --y-column-index <Y_COL> \
    --charlie-ip <CHARLIE_IP> --charlie-port 5001
```

**On Bob's host** (Bob is the connector for `step_one`, `step_two`, and `step_three`):
```bash
python3 ols_regression.py --pid 2 --port 12345 --name bob \
    --input1-share input1_bob.bin --input2-share input2_bob.bin \
    --input1-rows <INPUT1_ROWS> --input2-rows <INPUT2_ROWS> --input1-cols <INPUT1_COLS> --input2-cols <INPUT2_COLS> \
    --y-column-index <Y_COL> \
    --charlie-ip <CHARLIE_IP> --charlie-port 5001 \
    --alice-ip <ALICE_IP>
```

When Alice and Bob are in the same VPC/subnet, use the **private** IPs — same effect, less latency, no NAT.

TLS is opt-in: unless all three PEM paths (`cert`, `key`, `ca`) are passed on
the command line, the parties talk over a **plain, unencrypted NetIO** on
`--port`. To encrypt cross-host traffic, provision a certificate/key pair
yourself, or run the optional helper from the operator/orchestrator machine:

```bash
scripts/setup_distributed_tls.sh \
    --alice <ALICE_SSH_HOST> \
    --bob <BOB_SSH_HOST> \
    --ssh-key ~/.ssh/<key.pem>
```

By default this creates a fresh local self-signed certificate under
`.distributed_tls/`, copies `cert.pem` and `key.pem` to
`/home/ubuntu/sdsp_tls/` on Alice and Bob, and prints the TLS arguments to add
to both party commands (supplying all three switches turns on mTLS):

```bash
--tls-cert /home/ubuntu/sdsp_tls/cert.pem \
--tls-key /home/ubuntu/sdsp_tls/key.pem \
--tls-ca /home/ubuntu/sdsp_tls/cert.pem
```

The helper is for demos: it installs the **same** self-signed certificate and
key on both parties, so the certificate encrypts the channel but does not tell
Alice and Bob apart, and it connects over SSH with `StrictHostKeyChecking=no`.
For a real deployment, issue each party its own certificate from a CA you
control.

### Network requirements

| Direction        | Port  | Stage(s)                                 |
|------------------|-------|------------------------------------------|
| Bob → Alice      | 12345 | `step_one`, `step_two`, `step_three` |
| Alice → Charlie  | 5001  | `step_two_preprocess`                    |
| Bob → Charlie    | 5001  | `step_two_preprocess`                    |

`step_one` runs both its garbled circuit and its OT-payload moves over the
single channel on `--port` — no second port, and the OT inherits whatever
encryption that channel provides (mTLS when PEM paths are given, otherwise
none). Bob reaches Alice at `--alice-ip`.

Bob never accepts inbound traffic — security groups can be tight.

**Getting β + SE at the end.** step_three writes a per-host XOR share of β and
the per-coefficient standard errors (`beta_share_alice.bin` on Alice,
`beta_share_bob.bin` on Bob). Copy both to one place and reconstruct:
`python3 ols_regression/combine_beta.py beta_share_alice.bin beta_share_bob.bin`
(β to stdout, SE to stderr; add `--se` to print SE to stdout).

## Component-level docs

- [`step_one/README.md`](step_one/README.md) — input/output formats for the XOR-share generation stage.
- [`step_two/README.md`](step_two/README.md) — full description of the additive-share / Beaver-triple protocol, file formats, and a self-contained example.
- [`step_three/README.md`](step_three/README.md) — usage of the share-reconstruction stage and a plaintext reference implementation.

## Backend layout

```
.                             ← this backend (mpc_backend/)
├── README.md                 ← this file
├── .gitignore
├── setup_example.sh          ← one-shot build + XOR shares for the demo
├── verify_end_to_end.py      ← plaintext β oracle: all 4 input bins → expected β
├── pk.csv, fk.csv            ← one-to-many (PK→FK) toy tables: garden plots / plantings
├── scripts/
│   └── setup_distributed_tls.sh ← optional demo TLS helper for a distributed run
├── ols_regression/           ← orchestrator + Charlie
│   ├── ols_regression.py     ← main driver run by Alice and Bob
│   ├── charlie.py            ← triple-dealer server
│   ├── combine_beta.py       ← XOR-combines step_three's β/SE shares
│   ├── read_bin.py           ← uint64 binary inspector
│   └── bin/                  ← gitignored; populated by the build step above
├── step_one/                 ← emp-sh2pc XOR-share join and share generation
├── step_two/                 ← pure-C++17 MPC for X^T X and X^T y
├── step_three/               ← emp-sh2pc reconstruction
└── test-data/                ← standalone Diabetes dataset + generator; not used by the pipeline
```
