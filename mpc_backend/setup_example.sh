#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OLS_DIR="${ROOT_DIR}/ols_regression"

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "error: required command not found: $1" >&2
    exit 1
  fi
}

build_component() {
  local name="$1"
  local src_dir="${ROOT_DIR}/${name}"
  local build_dir="${src_dir}/build"

  echo "==> Configuring ${name}"
  # step_one / step_three need emp-tool/ot/sh2pc; point them at the build
  # trees via env (see README §Prerequisites). step_two ignores these.
  cmake -S "${src_dir}" -B "${build_dir}" -DCMAKE_BUILD_TYPE=Release ${EMP_ARGS}

  echo "==> Building ${name}"
  cmake --build "${build_dir}" -j
}

stage_binary() {
  local src="$1"
  local dst="${OLS_DIR}/bin/$(basename "$src")"

  if [[ ! -x "$src" ]]; then
    echo "error: expected executable not found: $src" >&2
    exit 1
  fi

  cp "$src" "$dst"
}

require_cmd cmake
require_cmd python3

# emp build-tree locations for the emp-dependent stages. Set EMP_TOOL_DIR /
# EMP_OT_DIR / EMP_SH2PC_DIR to your `<repo>/build` dirs (see README
# §Prerequisites for the pinned clone/build); leave unset to use a system
# install. The new emp-toolkit BooleanContext API is required — a stale
# /usr/local install will not compile.
EMP_ARGS=""
[[ -n "${EMP_TOOL_DIR:-}"  ]] && EMP_ARGS+=" -Demp-tool_DIR=${EMP_TOOL_DIR}"
[[ -n "${EMP_OT_DIR:-}"    ]] && EMP_ARGS+=" -Demp-ot_DIR=${EMP_OT_DIR}"
[[ -n "${EMP_SH2PC_DIR:-}" ]] && EMP_ARGS+=" -Demp-sh2pc_DIR=${EMP_SH2PC_DIR}"

mkdir -p "${OLS_DIR}/bin"

build_component step_one
build_component step_three
build_component step_two

echo "==> Staging binaries in ols_regression/bin"
stage_binary "${ROOT_DIR}/step_one/build/step_one"
stage_binary "${ROOT_DIR}/step_three/build/step_three"
stage_binary "${ROOT_DIR}/step_two/build/dealer_triples"
stage_binary "${ROOT_DIR}/step_two/build/party_compute"
stage_binary "${ROOT_DIR}/step_two/build/make_example"

echo "==> Generating raw XOR-share inputs for the toy example (pk.csv, fk.csv)"
(
  cd "${OLS_DIR}"
  python3 ../step_one/gen_xor_shares.py ../pk.csv input1
  python3 ../step_one/gen_xor_shares.py ../fk.csv input2
)

cat <<'EOF'

Setup complete. To run the toy example, open three terminals in ols_regression/:

  python3 charlie.py 5001

  python3 ols_regression.py --pid 1 --port 12345 --name alice \
      --input1-share input1_alice.bin --input2-share input2_alice.bin \
      --input1-rows 20 --input2-rows 20 --input1-cols 3 --input2-cols 4 \
      --y-column-index 4 \
      --charlie-ip 127.0.0.1 --charlie-port 5001

  python3 ols_regression.py --pid 2 --port 12345 --name bob \
      --input1-share input1_bob.bin --input2-share input2_bob.bin \
      --input1-rows 20 --input2-rows 20 --input1-cols 3 --input2-cols 4 \
      --y-column-index 4 \
      --charlie-ip 127.0.0.1 --charlie-port 5001
EOF
