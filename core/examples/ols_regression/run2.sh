#! /bin/sh

#
# Copyright 2025-2026 Stealth Software Technologies, Inc.
# SPDX-License-Identifier: Apache-2.0
#

set -e -u || exit

case $0 in (*/*)
  cd -- "${0%/*}"
esac

SDSP="${SDSP:-sdsp}"

unset SDSP_SK_PASSWORD

echo "=== Alice and Bob receive their output shares from the computation ==="

# The MPC computation produced one output share per compute party. Alice
# and Bob now treat those shares as the input to the output_sharing
# many-to-one sharing, whose sole output party is the PI.

cp beta_share_alice.bin alice/
cp beta_share_bob.bin   bob/

echo "=== Alice and Bob send their output shares to the PI ==="

cd alice
"$SDSP" define-input  ols_regression.study alice.sk output_sharing beta_share_alice.bin
"$SDSP" add-download  file ols_regression.study alice.sk output_sharing pi
"$SDSP" send-shares   ols_regression.study alice.sk output_sharing beta_share_alice.bin

cd ../bob
"$SDSP" define-input  ols_regression.study bob.sk output_sharing beta_share_bob.bin
"$SDSP" add-download  file ols_regression.study bob.sk output_sharing pi
"$SDSP" send-shares   ols_regression.study bob.sk output_sharing beta_share_bob.bin

echo "=== PI collects the output shares ==="

cd ../pi
"$SDSP" merge-study ols_regression.study ../alice/ols_regression.study
"$SDSP" merge-study ols_regression.study ../bob/ols_regression.study

cp ../alice/output_sharing-alice-*.share.enc .
cp ../bob/output_sharing-bob-*.share.enc     .

echo "=== PI reconstructs the result ==="

# Combining the two output shares reveals the result table, which the PI
# writes out as a CSV file.

"$SDSP" receive-shares ols_regression.study pi.sk output_sharing output.csv

cd ..

echo
echo "The result is in pi/output.csv:"
echo
cat pi/output.csv
