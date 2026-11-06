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

rm -f -r pi alice bob

echo "=== Parties generate keys ==="

mkdir pi alice bob
(cd pi    && "$SDSP" generate-key --no-password pi.sk    pi.pk)
(cd alice && "$SDSP" generate-key --no-password alice.sk alice.pk)
(cd bob   && "$SDSP" generate-key --no-password bob.sk   bob.pk)

echo "=== PI sets up the study ==="

cp alice.schema bob.schema output.schema \
  alice.sharing bob.sharing output.sharing pi/

cd pi
"$SDSP" create-study ols_regression.study pi.sk

"$SDSP" invite-party ols_regression.study pi.sk ../alice/alice.pk alice
"$SDSP" invite-party ols_regression.study pi.sk ../bob/bob.pk     bob

"$SDSP" add-alias ols_regression.study pi.sk pi.pk pi

"$SDSP" add-schema ols_regression.study pi.sk alice.schema
"$SDSP" add-schema ols_regression.study pi.sk bob.schema
"$SDSP" add-schema ols_regression.study pi.sk output.schema

"$SDSP" add-sharing ols_regression.study pi.sk alice.sharing
"$SDSP" add-sharing ols_regression.study pi.sk bob.sharing

"$SDSP" add-sharing ols_regression.study pi.sk output.sharing

echo "=== Parties join the study ==="

cp ols_regression.study ../alice/
cp ols_regression.study ../bob/

(cd ../alice && "$SDSP" accept-invite ols_regression.study alice.sk)
(cd ../bob   && "$SDSP" accept-invite ols_regression.study bob.sk)

"$SDSP" merge-study ols_regression.study ../alice/ols_regression.study
"$SDSP" merge-study ols_regression.study ../bob/ols_regression.study

(cd ../alice && "$SDSP" merge-study ols_regression.study ../pi/ols_regression.study)
(cd ../bob   && "$SDSP" merge-study ols_regression.study ../pi/ols_regression.study)

echo "=== Alice and Bob secret share their inputs ==="

cp ../alice.csv ../alice/
cp ../bob.csv   ../bob/

# Alice holds the plots (unique ids), and Bob holds the plantings.
# The input schemas encode each payload field as fixed-point int64 with
# scale 2^20. The id column is a plain uint64.

cd ../alice
"$SDSP" define-input  ols_regression.study alice.sk alice_sharing alice.csv
"$SDSP" add-download  file ols_regression.study alice.sk alice_sharing
"$SDSP" send-shares   ols_regression.study alice.sk alice_sharing alice.csv

cd ../bob
"$SDSP" define-input  ols_regression.study bob.sk bob_sharing bob.csv
"$SDSP" add-download  file ols_regression.study bob.sk bob_sharing
"$SDSP" send-shares   ols_regression.study bob.sk bob_sharing bob.csv

echo "=== Alice and Bob exchange and decrypt shares ==="

cd ../alice
"$SDSP" merge-study ols_regression.study ../bob/ols_regression.study

cd ../bob
"$SDSP" merge-study ols_regression.study ../alice/ols_regression.study

cd ../alice
cp ../bob/bob_sharing-alice-*.share.enc .

cd ../bob
cp ../alice/alice_sharing-bob-*.share.enc .

cd ../alice
"$SDSP" receive-shares ols_regression.study alice.sk alice_sharing input1_alice.bin
"$SDSP" receive-shares ols_regression.study alice.sk bob_sharing   input2_alice.bin

cd ../bob
"$SDSP" receive-shares ols_regression.study bob.sk alice_sharing input1_bob.bin
"$SDSP" receive-shares ols_regression.study bob.sk bob_sharing   input2_bob.bin

echo "=== Secret shares are ready for the MPC computation ==="

echo "Alice should plug these into the MPC computation:"
echo "  alice/input1_alice.bin  (Alice's share of input1 = Alice's input)"
echo "  alice/input2_alice.bin  (Alice's share of input2 = Bob's input)"
echo "Bob should plug these into the MPC computation:"
echo "  bob/input1_bob.bin      (Bob's share of input1 = Alice's input)"
echo "  bob/input2_bob.bin      (Bob's share of input2 = Bob's input)"
