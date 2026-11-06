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

rm -f -r pi dp1 dp2 dp3 cp1 cp2

echo "=== Parties generate keys ==="

mkdir pi dp1 dp2 dp3 cp1 cp2
(cd pi  && "$SDSP" generate-key --no-password pi.sk  pi.pk)
(cd dp1 && "$SDSP" generate-key --no-password dp1.sk dp1.pk)
(cd dp2 && "$SDSP" generate-key --no-password dp2.sk dp2.pk)
(cd dp3 && "$SDSP" generate-key --no-password dp3.sk dp3.pk)
(cd cp1 && "$SDSP" generate-key --no-password cp1.sk cp1.pk)
(cd cp2 && "$SDSP" generate-key --no-password cp2.sk cp2.pk)

echo "=== PI sets up the study ==="

cp basic.schema dp1.sharing dp2.sharing dp3.sharing result.sharing pi/

cd pi
"$SDSP" create-study basic.study pi.sk

"$SDSP" invite-party basic.study pi.sk ../dp1/dp1.pk dp1
"$SDSP" invite-party basic.study pi.sk ../dp2/dp2.pk dp2
"$SDSP" invite-party basic.study pi.sk ../dp3/dp3.pk dp3
"$SDSP" invite-party basic.study pi.sk ../cp1/cp1.pk cp1
"$SDSP" invite-party basic.study pi.sk ../cp2/cp2.pk cp2

"$SDSP" add-alias basic.study pi.sk pi.pk pi

"$SDSP" add-schema basic.study pi.sk basic.schema

"$SDSP" add-sharing basic.study pi.sk dp1.sharing
"$SDSP" add-sharing basic.study pi.sk dp2.sharing
"$SDSP" add-sharing basic.study pi.sk dp3.sharing

"$SDSP" add-sharing basic.study pi.sk result.sharing

echo "=== Parties join the study ==="

cp basic.study ../dp1/
cp basic.study ../dp2/
cp basic.study ../dp3/
cp basic.study ../cp1/
cp basic.study ../cp2/

(cd ../dp1 && "$SDSP" accept-invite basic.study dp1.sk)
(cd ../dp2 && "$SDSP" accept-invite basic.study dp2.sk)
(cd ../dp3 && "$SDSP" accept-invite basic.study dp3.sk)
(cd ../cp1 && "$SDSP" accept-invite basic.study cp1.sk)
(cd ../cp2 && "$SDSP" accept-invite basic.study cp2.sk)

"$SDSP" merge-study basic.study ../dp1/basic.study
"$SDSP" merge-study basic.study ../dp2/basic.study
"$SDSP" merge-study basic.study ../dp3/basic.study
"$SDSP" merge-study basic.study ../cp1/basic.study
"$SDSP" merge-study basic.study ../cp2/basic.study

(cd ../dp1 && "$SDSP" merge-study basic.study ../pi/basic.study)
(cd ../dp2 && "$SDSP" merge-study basic.study ../pi/basic.study)
(cd ../dp3 && "$SDSP" merge-study basic.study ../pi/basic.study)
(cd ../cp1 && "$SDSP" merge-study basic.study ../pi/basic.study)
(cd ../cp2 && "$SDSP" merge-study basic.study ../pi/basic.study)

echo "=== DPs send shares to CPs ==="

cp ../dp1.csv ../dp1/
cp ../dp2.csv ../dp2/
cp ../dp3.csv ../dp3/

cd ../dp1
"$SDSP" define-input basic.study dp1.sk dp1_sharing dp1.csv
"$SDSP" add-download file basic.study dp1.sk dp1_sharing
"$SDSP" send-shares basic.study dp1.sk dp1_sharing dp1.csv

cd ../dp2
"$SDSP" define-input basic.study dp2.sk dp2_sharing dp2.csv
"$SDSP" add-download file basic.study dp2.sk dp2_sharing
"$SDSP" send-shares basic.study dp2.sk dp2_sharing dp2.csv

cd ../dp3
"$SDSP" define-input basic.study dp3.sk dp3_sharing dp3.csv
"$SDSP" add-download file basic.study dp3.sk dp3_sharing
"$SDSP" send-shares basic.study dp3.sk dp3_sharing dp3.csv

cd ../cp1
"$SDSP" merge-study basic.study ../dp1/basic.study
"$SDSP" merge-study basic.study ../dp2/basic.study
"$SDSP" merge-study basic.study ../dp3/basic.study

cd ../cp2
"$SDSP" merge-study basic.study ../dp1/basic.study
"$SDSP" merge-study basic.study ../dp2/basic.study
"$SDSP" merge-study basic.study ../dp3/basic.study

cd ../cp1
cp ../dp1/dp1_sharing-cp1-*.share.enc .
cp ../dp2/dp2_sharing-cp1-*.share.enc .
cp ../dp3/dp3_sharing-cp1-*.share.enc .

cd ../cp2
cp ../dp1/dp1_sharing-cp2-*.share.enc .
cp ../dp2/dp2_sharing-cp2-*.share.enc .
cp ../dp3/dp3_sharing-cp2-*.share.enc .

echo "=== CPs decrypt shares ==="

cd ../cp1
"$SDSP" receive-shares basic.study cp1.sk dp1_sharing dp1.share
"$SDSP" receive-shares basic.study cp1.sk dp2_sharing dp2.share
"$SDSP" receive-shares basic.study cp1.sk dp3_sharing dp3.share

cd ../cp2
"$SDSP" receive-shares basic.study cp2.sk dp1_sharing dp1.share
"$SDSP" receive-shares basic.study cp2.sk dp2_sharing dp2.share
"$SDSP" receive-shares basic.study cp2.sk dp3_sharing dp3.share

echo "=== CPs perform a mock MPC computation ==="

cd ../cp1
cat dp1.share dp2.share dp3.share >combined.share

cd ../cp2
cat dp1.share dp2.share dp3.share >combined.share

echo "=== CPs send result shares to PI ==="

cd ../cp1
"$SDSP" define-input basic.study cp1.sk result_sharing combined.share
"$SDSP" add-download file basic.study cp1.sk result_sharing pi
"$SDSP" send-shares basic.study cp1.sk result_sharing combined.share

cd ../cp2
"$SDSP" define-input basic.study cp2.sk result_sharing combined.share
"$SDSP" add-download file basic.study cp2.sk result_sharing pi
"$SDSP" send-shares basic.study cp2.sk result_sharing combined.share

cd ../pi
"$SDSP" merge-study basic.study ../cp1/basic.study
"$SDSP" merge-study basic.study ../cp2/basic.study

cd ../pi
cp ../cp1/result_sharing-cp1-*.share.enc .
cp ../cp2/result_sharing-cp2-*.share.enc .

echo "=== PI retrieves final result ==="

cd ../pi
"$SDSP" receive-shares basic.study pi.sk result_sharing result.csv

sed -i.bak 's/\r$//' result.csv

echo "=== Verify result ==="

if cmp -s result.csv ../expected_result.csv; then
  echo "OK: result.csv matches expected_result.csv"
else
  echo "FAIL: result.csv does not match expected_result.csv"
  diff -u ../expected_result.csv result.csv || true
  exit 1
fi
