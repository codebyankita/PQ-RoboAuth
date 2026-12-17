#!/bin/sh
# Build host shared libraries: PQClean signers (ground side) and the robot module (for tests).
set -e
cd "$(dirname "$0")"
TP=third_party
CF="-O2 -fPIC -shared -I$TP -I$TP/common -I$TP/mldsa"
gcc $CF -o $TP/libmldsa.so $TP/mldsa/*.c $TP/common/fips202.c $TP/common/randombytes_host.c
gcc -O2 -fPIC -shared -I$TP -I$TP/common -o $TP/libslhdsa.so $TP/slhdsa/*.c $TP/common/sha2.c $TP/common/randombytes_host.c
for A in 1 2 3; do
  EX=""
  [ $A = 2 ] && EX="$TP/mldsa/*.c $TP/common/fips202.c"
  [ $A = 3 ] && EX="$TP/slhdsa/*.c $TP/common/sha2.c"
  gcc -O2 -fPIC -shared -DRA_ROOT_ALG=$A -I$TP -I$TP/common -Ionboard -o onboard/libra_alg$A.so \
      onboard/roboauth.c onboard/sha256.c $TP/monocypher.c $TP/monocypher-ed25519.c $EX $TP/common/randombytes_host.c
done
echo built
