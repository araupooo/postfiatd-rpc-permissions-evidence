#!/usr/bin/env bash
# Fetch postfiatd at the pinned commit and verify HEAD + cited lines.
set -euo pipefail
PIN=0085a1ff885d6a446369cf73a4430f75af22be55
WORK="$(mktemp -d)"
echo "+ git init $WORK && cd $WORK"
git init -q "$WORK" && cd "$WORK"
echo "+ git remote add origin https://github.com/postfiatorg/postfiatd.git"
git remote add origin https://github.com/postfiatorg/postfiatd.git
echo "+ git fetch --depth 1 origin $PIN"
git fetch -q --depth 1 origin "$PIN"
echo "+ git checkout FETCH_HEAD"
git checkout -q FETCH_HEAD
echo "+ git rev-parse HEAD"
HEAD_SHA="$(git rev-parse HEAD)"
echo "$HEAD_SHA"
test "$HEAD_SHA" = "$PIN"
echo "PIN VERIFIED: HEAD == $PIN"
echo "+ grep -n 'enum class Role' src/xrpld/rpc/Role.h"
grep -n "enum class Role" src/xrpld/rpc/Role.h
echo "+ grep -n requestRole src/xrpld/rpc/detail/Role.cpp"
grep -n "requestRole" src/xrpld/rpc/detail/Role.cpp
echo "+ grep -n handlerArray src/xrpld/rpc/detail/Handler.cpp"
grep -n "handlerArray" src/xrpld/rpc/detail/Handler.cpp
echo "+ grep -n fillHandler src/xrpld/rpc/detail/RPCHandler.cpp"
grep -n "fillHandler" src/xrpld/rpc/detail/RPCHandler.cpp
echo "+ grep -n conditionMet src/xrpld/rpc/detail/Handler.h"
grep -n "conditionMet" src/xrpld/rpc/detail/Handler.h
echo "+ grep -n maxRequestSize src/xrpld/rpc/detail/Tuning.h"
grep -n "maxRequestSize" src/xrpld/rpc/detail/Tuning.h
echo "+ grep -n readLimitField src/xrpld/rpc/detail/RPCHelpers.cpp"
grep -n "readLimitField" src/xrpld/rpc/detail/RPCHelpers.cpp
echo "+ grep -n doSubscribe src/xrpld/rpc/handlers/Subscribe.cpp"
grep -n "doSubscribe" src/xrpld/rpc/handlers/Subscribe.cpp
echo "+ grep -n feeHeavyBurdenRPC src/libxrpl/resource/Fees.cpp"
grep -n "feeHeavyBurdenRPC" src/libxrpl/resource/Fees.cpp
echo "+ grep -n dropThreshold include/xrpl/resource/detail/Tuning.h"
grep -n "dropThreshold" include/xrpl/resource/detail/Tuning.h
echo "UPSTREAM PIN CHECK PASS"
