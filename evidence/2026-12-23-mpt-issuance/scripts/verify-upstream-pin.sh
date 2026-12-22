#!/usr/bin/env bash
# Fetch postfiatd at the pinned commit, verify HEAD, and grep anchor
# symbols as spot checks. The greps below are anchors only: they do
# not verify every line cited in REPORT.md.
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
echo "+ grep -n maxTransferFee include/xrpl/protocol/Protocol.h"
grep -n "maxTransferFee" include/xrpl/protocol/Protocol.h
echo "+ grep -n maxMPTokenMetadataLength include/xrpl/protocol/Protocol.h"
grep -n "maxMPTokenMetadataLength" include/xrpl/protocol/Protocol.h
echo "+ grep -n ttMPTOKEN_ISSUANCE_CREATE include/xrpl/protocol/detail/transactions.macro"
grep -n "ttMPTOKEN_ISSUANCE_CREATE" include/xrpl/protocol/detail/transactions.macro
echo "+ grep -n ltMPTOKEN_ISSUANCE include/xrpl/protocol/detail/ledger_entries.macro"
grep -n "ltMPTOKEN_ISSUANCE" include/xrpl/protocol/detail/ledger_entries.macro
echo "+ grep -n MPTokenIssuanceCreate::preflight src/xrpld/app/tx/detail/MPTokenIssuanceCreate.cpp"
grep -n "MPTokenIssuanceCreate::preflight" src/xrpld/app/tx/detail/MPTokenIssuanceCreate.cpp
echo "+ grep -n MPTokenIssuanceSet::preclaim src/xrpld/app/tx/detail/MPTokenIssuanceSet.cpp"
grep -n "MPTokenIssuanceSet::preclaim" src/xrpld/app/tx/detail/MPTokenIssuanceSet.cpp
echo "+ grep -n MPTokenAuthorize::preclaim src/xrpld/app/tx/detail/MPTokenAuthorize.cpp"
grep -n "MPTokenAuthorize::preclaim" src/xrpld/app/tx/detail/MPTokenAuthorize.cpp
echo "+ grep -n MPTokenIssuanceDestroy::preclaim src/xrpld/app/tx/detail/MPTokenIssuanceDestroy.cpp"
grep -n "MPTokenIssuanceDestroy::preclaim" src/xrpld/app/tx/detail/MPTokenIssuanceDestroy.cpp
echo "+ grep -n makeMptID src/libxrpl/protocol/Indexes.cpp"
grep -n "makeMptID" src/libxrpl/protocol/Indexes.cpp
echo "+ grep -n authorizeMPToken src/libxrpl/ledger/View.cpp"
grep -n "authorizeMPToken" src/libxrpl/ledger/View.cpp
echo "+ grep -n tecHAS_OBLIGATIONS include/xrpl/protocol/TER.h"
grep -n "tecHAS_OBLIGATIONS" include/xrpl/protocol/TER.h
echo "+ grep -n lsfMPTCanClawback src/xrpld/app/tx/detail/Clawback.cpp"
grep -n "lsfMPTCanClawback" src/xrpld/app/tx/detail/Clawback.cpp
echo "+ grep -n tecLOCKED src/xrpld/app/tx/detail/Payment.cpp"
grep -n "tecLOCKED" src/xrpld/app/tx/detail/Payment.cpp
echo "UPSTREAM PIN CHECK PASS"
