# Index — 2026-12-23 MPT issuance and authorization

Pinned postfiatd `0085a1ff885d6a446369cf73a4430f75af22be55`.
Every claim in REPORT.md maps to a pinned citation or a harness case.
Literal-table cases are self-consistency guards labelled
documented-only; citations are source truth for those values
(`harness/model.py`, output in `logs/harness.json` / `logs/harness.log`).
MPTokenIssuanceCreate.cpp/.h, MPTokenIssuanceSet.cpp,
MPTokenAuthorize.cpp, MPTokenIssuanceDestroy.cpp, Payment.cpp,
Clawback.cpp, Transactor.h = `src/xrpld/app/tx/detail/<name>`;
View.cpp = `src/libxrpl/ledger/View.cpp`; View.h =
`include/xrpl/ledger/View.h`; Indexes.cpp =
`src/libxrpl/protocol/Indexes.cpp`; Protocol.h, TER.h, TxFlags.h,
LedgerFormats.h, Fees.h, Indexes.h, SOTemplate.h, STObject.h =
`include/xrpl/protocol/<name>`;
transactions.macro, ledger_entries.macro, sfields.macro,
features.macro = `include/xrpl/protocol/detail/<name>`.

| Claim | Source / case | Label |
|---|---|---|
| Four tx types 54-57, delegatable, featureMPTokensV1, fields (S1) | transactions.macro:706-760 (transcribed literals) | documented-only |
| Ledger entries ltMPTOKEN_ISSUANCE 0x007e, ltMPTOKEN 0x007f (S1) | ledger_entries.macro:407-434; bounds_and_type_constants | documented-only |
| Field types scale/fee/max/metadata/ID/holder (S1) | sfields.macro:40,53,120,162-167,181,220,319,327,334 | documented-only |
| Capability/lock/authorized flag values (S1) | LedgerFormats.h:183-201; TxFlags.h:144-201; flag_values | documented-only |
| Type-feature temDISABLED before extra/preflight (S1) | Transactor.h:410-435; amendment_gate_and_preflight_order | verified |
| Per-type flag masks, Locked omitted at create (S1) | TxFlags.h:60-63,145-155,173,178,201 | documented-only |
| Create extra features: domain needs PD+SAV, mutable needs DynamicMPT (S2) | MPTokenIssuanceCreate.cpp:29-41; create_extra_features_domain_mutable | verified |
| Create preflight mutable/fee order and bounds (S2) | MPTokenIssuanceCreate.cpp:51-68; Protocol.h:86; create_preflight_mutable_and_fee | verified |
| Create domain/metadata/maximum order and bounds (S2) | MPTokenIssuanceCreate.cpp:70-96; Protocol.h:254-257; create_preflight_domain_metadata_max_order | verified |
| No asset-scale range check, UINT8 0-255 passes (S2) | MPTokenIssuanceCreate.cpp:51-97 (search); sfields.macro:40; create_asset_scale_no_range_check | verified |
| Create reserve ownerCount+1, exact boundary, tecDIR_FULL (S2) | MPTokenIssuanceCreate.cpp:99-159; Fees.h:49-53; create_apply_reserve_owner_fields | verified |
| Issuance ID = BE sequence \|\| account, keylet namespace ~ (S2) | Indexes.cpp:93,172-180,540-545; mpt_id_derivation | modelled (hashing documented-only) |
| Optional fields on presence; zero scale/fee soeDEFAULT stored absent (S2) | MPTokenIssuanceCreate.cpp:127-156; ledger_entries.macro:410,412,420; SOTemplate.h:37; STObject.h:791-795; create_apply_reserve_owner_fields | verified |
| Set domain checkExtraFeatures PD+SAV temDISABLED before specific preflight (S3) | MPTokenIssuanceSet.cpp:29-35; Transactor.h:410-435; set_extra_features_domain | verified |
| Set preflight dynamic gate, shape, no-op rule incl. universal-only flags (S3) | MPTokenIssuanceSet.cpp:68-99; TxFlags.h:60-63; set_preflight_dynamic_gate_and_shape | verified |
| Set dynamic mutate rules, set+clear, fee+clear-transfer (S3) | MPTokenIssuanceSet.cpp:100-140; set_preflight_dynamic_mutate_rules | verified |
| Set preclaim CanLock gate by feature, issuer order (S3) | MPTokenIssuanceSet.cpp:181-201; set_preclaim_canlock_and_issuer_order | verified |
| Set preclaim holder/domain existence (S3) | MPTokenIssuanceSet.cpp:203-227; set_preclaim_holder_domain | verified |
| Set mutation gates incl. pre-existing CanTransfer for fee (S3) | MPTokenIssuanceSet.cpp:229-267; set_preclaim_mutable_gates | verified |
| Holder vs issuance lock/unlock, idempotent (S3) | MPTokenIssuanceSet.cpp:271-314; set_apply_holder_vs_issuance_lock | verified |
| Mutable/metadata/fee/domain apply and clearing (S3) | MPTokenIssuanceSet.cpp:295-357; set_apply_mutable_metadata_fee_domain | verified |
| sfMutableFlags rights never rewritten by Set (S3) | MPTokenIssuanceSet.cpp:271-357 (search) | documented-only |
| Authorize preflight self-holder (S4) | MPTokenAuthorize.cpp:36-42; authorize_preflight_self_holder | verified |
| Holder create: nonexistent/issuer/duplicate order (S4) | MPTokenAuthorize.cpp:99-114; authorize_holder_create_preclaim | verified |
| Holder unauthorize balance/locked/locked-flag, destroyed issuance (S4) | MPTokenAuthorize.cpp:56-97; authorize_holder_unauthorize_preclaim | verified |
| Issuer authorize order, RequireAuth, pseudo holder (S4) | MPTokenAuthorize.cpp:116-154; authorize_issuer_preclaim | verified |
| Holder-create reserve only from ownerCount 2 (S4) | View.cpp:1583-1620; authorize_apply_holder_create_reserve | verified |
| Holder delete owner -1; issuer flag set/clear, balance kept (S4) | View.cpp:1563-1580,1630-1655; authorize_apply_delete_and_issuer_flag | verified |
| Destroy preclaim order, outstanding/locked gates (S5) | MPTokenIssuanceDestroy.cpp:35-61; destroy_preclaim_order | verified |
| Destroy apply owner -1, dir/issuer failures (S5) | MPTokenIssuanceDestroy.cpp:64-80; destroy_apply_owner_and_failures | verified (reachability documented-only) |
| Lifecycle mint/destroy-blocked/redeem/destroy/unauthorize (S5) | sections 2,4,5,6 citations; lifecycle_create_authorize_mint_redeem_destroy | modelled |
| Direct MPT payment preflight subset incl. DeliverMin temBAD_AMOUNT (S6) | Payment.cpp:98-121,211-239; payment_direct_preflight_mpt; payment_sendmax_delivermin_partial | modelled |
| SendMax default = destination; SendMax/DeliverMin tecPATH_PARTIAL between freeze and sandbox (S6) | Payment.cpp:51-67,575-607; payment_sendmax_delivermin_partial | verified (fractional rounding documented-only) |
| requireAuth + canTransfer order, issuer exemptions (S6) | Payment.cpp:543-570; View.cpp:3160-3254,3357-3375; payment_require_auth_and_can_transfer | verified (domain documented-only) |
| Locked/frozen tecLOCKED holder-holder, issuer bypass (S6) | View.cpp:194-309; Payment.cpp:575-587; payment_locked_freeze_issuer_bypass | verified |
| Mint cap tecPATH_DRY->tecPATH_PARTIAL, redeem, fee transit (S6) | View.cpp:2540-2668,852-863; Payment.cpp:608-626; payment_mint_redeem_cap_and_transfer_fee | verified (rounding documented-only) |
| No-token/insufficient codes, sandbox rollback (S6) | View.cpp:2540-2600; Payment.cpp:608-626; payment_no_token_insufficient_sandbox | modelled |
| Clawback MPT preflight (S7) | Clawback.cpp:56-76; clawback_mpt_preflight | verified |
| Clawback preclaim order, CanClawback before issuer (S7) | Clawback.cpp:160-221; clawback_preclaim_order | verified |
| Clawback min(balance, requested), ignores freeze/auth (S7) | Clawback.cpp:260-282; clawback_apply_min_ignores_freeze_auth | verified |
| accountHolds issuer cap only shFULL_BALANCE (default issuer no holder = 0), freeze zeroing, SAV requireAuth vs legacy auth zeroing (S7) | View.cpp:532-599; View.h:84,363-370; account_holds_issuer_cap_freeze_auth | verified (vault recursion documented-only) |
| canAddHolding stricter; addEmptyHolding routing (S7) | View.cpp:1284-1295,1516-1535; can_add_holding_and_empty_holding | verified |
| Escrow/trade consumers (S7) | capability bits only, sections 2-3 | documented-only |
| Negative-case map (S8) | sections 2-7 citations and cases | verified |
| Exact result-code values (S8) | TER.h:87-144,166-188,281-364 (transcribed literals); exact_result_codes | documented-only |
| Constants digest integrity guard | harness/model.py constants_canonical_sha256_full | documented-only |
| Live amendments, reserves, ledger/RPC state (S9) | no live source in this pack | unproven |
