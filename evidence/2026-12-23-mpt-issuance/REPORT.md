# Postfiatd multi-purpose token issuance and authorization evidence

Pinned commit: `0085a1ff885d6a446369cf73a4430f75af22be55`
(postfiatorg/postfiatd). Every line citation below was verified with
`grep -n` / direct reads on a local checkout at that pin
(`git rev-parse HEAD` equal to the pin). Labels: **verified** =
citation plus harness case; **modelled** = branch order or state
transition reproduced in `harness/model.py`; **documented-only** =
cited in source, not modelled; **unproven** = not established by
this pack. Literal-table cases (`bounds_and_type_constants`,
`flag_values`, `exact_result_codes`) compare transcribed literals
against literals: they are self-consistency guards only, labelled
**documented-only**, with the citations as source truth; they do
not verify the values. The constants digest case is an integrity
guard over the transcribed table, not source verification. Where a
case element is an input assumption (account/token existence,
balances, reserve settings, directory success, amendment booleans,
pseudo-account status, domain validity), that is stated at the
claim.

Limits, stated plainly: no live node was run, no transaction was
signed or applied, no RPC was called, and no ledger was observed.
Live behaviour, amendment state (featureMPTokensV1, featureDynamicMPT,
featureSingleAssetVault, featurePermissionedDomains,
fixMPTDeliveredAmount), configured reserve/fee settings, and actual
account, issuance, holder-token, balance and directory state are
**unproven**. At the pin, featureDynamicMPT (features.macro:39) is
declared `Supported::no, VoteBehavior::DefaultNo`, while
featureMPTokensV1 (features.macro:64), featureSingleAssetVault
(features.macro:52), featurePermissionedDomains (features.macro:59)
and fixMPTDeliveredAmount (features.macro:43) are `Supported::yes,
VoteBehavior::DefaultNo`; what any running network has enabled is
**unproven**, so every dynamic/vault/domain statement below is
conditional on those booleans, which the harness takes as inputs.
The harness is a synthetic Python-stdlib model over the cited rules:
accounts are synthetic labels/bytes and amendment booleans are
inputs. It does not reproduce signature cryptography, STObject
serialization, keylet `indexHash` hashing, credential/domain
validation, the path/DEX engine, escrow, AMM or vault internals, or
the RPC JSON layer. Search results stated as "none found" cover the
files named, at the pin, and nothing wider.

File shorthands: MPTokenIssuanceCreate.cpp/.h, MPTokenIssuanceSet.cpp,
MPTokenAuthorize.cpp, MPTokenIssuanceDestroy.cpp, Payment.cpp,
Clawback.cpp, Transactor.h = `src/xrpld/app/tx/detail/<name>`;
View.cpp = `src/libxrpl/ledger/View.cpp`; View.h =
`include/xrpl/ledger/View.h`; Indexes.cpp =
`src/libxrpl/protocol/Indexes.cpp`; Protocol.h, TER.h, TxFlags.h,
LedgerFormats.h, Fees.h, Indexes.h, SOTemplate.h, STObject.h =
`include/xrpl/protocol/<name>`;
transactions.macro, ledger_entries.macro, sfields.macro,
features.macro = `include/xrpl/protocol/detail/<name>`.

## 1. Types, fields, ledger entries, amendment gates

**documented-only** (transcribed literals; citations are source
truth): the four types are ttMPTOKEN_ISSUANCE_CREATE 54,
ttMPTOKEN_ISSUANCE_DESTROY 55, ttMPTOKEN_ISSUANCE_SET 56 and
ttMPTOKEN_AUTHORIZE 57, all `Delegation::delegatable`, all gated by
featureMPTokensV1 (transactions.macro:706-760). Create has no
required specific field: sfAssetScale, sfTransferFee,
sfMaximumAmount, sfMPTokenMetadata, sfDomainID and sfMutableFlags
are all optional (transactions.macro:711-718). Destroy requires
sfMPTokenIssuanceID (transactions.macro:723-728). Set requires
sfMPTokenIssuanceID, with sfHolder, sfDomainID, sfMPTokenMetadata,
sfTransferFee and sfMutableFlags optional (transactions.macro:
735-744). Authorize requires sfMPTokenIssuanceID, sfHolder optional
(transactions.macro:752-757). The ledger objects are
ltMPTOKEN_ISSUANCE 0x007e (sfIssuer, sfSequence, sfOwnerNode,
sfOutstandingAmount, sfPreviousTxnID, sfPreviousTxnLgrSeq required;
sfTransferFee, sfAssetScale, sfMutableFlags soeDEFAULT;
sfMaximumAmount, sfLockedAmount, sfMPTokenMetadata, sfDomainID
optional; ledger_entries.macro:407-421) and ltMPTOKEN 0x007f
(sfAccount, sfMPTokenIssuanceID, sfOwnerNode, sfPreviousTxnID,
sfPreviousTxnLgrSeq required; sfMPTAmount soeDEFAULT;
sfLockedAmount optional; ledger_entries.macro:426-434). Field
types: sfAssetScale UINT8 (sfields.macro:40), sfTransferFee UINT16
(sfields.macro:53), sfMutableFlags UINT32 (sfields.macro:120),
sfMaximumAmount/sfOutstandingAmount/sfMPTAmount/sfLockedAmount
UINT64 soeDEFAULT-style (sfields.macro:162-167),
sfMPTokenIssuanceID UINT192 (sfields.macro:181), sfDomainID UINT256
(sfields.macro:220), sfMPTokenMetadata VL (sfields.macro:319),
sfIssuer ACCOUNT (sfields.macro:327), sfHolder ACCOUNT
(sfields.macro:334).

**verified** (`amendment_gate_and_preflight_order`): the generic
`invokePreflight` checks the transaction-type feature first and
returns temDISABLED before any other check, then checkExtraFeatures
(also temDISABLED on failure), then preflight1 (flag mask etc.),
then the specific preflight, then preflight2 and
preflightSigValidated (Transactor.h:410-435). So an
amendment-blocked MPT transaction fails temDISABLED even if its
fields are also malformed (**modelled** order; preflight1/preflight2
internals are inputs here, not re-derived). Each type's flag mask
admits only its own flags plus tfUniversal (0xC0000000,
TxFlags.h:60-63): create tfMPTokenIssuanceCreateMask
(TxFlags.h:154-155, via MPTokenIssuanceCreate.cpp:43-48), set
tfMPTokenIssuanceSetMask (TxFlags.h:178, via
MPTokenIssuanceSet.cpp:37-41), authorize tfMPTokenAuthorizeMask
(TxFlags.h:173, via MPTokenAuthorize.cpp:29-33), destroy
`~tfUniversal` only (TxFlags.h:201, via
MPTokenIssuanceDestroy.cpp:28-32) (**documented-only** mask
arithmetic). Issuance capability flags are lsfMPTLocked 0x01,
lsfMPTCanLock 0x02, lsfMPTRequireAuth 0x04, lsfMPTCanEscrow 0x08,
lsfMPTCanTrade 0x10, lsfMPTCanTransfer 0x20, lsfMPTCanClawback 0x40
(LedgerFormats.h:183-189); the create transaction flags are the
same bits except Locked, which is intentionally omitted so create
cannot set it (TxFlags.h:145-155). On ltMPTOKEN, lsfMPTLocked 0x01
is shared and lsfMPTAuthorized is 0x02 (LedgerFormats.h:183,201).

## 2. MPTokenIssuanceCreate: scale, fee, maximum, metadata, flags

**verified** (`create_extra_features_domain_mutable`):
checkExtraFeatures (MPTokenIssuanceCreate.cpp:29-41) rejects with
temDISABLED (via section 1) when sfDomainID is present unless both
featurePermissionedDomains and featureSingleAssetVault are enabled,
and when sfMutableFlags is present unless featureDynamicMPT is
enabled. Either domain feature alone is not enough.

**verified** (`create_preflight_mutable_and_fee`,
`create_preflight_domain_metadata_max_order`,
`create_asset_scale_no_range_check`): preflight
(MPTokenIssuanceCreate.cpp:51-97) checks, in exact order:
(1) sfMutableFlags present but zero, or carrying any bit outside
the eight create-mutable bits (can-mutate CanLock/RequireAuth/
CanEscrow/CanTrade/CanTransfer/CanClawback 0x02-0x40, Metadata
0x10000, TransferFee 0x20000; TxFlags.h:159-169), returns
temINVALID_FLAG; (2) sfTransferFee above maxTransferFee 50000
(Protocol.h:86) returns temBAD_TRANSFER_FEE, and a non-zero fee
without tfMPTCanTransfer returns temMALFORMED — fee exactly 50000
with CanTransfer passes, fee 0 without CanTransfer passes;
(3) sfDomainID zero returns temMALFORMED, and a domain without
tfMPTRequireAuth returns temMALFORMED; (4) sfMPTokenMetadata empty
or longer than maxMPTokenMetadataLength 1024 (Protocol.h:254)
returns temMALFORMED — exactly 1024 passes; (5) sfMaximumAmount
zero or above maxMPTokenAmount 0x7FFF'FFFF'FFFF'FFFF = 2^63-1
(Protocol.h:257) returns temMALFORMED — exactly the maximum
passes. The mutable-flags check precedes the fee check and the fee
check precedes the metadata check (**modelled** reasons where one
code covers several branches). Asset scale is the exception:
preflight contains no sfAssetScale range check at all (search of
MPTokenIssuanceCreate.cpp:51-97: none found), so every representable
UINT8 value 0-255, including 18 and 255, passes preflight; a value
above 255 is unrepresentable in the UINT8 field
(**documented-only** serialization), not a preflight rejection.
There is likewise no check tying scale to maximum amount, and no
requirement that CanEscrow/CanTrade/CanClawback/CanLock imply any
other flag at create time.

**verified** (`create_apply_reserve_owner_fields`,
`mpt_id_derivation`): doApply delegates to `create`
(MPTokenIssuanceCreate.cpp:99-181). A missing issuer account
returns tecINTERNAL (**documented-only** reachability). When a
prior balance is supplied (the transaction path supplies
mPriorBalance; MPTokenIssuanceCreate.cpp:169) and it is below
accountReserve(ownerCount + 1) — reserve base + n * increment
(Fees.h:49-53; base/increment are ledger settings, **unproven**
values, modelled as inputs) — the result is
tecINSUFFICIENT_RESERVE; exact equality passes. Owner-directory
insert failure returns tecDIR_FULL (**documented-only**
reachability). The issuance ID is `makeMptID(sequence, account)`:
the 4-byte big-endian transaction sequence followed by the 20-byte
account ID, 24 bytes total (Indexes.cpp:172-180; **modelled** byte
layout with synthetic account bytes), and the ledger key is
`indexHash` over namespace '~' and that ID (Indexes.cpp:93,
540-545; hashing **documented-only**). The stored entry sets
sfFlags to the transaction flags with tfUniversal stripped,
sfIssuer to the creator, sfOutstandingAmount to 0, sfOwnerNode and
sfSequence, and copies each optional field only when present
(MPTokenIssuanceCreate.cpp:127-152) — with one storage correction:
sfTransferFee, sfAssetScale and sfMutableFlags are soeDEFAULT in
ltMPTOKEN_ISSUANCE (ledger_entries.macro:410,412,420), and
assigning a soeDEFAULT field its default value makes the field
absent (SOTemplate.h:37; STObject.h:791-795). So a present
sfAssetScale of 0 or sfTransferFee of 0 is stored absent, not
stored as 0; only non-zero scale/fee values are stored, while the
soeOPTIONAL maximum/metadata/domain are stored as given. Owner
count increases by
exactly 1 (MPTokenIssuanceCreate.cpp:156). No holder token is
created for the issuer, and no amount is minted at create:
outstanding starts at 0 whatever the maximum is.

## 3. MPTokenIssuanceSet: lock/unlock, holder vs issuance, mutation

**verified** (`set_extra_features_domain`): before the specific
preflight, checkExtraFeatures (MPTokenIssuanceSet.cpp:29-35)
rejects a transaction carrying sfDomainID unless both
featurePermissionedDomains and featureSingleAssetVault are enabled;
via the generic order (section 1) that failure is temDISABLED and
precedes every specific-preflight rejection — a domain-plus-holder
set that would be temMALFORMED in preflight is temDISABLED first
when either domain feature is off, and only reaches the
temMALFORMED check with both on. Either feature alone is not
enough, exactly as at create (section 2).

**verified** (`set_preflight_dynamic_gate_and_shape`,
`set_preflight_dynamic_mutate_rules`): preflight
(MPTokenIssuanceSet.cpp:68-141) first defines mutation as any of
sfMutableFlags/sfMPTokenMetadata/sfTransferFee present; a mutating
transaction with featureDynamicMPT off returns temDISABLED before
every other specific check. Then, in order: sfDomainID and sfHolder
together return temMALFORMED; tfMPTLock (0x01) and tfMPTUnlock
(0x02) together return temINVALID_FLAG (TxFlags.h:176-177);
sfHolder equal to sfAccount returns temMALFORMED; and when
featureSingleAssetVault or featureDynamicMPT is on, a transaction
changing nothing (raw sfFlags exactly 0, no domain, no mutation)
returns temMALFORMED — with neither feature on, that same no-op
passes preflight, and universal-flags-only sfFlags
(tfFullyCanonicalSig/tfInnerBatchTxn, TxFlags.h:60-63) also passes
the no-op test under either feature, because the test is
`txFlags == 0`, not "no non-universal flags"
(MPTokenIssuanceSet.cpp:92-99). Under featureDynamicMPT only:
mutation with sfHolder returns temMALFORMED; mutation with any
non-universal transaction flag returns temMALFORMED (universal-only
flags pass that test too); sfTransferFee above 50000 returns
temBAD_TRANSFER_FEE; metadata longer than 1024 returns
temMALFORMED (empty metadata is allowed here, unlike create,
because empty means clear — section 3 apply); sfMutableFlags zero
or outside the twelve set/clear bits (TxFlags.h:183-198) returns
temINVALID_FLAG; setting and clearing the same capability in one
transaction returns temINVALID_FLAG; and a non-zero transfer fee
combined with clear-CanTransfer returns temMALFORMED.

**verified** (`set_preclaim_canlock_and_issuer_order`,
`set_preclaim_holder_domain`, `set_preclaim_mutable_gates`):
preclaim (MPTokenIssuanceSet.cpp:181-268), in exact order:
nonexistent issuance returns tecOBJECT_NOT_FOUND; if the issuance
lacks lsfMPTCanLock, then with neither featureSingleAssetVault nor
featureDynamicMPT the result is tecNO_PERMISSION unconditionally
(even a flagless set), while with either feature it is
tecNO_PERMISSION only when tfMPTLock/tfMPTUnlock is set, so a
domain/mutation-only set can proceed on a non-lockable issuance;
a submitter who is not sfIssuer returns tecNO_PERMISSION (checked
after the CanLock gate); with sfHolder, a missing holder account
returns tecNO_DST and a missing holder token returns
tecOBJECT_NOT_FOUND; with sfDomainID, an issuance without
lsfMPTRequireAuth returns tecNO_PERMISSION and a non-zero domain
that does not exist returns tecOBJECT_NOT_FOUND (zero domain,
meaning clear, needs no existence check). Mutation gates follow:
each set/clear mutable flag requires the corresponding
can-mutate bit in the issuance's stored sfMutableFlags (default 0),
else tecNO_PERMISSION; metadata mutation requires
lsmfMPTCanMutateMetadata (0x10000); a transfer-fee change with
fee > 0 requires lsfMPTCanTransfer already set on the issuance —
setting CanTransfer in the same transaction does not satisfy it
(source comment, MPTokenIssuanceSet.cpp:256-261) — and any fee
change requires lsmfMPTCanMutateTransferFee (0x20000). There is no
reserve or owner-count check in Set: it creates and deletes
nothing.

**verified** (`set_apply_holder_vs_issuance_lock`,
`set_apply_mutable_metadata_fee_domain`): doApply
(MPTokenIssuanceSet.cpp:271-357) selects the target object by
sfHolder: with a holder it peeks the holder's ltMPTOKEN, without
one the ltMPTOKEN_ISSUANCE itself; a missing target returns
tecINTERNAL (**documented-only** reachability after preclaim).
tfMPTLock sets lsfMPTLocked on that one object only and
tfMPTUnlock clears it only there: locking a holder does not lock
the issuance, unlocking the issuance does not unlock any holder,
and re-locking an already locked object is an idempotent
tesSUCCESS. Mutable set/clear flags flip the capability bits
directly in the target's sfFlags (the can-mutate ledger bits
0x02-0x40 are numerically the capability bits themselves,
LedgerFormats.h:184-196, applied at MPTokenIssuanceSet.cpp:
295-311); clearing CanTransfer also removes sfTransferFee.
sfTransferFee 0 removes the field, non-zero stores it; empty
metadata removes sfMPTokenMetadata, non-empty stores it; a zero
sfDomainID removes the domain, non-zero stores it
(MPTokenIssuanceSet.cpp:316-352). The stored sfMutableFlags
permission set itself is never changed by Set — mutation rights
granted at create are permanent in this code path
(**documented-only**: no write to sfMutableFlags in
MPTokenIssuanceSet.cpp:271-357).

## 4. MPTokenAuthorize: holder, issuer, unauthorize, reserve

**verified** (`authorize_preflight_self_holder`): preflight
(MPTokenAuthorize.cpp:36-42) rejects only sfHolder equal to
sfAccount, temMALFORMED. The presence of sfHolder selects the
issuer path and its absence the holder path; tfMPTUnauthorize
(0x01, TxFlags.h:172) selects unauthorize within each path.

**verified** (`authorize_holder_create_preclaim`,
`authorize_holder_unauthorize_preclaim`): holder path preclaim
(MPTokenAuthorize.cpp:56-114). Unauthorize/delete is checked before
the issuance is even fetched: missing holder token returns
tecOBJECT_NOT_FOUND; sfMPTAmount non-zero returns
tecHAS_OBLIGATIONS (tefINTERNAL if the issuance is also missing,
**documented-only** reachability); sfLockedAmount non-zero returns
tecHAS_OBLIGATIONS the same way; and with featureSingleAssetVault
on, a holder token carrying lsfMPTLocked returns tecNO_PERMISSION
(without the feature, a locked zero-balance token may still be
deleted). A zero-balance, zero-locked token can be unauthorized
even after its issuance was destroyed — the source comment gives
exactly that edge case (MPTokenAuthorize.cpp:61-66). Holder
create/authorize instead fetches the issuance first: nonexistent
issuance returns tecOBJECT_NOT_FOUND, the issuer trying to hold
its own token returns tecNO_PERMISSION, and an already-existing
holder token returns tecDUPLICATE (issuer check before duplicate
check). No RequireAuth or Authorized-flag condition applies to
holder creation: anyone except the issuer may create the empty
holder object; authorization is the separate issuer step below.

**verified** (`authorize_issuer_preclaim`): issuer path preclaim
(MPTokenAuthorize.cpp:116-154), in exact order: missing holder
account returns tecNO_DST (before the issuance is fetched);
nonexistent issuance returns tecOBJECT_NOT_FOUND; a submitter who
is not the issuer returns tecNO_PERMISSION; an issuance without
lsfMPTRequireAuth returns tecNO_AUTH (issuer authorization is
meaningless there); a holder who has not created their token
returns tecOBJECT_NOT_FOUND; a vault/loan-broker pseudo-account
holder returns tecNO_PERMISSION (pseudo status is an input
assumption; the check is MPTokenAuthorize.cpp:150-151). There is
no balance condition on the issuer path: the issuer may
unauthorize a holder who still holds a balance — the token and
balance remain, only the flag clears (apply below).

**verified** (`authorize_apply_holder_create_reserve`,
`authorize_apply_delete_and_issuer_flag`): doApply delegates to
`authorizeMPToken` (MPTokenAuthorize.cpp:183-194;
View.cpp:1538-1656). Holder creation enforces reserve only when
the holder already owns at least 2 items: ownerCount < 2 requires
zero reserve, otherwise prior balance must cover
accountReserve(ownerCount + 1), else tecINSUFFICIENT_RESERVE, exact
equality passes (View.cpp:1583-1593; comment compares it to trust
lines). The created ltMPTOKEN has sfFlags 0 — not authorized, not
locked — amount defaulting to 0, and owner count increases by 1
(View.cpp:1607-1620). Holder unauthorize removes the token from
the owner directory, decrements owner count by 1 and erases it;
apply-time inconsistencies return tecINTERNAL
(**documented-only** reachability; View.cpp:1563-1580). Issuer
authorize sets lsfMPTAuthorized on the holder token and issuer
unauthorize clears it, idempotently, without touching amount,
locked amount or owner count (View.cpp:1630-1655).

## 5. MPTokenIssuanceDestroy and outstanding amount

**verified** (`destroy_preclaim_order`,
`destroy_apply_owner_and_failures`,
`lifecycle_create_authorize_mint_redeem_destroy`): preflight always
succeeds (MPTokenIssuanceDestroy.cpp:35-38; flag mask section 1).
Preclaim (MPTokenIssuanceDestroy.cpp:41-61), in exact order:
nonexistent issuance returns tecOBJECT_NOT_FOUND; a non-issuer
submitter returns tecNO_PERMISSION; sfOutstandingAmount non-zero
returns tecHAS_OBLIGATIONS; sfLockedAmount non-zero returns
tecHAS_OBLIGATIONS. The issuer check precedes the outstanding
check, so a non-issuer destroying a live issuance gets
tecNO_PERMISSION, not tecHAS_OBLIGATIONS. Outstanding is the only
supply gate: maximum amount, transfer fee, metadata, lock state
and the existence of zero-balance holder tokens do not block
destruction. DoApply (MPTokenIssuanceDestroy.cpp:64-80) re-checks
the issuer (tecINTERNAL on mismatch, **documented-only**
reachability), removes the issuance from the issuer's owner
directory (tefBAD_LEDGER on failure, **documented-only**
reachability), erases it and decrements the issuer's owner count
by 1. Zero-balance holder tokens are left behind and remain
deletable afterwards (section 4). The modelled lifecycle — create
state, holder token, issuer authorize, mint 100, destroy refused
tecHAS_OBLIGATIONS, redeem 100, destroy allowed, holder
unauthorize after destruction — passes end to end.

## 6. Payment / transfer interaction

**verified** (`payment_direct_preflight_mpt`,
`payment_sendmax_delivermin_partial`): a direct MPT payment
(amount holding an MPTIssue) with featureMPTokensV1 off returns
temDISABLED, and sfPaths on a direct MPT payment returns
temMALFORMED; a SendMax whose asset differs from the amount asset
returns temMALFORMED (Payment.cpp:98-121, **modelled** subset of
the full payment preflight). sfDeliverMin without
tfPartialPayment, non-positive, of a different asset, or above the
destination amount returns temBAD_AMOUNT in preflight
(Payment.cpp:211-239; asset mismatch **documented-only** here).
With no sfSendMax, the maximum source amount defaults to the
destination amount itself for MPT (getMaxSourceAmount,
Payment.cpp:51-67) — it does not default to destination-plus-fee. **Verified**
(`payment_require_auth_and_can_transfer`,
`payment_locked_freeze_issuer_bypass`): mptDirect doApply
(Payment.cpp:543-627) checks, in order, requireAuth for the source,
requireAuth for the destination, canTransfer, deposit-preauth
(input here), then the freeze check, then SendMax/DeliverMin
pricing, then the sandbox send.
requireAuth (View.cpp:3160-3254, non-vault path **modelled**):
nonexistent issuance returns tecOBJECT_NOT_FOUND; the issuer is
always authorized; a missing holder token fails tecNO_AUTH under
legacy/strong auth; a domain issuance can authorize by credentials
instead of the flag (domain validity is an input assumption,
credential validation **documented-only**); and an issuance with
lsfMPTRequireAuth requires the holder token's lsfMPTAuthorized,
else tecNO_AUTH. canTransfer (View.cpp:3357-3375): without
lsfMPTCanTransfer, a holder-to-holder transfer returns tecNO_AUTH,
but any transfer with the issuer on either side is allowed — mint
and redeem never need CanTransfer. Freeze/lock: issuance
lsfMPTLocked is the MPT global freeze and holder-token
lsfMPTLocked the individual freeze (View.cpp:194-200,235-244,
272-309; vault-pseudo recursion **documented-only**), and a
holder-to-holder payment with either side frozen returns
tecLOCKED — but the check runs only when neither side is the
issuer, so issuer-to-holder mint and holder-to-issuer redeem
proceed even while the issuance or holder is locked
(Payment.cpp:575-585, source comment included).

**Verified** (`payment_sendmax_delivermin_partial`): between the
freeze check and the PaymentSandbox, mptDirect prices the delivery
at the transfer rate (holder-to-holder only; issuer-side rate is
one) and compares it with the maximum source amount
(Payment.cpp:575-607). Required source above that maximum returns
tecPATH_PARTIAL before any balance moves, unless tfPartialPayment
is set, in which case the delivered amount is reduced to
maximum/rate; a delivered amount below sfDeliverMin then also
returns tecPATH_PARTIAL. Consequences, all modelled with state
unchanged on failure: at the 50000 maximum fee, delivering 100
holder-to-holder with no sfSendMax fails tecPATH_PARTIAL (default
maximum 100, required 150), sfSendMax 149 without partial payment
fails the same way, sfSendMax 75 with partial payment delivers 50
at a cost of 75, sfDeliverMin 51 rejects that reduced delivery
while 50 accepts it, and a locked issuance still returns tecLOCKED
first because the freeze check precedes this pricing. The same
pricing applies issuer-side at rate one: minting 100 with
sfSendMax 60 fails tecPATH_PARTIAL, or delivers 60 with partial
payment. Exact rational arithmetic is **modelled**; STAmount
division/rounding of a fractional reduced delivery is
**documented-only**.

**Verified** (`payment_mint_redeem_cap_and_transfer_fee`,
`payment_no_token_insufficient_sandbox`): the send itself is
rippleSendMPT/rippleCreditMPT (View.cpp:2540-2668). Issuer as
sender mints: outstanding increases by the amount, refused
tecPATH_DRY when it would exceed sfMaximumAmount (default
maxMPTokenAmount when absent), which Payment maps to
tecPATH_PARTIAL (Payment.cpp:622-624). Issuer as receiver redeems:
outstanding decreases by the amount. A non-issuer sender is debited
from their token (missing token tecNO_AUTH, insufficient balance
tecINSUFFICIENT_FUNDS, mapped to tecPATH_PARTIAL); a non-issuer
receiver is credited into an existing token only — payment never
creates the destination token (missing token tecNO_AUTH).
Holder-to-holder transit charges the transfer fee on top: cost =
amount * (1 + fee/100000) via transferRate 1e9 + 10000*fee
(View.cpp:852-863), credited issuer-to-receiver first and debited
sender-to-issuer second, so at the 50000 maximum fee delivering 100
with an sfSendMax of at least 150 costs the sender 150 and
outstanding falls by the 50 fee amount (**modelled** arithmetic;
STAmount rounding **documented-only**; without that SendMax the
payment fails or is reduced per the pricing paragraph above).
The whole send runs in a PaymentSandbox applied only on success
(Payment.cpp:608-626), so a failed leg leaves balances and
outstanding unchanged (**modelled** as copy-on-write).

## 7. Clawback, holdings and empty-holding interactions

**Verified** (`clawback_mpt_preflight`, `clawback_preclaim_order`,
`clawback_apply_min_ignores_freeze_auth`): MPT clawback preflight
(Clawback.cpp:56-76): featureMPTokensV1 off returns temDISABLED;
missing sfHolder or holder equal to the issuer returns
temMALFORMED; amount zero or above maxMPTokenAmount returns
temBAD_AMOUNT. Preclaim (Clawback.cpp:160-221): missing issuer or
holder account returns terNO_ACCOUNT; a pseudo-account holder
returns tecPSEUDO_ACCOUNT under featureSingleAssetVault, an AMM
holder tecAMM_ACCOUNT (both input assumptions); nonexistent
issuance returns tecOBJECT_NOT_FOUND; issuance without
lsfMPTCanClawback returns tecNO_PERMISSION, checked before the
submitter-is-issuer tecNO_PERMISSION; missing holder token returns
tecOBJECT_NOT_FOUND; zero holder balance returns
tecINSUFFICIENT_FUNDS. Apply (Clawback.cpp:260-282) claws
min(spendable, requested) from holder to issuer, reducing
outstanding by that amount, and spendable is computed ignoring
freeze and authorization (fhIGNORE_FREEZE/ahIGNORE_AUTH): a locked,
unauthorized holder's balance is still clawable, and asking for
more than the balance claws the whole balance rather than failing.
Clawback does not delete the holder token or change its flags in
this code path (**documented-only**).

**Verified** (`account_holds_issuer_cap_freeze_auth`,
`can_add_holding_and_empty_holding`): accountHolds for MPT
(View.cpp:532-599) takes a SpendableHandling parameter
(View.h:84,363-370) whose default is shSIMPLE_BALANCE. The issuer
cap — maximum (default maxMPTokenAmount) minus outstanding —
applies only when the caller passes shFULL_BALANCE
(View.cpp:541-556), and a missing issuance returns 0 on that path.
Under the default, the issuer falls through to the holder-token
lookup like anyone else and normally holds 0, because the issuer
has no holder token; if a token object were present its amount is
what counts. A holder with no token holds 0; frozen (global or
individual) zeroes the spendable amount when zero-if-frozen is
requested. Zero-if-unauthorized has two paths: with
featureSingleAssetVault on it delegates to requireAuth with
StrongAuth (View.cpp:576-583), so domain-credential authorization
and the vault/loan-broker pseudo-account implicit authorization
keep the amount despite a missing lsfMPTAuthorized, while a
missing issuance zeroes it; with the feature off it is only the
legacy flag test (View.cpp:584-596) — RequireAuth without
Authorized zeroes the amount, domain/pseudo status is ignored, and
a missing issuance does not zero it. The underlying balance is
unchanged in every zeroing case. Vault-issuer recursion inside
requireAuth is **documented-only** (section 6). canAddHolding for MPT
(View.cpp:1284-1295): nonexistent issuance tecOBJECT_NOT_FOUND,
issuance without lsfMPTCanTransfer tecNO_AUTH — stricter than
canTransfer, with no issuer exemption. addEmptyHolding
(View.cpp:1516-1535): nonexistent or globally locked issuance
returns tefINTERNAL (**documented-only** reachability), an
existing token returns tecDUPLICATE, the issuer is a tesSUCCESS
no-op, and anyone else is routed into authorizeMPToken with its
section 4 reserve rule. Escrow and trade capability bits
(lsfMPTCanEscrow/lsfMPTCanTrade) are created, mutated and stored
exactly like the other capability bits (sections 2-3); their
consumers in escrow/DEX code are outside this pack's modelled
scope (**documented-only**, not verified here).

## 8. Negative-case map and result codes

Every negative case in scope, with its code and branch position:
transfer fee above 50000 — temBAD_TRANSFER_FEE, create preflight
step 2 and dynamic set preflight (sections 2-3); invalid scale —
no preflight rejection exists for any UINT8 value, above-255 is
unrepresentable (section 2); metadata empty at create or above
1024 — temMALFORMED (section 2; empty at set means clear, section
3); destroy with outstanding or locked amount —
tecHAS_OBLIGATIONS, after the issuer check (section 5); authorize
nonexistent issuance — tecOBJECT_NOT_FOUND on both holder-create
and issuer paths (section 4); unauthorize with balance or locked
amount — tecHAS_OBLIGATIONS on the holder path, while issuer
unauthorize with balance succeeds and only clears the flag
(section 4); locked transfer — tecLOCKED holder-to-holder only,
issuer-side mint/redeem bypass, checked before SendMax pricing
(section 6); SendMax too small for amount-plus-fee (default
maximum is the destination amount) or reduced delivery below
DeliverMin — tecPATH_PARTIAL between freeze and sandbox, while
DeliverMin without partial payment is temBAD_AMOUNT in preflight
(section 6); amendment-blocked —
temDISABLED from the type feature before all specific checks, from
checkExtraFeatures for create domain/mutable fields and for set
domain fields (PermissionedDomains plus SingleAssetVault, before
the set specific preflight), and from set
preflight for mutation without featureDynamicMPT (sections 1-3);
insufficient reserve — tecINSUFFICIENT_RESERVE at create for any
owner count, and at holder-token creation only from ownerCount 2
upward (sections 2, 4). **Documented-only** exact code values
(TER.h:87-144,166-188,281-364): temMALFORMED -299, temBAD_AMOUNT
-298, temINVALID_FLAG -276, temDISABLED -273, temBAD_TRANSFER_FEE
-251, tefBAD_LEDGER -195, tefINTERNAL -192, tesSUCCESS 0,
tecPATH_PARTIAL 101, tecDIR_FULL 121, tecNO_DST 124, tecPATH_DRY
128, tecNO_AUTH 134, tecNO_PERMISSION 139,
tecINSUFFICIENT_RESERVE 141, tecINTERNAL 144, tecEXPIRED 148,
tecDUPLICATE 149, tecHAS_OBLIGATIONS 151, tecINSUFFICIENT_FUNDS
159, tecOBJECT_NOT_FOUND 160, tecAMM_ACCOUNT 168, tecLOCKED 192,
tecPSEUDO_ACCOUNT 196.

## 9. What this does not prove

**Unproven**: live amendment enablement on any network; configured
reserve base/increment and fee settings; any real account,
issuance, holder, balance, domain or directory state; signature,
serialization and keylet-hash correctness; credential/domain
validation; vault, escrow, AMM, DEX/path-engine and lending
interactions beyond the cited gates; invariant checks on these
objects; RPC/JSON behaviour; and performance. The harness proves
only that the modelled branch orders and state transitions match
the cited source at the pin for the synthetic inputs in
`harness/model.py` (39 cases, output in `logs/`). Literal-table
cases are self-consistency guards, not source verification.
