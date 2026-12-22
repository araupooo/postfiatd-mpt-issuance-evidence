#!/usr/bin/env python3
"""Offline postfiatd multi-purpose token (MPT) issuance/authorization model.

Pinned postfiatd 0085a1ff885d6a446369cf73a4430f75af22be55.
Create: src/xrpld/app/tx/detail/MPTokenIssuanceCreate.cpp:28-183,
.h:28-71. Set: MPTokenIssuanceSet.cpp:29-359 (checkExtraFeatures
29-35, before specific preflight via Transactor.h:410-435).
soeDEFAULT storage: include/xrpl/protocol/SOTemplate.h:37,
STObject.h:788-795 (assigning the default makes the field absent).
accountHolds spendable handling: include/xrpl/ledger/View.h:84,
363-370 (default shSIMPLE_BALANCE). Authorize:
MPTokenAuthorize.cpp:29-196; apply helper
src/libxrpl/ledger/View.cpp:1516-1656 (addEmptyHolding,
authorizeMPToken). Destroy: MPTokenIssuanceDestroy.cpp:28-82.
Types/fields: include/xrpl/protocol/detail/transactions.macro:
704-760; ledger_entries.macro:404-436; sfields.macro:40,53,120,
162-167,181,220,319,327,334. Flags: include/xrpl/protocol/
TxFlags.h:144-201; LedgerFormats.h:181-201. Bounds:
include/xrpl/protocol/Protocol.h:86,254-258. ID/keylets:
src/libxrpl/protocol/Indexes.cpp:93-94,171-180,534-558;
include/xrpl/protocol/Indexes.h:321-342,417. Features:
include/xrpl/protocol/detail/features.macro:39,43,52,53,59,64
(DynamicMPT, fixMPTDeliveredAmount, SingleAssetVault,
PermissionDelegation, PermissionedDomains, MPTokensV1).
Generic preflight: src/xrpld/app/tx/detail/Transactor.h:410-435.
Reserve: include/xrpl/protocol/Fees.h:44-54. Payment interaction:
Payment.cpp:51-67 (getMaxSourceAmount: no SendMax defaults to the
destination amount for MPT),92-251 (preflight incl. DeliverMin
211-239),311-409 (preclaim),543-627 (mptDirect doApply:
SendMax/DeliverMin tecPATH_PARTIAL at 588-607, after the freeze
check, before the PaymentSandbox); View.cpp:184-309 (freeze),532-599
(accountHolds),841-876 (transferRate),1269-1306 (canAddHolding),
2540-2795 (rippleCreditMPT/rippleSendMPT/accountSendMPT),
3160-3375 (requireAuth/canTransfer). Clawback: Clawback.cpp:
54-76,158-221,258-292. Codes: include/xrpl/protocol/TER.h:
87-144,166-188,281-364.
Synthetic stdlib model only; it does not execute postfiatd code,
sign or apply a transaction, call RPC, or observe any ledger.
Accounts are synthetic labels/bytes; amendment booleans, balances,
reserve settings, directory success, pseudo-account status and
domain validity are inputs, not live-state claims. Keylet hashing
(indexHash), STObject serialization and signature cryptography are
not reproduced; the MPTID byte layout (sequence||account) is.
Literal-table cases compare transcribed literals against literals:
self-consistency guards only, labelled documented-only in
REPORT.md; citations are source truth for those values.
"""
import hashlib, json, sys

PIN = "0085a1ff885d6a446369cf73a4430f75af22be55"
MAX_TRANSFER_FEE = 50000            # Protocol.h:86
MAX_METADATA = 1024                 # Protocol.h:254
MAX_MPT_AMOUNT = 0x7FFF_FFFF_FFFF_FFFF  # Protocol.h:257
# LedgerFormats.h:183-201 / TxFlags.h:148-201
LSF_LOCKED, LSF_CAN_LOCK, LSF_REQUIRE_AUTH = 0x01, 0x02, 0x04
LSF_CAN_ESCROW, LSF_CAN_TRADE = 0x08, 0x10
LSF_CAN_TRANSFER, LSF_CAN_CLAWBACK = 0x20, 0x40
LSF_AUTHORIZED = 0x02               # ltMPTOKEN, LedgerFormats.h:201
TF_UNAUTHORIZE = 0x01               # TxFlags.h:172
TF_LOCK, TF_UNLOCK = 0x01, 0x02     # TxFlags.h:176-177
TF_UNIVERSAL = 0xC0000000           # TxFlags.h:60-63
CREATE_MUTABLE_ALLOWED = 0x02|0x04|0x08|0x10|0x20|0x40|0x10000|0x20000
SET_MUTABLE_ALLOWED = 0xFFF         # TxFlags.h:183-198 (12 bits)
# (set, clear, canMutate/ledger bit) MPTokenIssuanceSet.cpp:53-65
MUTABILITY = [(0x001,0x002,0x02),(0x004,0x008,0x04),(0x010,0x020,0x08),
              (0x040,0x080,0x10),(0x100,0x200,0x20),(0x400,0x800,0x40)]
LSMF_METADATA, LSMF_FEE = 0x10000, 0x20000
CODES = {"temMALFORMED":-299,"temBAD_AMOUNT":-298,"temINVALID_FLAG":-276,
 "temDISABLED":-273,"temBAD_TRANSFER_FEE":-251,"tefBAD_LEDGER":-195,
 "tefINTERNAL":-192,"tesSUCCESS":0,"tecPATH_PARTIAL":101,
 "tecDIR_FULL":121,"tecNO_DST":124,"tecPATH_DRY":128,"tecNO_AUTH":134,
 "tecNO_PERMISSION":139,"tecINSUFFICIENT_RESERVE":141,"tecINTERNAL":144,
 "tecEXPIRED":148,"tecDUPLICATE":149,"tecHAS_OBLIGATIONS":151,
 "tecINSUFFICIENT_FUNDS":159,"tecOBJECT_NOT_FOUND":160,
 "tecAMM_ACCOUNT":168,"tecLOCKED":192,"tecPSEUDO_ACCOUNT":196}
CONSTANTS = {"pin":PIN,"max_transfer_fee":MAX_TRANSFER_FEE,
 "max_metadata":MAX_METADATA,"max_mpt_amount":MAX_MPT_AMOUNT,
 "tx_types":[54,55,56,57],"ledger_types":[0x7e,0x7f],
 "create_flags":[LSF_CAN_LOCK,LSF_REQUIRE_AUTH,LSF_CAN_ESCROW,
   LSF_CAN_TRADE,LSF_CAN_TRANSFER,LSF_CAN_CLAWBACK],
 "mutability":MUTABILITY,"codes":CODES}
EXPECTED_CONSTANTS_SHA256 = "05f7f276f47785141921ab3b5fa256355cb601032f1bf916848c1f28665eedbf"

CASES = []
def case(name, expected, got):
    CASES.append({"case":name,"expected":expected,"got":got,
                  "pass":expected==got})

def reserve(owner_count, base=10, inc=2):   # Fees.h:49-53
    return base + owner_count*inc

def make_mpt_id(sequence, account_bytes):   # Indexes.cpp:172-180
    return (sequence.to_bytes(4,"big") + account_bytes).hex()

def invoke_preflight(feature_on, extra_ok, preflight1, specific):
    # Transactor.h:410-435: type feature, extra, preflight1, specific
    if not feature_on: return "temDISABLED"
    if not extra_ok: return "temDISABLED"
    if preflight1 != "tesSUCCESS": return preflight1
    return specific

def create_extra(domain_present, pd, sav, mutable_present, dynamic):
    # MPTokenIssuanceCreate.cpp:29-41
    if domain_present and not (pd and sav): return False
    if mutable_present and not dynamic: return False
    return True

def create_preflight(mutable=None, fee=None, flags=0, domain=None,
                     metadata_len=None, max_amt=None, asset_scale=None):
    # MPTokenIssuanceCreate.cpp:51-97; asset_scale deliberately unused:
    # no range check exists in preflight (UINT8 field, sfields.macro:40)
    if mutable is not None and (not mutable or
            mutable & ~CREATE_MUTABLE_ALLOWED):
        return "temINVALID_FLAG"
    if fee is not None:
        if fee > MAX_TRANSFER_FEE: return "temBAD_TRANSFER_FEE"
        if fee > 0 and not flags & LSF_CAN_TRANSFER:
            return "temMALFORMED"
    if domain is not None:
        if domain == "zero": return "temMALFORMED"
        if not flags & LSF_REQUIRE_AUTH: return "temMALFORMED"
    if metadata_len is not None and (metadata_len == 0 or
            metadata_len > MAX_METADATA):
        return "temMALFORMED"
    if max_amt is not None:
        if max_amt == 0 or max_amt > MAX_MPT_AMOUNT:
            return "temMALFORMED"
    return "tesSUCCESS"

def create_apply(prior, owner_count, dir_ok=True, flags=0, seq=7,
                 account=b"\x11"*20, opts=None, base=10, inc=2):
    # MPTokenIssuanceCreate.cpp:99-159; opts keys present = field present
    opts = opts or {}
    if prior is not None and prior < reserve(owner_count+1, base, inc):
        return ["tecINSUFFICIENT_RESERVE", 0, None]
    if not dir_ok:
        return ["tecDIR_FULL", 0, None]
    issuance = {"id":make_mpt_id(seq, account),
                "flags":flags & ~0xC0000000,  # ~tfUniversal, TxFlags.h:60-63
                "issuer":"I","outstanding":0,"sequence":seq}
    # sfTransferFee/sfAssetScale/sfMutableFlags are soeDEFAULT in
    # ltMPTOKEN_ISSUANCE (ledger_entries.macro:410,412,420): assigning
    # the default 0 makes the field absent (STObject.h:791-795), so a
    # present-but-zero scale/fee is stored absent, not stored as 0.
    # sfMaximumAmount/sfMPTokenMetadata/sfDomainID are soeOPTIONAL.
    for k in ("maximum","scale","fee","metadata","domain","mutable"):
        if k in opts and not (k in ("scale","fee","mutable")
                              and opts[k] == 0):
            issuance[k] = opts[k]
    return ["tesSUCCESS", 1, issuance]

def set_extra(domain_present, pd, sav):
    # MPTokenIssuanceSet.cpp:29-35 checkExtraFeatures: sfDomainID
    # requires BOTH featurePermissionedDomains and
    # featureSingleAssetVault. Runs via Transactor.h:410-435 before
    # preflight1 and the specific preflight, so failure is temDISABLED
    # ahead of every specific-preflight rejection below.
    return not domain_present or (pd and sav)

def set_preflight(flags=0, holder=None, account="I", domain=False,
                  mutable=None, metadata_len=None, fee=None,
                  dynamic=False, sav=False):
    # MPTokenIssuanceSet.cpp:68-141
    is_mutate = mutable is not None or metadata_len is not None \
        or fee is not None
    if is_mutate and not dynamic: return "temDISABLED"
    if domain and holder is not None: return "temMALFORMED"
    if flags & TF_LOCK and flags & TF_UNLOCK: return "temINVALID_FLAG"
    if holder is not None and account == holder: return "temMALFORMED"
    if (sav or dynamic) and flags == 0 and not domain and not is_mutate:
        return "temMALFORMED"
    if dynamic:
        if is_mutate and holder is not None: return "temMALFORMED"
        if is_mutate and flags & ~0xC0000000: return "temMALFORMED"  # tfUniversalMask
        if fee is not None and fee > MAX_TRANSFER_FEE:
            return "temBAD_TRANSFER_FEE"
        if metadata_len is not None and metadata_len > MAX_METADATA:
            return "temMALFORMED"
        if mutable is not None:
            if not mutable or mutable & ~SET_MUTABLE_ALLOWED:
                return "temINVALID_FLAG"
            if any(mutable & s and mutable & c for s,c,_ in MUTABILITY):
                return "temINVALID_FLAG"
            if (fee or 0) and mutable & 0x200:  # clear CanTransfer
                return "temMALFORMED"
    return "tesSUCCESS"

def set_preclaim(issuance, account="I", flags=0, holder=None,
                 holder_acct=True, holder_token=True, domain=None,
                 domain_exists=True, mutable=None, metadata=False,
                 fee=None, sav=False, dynamic=False):
    # MPTokenIssuanceSet.cpp:181-268; issuance None = not found
    if issuance is None: return "tecOBJECT_NOT_FOUND"
    if not issuance["flags"] & LSF_CAN_LOCK:
        if not sav and not dynamic: return "tecNO_PERMISSION"
        if flags & (TF_LOCK|TF_UNLOCK): return "tecNO_PERMISSION"
    if issuance["issuer"] != account: return "tecNO_PERMISSION"
    if holder is not None:
        if not holder_acct: return "tecNO_DST"
        if not holder_token: return "tecOBJECT_NOT_FOUND"
    if domain is not None:
        if not issuance["flags"] & LSF_REQUIRE_AUTH:
            return "tecNO_PERMISSION"
        if domain != "zero" and not domain_exists:
            return "tecOBJECT_NOT_FOUND"
    cur_mutable = issuance.get("mutable", 0)
    if mutable is not None and any(
            not cur_mutable & can and mutable & (s|c)
            for s,c,can in MUTABILITY):
        return "tecNO_PERMISSION"
    if metadata and not cur_mutable & LSMF_METADATA:
        return "tecNO_PERMISSION"
    if fee is not None:
        if fee > 0 and not issuance["flags"] & LSF_CAN_TRANSFER:
            return "tecNO_PERMISSION"
        if not cur_mutable & LSMF_FEE: return "tecNO_PERMISSION"
    return "tesSUCCESS"

def set_apply(issuance, token, flags=0, holder=None, mutable=None,
              fee=None, metadata=None, domain=None):
    # MPTokenIssuanceSet.cpp:271-357; returns [ter, issuance, token]
    import copy
    iss, tok = copy.deepcopy(issuance), copy.deepcopy(token)
    sle = tok if holder is not None else iss
    if sle is None: return ["tecINTERNAL", iss, tok]
    if flags & TF_LOCK: sle["flags"] |= LSF_LOCKED
    elif flags & TF_UNLOCK: sle["flags"] &= ~LSF_LOCKED
    if mutable:
        for s,c,can in MUTABILITY:
            if mutable & s: sle["flags"] |= can
            elif mutable & c: sle["flags"] &= ~can
        if mutable & 0x200: sle.pop("fee", None)
    if fee is not None:
        if fee == 0: sle.pop("fee", None)
        else: sle["fee"] = fee
    if metadata is not None:
        if metadata == "": sle.pop("metadata", None)
        else: sle["metadata"] = metadata
    if domain is not None:
        if domain != "zero": sle["domain"] = domain
        else: sle.pop("domain", None)
    return ["tesSUCCESS", iss, tok]

def auth_preflight(account, holder):
    # MPTokenAuthorize.cpp:36-42
    return "temMALFORMED" if holder is not None and account == holder \
        else "tesSUCCESS"

def auth_preclaim(account="H", holder=None, unauthorize=False,
                  issuance="default", token="default", holder_acct=True,
                  pseudo=False, sav=False):
    # MPTokenAuthorize.cpp:45-154. issuance/token: None=absent, else dict
    if issuance == "default":
        issuance = {"issuer":"I","flags":LSF_REQUIRE_AUTH}
    if token == "default":
        token = {"amount":0,"locked":0,"flags":0}
    if holder is None:
        if unauthorize:
            if token is None: return "tecOBJECT_NOT_FOUND"
            if token["amount"] != 0:
                return "tefINTERNAL" if issuance is None \
                    else "tecHAS_OBLIGATIONS"
            if token.get("locked",0) != 0:
                return "tefINTERNAL" if issuance is None \
                    else "tecHAS_OBLIGATIONS"
            if sav and token["flags"] & LSF_LOCKED:
                return "tecNO_PERMISSION"
            return "tesSUCCESS"
        if issuance is None: return "tecOBJECT_NOT_FOUND"
        if account == issuance["issuer"]: return "tecNO_PERMISSION"
        if token is not None: return "tecDUPLICATE"
        return "tesSUCCESS"
    if not holder_acct: return "tecNO_DST"
    if issuance is None: return "tecOBJECT_NOT_FOUND"
    if account != issuance["issuer"]: return "tecNO_PERMISSION"
    if not issuance["flags"] & LSF_REQUIRE_AUTH: return "tecNO_AUTH"
    if token is None: return "tecOBJECT_NOT_FOUND"
    if pseudo: return "tecNO_PERMISSION"
    return "tesSUCCESS"

def auth_apply(account="H", holder=None, unauthorize=False, prior=0,
               owner_count=0, token="default", dir_ok=True,
               base=10, inc=2):
    # View.cpp:1538-1656 authorizeMPToken (preclaim already passed)
    import copy
    tok = {"amount":0,"locked":0,"flags":0} if token == "default" \
        else copy.deepcopy(token)
    if holder is None:
        if unauthorize:
            if tok is None or tok["amount"] != 0:
                return ["tecINTERNAL", 0, tok]
            if not dir_ok: return ["tecINTERNAL", 0, tok]
            return ["tesSUCCESS", -1, None]
        need = 0 if owner_count < 2 else reserve(owner_count+1, base, inc)
        if prior < need: return ["tecINSUFFICIENT_RESERVE", 0, None]
        if not dir_ok: return ["tecDIR_FULL", 0, None]
        return ["tesSUCCESS", 1,
                {"account":account,"amount":0,"locked":0,"flags":0}]
    if tok is None: return ["tecINTERNAL", 0, None]
    if unauthorize: tok["flags"] &= ~LSF_AUTHORIZED
    else: tok["flags"] |= LSF_AUTHORIZED
    return ["tesSUCCESS", 0, tok]

def destroy_preclaim(issuance, account="I"):
    # MPTokenIssuanceDestroy.cpp:41-61
    if issuance is None: return "tecOBJECT_NOT_FOUND"
    if issuance["issuer"] != account: return "tecNO_PERMISSION"
    if issuance["outstanding"] != 0: return "tecHAS_OBLIGATIONS"
    if issuance.get("locked",0) != 0: return "tecHAS_OBLIGATIONS"
    return "tesSUCCESS"

def destroy_apply(issuance, account="I", dir_ok=True):
    # MPTokenIssuanceDestroy.cpp:64-80
    if account != issuance["issuer"]: return ["tecINTERNAL",0,issuance]
    if not dir_ok: return ["tefBAD_LEDGER",0,issuance]
    return ["tesSUCCESS",-1,None]

def require_auth(issuance, account, token, auth="legacy", domain_ok=None,
                 sav=False, pseudo=False):
    # View.cpp:3160-3254; domain_ok None=no DomainID. Vault-issuer
    # recursion under featureSingleAssetVault (3178-3205) is an input
    # here, not modelled; pseudo = vault/loan-broker pseudo-account.
    if issuance is None: return "tecOBJECT_NOT_FOUND"
    if account == issuance["issuer"]: return "tesSUCCESS"
    if token is None and auth in ("strong","legacy"):
        return "tecNO_AUTH"
    if domain_ok is not None:
        if domain_ok: return "tesSUCCESS"
        if token is None: return "tecNO_AUTH"  # validDomain code modelled
    if sav and pseudo: return "tesSUCCESS"  # View.cpp:3237-3242
    if issuance["flags"] & LSF_REQUIRE_AUTH and \
            (token is None or not token["flags"] & LSF_AUTHORIZED):
        return "tecNO_AUTH"
    return "tesSUCCESS"

def can_transfer(issuance, frm, to):
    # View.cpp:3357-3376
    if issuance is None: return "tecOBJECT_NOT_FOUND"
    if not issuance["flags"] & LSF_CAN_TRANSFER and \
            frm != issuance["issuer"] and to != issuance["issuer"]:
        return "tecNO_AUTH"
    return "tesSUCCESS"

def is_frozen(issuance, token):
    # View.cpp:194-200,235-244,272-280 (vault recursion excluded)
    return bool((issuance and issuance["flags"] & LSF_LOCKED) or
                (token and token["flags"] & LSF_LOCKED))

def transfer_rate(fee):
    # View.cpp:852-863: rate scaled by 1e9
    return 1_000_000_000 + 10_000*fee if fee else 1_000_000_000

def credit(state, sender, receiver, amount):
    # View.cpp:2540-2600 rippleCreditMPT; state mutated in place
    iss = state["issuance"]
    if iss is None: return "tecOBJECT_NOT_FOUND"
    if sender == iss["issuer"]:
        iss["outstanding"] += amount
    else:
        tok = state["tokens"].get(sender)
        if tok is None: return "tecNO_AUTH"
        if tok["amount"] < amount: return "tecINSUFFICIENT_FUNDS"
        tok["amount"] -= amount
    if receiver == iss["issuer"]:
        if iss["outstanding"] < amount: return "tecINTERNAL"
        iss["outstanding"] -= amount
    else:
        tok = state["tokens"].get(receiver)
        if tok is None: return "tecNO_AUTH"
        tok["amount"] += amount
    return "tesSUCCESS"

def send_mpt(state, sender, receiver, amount, waive_fee=False):
    # View.cpp:2602-2668 rippleSendMPT on a sandbox copy: Payment.cpp
    # 608-627 applies only on success, so failures leave state unchanged
    import copy
    work = copy.deepcopy(state)
    iss = work["issuance"]
    if iss is None: return ["tecOBJECT_NOT_FOUND", state]
    if sender == receiver or amount == 0:
        return ["tesSUCCESS", state]  # accountSendMPT:2783-2785
    if sender == iss["issuer"] or receiver == iss["issuer"]:
        if sender == iss["issuer"]:
            maximum = iss.get("maximum", MAX_MPT_AMOUNT)
            if amount > maximum or \
                    iss["outstanding"] > maximum - amount:
                return ["tecPATH_DRY", state]
        ter = credit(work, sender, receiver, amount)
        return [ter, work if ter == "tesSUCCESS" else state]
    cost = amount if waive_fee else \
        amount * transfer_rate(iss.get("fee",0)) // 1_000_000_000
    ter = credit(work, iss["issuer"], receiver, amount)
    if ter != "tesSUCCESS": return [ter, state]
    ter = credit(work, sender, iss["issuer"], cost)
    return [ter, work if ter == "tesSUCCESS" else state]

def payment_direct(state, sender, receiver, amount, feature=True,
                   paths=False, sendmax_same_asset=True, send_max=None,
                   deliver_min=None, partial=False):
    # Payment.cpp:98-121,211-239 preflight subset + 544-627 mptDirect
    # order: requireAuth(src), requireAuth(dst), canTransfer,
    # deposit-preauth (input, assumed pass), freeze (holder-holder
    # only), SendMax/DeliverMin tecPATH_PARTIAL (588-607), sandbox send.
    # send_max None = sfSendMax absent: getMaxSourceAmount (51-67)
    # defaults the maximum source amount to the destination amount.
    if not feature: return ["temDISABLED", state]
    if paths: return ["temMALFORMED", state]
    if not sendmax_same_asset: return ["temMALFORMED", state]
    if deliver_min is not None and (not partial or deliver_min <= 0
                                    or deliver_min > amount):
        return ["temBAD_AMOUNT", state]   # Payment.cpp:211-239
    iss = state["issuance"]
    for acct in (sender, receiver):
        ter = require_auth(iss, acct, state["tokens"].get(acct))
        if ter != "tesSUCCESS": return [ter, state]
    ter = can_transfer(iss, sender, receiver)
    if ter != "tesSUCCESS": return [ter, state]
    holder_holder = sender != iss["issuer"] and receiver != iss["issuer"]
    if holder_holder and \
            (is_frozen(iss, state["tokens"].get(sender)) or
             is_frozen(iss, state["tokens"].get(receiver))):
        return ["tecLOCKED", state]
    # Payment.cpp:588-607, between freeze and PaymentSandbox. Rate is
    # the transfer rate holder-to-holder, else QUALITY_ONE (575-587).
    # Exact rational arithmetic; STAmount rounding documented-only.
    from fractions import Fraction
    rate = Fraction(transfer_rate(iss.get("fee",0)), 1_000_000_000) \
        if holder_holder else Fraction(1)
    max_source = amount if send_max is None else send_max
    required = amount * rate
    amount_deliver = Fraction(amount)
    if partial and required > max_source:
        required = Fraction(max_source)
        amount_deliver = max_source / rate
    if required > max_source or \
            (deliver_min is not None and amount_deliver < deliver_min):
        return ["tecPATH_PARTIAL", state]
    if amount_deliver.denominator != 1:
        # Modelled cases deliver whole units; fractional STAmount
        # division/rounding is documented-only, not modelled here.
        raise ValueError("fractional amountDeliver not modelled")
    ter, new = send_mpt(state, sender, receiver, int(amount_deliver))
    if ter in ("tecINSUFFICIENT_FUNDS","tecPATH_DRY"):
        ter = "tecPATH_PARTIAL"      # Payment.cpp:622-624
    return [ter, new]

def clawback_preflight(feature=True, holder="H", account="I", amount=10):
    # Clawback.cpp:56-76
    if not feature: return "temDISABLED"
    if holder is None: return "temMALFORMED"
    if account == holder: return "temMALFORMED"
    if amount > MAX_MPT_AMOUNT or amount <= 0: return "temBAD_AMOUNT"
    return "tesSUCCESS"

def clawback_preclaim(state, account="I", holder="H", issuer_acct=True,
                      holder_acct=True, pseudo=False, amm=False, sav=False):
    # Clawback.cpp:160-221
    if not issuer_acct or not holder_acct: return "terNO_ACCOUNT"
    if sav and pseudo: return "tecPSEUDO_ACCOUNT"
    if amm: return "tecAMM_ACCOUNT"
    iss = state["issuance"]
    if iss is None: return "tecOBJECT_NOT_FOUND"
    if not iss["flags"] & LSF_CAN_CLAWBACK: return "tecNO_PERMISSION"
    if iss["issuer"] != account: return "tecNO_PERMISSION"
    tok = state["tokens"].get(holder)
    if tok is None: return "tecOBJECT_NOT_FOUND"
    if tok["amount"] <= 0: return "tecINSUFFICIENT_FUNDS"
    return "tesSUCCESS"

def clawback_apply(state, holder="H", amount=10):
    # Clawback.cpp:260-282: min(spendable ignoring freeze/auth, amount)
    spendable = state["tokens"][holder]["amount"]
    return send_mpt(state, holder, state["issuance"]["issuer"],
                    min(spendable, amount), waive_fee=True)

def account_holds(issuance, account, token, zero_frozen=True,
                  zero_unauthorized=True, spendable="simple",
                  sav=False, pseudo=False, domain_ok=None, issuer="I"):
    # View.cpp:532-599; issuer is the MPTIssue issuer (input, so the
    # missing-issuance case is representable). spendable: "simple" =
    # shSIMPLE_BALANCE (the View.h:363-370 default), "full" =
    # shFULL_BALANCE. The issuer cap (maximum - outstanding) applies
    # ONLY under shFULL_BALANCE (541-556); under the default the
    # issuer falls through to the holder-token lookup and normally
    # holds 0 (no holder token). Full balance + missing issuance: 0.
    if spendable == "full" and account == issuer:
        if issuance is None: return 0
        return issuance.get("maximum", MAX_MPT_AMOUNT) - \
            issuance["outstanding"]
    if token is None: return 0
    if zero_frozen and is_frozen(issuance, token): return 0
    if zero_unauthorized:
        if sav:
            # View.cpp:576-583: ahZERO_IF_UNAUTHORIZED with
            # featureSingleAssetVault delegates to requireAuth
            # StrongAuth (domain credentials / pseudo-account /
            # missing-issuance outcomes included), not the flag test.
            if require_auth(issuance, account, token, auth="strong",
                            domain_ok=domain_ok, sav=True,
                            pseudo=pseudo) != "tesSUCCESS":
                return 0
        elif issuance is not None and \
                issuance["flags"] & LSF_REQUIRE_AUTH and \
                not token["flags"] & LSF_AUTHORIZED:
            # View.cpp:584-596 legacy path; domain/pseudo ignored,
            # and a missing issuance does not zero the amount.
            return 0
    return token["amount"]

def can_add_holding(issuance):
    # View.cpp:1284-1295
    if issuance is None: return "tecOBJECT_NOT_FOUND"
    if not issuance["flags"] & LSF_CAN_TRANSFER: return "tecNO_AUTH"
    return "tesSUCCESS"

def add_empty_holding(issuance, account, token_exists):
    # View.cpp:1516-1535 (reserve/creation delegated to authorizeMPToken)
    if issuance is None: return "tefINTERNAL"
    if issuance["flags"] & LSF_LOCKED: return "tefINTERNAL"
    if token_exists: return "tecDUPLICATE"
    if account == issuance["issuer"]: return "tesSUCCESS"
    return "authorizeMPToken"

def iss(flags=0, outstanding=0, **kw):
    d = {"issuer":"I","flags":flags,"outstanding":outstanding}
    d.update(kw); return d
def tok(amount=0, flags=0, **kw):
    d = {"amount":amount,"locked":0,"flags":flags}; d.update(kw); return d
def snap(state):
    return [state["issuance"]["outstanding"] if state["issuance"] else None,
            {k:v["amount"] for k,v in sorted(state["tokens"].items())}]

def main():
    # literal-table guards (documented-only)
    case("bounds_and_type_constants",
         [50000,1024,9223372036854775807,54,55,56,57,126,127],
         [MAX_TRANSFER_FEE,MAX_METADATA,MAX_MPT_AMOUNT,54,55,56,57,
          0x7e,0x7f])
    case("flag_values",
         [1,2,4,8,16,32,64,2,1,1,2,0x3007e,0xfff],
         [LSF_LOCKED,LSF_CAN_LOCK,LSF_REQUIRE_AUTH,LSF_CAN_ESCROW,
          LSF_CAN_TRADE,LSF_CAN_TRANSFER,LSF_CAN_CLAWBACK,LSF_AUTHORIZED,
          TF_UNAUTHORIZE,TF_LOCK,TF_UNLOCK,CREATE_MUTABLE_ALLOWED,
          SET_MUTABLE_ALLOWED])
    case("mpt_id_derivation",
         ["00000007"+"11"*20, "00000100"+"ab"*20, True],
         [make_mpt_id(7,b"\x11"*20), make_mpt_id(256,b"\xab"*20),
          make_mpt_id(7,b"\x11"*20) != make_mpt_id(8,b"\x11"*20)])
    case("amendment_gate_and_preflight_order",
         ["temDISABLED","temDISABLED","temINVALID_FLAG","temMALFORMED",
          "tesSUCCESS"],
         [invoke_preflight(False,False,"temINVALID_FLAG","temMALFORMED"),
          invoke_preflight(True,False,"temINVALID_FLAG","temMALFORMED"),
          invoke_preflight(True,True,"temINVALID_FLAG","temMALFORMED"),
          invoke_preflight(True,True,"tesSUCCESS","temMALFORMED"),
          invoke_preflight(True,True,"tesSUCCESS","tesSUCCESS")])
    case("create_extra_features_domain_mutable",
         [False,False,False,True,False,True,True],
         [create_extra(True,True,False,False,False),
          create_extra(True,False,True,False,False),
          create_extra(True,False,False,False,False),
          create_extra(True,True,True,False,False),
          create_extra(False,False,False,True,False),
          create_extra(False,False,False,True,True),
          create_extra(False,False,False,False,False)])
    case("create_preflight_mutable_and_fee",
         ["temINVALID_FLAG","temINVALID_FLAG","tesSUCCESS",
          "temBAD_TRANSFER_FEE","tesSUCCESS","temMALFORMED",
          "tesSUCCESS","temINVALID_FLAG"],
         [create_preflight(mutable=0),
          create_preflight(mutable=0x1),          # bit0 not mutable-able
          create_preflight(mutable=0x20000),
          create_preflight(fee=50001,flags=LSF_CAN_TRANSFER),
          create_preflight(fee=50000,flags=LSF_CAN_TRANSFER),
          create_preflight(fee=1,flags=0),
          create_preflight(fee=0,flags=0),
          create_preflight(mutable=0,fee=50001)])  # mutable checked first
    case("create_preflight_domain_metadata_max_order",
         ["temMALFORMED","temMALFORMED","tesSUCCESS","temMALFORMED",
          "temMALFORMED","tesSUCCESS","temMALFORMED","temMALFORMED",
          "tesSUCCESS","temBAD_TRANSFER_FEE"],
         [create_preflight(domain="zero",flags=LSF_REQUIRE_AUTH),
          create_preflight(domain="d1",flags=0),
          create_preflight(domain="d1",flags=LSF_REQUIRE_AUTH),
          create_preflight(metadata_len=0),
          create_preflight(metadata_len=1025),
          create_preflight(metadata_len=1024),
          create_preflight(max_amt=0),
          create_preflight(max_amt=MAX_MPT_AMOUNT+1),
          create_preflight(max_amt=MAX_MPT_AMOUNT),
          create_preflight(fee=50001,metadata_len=0)])  # fee before meta
    case("create_asset_scale_no_range_check",
         ["tesSUCCESS"]*5,
         [create_preflight(asset_scale=s) for s in (None,0,6,18,255)])
    r = create_apply(prior=14,owner_count=1,flags=0xC0000022,
                     opts={"scale":0,"fee":0,"maximum":100})
    # r: present-but-zero scale/fee are soeDEFAULT -> stored absent.
    case("create_apply_reserve_owner_fields",
         [["tecINSUFFICIENT_RESERVE",0,None],
          ["tesSUCCESS",1,{"id":"00000007"+"11"*20,"flags":0x22,
            "issuer":"I","outstanding":0,"sequence":7,"maximum":100}],
          ["tecDIR_FULL",0,None],
          ["tesSUCCESS",1,{"id":"00000007"+"11"*20,"flags":0,
            "issuer":"I","outstanding":0,"sequence":7}],
          ["tesSUCCESS",1,{"id":"00000007"+"11"*20,"flags":0x22,
            "issuer":"I","outstanding":0,"sequence":7,"maximum":100,
            "scale":6,"fee":250}]],
         [create_apply(prior=13,owner_count=1), r,
          create_apply(prior=99,owner_count=1,dir_ok=False),
          create_apply(prior=None,owner_count=9),  # priorBalance optional
          create_apply(prior=14,owner_count=1,flags=0x22,
                       opts={"scale":6,"fee":250,"maximum":100})])
    case("set_extra_features_domain",
         ["temDISABLED","temDISABLED","temDISABLED","temMALFORMED",
          "tesSUCCESS","tesSUCCESS"],
         # checkExtraFeatures runs before the specific preflight:
         # domain+holder would be temMALFORMED there, but a missing
         # domain feature makes it temDISABLED first.
         [invoke_preflight(True,set_extra(True,True,False),
                           "tesSUCCESS",
                           set_preflight(holder="H",domain=True)),
          invoke_preflight(True,set_extra(True,False,True),
                           "tesSUCCESS",
                           set_preflight(holder="H",domain=True)),
          invoke_preflight(True,set_extra(True,False,False),
                           "tesSUCCESS",set_preflight(domain=True)),
          invoke_preflight(True,set_extra(True,True,True),
                           "tesSUCCESS",
                           set_preflight(holder="H",domain=True)),
          invoke_preflight(True,set_extra(True,True,True),
                           "tesSUCCESS",set_preflight(domain=True)),
          invoke_preflight(True,set_extra(False,False,False),
                           "tesSUCCESS",set_preflight(flags=TF_LOCK))])
    case("set_preflight_dynamic_gate_and_shape",
         ["temDISABLED","temMALFORMED","temINVALID_FLAG","temMALFORMED",
          "temMALFORMED","tesSUCCESS","tesSUCCESS","temDISABLED",
          "tesSUCCESS","tesSUCCESS"],
         [set_preflight(fee=1,dynamic=False),
          set_preflight(holder="H",domain=True),
          set_preflight(flags=TF_LOCK|TF_UNLOCK),
          set_preflight(holder="I"),
          set_preflight(sav=True),
          set_preflight(),                       # no-op, neither feature
          set_preflight(flags=TF_LOCK,sav=True),
          set_preflight(metadata_len=0,dynamic=False),  # mutate gate 1st
          # no-op test is raw txFlags == 0: universal-only flags pass
          set_preflight(flags=0x80000000,sav=True),
          set_preflight(flags=TF_UNIVERSAL,dynamic=True)])
    case("set_preflight_dynamic_mutate_rules",
         ["temMALFORMED","temMALFORMED","tesSUCCESS",
          "temBAD_TRANSFER_FEE","temMALFORMED","tesSUCCESS",
          "temINVALID_FLAG","temINVALID_FLAG","temMALFORMED",
          "tesSUCCESS"],
         [set_preflight(fee=1,holder="H",dynamic=True),
          set_preflight(fee=1,flags=TF_LOCK,dynamic=True),
          set_preflight(fee=1,flags=TF_UNIVERSAL,dynamic=True),
          set_preflight(fee=50001,dynamic=True),
          set_preflight(metadata_len=1025,dynamic=True),
          set_preflight(metadata_len=0,dynamic=True),  # empty clears
          set_preflight(mutable=0,dynamic=True),
          set_preflight(mutable=0x001|0x002,dynamic=True),
          set_preflight(fee=1,mutable=0x200,dynamic=True),
          set_preflight(fee=0,mutable=0x200,dynamic=True)])
    case("set_preclaim_canlock_and_issuer_order",
         ["tecOBJECT_NOT_FOUND","tecNO_PERMISSION","tesSUCCESS",
          "tecNO_PERMISSION","tecNO_PERMISSION","tecNO_PERMISSION"],
         [set_preclaim(None),
          set_preclaim(iss(0)),                       # no CanLock, no feat
          set_preclaim(iss(0),sav=True),              # no lock flag: pass
          set_preclaim(iss(0),flags=TF_LOCK,sav=True),
          set_preclaim(iss(LSF_CAN_LOCK),account="X"),
          set_preclaim(iss(0),account="X")])          # canLock before issuer
    case("set_preclaim_holder_domain",
         ["tecNO_DST","tecOBJECT_NOT_FOUND","tesSUCCESS",
          "tecNO_PERMISSION","tecOBJECT_NOT_FOUND","tesSUCCESS"],
         [set_preclaim(iss(LSF_CAN_LOCK),holder="H",holder_acct=False),
          set_preclaim(iss(LSF_CAN_LOCK),holder="H",holder_token=False),
          set_preclaim(iss(LSF_CAN_LOCK),holder="H"),
          set_preclaim(iss(LSF_CAN_LOCK),domain="d1"),
          set_preclaim(iss(LSF_CAN_LOCK|LSF_REQUIRE_AUTH),domain="d1",
                       domain_exists=False),
          set_preclaim(iss(LSF_CAN_LOCK|LSF_REQUIRE_AUTH),domain="zero",
                       domain_exists=False)])
    case("set_preclaim_mutable_gates",
         ["tecNO_PERMISSION","tesSUCCESS","tecNO_PERMISSION",
          "tesSUCCESS","tecNO_PERMISSION","tecNO_PERMISSION",
          "tesSUCCESS"],
         [set_preclaim(iss(LSF_CAN_LOCK,mutable=0),mutable=0x001),
          set_preclaim(iss(LSF_CAN_LOCK,mutable=LSF_CAN_LOCK),
                       mutable=0x001),
          set_preclaim(iss(LSF_CAN_LOCK,mutable=0),metadata=True),
          set_preclaim(iss(LSF_CAN_LOCK,mutable=LSMF_METADATA),
                       metadata=True),
          # fee>0 needs pre-existing CanTransfer, same-tx set does not count
          set_preclaim(iss(LSF_CAN_LOCK,mutable=LSMF_FEE|LSF_CAN_TRANSFER),
                       fee=5,mutable=0x100),
          set_preclaim(iss(LSF_CAN_LOCK|LSF_CAN_TRANSFER,mutable=0),fee=5),
          set_preclaim(iss(LSF_CAN_LOCK|LSF_CAN_TRANSFER,mutable=LSMF_FEE),
                       fee=0)])
    a = set_apply(iss(LSF_CAN_LOCK),tok(5),flags=TF_LOCK,holder="H")
    b = set_apply(iss(LSF_CAN_LOCK),tok(5,LSF_LOCKED),flags=TF_UNLOCK)
    c = set_apply(iss(LSF_CAN_LOCK|LSF_LOCKED),tok(5),flags=TF_LOCK)
    case("set_apply_holder_vs_issuance_lock",
         [["tesSUCCESS",LSF_CAN_LOCK,LSF_LOCKED],
          ["tesSUCCESS",LSF_CAN_LOCK,LSF_LOCKED],
          ["tesSUCCESS",LSF_CAN_LOCK|LSF_LOCKED,0]],
         [[a[0],a[1]["flags"],a[2]["flags"]],
          [b[0],b[1]["flags"],b[2]["flags"]],   # issuance unlock: token stays
          [c[0],c[1]["flags"],c[2]["flags"]]])  # idempotent re-lock
    d = set_apply(iss(LSF_CAN_TRANSFER,fee=100,metadata="m",domain="d1"),
                  None,mutable=0x200|0x001)
    e = set_apply(iss(LSF_CAN_LOCK,fee=100,metadata="m",domain="d1"),
                  None,fee=0,metadata="",domain="zero")
    f = set_apply(iss(0),None,mutable=0x100,fee=0)
    case("set_apply_mutable_metadata_fee_domain",
         [["tesSUCCESS",LSF_CAN_LOCK,False,"m"],
          ["tesSUCCESS",LSF_CAN_LOCK,False,False,False],
          ["tesSUCCESS",LSF_CAN_TRANSFER,False]],
         [[d[0],d[1]["flags"],"fee" in d[1],d[1]["metadata"]],
          [e[0],e[1]["flags"],"fee" in e[1],"metadata" in e[1],
           "domain" in e[1]],
          [f[0],f[1]["flags"],"fee" in f[1]]])
    case("authorize_preflight_self_holder",
         ["temMALFORMED","tesSUCCESS","tesSUCCESS"],
         [auth_preflight("H","H"),auth_preflight("H","X"),
          auth_preflight("H",None)])
    case("authorize_holder_create_preclaim",
         ["tecOBJECT_NOT_FOUND","tecNO_PERMISSION","tecDUPLICATE",
          "tesSUCCESS","tecNO_PERMISSION"],
         [auth_preclaim(issuance=None,token=None),
          auth_preclaim(account="I",token=None),
          auth_preclaim(),
          auth_preclaim(token=None),
          auth_preclaim(account="I")])          # issuer before duplicate
    case("authorize_holder_unauthorize_preclaim",
         ["tecOBJECT_NOT_FOUND","tecHAS_OBLIGATIONS","tecHAS_OBLIGATIONS",
          "tecNO_PERMISSION","tesSUCCESS","tesSUCCESS","tefINTERNAL"],
         [auth_preclaim(unauthorize=True,token=None),
          auth_preclaim(unauthorize=True,token=tok(1)),
          auth_preclaim(unauthorize=True,token=tok(0,locked=1)),
          auth_preclaim(unauthorize=True,token=tok(0,LSF_LOCKED),sav=True),
          auth_preclaim(unauthorize=True,token=tok(0,LSF_LOCKED)),
          auth_preclaim(unauthorize=True,issuance=None),  # destroyed, zero
          auth_preclaim(unauthorize=True,issuance=None,token=tok(1))])
    case("authorize_issuer_preclaim",
         ["tecNO_DST","tecOBJECT_NOT_FOUND","tecNO_PERMISSION",
          "tecNO_AUTH","tecOBJECT_NOT_FOUND","tecNO_PERMISSION",
          "tesSUCCESS","tesSUCCESS"],
         [auth_preclaim(account="I",holder="H",holder_acct=False,
                        issuance=None),
          auth_preclaim(account="I",holder="H",issuance=None),
          auth_preclaim(account="X",holder="H"),
          auth_preclaim(account="I",holder="H",issuance=iss(0)),
          auth_preclaim(account="I",holder="H",token=None),
          auth_preclaim(account="I",holder="H",pseudo=True),
          auth_preclaim(account="I",holder="H"),
          auth_preclaim(account="I",holder="H",unauthorize=True,
                        token=tok(50))])       # balance not checked here
    case("authorize_apply_holder_create_reserve",
         [["tesSUCCESS",1,0],["tesSUCCESS",1,0],
          ["tecINSUFFICIENT_RESERVE",0,None],["tesSUCCESS",1,0],
          ["tecDIR_FULL",0,None]],
         [[auth_apply(prior=0,owner_count=0)[0],
           auth_apply(prior=0,owner_count=0)[1],
           auth_apply(prior=0,owner_count=0)[2]["flags"]],
          [auth_apply(prior=0,owner_count=1)[0],
           auth_apply(prior=0,owner_count=1)[1],
           auth_apply(prior=0,owner_count=1)[2]["flags"]],
          auth_apply(prior=15,owner_count=2),   # need reserve(3)=16
          [auth_apply(prior=16,owner_count=2)[0],
           auth_apply(prior=16,owner_count=2)[1],
           auth_apply(prior=16,owner_count=2)[2]["flags"]],
          auth_apply(prior=99,owner_count=5,dir_ok=False)])
    case("authorize_apply_delete_and_issuer_flag",
         [["tesSUCCESS",-1,None],["tesSUCCESS",0,LSF_AUTHORIZED,50],
          ["tesSUCCESS",0,0,50],["tesSUCCESS",0,LSF_AUTHORIZED]],
         [auth_apply(unauthorize=True),
          [auth_apply(account="I",holder="H",token=tok(50))[0],
           auth_apply(account="I",holder="H",token=tok(50))[1],
           auth_apply(account="I",holder="H",token=tok(50))[2]["flags"],
           auth_apply(account="I",holder="H",token=tok(50))[2]["amount"]],
          [auth_apply(account="I",holder="H",unauthorize=True,
                      token=tok(50,LSF_AUTHORIZED))[0],
           auth_apply(account="I",holder="H",unauthorize=True,
                      token=tok(50,LSF_AUTHORIZED))[1],
           auth_apply(account="I",holder="H",unauthorize=True,
                      token=tok(50,LSF_AUTHORIZED))[2]["flags"],
           auth_apply(account="I",holder="H",unauthorize=True,
                      token=tok(50,LSF_AUTHORIZED))[2]["amount"]],
          [auth_apply(account="I",holder="H",
                      token=tok(0,LSF_AUTHORIZED))[0],
           auth_apply(account="I",holder="H",
                      token=tok(0,LSF_AUTHORIZED))[1],
           auth_apply(account="I",holder="H",
                      token=tok(0,LSF_AUTHORIZED))[2]["flags"]]])
    case("destroy_preclaim_order",
         ["tecOBJECT_NOT_FOUND","tecNO_PERMISSION","tecHAS_OBLIGATIONS",
          "tecHAS_OBLIGATIONS","tesSUCCESS","tecNO_PERMISSION"],
         [destroy_preclaim(None),
          destroy_preclaim(iss(0),account="X"),
          destroy_preclaim(iss(0,outstanding=1)),
          destroy_preclaim(iss(0,locked=1)),
          destroy_preclaim(iss(0)),
          destroy_preclaim(iss(0,outstanding=5),account="X")])
    case("destroy_apply_owner_and_failures",
         [["tesSUCCESS",-1,None],["tefBAD_LEDGER",0],
          ["tecINTERNAL",0]],
         [destroy_apply(iss(0)),
          destroy_apply(iss(0),dir_ok=False)[:2],
          destroy_apply(iss(0),account="X")[:2]])
    # lifecycle: create -> holder token -> issuer authorize -> mint ->
    # destroy blocked -> redeem all -> destroy -> zero token unauthorize
    st = {"issuance":iss(LSF_CAN_LOCK|LSF_REQUIRE_AUTH|LSF_CAN_TRANSFER),
          "tokens":{"H":tok(0)}}
    steps = [auth_preclaim(account="I",holder="H",
                           issuance=st["issuance"],token=st["tokens"]["H"])]
    st["tokens"]["H"]["flags"] |= LSF_AUTHORIZED
    ter, st = payment_direct(st,"I","H",100); steps.append(ter)
    steps.append(destroy_preclaim(st["issuance"]))
    ter, st = payment_direct(st,"H","I",100); steps.append(ter)
    steps.append(destroy_preclaim(st["issuance"]))
    steps.append(snap(st))
    steps.append(auth_preclaim(unauthorize=True,issuance=None,
                               token=st["tokens"]["H"]))
    case("lifecycle_create_authorize_mint_redeem_destroy",
         ["tesSUCCESS","tesSUCCESS","tecHAS_OBLIGATIONS","tesSUCCESS",
          "tesSUCCESS",[0,{"H":0}],"tesSUCCESS"], steps)
    base = {"issuance":iss(LSF_CAN_TRANSFER),"tokens":{"H":tok(10),
            "X":tok(0)}}
    case("payment_direct_preflight_mpt",
         ["temDISABLED","temMALFORMED","temMALFORMED","tesSUCCESS"],
         [payment_direct(base,"H","X",1,feature=False)[0],
          payment_direct(base,"H","X",1,paths=True)[0],
          payment_direct(base,"H","X",1,sendmax_same_asset=False)[0],
          payment_direct(base,"H","X",1)[0]])
    ra = {"issuance":iss(LSF_REQUIRE_AUTH|LSF_CAN_TRANSFER),
          "tokens":{"H":tok(10),"X":tok(0)}}
    rb = {"issuance":iss(LSF_REQUIRE_AUTH|LSF_CAN_TRANSFER),
          "tokens":{"H":tok(10,LSF_AUTHORIZED),"X":tok(0)}}
    rc = {"issuance":iss(0),"tokens":{"H":tok(10),"X":tok(0)}}
    case("payment_require_auth_and_can_transfer",
         ["tecNO_AUTH","tecNO_AUTH","tecNO_AUTH","tesSUCCESS",
          "tecOBJECT_NOT_FOUND"],
         [payment_direct(ra,"H","X",1)[0],       # source unauthorized
          payment_direct(rb,"H","X",1)[0],       # destination unauthorized
          payment_direct(rc,"H","X",1)[0],       # no CanTransfer, 3rd party
          payment_direct(rc,"I","H",1)[0],       # issuer side exempt
          payment_direct({"issuance":None,"tokens":{}},"H","X",1)[0]])
    lk = lambda flags,tf=0: {"issuance":iss(LSF_CAN_TRANSFER|flags,outstanding=10),
                             "tokens":{"H":tok(10,tf),"X":tok(0)}}
    case("payment_locked_freeze_issuer_bypass",
         ["tecLOCKED","tecLOCKED","tesSUCCESS","tesSUCCESS"],
         [payment_direct(lk(LSF_LOCKED),"H","X",1)[0],
          payment_direct(lk(0,LSF_LOCKED),"H","X",1)[0],
          payment_direct(lk(LSF_LOCKED),"I","H",1)[0],
          payment_direct(lk(LSF_LOCKED),"H","I",1)[0]])
    mint = {"issuance":iss(LSF_CAN_TRANSFER,outstanding=90,maximum=100),
            "tokens":{"H":tok(90)}}
    t1,s1 = payment_direct(mint,"I","H",10)
    t2,s2 = payment_direct(s1,"I","H",1)
    t3,s3 = payment_direct(s1,"H","I",40)
    fee_st = {"issuance":iss(LSF_CAN_TRANSFER,outstanding=200,fee=50000),
              "tokens":{"H":tok(200),"X":tok(0)}}
    t4,s4 = payment_direct(fee_st,"H","X",100,send_max=150)
    case("payment_mint_redeem_cap_and_transfer_fee",
         [["tesSUCCESS",[100,{"H":100}]],
          ["tecPATH_PARTIAL",[100,{"H":100}]],
          ["tesSUCCESS",[60,{"H":60}]],
          ["tesSUCCESS",[150,{"H":50,"X":100}]]],
         [[t1,snap(s1)],[t2,snap(s2)],[t3,snap(s3)],[t4,snap(s4)]])
    # SendMax/DeliverMin (Payment.cpp:51-67,588-607): default maximum
    # source = destination amount, so the 50000-fee transit above
    # fails without an explicit SendMax covering the 150 cost.
    locked_fee = {"issuance":iss(LSF_CAN_TRANSFER|LSF_LOCKED,
                  outstanding=200,fee=50000),
                  "tokens":{"H":tok(200),"X":tok(0)}}
    sm = [payment_direct(fee_st,"H","X",100),
          payment_direct(fee_st,"H","X",100,send_max=149),
          payment_direct(fee_st,"H","X",100,send_max=75,partial=True),
          payment_direct(fee_st,"H","X",100,send_max=75,partial=True,
                         deliver_min=51),
          payment_direct(fee_st,"H","X",100,send_max=75,partial=True,
                         deliver_min=50),
          payment_direct(fee_st,"H","X",100,deliver_min=50),
          payment_direct(locked_fee,"H","X",100),
          payment_direct(mint,"I","H",100,send_max=60),
          payment_direct({"issuance":iss(LSF_CAN_TRANSFER,
                           outstanding=90,maximum=1000),
                          "tokens":{"H":tok(90)}},
                         "I","H",100,send_max=60,partial=True)]
    case("payment_sendmax_delivermin_partial",
         [["tecPATH_PARTIAL",[200,{"H":200,"X":0}]],
          ["tecPATH_PARTIAL",[200,{"H":200,"X":0}]],
          ["tesSUCCESS",[175,{"H":125,"X":50}]],
          ["tecPATH_PARTIAL",[200,{"H":200,"X":0}]],
          ["tesSUCCESS",[175,{"H":125,"X":50}]],
          ["temBAD_AMOUNT",[200,{"H":200,"X":0}]],
          ["tecLOCKED",[200,{"H":200,"X":0}]],  # freeze before SendMax
          ["tecPATH_PARTIAL",[90,{"H":90}]],
          ["tesSUCCESS",[150,{"H":150}]]],
         [[t,snap(s)] for t,s in sm])
    nt = {"issuance":iss(LSF_CAN_TRANSFER,outstanding=10),
          "tokens":{"X":tok(0)}}
    ins = {"issuance":iss(LSF_CAN_TRANSFER,outstanding=10),
           "tokens":{"H":tok(5),"X":tok(0)}}
    nr = {"issuance":iss(LSF_CAN_TRANSFER,outstanding=10),
          "tokens":{"H":tok(10)}}
    case("payment_no_token_insufficient_sandbox",
         [["tecNO_AUTH",[10,{"X":0}]],
          ["tecPATH_PARTIAL",[10,{"H":5,"X":0}]],
          ["tecNO_AUTH",[10,{"H":10}]]],
         [[payment_direct(nt,"H","X",1)[0],
           snap(payment_direct(nt,"H","X",1)[1])],
          [payment_direct(ins,"H","X",10)[0],
           snap(payment_direct(ins,"H","X",10)[1])],
          [payment_direct(nr,"H","X",1)[0],
           snap(payment_direct(nr,"H","X",1)[1])]])
    case("clawback_mpt_preflight",
         ["temDISABLED","temMALFORMED","temMALFORMED","temBAD_AMOUNT",
          "temBAD_AMOUNT","tesSUCCESS"],
         [clawback_preflight(feature=False),
          clawback_preflight(holder=None),
          clawback_preflight(holder="I"),
          clawback_preflight(amount=0),
          clawback_preflight(amount=MAX_MPT_AMOUNT+1),
          clawback_preflight(amount=MAX_MPT_AMOUNT)])
    cb = lambda flags,amt=10: {"issuance":iss(flags,outstanding=amt),
                               "tokens":{"H":tok(amt)}}
    case("clawback_preclaim_order",
         ["terNO_ACCOUNT","tecPSEUDO_ACCOUNT","tecAMM_ACCOUNT",
          "tecOBJECT_NOT_FOUND","tecNO_PERMISSION","tecNO_PERMISSION",
          "tecOBJECT_NOT_FOUND","tecINSUFFICIENT_FUNDS","tesSUCCESS"],
         [clawback_preclaim(cb(LSF_CAN_CLAWBACK),holder_acct=False),
          clawback_preclaim(cb(LSF_CAN_CLAWBACK),pseudo=True,sav=True),
          clawback_preclaim(cb(LSF_CAN_CLAWBACK),amm=True),
          clawback_preclaim({"issuance":None,"tokens":{}}),
          clawback_preclaim(cb(0)),
          clawback_preclaim(cb(LSF_CAN_CLAWBACK),account="X"),
          clawback_preclaim({"issuance":iss(LSF_CAN_CLAWBACK,
                             outstanding=10),"tokens":{}}),
          clawback_preclaim(cb(LSF_CAN_CLAWBACK,0)),
          clawback_preclaim(cb(LSF_CAN_CLAWBACK))])
    locked_cb = {"issuance":iss(LSF_CAN_CLAWBACK|LSF_REQUIRE_AUTH|
                 LSF_LOCKED,outstanding=30),
                 "tokens":{"H":tok(30,LSF_LOCKED)}}  # unauthorized+locked
    t5,s5 = clawback_apply(locked_cb,amount=50)
    t6,s6 = clawback_apply(locked_cb,amount=12)
    case("clawback_apply_min_ignores_freeze_auth",
         [["tesSUCCESS",[0,{"H":0}]],["tesSUCCESS",[18,{"H":18}]]],
         [[t5,snap(s5)],[t6,snap(s6)]])
    case("account_holds_issuer_cap_freeze_auth",
         [0,60,0,25,0,0,25,25,0,25,0,25,0,0,25],
         # default shSIMPLE_BALANCE: issuer, no holder token -> 0;
         # shFULL_BALANCE only: maximum - outstanding; full + missing
         # issuance -> 0; simple + a token -> token amount.
         [account_holds(iss(0,outstanding=40,maximum=100),"I",None),
          account_holds(iss(0,outstanding=40,maximum=100),"I",None,
                        spendable="full"),
          account_holds(None,"I",None,spendable="full"),
          account_holds(iss(0,outstanding=40,maximum=100),"I",tok(25)),
          account_holds(iss(LSF_LOCKED),"H",tok(25)),
          account_holds(iss(LSF_REQUIRE_AUTH),"H",tok(25)),
          account_holds(iss(LSF_REQUIRE_AUTH),"H",
                        tok(25,LSF_AUTHORIZED)),
          account_holds(iss(LSF_LOCKED),"H",tok(25),zero_frozen=False),
          account_holds(iss(0),"H",None),
          # SAV auth path (requireAuth StrongAuth) vs legacy flag test:
          account_holds(iss(LSF_REQUIRE_AUTH),"H",tok(25),sav=True,
                        domain_ok=True),
          account_holds(iss(LSF_REQUIRE_AUTH),"H",tok(25),
                        domain_ok=True),
          account_holds(iss(LSF_REQUIRE_AUTH),"H",tok(25),sav=True,
                        pseudo=True),
          account_holds(iss(LSF_REQUIRE_AUTH),"H",tok(25),pseudo=True),
          account_holds(None,"H",tok(25),sav=True),
          account_holds(None,"H",tok(25))])
    case("can_add_holding_and_empty_holding",
         ["tecOBJECT_NOT_FOUND","tecNO_AUTH","tesSUCCESS","tefINTERNAL",
          "tefINTERNAL","tecDUPLICATE","tesSUCCESS","authorizeMPToken"],
         [can_add_holding(None),can_add_holding(iss(0)),
          can_add_holding(iss(LSF_CAN_TRANSFER)),
          add_empty_holding(None,"H",False),
          add_empty_holding(iss(LSF_LOCKED),"H",False),
          add_empty_holding(iss(0),"H",True),
          add_empty_holding(iss(0),"I",False),
          add_empty_holding(iss(0),"H",False)])
    case("exact_result_codes",
         [-299,-298,-276,-273,-251,-195,-192,0,101,121,124,128,134,
          139,141,144,148,149,151,159,160,168,192,196],
         [CODES[k] for k in ["temMALFORMED","temBAD_AMOUNT",
          "temINVALID_FLAG","temDISABLED","temBAD_TRANSFER_FEE",
          "tefBAD_LEDGER","tefINTERNAL","tesSUCCESS","tecPATH_PARTIAL",
          "tecDIR_FULL","tecNO_DST","tecPATH_DRY","tecNO_AUTH",
          "tecNO_PERMISSION","tecINSUFFICIENT_RESERVE","tecINTERNAL",
          "tecEXPIRED","tecDUPLICATE","tecHAS_OBLIGATIONS",
          "tecINSUFFICIENT_FUNDS","tecOBJECT_NOT_FOUND","tecAMM_ACCOUNT",
          "tecLOCKED","tecPSEUDO_ACCOUNT"]])
    digest = hashlib.sha256(json.dumps(
        CONSTANTS, sort_keys=True, separators=(",",":")).encode()
        ).hexdigest()
    case("constants_canonical_sha256_full",
         EXPECTED_CONSTANTS_SHA256, digest)
    overall = all(c["pass"] for c in CASES)
    print(json.dumps({"cases":CASES,
                      "constants_canonical_sha256":digest,
                      "overall_pass":overall,"pinned_commit":PIN},
                     indent=2, sort_keys=True))
    print(f"HARNESS {'PASS' if overall else 'FAIL'}: "
          f"{sum(c['pass'] for c in CASES)}/{len(CASES)} cases passed",
          file=sys.stderr)
    return 0 if overall else 1

if __name__ == "__main__":
    sys.exit(main())
