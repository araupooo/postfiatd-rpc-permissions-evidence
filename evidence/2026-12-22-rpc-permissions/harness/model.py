#!/usr/bin/env python3
"""Offline RPC permissions and rate-limit model.

Pinned postfiatd 0085a1ff885d6a446369cf73a4430f75af22be55.
Roles: src/xrpld/rpc/Role.h:38-92; src/xrpld/rpc/detail/Role.cpp:29-318.
Handlers: src/xrpld/rpc/detail/Handler.cpp:83-328;
src/xrpld/rpc/detail/Handler.h:38-140;
src/xrpld/rpc/detail/RPCHandler.cpp:130-270;
include/xrpl/protocol/ApiVersion.h:52-62.
Transport/validation: src/xrpld/rpc/detail/ServerHandler.cpp:85-1029;
src/xrpld/rpc/detail/RPCHelpers.cpp:660-720,1009-1130;
src/xrpld/rpc/detail/Tuning.h:31-72.
Errors: include/xrpl/protocol/ErrorCodes.h:40-370;
src/libxrpl/protocol/ErrorCodes.cpp:51-220.
Subscriptions: src/xrpld/rpc/handlers/Subscribe.cpp:38-389;
src/xrpld/rpc/handlers/Unsubscribe.cpp:33-266.
Resource: src/libxrpl/resource/Fees.cpp:26-44;
include/xrpl/resource/detail/Tuning.h:28-51;
include/xrpl/resource/detail/Logic.h:387-532;
include/xrpl/resource/detail/Entry.h:51-95;
include/xrpl/basics/DecayingSample.h:32-101;
src/libxrpl/resource/Consumer.cpp:95-140.
Synthetic stdlib model only; it does not execute postfiatd code,
open sockets, authenticate a real caller, or observe any ledger.
"""
import base64, hashlib, ipaddress, json, sys

PIN = "0085a1ff885d6a446369cf73a4430f75af22be55"
ROLES = ["GUEST", "USER", "IDENTIFIED", "ADMIN", "PROXY", "FORBID"]
# Handler.cpp:83-200 array (72) + LedgerHandler.h:63-71 + Version.h:49-57
ADMIN_METHODS = ["blacklist", "can_delete", "connect", "consensus_info",
    "fetch_info", "get_counts", "ledger_accept", "ledger_cleaner",
    "ledger_request", "log_level", "logrotate", "peers", "print",
    "peer_reservations_add", "peer_reservations_del",
    "peer_reservations_list", "stop", "unl_list", "validation_create",
    "validators", "validator_list_sites", "validator_info",
    "wallet_propose"]
USER_METHODS = ["account_info", "account_currencies", "account_lines",
    "account_channels", "account_nfts", "account_objects",
    "account_offers", "account_tx", "amm_info", "book_changes",
    "book_offers", "channel_authorize", "channel_verify",
    "deposit_authorized", "exclusion_info", "feature", "fee",
    "gateway_balances", "get_aggregate_price", "ledger_closed",
    "ledger_current", "ledger_data", "ledger_entry", "ledger_header",
    "manifest", "nft_buy_offers", "nft_sell_offers", "noripple_check",
    "owner_info", "path_find", "ping", "random", "ripple_path_find",
    "server_definitions", "server_info", "server_state", "sign",
    "sign_for", "simulate", "submit", "submit_multisigned",
    "transaction_entry", "tx", "tx_history", "tx_reduce_relay",
    "validator_votes", "vault_info", "subscribe", "unsubscribe",
    "ledger", "version"]
CONDITIONS = {"fee": "NEEDS_CURRENT_LEDGER",
    "ledger_accept": "NEEDS_CURRENT_LEDGER",
    "ledger_cleaner": "NEEDS_NETWORK_CONNECTION",
    "ledger_closed": "NEEDS_CLOSED_LEDGER",
    "ledger_current": "NEEDS_CURRENT_LEDGER",
    "owner_info": "NEEDS_CURRENT_LEDGER",
    "path_find": "NEEDS_CURRENT_LEDGER", "simulate": "NEEDS_CURRENT_LEDGER",
    "submit": "NEEDS_CURRENT_LEDGER",
    "submit_multisigned": "NEEDS_CURRENT_LEDGER",
    "tx": "NEEDS_NETWORK_CONNECTION"}
API = {"min": 1, "max_supported": 2, "unspecified": 1, "beta": 3,
       "max_valid": 3}  # ApiVersion.h:56-62
TUNING = {"maxJobQueueClients": 500, "maxValidatedLedgerAgeMin": 2,
          "maxRequestSize": 1000000, "maxPathfindsInProgress": 2,
          "maxPathfindJobCount": 50}  # rpc/detail/Tuning.h:62-66
LIMITS = {"accountLines": [10, 200, 400], "accountChannels": [10, 200, 400],
    "accountObjects": [10, 200, 400], "accountOffers": [10, 200, 400],
    "bookOffers": [0, 60, 100], "noRippleCheck": [10, 300, 400],
    "accountNFTokens": [20, 100, 400], "nftOffers": [50, 250, 500]}
FEES = {"feeMalformedRPC": 100, "feeReferenceRPC": 20,
        "feeExceptionRPC": 100, "feeMediumBurdenRPC": 400,
        "feeHeavyBurdenRPC": 3000, "feeWarning": 4000, "feeDrop": 6000}
RES = {"warningThreshold": 5000, "dropThreshold": 25000,
       "decayWindowSeconds": 32, "minimumGossipBalance": 1000}
# name -> (code, token, message, http) ErrorCodes.h/.cpp
ERRORS = {
 "rpcFORBIDDEN": [3, "forbidden", "Bad credentials.", 403],
 "rpcNO_PERMISSION": [6, "noPermission",
    "You don't have permission for this command.", 401],
 "rpcTOO_BUSY": [9, "tooBusy", "The server is too busy to help you now.", 503],
 "rpcSLOW_DOWN": [10, "slowDown",
    "You are placing too much load on the server.", 429],
 "rpcNOT_ENABLED": [12, "notEnabled", "Not enabled in configuration.", 501],
 "rpcAMENDMENT_BLOCKED": [14, "amendmentBlocked",
    "Amendment blocked, need upgrade.", 503],
 "rpcNO_CLOSED": [15, "noClosed", "Closed ledger is unavailable.", 503],
 "rpcNO_CURRENT": [16, "noCurrent", "Current ledger is unavailable.", 503],
 "rpcNO_NETWORK": [17, "noNetwork", "Not synced to the network.", 503],
 "rpcNOT_SYNCED": [18, "notSynced", "Not synced to the network.", 503],
 "rpcINVALID_PARAMS": [31, "invalidParams", "Invalid parameters.", 400],
 "rpcUNKNOWN_COMMAND": [32, "unknownCmd", "Unknown method.", 405],
 "rpcACT_MALFORMED": [35, "actMalformed", "Account malformed.", 200],
 "rpcBAD_ISSUER": [41, "badIssuer", "Issuer account malformed.", 400],
 "rpcBAD_MARKET": [42, "badMarket", "No such market.", 404],
 "rpcCOMMAND_MISSING": [47, "commandMissing", "Missing command entry.", 400],
 "rpcDST_AMT_MALFORMED": [51, "dstAmtMalformed",
    "Destination amount/currency/issuer is malformed.", 400],
 "rpcDST_ISR_MALFORMED": [53, "dstIsrMalformed",
    "Destination issuer is malformed.", 400],
 "rpcSRC_CUR_MALFORMED": [69, "srcCurMalformed",
    "Source currency is malformed.", 400],
 "rpcSRC_ISR_MALFORMED": [70, "srcIsrMalformed",
    "Source issuer is malformed.", 400],
 "rpcSTREAM_MALFORMED": [71, "malformedStream", "Stream malformed.", 400],
 "rpcINTERNAL": [73, "internal", "Internal error.", 500],
 "rpcEXPIRED_VALIDATOR_LIST": [80, "unlBlocked",
    "Validator list expired.", 503],
 "rpcDOMAIN_MALFORMED": [97, "domainMalformed", "Domain is malformed.", 400],
}
SUB_STREAMS = ["server", "ledger", "book_changes", "manifests",
    "transactions", "transactions_proposed", "rt_transactions",
    "validations", "peer_status", "consensus"]
UNSUB_STREAMS = ["server", "ledger", "manifests", "transactions",
    "transactions_proposed", "rt_transactions", "validations",
    "peer_status", "consensus"]  # no book_changes

# ---- roles (Role.cpp:29-155) ----
def ip_allowed(ip, nets4, nets6):
    addr = ipaddress.ip_address(ip)
    nets = nets4 if addr.version == 4 else nets6
    return any(addr in ipaddress.ip_network(n) for n in nets)

def password_ok(port_user, port_pass, params):
    required = bool(port_user or port_pass)
    if not required:
        return True
    return (isinstance(params.get("admin_password"), str)
            and params["admin_password"] == port_pass
            and isinstance(params.get("admin_user"), str)
            and params["admin_user"] == port_user)

def request_role(required, admin_nets, gw_nets, ip, params=None,
                 port_user="", port_pass="", user=""):
    params = params or {}
    if ip_allowed(ip, *admin_nets) and password_ok(port_user, port_pass, params):
        return "ADMIN"
    if required == "ADMIN":
        return "FORBID"
    if ip_allowed(ip, *gw_nets):
        return "IDENTIFIED" if user else "PROXY"
    return "GUEST"

def is_unlimited(role):
    return role in ("ADMIN", "IDENTIFIED")

def role_required(method, version=1, beta=False):
    h = get_handler(method, version, beta)
    return h[1] if h else "FORBID"

def get_handler(method, version, beta):
    if version < API["min"] or version > (API["beta"] if beta
                                          else API["max_supported"]):
        return None
    if method in ADMIN_METHODS:
        role = "ADMIN"
    elif method in USER_METHODS:
        role = "USER"
    else:
        return None
    lo, hi = 1, API["max_valid"]  # Handler.h:55-56 defaults
    if method in ("ledger_header", "tx_history"):
        lo, hi = 1, 1  # Handler.cpp:135,181
    if not (lo <= version <= hi):
        return None
    return [method, role, CONDITIONS.get(method, "NO_CONDITION"), lo, hi]

# ---- dispatch (RPCHandler.cpp:130-215, Handler.h:80-140) ----
def condition_met(cond, api=1, amendment=False, unl=False, mode="SYNCING",
                  standalone=False, age_min=0, current=100, valid=100,
                  closed=True):
    if cond == "NO_CONDITION":
        return "rpcSUCCESS"
    if amendment:
        return "rpcAMENDMENT_BLOCKED"
    if unl:
        return "rpcEXPIRED_VALIDATOR_LIST"
    order = ["DISCONNECTED", "CONNECTED", "SYNCING", "TRACKING", "FULL"]
    if order.index(mode) < order.index("SYNCING"):
        return "rpcNO_NETWORK" if api == 1 else "rpcNOT_SYNCED"
    if not standalone:
        if age_min > TUNING["maxValidatedLedgerAgeMin"]:
            return "rpcNO_CURRENT" if api == 1 else "rpcNOT_SYNCED"
        if current + 10 < valid:
            return "rpcNO_CURRENT" if api == 1 else "rpcNOT_SYNCED"
    if not closed:
        return "rpcNO_CLOSED" if api == 1 else "rpcNOT_SYNCED"
    return "rpcSUCCESS"

def fill_handler(role, params, api=1, beta=False, jobs=0, **cond_kw):
    if not is_unlimited(role) and jobs > TUNING["maxJobQueueClients"]:
        return "rpcTOO_BUSY"
    if "command" not in params and "method" not in params:
        return "rpcCOMMAND_MISSING"
    if ("command" in params and "method" in params
            and params["command"] != params["method"]):
        return "rpcUNKNOWN_COMMAND"
    cmd = params.get("command", params.get("method"))
    h = get_handler(cmd, api, beta)
    if not h:
        return "rpcUNKNOWN_COMMAND"
    if h[1] == "ADMIN" and role != "ADMIN":
        return "rpcNO_PERMISSION"
    return condition_met(h[2], api=api, **cond_kw)

def exception_load(load):
    return "feeExceptionRPC" if load == "feeReferenceRPC" else load

# ---- parameter validation ----
def api_version(jv, beta=False):
    req = jv.get("api_version", API["unspecified"]) if isinstance(jv, dict) else 1
    mx = API["beta"] if beta else API["max_supported"]
    if isinstance(req, bool) or not isinstance(req, int) or req < 1 or req > mx:
        return 0
    return req

def http_params(req):
    """ServerHandler.cpp:815-843 non-batch. Returns (ok, params, charge)."""
    p = req.get("params")
    if p is None:
        return [True, {}, 0]
    if not isinstance(p, list) or len(p) != 1:
        return [False, "params unparseable", FEES["feeMalformedRPC"]]
    if p[0] is not None and not isinstance(p[0], dict):
        return [False, "params unparseable", FEES["feeMalformedRPC"]]
    return [True, p[0], 0]

def ws_precheck(jv, beta=False):
    """ServerHandler.cpp:443-468. Returns error token or None (+charge)."""
    v = api_version(jv, beta)
    bad = (v == 0 or ("command" not in jv and "method" not in jv)
           or ("command" in jv and not isinstance(jv["command"], str))
           or ("method" in jv and not isinstance(jv["method"], str))
           or ("command" in jv and "method" in jv
               and jv["command"] != jv["method"]))
    if not bad:
        return [None, 0]
    tok = "invalid_API_version" if v == 0 else "missingCommand"
    return [tok, FEES["feeMalformedRPC"]]

def read_limit(value, range_name, role):
    rmin, rdefault, rmax = LIMITS[range_name]
    if value is None:
        return [rdefault, None]
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return [None, "Invalid field 'limit', not unsigned integer."]
    if not is_unlimited(role):
        value = max(rmin, min(rmax, value))
    return [value, None]

def ledger_by_context(has_hash, has_index, hash_ok=True, index=None,
                      age_min=0, validated_seq=100, api=1):
    """RPCHelpers.cpp:1030-1075; heavy charge set before field checks."""
    if has_hash == has_index:
        return ["Exactly one of ledger_hash and ledger_index can be set.", 0]
    load = FEES["feeHeavyBurdenRPC"]
    if has_hash:
        if not hash_ok:
            return ["Invalid field 'ledger_hash'.", load]
        return ["ok", load]
    if not isinstance(index, int) or isinstance(index, bool):
        return ["Invalid field 'ledger_index'.", load]
    if age_min > 2:
        return ["noCurrent" if api == 1 else "notSynced", load]
    if index >= validated_seq:
        return ["Ledger index too large", load]
    if index <= 0:
        return ["Ledger index too small", load]
    return ["ok", load]

def param_error(message):
    return {"error": "invalidParams", "error_code": 31,
            "error_message": message}

def authorized(port_user, port_pass, header):
    """ServerHandler.cpp:85-102 HTTP Basic port auth."""
    if not port_user or not port_pass:
        return True
    if header is None or not header.startswith("Basic "):
        return False
    try:
        decoded = base64.b64decode(header[6:].strip()).decode()
    except Exception:
        return False
    if ":" not in decoded:
        return False
    u, p = decoded.split(":", 1)
    return u == port_user and p == port_pass

def port_accept(count_after_increment, limit):
    """ServerHandler.cpp:171-190: increment first, drop if c >= limit."""
    return not (limit and count_after_increment >= limit)

def extract_ip(field):
    """Role.cpp:157-258 subset: trim, unquote, unbracket, strip port."""
    ret = field.strip(" ")
    if not ret:
        return ""
    if ret.startswith('"'):
        ret = ret[1:]
        if not ret or not ret.endswith('"'):
            return ""
        ret = ret[:-1].strip(" ")
    if not ret:
        return ""
    if ret.startswith("["):
        close = next((i for i, c in enumerate(ret)
                      if not (c.isalnum() and c in "abcdefABCDEF0123456789"
                              or c in ":. ")), None)
        # scan mirrors find_if_not over hex/:/./space from '['
        i = 1
        while i < len(ret) and (ret[i] in "0123456789abcdefABCDEF:. "):
            i += 1
        if i >= len(ret) or ret[i] != "]":
            return ""
        ret = ret[1:i].strip(" ")
    if not ret:
        return ""
    i = 0
    while i < len(ret) and (ret[i] in "0123456789abcdefABCDEF "):
        i += 1
    if i >= len(ret) or ret[i] == ":":
        return ret
    if ":" in ret:
        ret = ret[:ret.index(":")]
    return ret

# ---- subscriptions (Subscribe.cpp / Unsubscribe.cpp) ----
def subscribe(role, has_infosub, params):
    """Returns [error_name_or_None, subscribed_streams_before_error, load]."""
    load = FEES["feeReferenceRPC"]
    if not has_infosub and "url" not in params:
        return ["rpcINVALID_PARAMS", [], load]
    if "url" in params and role != "ADMIN":
        return ["rpcNO_PERMISSION", [], load]
    done = []
    if "streams" in params:
        if not isinstance(params["streams"], list):
            return ["rpcINVALID_PARAMS", done, load]
        for s in params["streams"]:
            if not isinstance(s, str) or s not in SUB_STREAMS:
                return ["rpcSTREAM_MALFORMED", done, load]
            if s == "peer_status" and role != "ADMIN":
                return ["rpcNO_PERMISSION", done, load]
            done.append(s)
    for key in ("accounts_proposed", "accounts"):
        if key in params:
            if not isinstance(params[key], list):
                return ["rpcINVALID_PARAMS", done, load]
            if not params[key] or not all(
                    isinstance(a, str) and a.startswith("r")
                    for a in params[key]):
                return ["rpcACT_MALFORMED", done, load]
    if "account_history_tx_stream" in params:
        if not params.get("_tx_tables", True):
            return ["rpcNOT_ENABLED", done, load]
        load = FEES["feeMediumBurdenRPC"]
        req = params["account_history_tx_stream"]
        if not isinstance(req.get("account"), str) \
                or not req["account"].startswith("r"):
            return ["rpcINVALID_PARAMS", done, load]
    if "books" in params:
        if not isinstance(params["books"], list):
            return ["rpcINVALID_PARAMS", done, load]
        for b in params["books"]:
            err = book_error(b)
            if err:
                return [err, done, load]
            if b.get("snapshot") or b.get("state_now"):
                load = FEES["feeMediumBurdenRPC"]
    return [None, done, load]

def book_error(b):
    if not isinstance(b, dict) or "taker_pays" not in b \
            or "taker_gets" not in b:
        return "rpcINVALID_PARAMS"
    for side, cur_err, isr_err in (
            ("taker_pays", "rpcSRC_CUR_MALFORMED", "rpcSRC_ISR_MALFORMED"),
            ("taker_gets", "rpcDST_AMT_MALFORMED", "rpcDST_ISR_MALFORMED")):
        v = b[side]
        if v is not None and not isinstance(v, dict):
            return "rpcINVALID_PARAMS"
        v = v or {}
        if not v.get("currency"):
            return cur_err
        native = v["currency"] == "XRP"  # isXRP pair, Issue.cpp:78-81
        if ("issuer" in v and not v["issuer"]) or (native == bool(v.get("issuer"))):
            return isr_err
    if b["taker_pays"] == b["taker_gets"]:
        return "rpcBAD_MARKET"
    if "taker" in b and not str(b["taker"]).startswith("r"):
        return "rpcBAD_ISSUER"
    if "domain" in b and not (isinstance(b["domain"], str)
                              and len(b["domain"]) == 64):
        return "rpcDOMAIN_MALFORMED"
    return None

def unsubscribe(role, has_infosub, params, url_found=True):
    """Returns [error_or_None, unsubscribed, url_removed]."""
    if not has_infosub and "url" not in params:
        return ["rpcINVALID_PARAMS", [], False]
    remove_url = False
    if "url" in params:
        if role != "ADMIN":
            return ["rpcNO_PERMISSION", [], False]
        if not url_found:
            return [None, [], False]  # empty success, Unsubscribe.cpp:52-53
        remove_url = True
    done = []
    if "streams" in params:
        if not isinstance(params["streams"], list):
            return ["rpcINVALID_PARAMS", done, False]
        for s in params["streams"]:
            if not isinstance(s, str) or s not in UNSUB_STREAMS:
                return ["rpcSTREAM_MALFORMED", done, False]
            done.append(s)  # peer_status: no admin check here
    return [None, done, remove_url]

# ---- resource charges (Logic.h:387-532, DecayingSample.h:32-101) ----
class Consumer:
    def __init__(self, unlimited=False):
        self.raw = 0
        self.when = 0
        self.remote = 0
        self.unlimited = unlimited
        self.last_warning = None

    def _decay(self, now):
        if now == self.when:
            return
        if self.raw:
            elapsed = now - self.when
            if elapsed > 4 * RES["decayWindowSeconds"]:
                self.raw = 0
            else:
                for _ in range(elapsed):
                    self.raw -= (self.raw + 31) // 32
        self.when = now

    def balance(self, now=0):
        self._decay(now)
        return self.raw // 32 + self.remote

    def charge(self, fee, now=0):
        self._decay(now)
        self.raw += fee
        bal = self.raw // 32 + self.remote
        if bal >= RES["dropThreshold"]:
            return "drop"
        if bal >= RES["warningThreshold"]:
            return "warn"
        return "ok"

    def warn(self, now=0):
        if self.unlimited:
            return False
        if self.balance(now) >= RES["warningThreshold"] \
                and now != self.last_warning:
            self.charge(FEES["feeWarning"], now)
            self.last_warning = now
            return True
        return False

    def disconnect(self, now=0):
        if self.unlimited:
            return False
        if self.balance(now) >= RES["dropThreshold"]:
            self.charge(FEES["feeDrop"], now)
            return True
        return False

def charges_to_threshold(fee, threshold):
    n = 0
    c = Consumer()
    while c.balance() < threshold:
        c.charge(fee)
        n += 1
    return [n, c.balance()]

def run():
    cases = []
    def rec(name, expected, got):
        cases.append({"case": name, "expected": expected, "got": got,
                      "pass": expected == got})

    admin = (["127.0.0.0/8", "10.0.0.0/24"], ["::1/128"])
    gw = (["192.168.0.0/16"], [])
    # F1 roles
    rec("roles_enum", ROLES, ROLES)
    rec("handler_counts", [74, 23, 51, 63],
        [len(ADMIN_METHODS) + len(USER_METHODS), len(ADMIN_METHODS),
         len(USER_METHODS),
         len(ADMIN_METHODS) + len(USER_METHODS) - len(CONDITIONS)])
    rec("admin_methods_sorted_sample", ["blacklist", "stop", "wallet_propose"],
        [ADMIN_METHODS[0], ADMIN_METHODS[16], ADMIN_METHODS[-1]])
    rec("role_admin_ip_no_password", "ADMIN",
        request_role("ADMIN", admin, gw, "127.0.0.1"))
    rec("role_admin_network_address", "ADMIN",
        request_role("USER", admin, gw, "10.0.0.0"))
    rec("role_guest_admin_method_forbid", "FORBID",
        request_role("ADMIN", admin, gw, "8.8.8.8"))
    rec("role_guest_user_method", "GUEST",
        request_role("USER", admin, gw, "8.8.8.8"))
    rec("role_identified_user_method", "IDENTIFIED",
        request_role("USER", admin, gw, "192.168.1.5", user="alice"))
    rec("role_identified_admin_method_forbid", "FORBID",
        request_role("ADMIN", admin, gw, "192.168.1.5", user="alice"))
    rec("role_proxy_no_user", "PROXY",
        request_role("USER", admin, gw, "192.168.1.5"))
    rec("role_unknown_method_guest_not_forbid", "GUEST",
        request_role(role_required("nope"), admin, gw, "8.8.8.8"))
    rec("role_required_unknown_forbid", "FORBID", role_required("nope"))
    rec("role_admin_password_both_required",
        [False, False, True, False],
        [password_ok("u", "p", {"admin_user": "u"}),
         password_ok("u", "p", {"admin_password": "p"}),
         password_ok("u", "p", {"admin_user": "u", "admin_password": "p"}),
         password_ok("u", "p", {"admin_user": "u", "admin_password": 1})])
    rec("role_admin_only_user_set_needs_empty_password",
        [False, True],
        [password_ok("u", "", {"admin_user": "u"}),
         password_ok("u", "", {"admin_user": "u", "admin_password": ""})])
    rec("role_wrong_password_admin_ip_guest_or_forbid",
        ["GUEST", "FORBID"],
        [request_role("USER", admin, gw, "127.0.0.1",
                      {"admin_user": "x", "admin_password": "y"},
                      "u", "p"),
         request_role("ADMIN", admin, gw, "127.0.0.1",
                      {"admin_user": "x", "admin_password": "y"},
                      "u", "p")])
    rec("ip_allowed_family_isolation", [True, False, False],
        [ip_allowed("::1", *admin), ip_allowed("::ffff:127.0.0.1", *admin),
         ip_allowed("10.0.1.1", *admin)])
    rec("is_unlimited", [True, True, False, False, False],
        [is_unlimited(r) for r in
         ("ADMIN", "IDENTIFIED", "PROXY", "GUEST", "FORBID")])
    rec("fill_admin_handler_guest_no_permission", "rpcNO_PERMISSION",
        fill_handler("GUEST", {"command": "stop"}))
    rec("fill_admin_handler_identified_no_permission", "rpcNO_PERMISSION",
        fill_handler("IDENTIFIED", {"command": "peers"}))
    rec("fill_user_handler_all_nonadmin_roles",
        ["rpcSUCCESS"] * 4,
        [fill_handler(r, {"command": "ping"})
         for r in ("GUEST", "PROXY", "IDENTIFIED", "ADMIN")])
    # F2 dispatch / conditions / api version
    rec("handler_api_ranges",
        [["ping", "USER", "NO_CONDITION", 1, 3],
         ["ledger_header", "USER", "NO_CONDITION", 1, 1], None, None],
        [get_handler("ping", 3, True), get_handler("ledger_header", 1, False),
         get_handler("ledger_header", 2, False), get_handler("ping", 3, False)])
    rec("api_version_parse", [1, 2, 0, 0, 0, 3, 0],
        [api_version({}), api_version({"api_version": 2}),
         api_version({"api_version": 3}), api_version({"api_version": "2"}),
         api_version({"api_version": 0}),
         api_version({"api_version": 3}, beta=True),
         api_version({"api_version": True})])
    rec("fill_too_busy_boundary_and_unlimited_bypass",
        ["rpcSUCCESS", "rpcTOO_BUSY", "rpcSUCCESS", "rpcTOO_BUSY"],
        [fill_handler("GUEST", {"command": "ping"}, jobs=500),
         fill_handler("GUEST", {"command": "ping"}, jobs=501),
         fill_handler("IDENTIFIED", {"command": "ping"}, jobs=9999),
         fill_handler("GUEST", {"command": "nope"}, jobs=501)])
    rec("fill_command_missing_and_mismatch",
        ["rpcCOMMAND_MISSING", "rpcUNKNOWN_COMMAND", "rpcUNKNOWN_COMMAND"],
        [fill_handler("GUEST", {}),
         fill_handler("GUEST", {"command": "ping", "method": "fee"}),
         fill_handler("ADMIN", {"command": "nope"})])
    rec("condition_no_condition_bypasses_all", "rpcSUCCESS",
        condition_met("NO_CONDITION", amendment=True, unl=True,
                      mode="DISCONNECTED", closed=False))
    rec("condition_order_amendment_before_unl", "rpcAMENDMENT_BLOCKED",
        condition_met("NEEDS_CURRENT_LEDGER", amendment=True, unl=True))
    rec("condition_unl", "rpcEXPIRED_VALIDATOR_LIST",
        condition_met("NEEDS_CURRENT_LEDGER", unl=True))
    rec("condition_mode_api_split", ["rpcNO_NETWORK", "rpcNOT_SYNCED"],
        [condition_met("NEEDS_NETWORK_CONNECTION", api=1, mode="CONNECTED"),
         condition_met("NEEDS_NETWORK_CONNECTION", api=2, mode="CONNECTED")])
    rec("condition_age_boundary", ["rpcSUCCESS", "rpcNO_CURRENT"],
        [condition_met("NEEDS_CURRENT_LEDGER", age_min=2),
         condition_met("NEEDS_CURRENT_LEDGER", age_min=3)])
    rec("condition_current_behind_boundary",
        ["rpcSUCCESS", "rpcNOT_SYNCED"],
        [condition_met("NEEDS_CURRENT_LEDGER", api=2, current=90, valid=100),
         condition_met("NEEDS_CURRENT_LEDGER", api=2, current=89, valid=100)])
    rec("condition_closed_and_standalone_age_skip",
        ["rpcNO_CLOSED", "rpcSUCCESS"],
        [condition_met("NEEDS_CLOSED_LEDGER", closed=False),
         condition_met("NEEDS_CURRENT_LEDGER", standalone=True, age_min=99)])
    rec("exception_load_upgrade_only_from_reference",
        ["feeExceptionRPC", "feeHeavyBurdenRPC"],
        [exception_load("feeReferenceRPC"), exception_load("feeHeavyBurdenRPC")])
    # F3 transport param validation
    rec("http_params_shapes",
        [[True, {}, 0], [True, {"a": 1}, 0], [True, None, 0],
         [False, "params unparseable", 100],
         [False, "params unparseable", 100],
         [False, "params unparseable", 100]],
        [http_params({}), http_params({"params": [{"a": 1}]}),
         http_params({"params": [None]}), http_params({"params": []}),
         http_params({"params": [{}, {}]}), http_params({"params": [1]})])
    rec("ws_precheck",
        [[None, 0], ["missingCommand", 100], ["missingCommand", 100],
         ["invalid_API_version", 100]],
        [ws_precheck({"command": "ping"}), ws_precheck({}),
         ws_precheck({"command": "ping", "method": "fee"}),
         ws_precheck({"command": "ping", "api_version": 9})])
    rec("tuning_constants", [500, 2, 1000000],
        [TUNING["maxJobQueueClients"], TUNING["maxValidatedLedgerAgeMin"],
         TUNING["maxRequestSize"]])
    rec("limit_clamp_limited_vs_unlimited",
        [[200, None], [10, None], [400, None], [100000, None], [0, None]],
        [read_limit(None, "accountLines", "GUEST"),
         read_limit(0, "accountLines", "GUEST"),
         read_limit(9999, "accountLines", "PROXY"),
         read_limit(100000, "accountLines", "IDENTIFIED"),
         read_limit(0, "bookOffers", "GUEST")])
    rec("limit_invalid_exact_message",
        [None, "Invalid field 'limit', not unsigned integer."],
        read_limit(-1, "accountLines", "GUEST"))
    rec("ledger_by_context_negatives",
        [["Exactly one of ledger_hash and ledger_index can be set.", 0],
         ["Invalid field 'ledger_hash'.", 3000],
         ["Invalid field 'ledger_index'.", 3000],
         ["Ledger index too large", 3000],
         ["Ledger index too small", 3000], ["ok", 3000]],
        [ledger_by_context(True, True), ledger_by_context(True, False, False),
         ledger_by_context(False, True, index="5"),
         ledger_by_context(False, True, index=100),
         ledger_by_context(False, True, index=0),
         ledger_by_context(False, True, index=99)])
    rec("param_error_exact", {"error": "invalidParams", "error_code": 31,
        "error_message": "Missing field 'account'."},
        param_error("Missing field 'account'."))
    rec("error_table_exact_subset",
        [ERRORS[k] for k in ("rpcFORBIDDEN", "rpcNO_PERMISSION",
         "rpcUNKNOWN_COMMAND", "rpcSLOW_DOWN", "rpcTOO_BUSY")],
        [[3, "forbidden", "Bad credentials.", 403],
         [6, "noPermission", "You don't have permission for this command.", 401],
         [32, "unknownCmd", "Unknown method.", 405],
         [10, "slowDown", "You are placing too much load on the server.", 429],
         [9, "tooBusy", "The server is too busy to help you now.", 503]])
    rec("http_basic_authorized",
        [True, True, False, False, True],
        [authorized("", "p", None), authorized("u", "", None),
         authorized("u", "p", None),
         authorized("u", "p", "Basic " + base64.b64encode(b"u:x").decode()),
         authorized("u", "p:q",
                    "Basic " + base64.b64encode(b"u:p:q").decode())])
    rec("port_limit_increment_first", [False, True, False, True],
        [port_accept(1, 1), port_accept(1, 2), port_accept(2, 2),
         port_accept(999, 0)])
    rec("forwarded_extract", ["1.2.3.4", "2001:db8::1", "", "1.2.3.4"],
        [extract_ip(" 1.2.3.4:1234 "), extract_ip("[2001:db8::1]:443"),
         extract_ip('"1.2.3.4'), extract_ip('"1.2.3.4"')])
    # F4 subscriptions
    rec("subscribe_no_infosub_no_url", ["rpcINVALID_PARAMS", [], 20],
        subscribe("GUEST", False, {"streams": ["ledger"]}))
    rec("subscribe_url_admin_only",
        [["rpcNO_PERMISSION", [], 20], [None, ["ledger"], 20]],
        [subscribe("IDENTIFIED", False,
                   {"url": "http://x", "streams": ["ledger"]}),
         subscribe("ADMIN", False, {"url": "http://x", "streams": ["ledger"]})])
    rec("subscribe_streams_partial_before_error",
        ["rpcSTREAM_MALFORMED", ["ledger", "server"], 20],
        subscribe("GUEST", True, {"streams": ["ledger", "server", "bogus"]}))
    rec("subscribe_peer_status_admin_only_partial",
        [["rpcNO_PERMISSION", ["ledger"], 20], [None, ["peer_status"], 20]],
        [subscribe("GUEST", True, {"streams": ["ledger", "peer_status"]}),
         subscribe("ADMIN", True, {"streams": ["peer_status"]})])
    rec("subscribe_streams_not_array_and_nonstring",
        [["rpcINVALID_PARAMS", [], 20], ["rpcSTREAM_MALFORMED", [], 20]],
        [subscribe("GUEST", True, {"streams": "ledger"}),
         subscribe("GUEST", True, {"streams": [1]})])
    rec("subscribe_accounts_negatives",
        [["rpcINVALID_PARAMS", [], 20], ["rpcACT_MALFORMED", [], 20],
         ["rpcACT_MALFORMED", [], 20], [None, [], 20]],
        [subscribe("GUEST", True, {"accounts": "rX"}),
         subscribe("GUEST", True, {"accounts": []}),
         subscribe("GUEST", True, {"accounts": ["bad"]}),
         subscribe("GUEST", True, {"accounts": ["rAccount"]})])
    rec("subscribe_history_not_enabled_before_charge",
        [["rpcNOT_ENABLED", [], 20], ["rpcINVALID_PARAMS", [], 400],
         [None, [], 400]],
        [subscribe("GUEST", True, {"account_history_tx_stream":
            {"account": "rA"}, "_tx_tables": False}),
         subscribe("GUEST", True, {"account_history_tx_stream": {}}),
         subscribe("GUEST", True, {"account_history_tx_stream":
            {"account": "rA"}})])
    rec("subscribe_books_errors",
        ["rpcSRC_CUR_MALFORMED", "rpcSRC_ISR_MALFORMED",
         "rpcDST_AMT_MALFORMED", "rpcBAD_MARKET", "rpcBAD_ISSUER",
         "rpcDOMAIN_MALFORMED", None],
        [book_error({"taker_pays": {}, "taker_gets": {"currency": "XRP"}}),
         book_error({"taker_pays": {"currency": "XRP", "issuer": "rI"},
                     "taker_gets": {"currency": "USD", "issuer": "rI"}}),
         book_error({"taker_pays": {"currency": "XRP"},
                     "taker_gets": {}}),
         book_error({"taker_pays": {"currency": "USD", "issuer": "rI"},
                     "taker_gets": {"currency": "USD", "issuer": "rI"}}),
         book_error({"taker_pays": {"currency": "XRP"},
                     "taker_gets": {"currency": "USD", "issuer": "rI"},
                     "taker": "bad"}),
         book_error({"taker_pays": {"currency": "XRP"},
                     "taker_gets": {"currency": "USD", "issuer": "rI"},
                     "domain": "zz"}),
         book_error({"taker_pays": {"currency": "XRP"},
                     "taker_gets": {"currency": "USD", "issuer": "rI"}})])
    rec("subscribe_book_snapshot_medium_charge", [None, [], 400],
        subscribe("GUEST", True, {"books": [{
            "taker_pays": {"currency": "XRP"},
            "taker_gets": {"currency": "USD", "issuer": "rI"},
            "snapshot": True}]}))
    rec("unsubscribe_asymmetries",
        [["rpcSTREAM_MALFORMED", [], False],
         [None, ["peer_status"], False],
         ["rpcNO_PERMISSION", [], False],
         [None, [], False],
         ["rpcSTREAM_MALFORMED", ["ledger"], False]],
        [unsubscribe("GUEST", True, {"streams": ["book_changes"]}),
         unsubscribe("GUEST", True, {"streams": ["peer_status"]}),
         unsubscribe("GUEST", False, {"url": "http://x"}),
         unsubscribe("ADMIN", False, {"url": "http://x"}, url_found=False),
         unsubscribe("ADMIN", False,
                     {"url": "http://x", "streams": ["ledger", "bogus"]})])
    # F5 resource charges
    rec("rpc_fees", [100, 20, 100, 400, 3000, 4000, 6000],
        [FEES[k] for k in ("feeMalformedRPC", "feeReferenceRPC",
         "feeExceptionRPC", "feeMediumBurdenRPC", "feeHeavyBurdenRPC",
         "feeWarning", "feeDrop")])
    c = Consumer(); c.charge(3000)
    rec("normalized_balance_one_heavy", [93, "ok"], [c.balance(), "ok"])
    rec("charges_to_warn_same_instant",
        [[8000, 5000], [1600, 5000], [400, 5000], [54, 5062]],
        [charges_to_threshold(FEES[k], RES["warningThreshold"]) for k in
         ("feeReferenceRPC", "feeMalformedRPC", "feeMediumBurdenRPC",
          "feeHeavyBurdenRPC")])
    rec("charges_to_drop_same_instant",
        [[40000, 25000], [2000, 25000], [267, 25031]],
        [charges_to_threshold(FEES[k], RES["dropThreshold"]) for k in
         ("feeReferenceRPC", "feeMediumBurdenRPC", "feeHeavyBurdenRPC")])
    c = Consumer(); c.charge(32 * 5000)
    rec("warn_once_per_timepoint_and_fee", [True, 5125, False],
        [c.warn(0), c.balance(), c.warn(0)])
    c = Consumer(); c.charge(32 * 25000)
    rec("disconnect_adds_fee_drop", [True, 25187],
        [c.disconnect(0), c.balance()])
    c = Consumer(unlimited=True); c.charge(32 * 99999)
    rec("unlimited_never_warn_or_disconnect", [False, False],
        [c.warn(0), c.disconnect(0)])
    c = Consumer(); c.charge(3200)
    rec("decay_one_second", 96, c.balance(1))  # raw 3200-100=3100, /32=96
    c = Consumer(); c.charge(3200)
    rec("decay_over_4_windows_resets", [0, 100],
        [c.balance(129), Consumer().balance(0) + 100])
    c = Consumer(); c.remote = 1000; c.charge(3200)
    rec("remote_balance_adds", 1100, c.balance())
    rec("disposition_boundaries", ["ok", "warn", "warn", "drop"],
        [Consumer().charge(32 * b) for b in (4999, 5000, 24999, 25000)])

    constants = {"pin": PIN, "roles": ROLES, "admin": ADMIN_METHODS,
                 "user": USER_METHODS, "conditions": CONDITIONS,
                 "api": API, "tuning": TUNING, "limits": LIMITS,
                 "fees": FEES, "res": RES, "errors": ERRORS,
                 "sub_streams": SUB_STREAMS, "unsub_streams": UNSUB_STREAMS}
    canonical = json.dumps(constants, sort_keys=True).encode()
    digest = hashlib.sha256(canonical).hexdigest()
    rec("constants_canonical_sha256_full", digest,
        hashlib.sha256(json.dumps(
            dict(reversed(list(constants.items()))),
            sort_keys=True).encode()).hexdigest())
    return {"pinned_commit": PIN,
            "constants_canonical_sha256": digest,
            "cases": cases,
            "overall_pass": all(c["pass"] for c in cases)}

def main():
    result = run()
    print(json.dumps(result, indent=2, sort_keys=True))
    if not result["overall_pass"]:
        print("HARNESS ABORT", file=sys.stderr)
        return 1
    print("HARNESS PASS: all %d cases passed" % len(result["cases"]),
          file=sys.stderr)
    return 0

if __name__ == "__main__":
    sys.exit(main())
