# Postfiatd RPC permissions and rate-limit evidence

Pinned commit: `0085a1ff885d6a446369cf73a4430f75af22be55`
(postfiatorg/postfiatd). Every line citation below was verified with
`grep -n` / direct reads on a local checkout at that pin
(`git rev-parse HEAD` equal to the pin). Labels: **verified** =
citation plus harness case; **modelled** = arithmetic or taxonomy
reproduced in `harness/model.py`; **documented-only** = cited in
source, not modelled; **unproven** = not established by this pack.

Limits, stated plainly: no live node was run, no socket was opened,
no HTTP or WebSocket request was sent, and no caller was
authenticated. Live permission, subscription, and charging behaviour
is **unproven**. The harness is a synthetic Python-stdlib model over
the cited rules; it does not execute postfiatd code, JSON parsing,
TLS, account parsing, or ledger access. Those paths are
**documented-only** where cited and otherwise **unproven**. Any
node's configured ports, admin networks, secure gateways, and
resource balances are **unproven**.

File shorthands: Role.h = `src/xrpld/rpc/Role.h`; Role.cpp =
`src/xrpld/rpc/detail/Role.cpp`; Handler.cpp =
`src/xrpld/rpc/detail/Handler.cpp`; Handler.h =
`src/xrpld/rpc/detail/Handler.h`; RPCHandler.cpp =
`src/xrpld/rpc/detail/RPCHandler.cpp`; ServerHandler.cpp =
`src/xrpld/rpc/detail/ServerHandler.cpp`; RPCHelpers.cpp =
`src/xrpld/rpc/detail/RPCHelpers.cpp`; Tuning.h =
`src/xrpld/rpc/detail/Tuning.h`; Subscribe.cpp =
`src/xrpld/rpc/handlers/Subscribe.cpp`; Unsubscribe.cpp =
`src/xrpld/rpc/handlers/Unsubscribe.cpp`; ErrorCodes.h =
`include/xrpl/protocol/ErrorCodes.h`; ErrorCodes.cpp =
`src/libxrpl/protocol/ErrorCodes.cpp`; Fees.cpp =
`src/libxrpl/resource/Fees.cpp`; Logic.h =
`include/xrpl/resource/detail/Logic.h`.

## 1. Roles: admin, user, and the four other outcomes (F1)

- The role enum is `GUEST, USER, IDENTIFIED, ADMIN, PROXY, FORBID`
  (Role.h:44). `IDENTIFIED` has unlimited resources but cannot
  perform some commands; `ADMIN` has unlimited resources and can
  perform all commands (Role.h:38-43). Only `ADMIN` and `IDENTIFIED`
  are unlimited (`isUnlimited`, Role.cpp:125-128). **verified**
  (`roles_enum`, `is_unlimited`)
- The handler table registers 74 methods: 72 in the static array
  (Handler.cpp:83-200) plus `ledger`
  (`src/xrpld/rpc/handlers/LedgerHandler.h:63-71`) and `version`
  (`src/xrpld/rpc/handlers/Version.h:49-57`), added at
  Handler.cpp:248-249. Of the 74, 23 require `ADMIN` and 51 require
  `USER`; 63 have `NO_CONDITION` and 11 carry a ledger/network
  condition. The 23 admin methods are `blacklist`, `can_delete`,
  `connect`, `consensus_info`, `fetch_info`, `get_counts`,
  `ledger_accept`, `ledger_cleaner`, `ledger_request`, `log_level`,
  `logrotate`, `peers`, `print`, `peer_reservations_add`,
  `peer_reservations_del`, `peer_reservations_list`, `stop`,
  `unl_list`, `validation_create`, `validators`,
  `validator_list_sites`, `validator_info`, and `wallet_propose`
  (Handler.cpp:98-196). **verified** (`handler_counts`,
  `admin_methods_sorted_sample`)
- `requestRole(required, port, params, remoteIp, user)` resolves in
  strict order (Role.cpp:94-119): (1) admin caller -> `ADMIN`;
  (2) required `ADMIN` -> `FORBID`; (3) secure-gateway network with
  a non-empty user -> `IDENTIFIED`, without -> `PROXY`; (4) otherwise
  `GUEST`. It never returns `USER`: `USER` is only the required-role
  label in the table, and every non-`FORBID` outcome may call a
  `USER` method. The second gate in dispatch repeats the admin
  check: an `ADMIN` handler with a non-`ADMIN` role returns
  `rpcNO_PERMISSION` (RPCHandler.cpp:166-167). **verified**
  (`role_*`, `fill_admin_handler_*`, `fill_user_handler_*`)
- A caller is admin only when both halves hold (`isAdmin`,
  Role.cpp:85-92): the remote IP is inside a configured admin
  network, and the credential check passes. `ipAllowed`
  (Role.cpp:46-83) tests IPv4 callers only against the v4 networks
  and IPv6 callers only against the v6 networks, as subnet-or-equal
  (/32 or /128 host network), so the network address itself is
  allowed and an IPv4-mapped IPv6 address does not match a v4
  network. **verified** (`role_admin_network_address`,
  `ip_allowed_family_isolation`)
- The credential check (`passwordUnrequiredOrSentCorrect`,
  Role.cpp:29-44) is skipped only when both configured
  `admin_user` and `admin_password` are empty. If either is set,
  both `admin_user` and `admin_password` params must be strings
  exactly equal to the configured values, including an empty string
  for the unset half; a non-string or missing half fails. A caller
  on an admin network with wrong credentials is not rejected
  outright: it falls through to `GUEST` for a `USER` method and
  `FORBID` for an `ADMIN` method. **verified**
  (`role_admin_password_both_required`,
  `role_admin_only_user_set_needs_empty_password`,
  `role_wrong_password_admin_ip_guest_or_forbid`)
- `IDENTIFIED` is unlimited but still `FORBID` for an admin method,
  because the required-admin check runs before the secure-gateway
  check (Role.cpp:105-115). Unlimited resources therefore do not
  imply admin permission. **verified**
  (`role_identified_admin_method_forbid`,
  `fill_admin_handler_identified_no_permission`)
- An unknown method requires `FORBID` (`roleRequired`,
  RPCHandler.cpp:261-269), but `requestRole` only forbids when the
  required role is `ADMIN`, so an unknown method from a guest
  resolves to `GUEST` and is rejected later as unknown, not as
  forbidden. **verified** (`role_unknown_method_guest_not_forbid`,
  `role_required_unknown_forbid`, `fill_command_missing_and_mismatch`)
- The resource endpoint follows the resolved role
  (`requestInboundEndpoint`, Role.cpp:142-155): unlimited roles get
  an unlimited endpoint; others get an inbound endpoint keyed with
  a proxy flag (`role == PROXY`) and the forwarded-for value. In
  HTTP handling, forwarded-for and user headers are cleared unless
  the role is `IDENTIFIED` or `PROXY` (ServerHandler.cpp:872-876),
  so a guest cannot spoof a forwarded identity into the resource
  key. **verified** for the role rule; header clearing
  **documented-only**.
- `forwardedFor` (Role.cpp:262-318) prefers the `Forwarded` field's
  first case-insensitive `for=` value, else the first
  `X-Forwarded-For` entry. Extraction (Role.cpp:157-258) trims
  spaces, strips one pair of surrounding quotes (unbalanced quotes
  yield empty), unwraps bracketed IPv6, and strips an appended
  port. **verified** (`forwarded_extract`)

## 2. Dispatch order, API version, and conditions (F2)

- API versions: minimum supported 1, maximum supported 2, beta 3,
  maximum valid 3, unspecified defaults to 1
  (`include/xrpl/protocol/ApiVersion.h:56-62`). Handler lookup
  rejects a version below 1 or above 2 (3 with beta enabled)
  (Handler.cpp:261-278). Default handlers span API 1-3
  (Handler.h:55-56), so version 3 works for them only with beta
  enabled; `ledger_header` and `tx_history` are pinned to API 1
  only (Handler.cpp:135,181). **verified** (`handler_api_ranges`)
- `getAPIVersionNumber` (RPCHelpers.cpp:1009-1028) defaults a
  missing `api_version` to 1 and returns invalid (0) for a
  non-integer, a value below 1, or a value above the supported
  maximum. **verified** (`api_version_parse`)
- Dispatch (`fillHandler`, RPCHandler.cpp:130-175) checks, in
  order: job-queue overload, command presence, command/method
  agreement, handler existence, admin permission, then ledger
  condition. A non-unlimited caller with more than 500 jobs at
  client priority or higher (`maxJobQueueClients`, Tuning.h:64)
  gets `rpcTOO_BUSY` before any of the other checks, so overload
  masks even an unknown command; exactly 500 passes, and unlimited
  roles bypass the check entirely. **verified**
  (`fill_too_busy_boundary_and_unlimited_bypass`)
- Missing both `command` and `method` returns
  `rpcCOMMAND_MISSING`; disagreeing `command` and `method`, or an
  unknown command, returns `rpcUNKNOWN_COMMAND`
  (RPCHandler.cpp:143-164). **verified**
  (`fill_command_missing_and_mismatch`)
- Conditions are `NO_CONDITION=0`, `NEEDS_NETWORK_CONNECTION=1`,
  `NEEDS_CURRENT_LEDGER=2`, `NEEDS_CLOSED_LEDGER=4`
  (Handler.h:38-43). Only 11 methods carry one: `fee`,
  `ledger_accept`, `ledger_current`, `owner_info`, `path_find`,
  `simulate`, `submit`, `submit_multisigned` (current ledger),
  `ledger_cleaner`, `tx` (network), `ledger_closed` (closed
  ledger) (Handler.cpp:112-180). `conditionMet`
  (Handler.h:80-140) returns success immediately for
  `NO_CONDITION`, even when amendment-blocked, UNL-blocked,
  disconnected, or without a closed ledger. **verified**
  (`condition_no_condition_bypasses_all`)
- For a conditioned method the failure order is amendment-blocked
  (`rpcAMENDMENT_BLOCKED`), then expired validator list
  (`rpcEXPIRED_VALIDATOR_LIST`), then operating mode below SYNCING,
  then stale validated ledger, then current-behind-validated, then
  missing closed ledger (Handler.h:82-137). The sync failures split
  by API version: API 1 gets `rpcNO_NETWORK` / `rpcNO_CURRENT` /
  `rpcNO_CLOSED`, API 2 gets `rpcNOT_SYNCED` for all three.
  **verified** (`condition_order_amendment_before_unl`,
  `condition_unl`, `condition_mode_api_split`,
  `condition_closed_and_standalone_age_skip`)
- Boundaries are strict: validated-ledger age over 2 minutes
  (`maxValidatedLedgerAge`, Tuning.h:65) fails, exactly 2 passes;
  current index more than 10 behind validated (`cID + 10 < vID`)
  fails, exactly 10 behind passes; standalone mode skips the age
  and behind checks but not the closed-ledger check
  (Handler.h:105-137). **verified** (`condition_age_boundary`,
  `condition_current_behind_boundary`)
- A handler exception injects `rpcINTERNAL` and upgrades the charge
  from reference to exception only if it is still the reference
  fee; a handler that already raised its load keeps the higher fee
  (RPCHandler.cpp:205-215). **verified**
  (`exception_load_upgrade_only_from_reference`)

## 3. Parameter validation and exact errors (F3)

- Error injection writes exactly `error` (token), `error_code`
  (integer), and `error_message` (ErrorCodes.h:233-255). Parameter
  errors use `rpcINVALID_PARAMS` with a caller-supplied message
  (ErrorCodes.h:271-363): missing field is
  `Missing field '<name>'.`, invalid field is
  `Invalid field '<name>'.`, and a wrong type is
  `Invalid field '<name>', not <type>.` **verified**
  (`param_error_exact`, `limit_invalid_exact_message`)
- Exact error rows used by this pack (code, token, message, HTTP
  status; ErrorCodes.h:44-160, ErrorCodes.cpp:51-125):
  `rpcFORBIDDEN` 3 `forbidden` "Bad credentials." 403;
  `rpcNO_PERMISSION` 6 `noPermission` "You don't have permission
  for this command." 401; `rpcTOO_BUSY` 9 `tooBusy` "The server is
  too busy to help you now." 503; `rpcSLOW_DOWN` 10 `slowDown`
  "You are placing too much load on the server." 429;
  `rpcNOT_ENABLED` 12 `notEnabled` "Not enabled in configuration."
  501; `rpcINVALID_PARAMS` 31 `invalidParams` "Invalid
  parameters." 400; `rpcUNKNOWN_COMMAND` 32 `unknownCmd` "Unknown
  method." 405; `rpcACT_MALFORMED` 35 `actMalformed` "Account
  malformed." (no HTTP status, defaults to 200);
  `rpcCOMMAND_MISSING` 47 `commandMissing` "Missing command
  entry." 400; `rpcSTREAM_MALFORMED` 71 `malformedStream` "Stream
  malformed." 400; `rpcINTERNAL` 73 `internal` "Internal error."
  500. The HTTP status is only applied to the transport response
  for `ripplerpc` 3.0 and above; below that the reply is HTTP 200
  (ServerHandler.cpp:1002-1021). **verified**
  (`error_table_exact_subset`); status application
  **documented-only**.
- HTTP transport rejects before dispatch, in order
  (ServerHandler.cpp:613-875): a port without `http`/`https`
  protocol or a failed port Basic-auth check returns HTTP 403
  "Forbidden" (ServerHandler.cpp:297-316); an unparseable,
  oversized (over `maxRequestSize` = 1,000,000 bytes, Tuning.h:66),
  or non-object body returns HTTP 400 "Unable to parse request:
  ..."; a `batch` method without an array `params` returns HTTP
  400 "Malformed batch request". None of these charges a resource
  fee, because no consumer exists yet. **documented-only** except
  the size constant (`tuning_constants`).
- Port Basic auth (`authorized`, ServerHandler.cpp:85-102) is
  disabled when either configured port user or password is empty.
  Otherwise the `Authorization` header must start with `Basic `,
  decode to `user:password`, and match exactly; the split is on
  the first colon, so the password may contain colons and the user
  may not. **verified** (`http_basic_authorized`)
- Per HTTP request (ServerHandler.cpp:703-875): the role is
  resolved from `params[0]` when it is an object-or-null, else an
  empty object; a limited consumer at the drop threshold is
  rejected as overloaded (HTTP 503 "Server is overloaded", batch
  code -32604) before the forbidden check; a `FORBID` role charges
  the malformed fee and returns HTTP 403 "Forbidden" (batch code
  -32605); a missing/null, non-string, or empty method charges the
  malformed fee and returns HTTP 400 "Null method" / "method is
  not string" / "method is empty" (batch code -32601). Batch
  constants are -32601 method-not-found, -32604 overloaded, -32605
  forbidden, -32606 wrong-version (ServerHandler.cpp:607-610); an
  invalid API version returns HTTP 400 `invalid_API_version`
  (batch -32606) with no fee charged. **documented-only** (order
  and strings cited; not modelled end to end).
- Non-batch `params` must be absent/null (treated as an empty
  object) or an array of exactly one object-or-null element;
  anything else charges the malformed fee and returns HTTP 400
  "params unparseable" (ServerHandler.cpp:815-843). A non-string
  `ripplerpc` likewise charges and returns HTTP 400 "ripplerpc is
  not a string" (ServerHandler.cpp:845-866). Batch requests use
  the request object itself as params. **verified**
  (`http_params_shapes`)
- WebSocket messages over 1,000,000 bytes, unparseable, or
  non-object return a `jsonInvalid` error echoing the raw value,
  with no fee charged (ServerHandler.cpp:337-365). A parsed
  message with an invalid API version, missing command/method,
  non-string command/method, or disagreeing command/method
  charges the malformed fee and returns `invalid_API_version` or
  `missingCommand` (ServerHandler.cpp:443-468). A `FORBID` role
  returns `rpcFORBIDDEN` and charges the malformed fee; other
  dispatch errors charge the reference fee unless the handler
  raised it (ServerHandler.cpp:476-521). **verified**
  (`ws_precheck`); charge wiring **documented-only**.
- The WebSocket consumer is created once at upgrade time with
  required role `GUEST` and empty params
  (ServerHandler.cpp:226-238), while the role is recomputed per
  message from the message body (ServerHandler.cpp:476-481).
  Charges always land on the upgrade-time consumer, so an admin
  credential sent only inside a message does not retroactively
  make that consumer unlimited. **documented-only**.
- `limit` fields (`readLimitField`, RPCHelpers.cpp:701-720):
  absent yields the range default; a negative or non-integer value
  is the exact error `Invalid field 'limit', not unsigned
  integer.`; a valid value is clamped into [min, max] only for
  limited roles, while unlimited roles keep the value as sent,
  including 0 and values far above the max. Ranges (Tuning.h:37-58)
  include account_lines/channels/objects/offers [10, 200, 400],
  book_offers [0, 60, 100], no_ripple_check [10, 300, 400],
  account NFTokens [20, 100, 400], and NFT offers [50, 250, 500].
  **verified** (`limit_clamp_limited_vs_unlimited`,
  `limit_invalid_exact_message`)
- Ledger selection (`getLedgerByContext`, RPCHelpers.cpp:1030-1075)
  requires exactly one of `ledger_hash` / `ledger_index`, else
  `Exactly one of ledger_hash and ledger_index can be set.` with
  no fee change. Once exactly one is present the heavy fee is set
  before field validation, so a malformed hash (`Invalid field
  'ledger_hash'.`), a non-integer index (`Invalid field
  'ledger_index'.`), a stale validated ledger, an index at or
  above the validated sequence (`Ledger index too large`), and an
  index at or below zero (`Ledger index too small`) all still
  charge heavy. **verified** (`ledger_by_context_negatives`)

## 4. Subscriptions (F4)

- `subscribe` and `unsubscribe` are `USER` methods
  (Handler.cpp:198-199), but both have admin-only sub-paths.
  Without a WebSocket info-subscription, both require a `url`
  param, else `rpcINVALID_PARAMS`; a `url` param from a non-admin
  returns `rpcNO_PERMISSION` (Subscribe.cpp:43-54,
  Unsubscribe.cpp:40-49). **verified**
  (`subscribe_no_infosub_no_url`, `subscribe_url_admin_only`,
  `unsubscribe_asymmetries`)
- Subscribe streams (Subscribe.cpp:117-176): `server`, `ledger`,
  `book_changes`, `manifests`, `transactions`,
  `transactions_proposed` / `rt_transactions` (deprecated alias),
  `validations`, `peer_status`, `consensus`. A non-array `streams`
  is `rpcINVALID_PARAMS`; a non-string or unknown stream is
  `rpcSTREAM_MALFORMED`; `peer_status` from a non-admin is
  `rpcNO_PERMISSION`. The loop subscribes as it goes, so streams
  before the failing entry stay subscribed when an error returns.
  **verified** (`subscribe_streams_partial_before_error`,
  `subscribe_peer_status_admin_only_partial`,
  `subscribe_streams_not_array_and_nonstring`)
- Account subscriptions (Subscribe.cpp:178-203): a non-array
  `accounts` / `accounts_proposed` is `rpcINVALID_PARAMS`; an empty
  array, a non-string entry, or an unparseable account is
  `rpcACT_MALFORMED`, because `parseAccountIds`
  (RPCHelpers.cpp:660-673) returns an empty set on any bad entry
  and the handler rejects an empty set. **verified**
  (`subscribe_accounts_negatives`)
- `account_history_tx_stream` (Subscribe.cpp:205-230): when
  transaction tables are disabled it returns `rpcNOT_ENABLED`
  before raising the fee; otherwise the medium fee is set before
  the account field is validated, so a missing or malformed
  account returns `rpcINVALID_PARAMS` at medium charge.
  **verified** (`subscribe_history_not_enabled_before_charge`)
- Book subscriptions (Subscribe.cpp:232-387) validate in order:
  non-array `books` or a book missing `taker_pays`/`taker_gets`
  objects is `rpcINVALID_PARAMS`; a bad pays currency is
  `rpcSRC_CUR_MALFORMED`, a bad pays issuer `rpcSRC_ISR_MALFORMED`,
  a bad gets currency `rpcDST_AMT_MALFORMED`, a bad gets issuer
  `rpcDST_ISR_MALFORMED`; identical pays/gets is `rpcBAD_MARKET`; a
  bad `taker` is `rpcBAD_ISSUER`; a bad `domain` is
  `rpcDOMAIN_MALFORMED`. A `snapshot`/`state_now` book raises the
  charge to medium. Native-currency issues must pair the native
  currency with the native account (`isConsistent`,
  `src/libxrpl/protocol/Issue.cpp:78-81`). **verified**
  (`subscribe_books_errors`, `subscribe_book_snapshot_medium_charge`)
- Unsubscribe asymmetries (Unsubscribe.cpp:60-263): `book_changes`
  is not an unsubscribe stream and returns `rpcSTREAM_MALFORMED`;
  `peer_status` unsubscribe has no admin check; an admin `url`
  unsubscribe for an unknown URL returns empty success; and the
  URL subscription is removed only after every section succeeds,
  so an error mid-request leaves it in place. **verified**
  (`unsubscribe_asymmetries`)

## 5. Resource charges and rate limiting (F5)

- RPC fees (Fees.cpp:33-37): malformed 100, reference 20,
  exception 100, medium burden 400, heavy burden 3000; warning
  4000 and drop 6000 (Fees.cpp:43-44). Every dispatched HTTP or
  WebSocket request starts at the reference fee
  (ServerHandler.cpp:440,885) and handlers raise it by assignment,
  for example medium for `submit` and heavy for `sign`,
  `ripple_path_find`, and `gateway_balances`. **verified**
  (`rpc_fees`); per-handler assignments **documented-only**.
- Balances are window-normalized, not raw sums: the decaying
  sample divides by the 32-second window
  (`include/xrpl/basics/DecayingSample.h:50-68`,
  `include/xrpl/resource/detail/Entry.h:72-84`), so one heavy
  request (3000) is a balance of 93. Thresholds are warn at 5000
  and drop at 25000 normalized units
  (`include/xrpl/resource/detail/Tuning.h:31-38`), with disposition
  boundaries inclusive (`>=`, Logic.h:387-400). **verified**
  (`normalized_balance_one_heavy`, `disposition_boundaries`)
- Same-instant request counts to reach the warning threshold:
  8000 reference, 1600 malformed, 400 medium, or 54 heavy
  requests. To reach the drop threshold: 40000 reference, 2000
  medium, or 267 heavy requests. These are modelled arithmetic at
  a single instant with no decay and no remote balance, not
  measured live limits. **modelled** (`charges_to_warn_same_instant`,
  `charges_to_drop_same_instant`)
- Decay subtracts `ceil(raw / 32)` per elapsed second and resets
  to zero after more than four windows (128 seconds)
  (DecayingSample.h:70-99). A remote (gossiped) balance adds
  directly to the normalized local balance (Entry.h:72-84).
  **verified** (`decay_one_second`, `decay_over_4_windows_resets`,
  `remote_balance_adds`)
- Warning: a limited consumer at or above 5000 is warned at most
  once per distinct time point, and the warning itself charges
  4000 (125 normalized), which can push the balance further;
  unlimited consumers never warn (Logic.h:483-505). The transport
  adds a `warning: load` field when the warning fires
  (ServerHandler.cpp:520-521,923-924). **verified**
  (`warn_once_per_timepoint_and_fee`, `unlimited_never_warn_or_disconnect`)
- Disconnect: a limited consumer at or above 25000 is dropped and
  charged a further 6000 (187 normalized) on each disconnect check
  that finds it above threshold, delaying reconnection; unlimited
  consumers never disconnect (Logic.h:507-532). HTTP checks this
  before dispatch and returns overloaded; WebSocket checks at
  message start, closes with policy error "threshold exceeded",
  and the `rpcSLOW_DOWN` result is not delivered because the
  session is already closed (ServerHandler.cpp:429-436).
  **verified** (`disconnect_adds_fee_drop`); transport behaviour
  **documented-only**.
- Connection admission is separate from resource charging: each
  accepted connection increments the per-port count first, and is
  dropped when the count reaches the configured port limit, so a
  limit of N admits at most N-1 concurrent connections and a limit
  of 1 admits none; a limit of 0 disables the check
  (ServerHandler.cpp:171-190). **verified**
  (`port_limit_increment_first`)
- The constants digest is the SHA-256 of the canonical JSON of the
  modelled constants, printed in full in the unedited harness log
  (`constants_canonical_sha256_full`). **verified**

## 6. Negatives and open edges

- No negative result here is a live observation: every rejection
  above is a source rule plus a synthetic model case. Whether a
  deployed node configures admin networks, secure gateways, port
  limits, or beta API at all is **unproven**.
- Role resolution trusts the configured networks and the
  `X-User` / forwarded headers only inside them; header handling
  outside the cited extraction and clearing rules is
  **documented-only**.
- Per-handler parameter validation beyond the shared helpers
  (limit, ledger selection, subscription fields) is not modelled;
  individual handlers return their own exact errors and are
  **documented-only** at best in this pack.
- gRPC handler charging, command-line RPC, and pathfinding job
  limits (`maxPathfindsInProgress`, `maxPathfindJobCount`,
  Tuning.h:62-63) are outside this pack and **unproven** here.
