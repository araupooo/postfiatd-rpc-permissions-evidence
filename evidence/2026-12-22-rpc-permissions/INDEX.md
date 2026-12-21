# Index — 2026-12-22 RPC permissions and rate limiting

Pinned postfiatd `0085a1ff885d6a446369cf73a4430f75af22be55`.
Every claim in REPORT.md maps to a pinned citation or a harness case
(`harness/model.py`, output in `logs/harness.json` / `logs/harness.log`).
Role.h = `src/xrpld/rpc/Role.h`;
Role.cpp = `src/xrpld/rpc/detail/Role.cpp`;
Handler.cpp = `src/xrpld/rpc/detail/Handler.cpp`;
Handler.h = `src/xrpld/rpc/detail/Handler.h`;
RPCHandler.cpp = `src/xrpld/rpc/detail/RPCHandler.cpp`;
ServerHandler.cpp = `src/xrpld/rpc/detail/ServerHandler.cpp`;
RPCHelpers.cpp = `src/xrpld/rpc/detail/RPCHelpers.cpp`;
Tuning.h = `src/xrpld/rpc/detail/Tuning.h`;
Subscribe.cpp = `src/xrpld/rpc/handlers/Subscribe.cpp`;
Unsubscribe.cpp = `src/xrpld/rpc/handlers/Unsubscribe.cpp`;
ErrorCodes.h = `include/xrpl/protocol/ErrorCodes.h`;
ErrorCodes.cpp = `src/libxrpl/protocol/ErrorCodes.cpp`;
Fees.cpp = `src/libxrpl/resource/Fees.cpp`;
Logic.h = `include/xrpl/resource/detail/Logic.h`.

| Claim | Source / case | Label |
|---|---|---|
| role enum, unlimited roles (F1) | Role.h:38-44; Role.cpp:125-128; roles_enum, is_unlimited | verified |
| 74 methods, 23 admin / 51 user, 11 conditioned (F1) | Handler.cpp:83-249; LedgerHandler.h:63-71; Version.h:49-57; handler_counts | verified |
| requestRole order, USER never returned (F1) | Role.cpp:94-119; RPCHandler.cpp:166-167; role_*, fill_* | verified |
| admin IP networks, family isolation (F1) | Role.cpp:46-92; ip_allowed_family_isolation | verified |
| admin credential both-halves rule (F1) | Role.cpp:29-44; role_admin_* | verified |
| identified unlimited but admin-forbidden (F1) | Role.cpp:105-115; role_identified_* | verified |
| unknown method guest, later unknownCmd (F1) | RPCHandler.cpp:261-269; role_unknown_*, role_required_* | verified |
| endpoint by role, header clearing (F1) | Role.cpp:142-155; ServerHandler.cpp:872-876 | verified rule; clearing documented-only |
| forwarded-for extraction (F1) | Role.cpp:157-318; forwarded_extract | verified |
| API versions and handler ranges (F2) | ApiVersion.h:56-62; Handler.cpp:135,181,261-278; handler_api_ranges | verified |
| api_version parsing negatives (F2) | RPCHelpers.cpp:1009-1028; api_version_parse | verified |
| dispatch order, too-busy boundary/bypass (F2) | RPCHandler.cpp:130-175; Tuning.h:64; fill_too_busy_* | verified |
| command missing/mismatch/unknown (F2) | RPCHandler.cpp:143-164; fill_command_* | verified |
| conditions, no-condition bypass (F2) | Handler.h:38-140; Handler.cpp:112-180; condition_* | verified |
| condition order and API error split (F2) | Handler.h:82-137; condition_order_*, condition_mode_* | verified |
| age/behind boundaries, standalone skip (F2) | Handler.h:105-137; Tuning.h:65; condition_age_*, condition_current_* | verified |
| exception charge upgrade rule (F2) | RPCHandler.cpp:205-215; exception_load_* | verified |
| exact error injection and param messages (F3) | ErrorCodes.h:233-363; param_error_exact | verified |
| exact error table rows (F3) | ErrorCodes.h:44-160; ErrorCodes.cpp:51-125; error_table_* | verified |
| HTTP pre-dispatch rejections, no fee (F3) | ServerHandler.cpp:297-316,613-660; Tuning.h:66 | documented-only |
| port Basic auth (F3) | ServerHandler.cpp:85-102; http_basic_authorized | verified |
| HTTP role/overload/forbidden/method order (F3) | ServerHandler.cpp:607-610,703-875 | documented-only |
| HTTP params shape negatives (F3) | ServerHandler.cpp:815-866; http_params_shapes | verified |
| WebSocket jsonInvalid and precheck (F3) | ServerHandler.cpp:337-365,443-521; ws_precheck | verified precheck; wiring documented-only |
| WebSocket upgrade-time consumer (F3) | ServerHandler.cpp:226-238,476-481 | documented-only |
| limit clamp, unlimited unclamped (F3) | RPCHelpers.cpp:701-720; Tuning.h:37-58; limit_* | verified |
| ledger selection negatives, heavy fee (F3) | RPCHelpers.cpp:1030-1075; ledger_by_context_* | verified |
| subscribe/unsubscribe url admin gate (F4) | Subscribe.cpp:43-54; Unsubscribe.cpp:40-49; subscribe_url_*, unsubscribe_* | verified |
| subscribe streams, partial side effects (F4) | Subscribe.cpp:117-176; subscribe_streams_*, subscribe_peer_status_* | verified |
| account subscription negatives (F4) | Subscribe.cpp:178-203; RPCHelpers.cpp:660-673; subscribe_accounts_* | verified |
| account history not-enabled / medium fee (F4) | Subscribe.cpp:205-230; subscribe_history_* | verified |
| book subscription exact errors (F4) | Subscribe.cpp:232-387; Issue.cpp:78-81; subscribe_books_*, subscribe_book_* | verified |
| unsubscribe asymmetries (F4) | Unsubscribe.cpp:60-263; unsubscribe_asymmetries | verified |
| RPC fee schedule (F5) | Fees.cpp:33-44; rpc_fees | verified |
| normalized balance, thresholds (F5) | DecayingSample.h:50-68; Entry.h:72-84; resource Tuning.h:31-38; Logic.h:387-400 | verified |
| same-instant counts to warn/drop (F5) | charges_to_warn_*, charges_to_drop_* | modelled |
| decay and remote balance (F5) | DecayingSample.h:70-99; Entry.h:72-84; decay_*, remote_* | verified |
| warn once, warning fee, load field (F5) | Logic.h:483-505; ServerHandler.cpp:520-521,923-924; warn_once_* | verified; field documented-only |
| disconnect fee, slowDown/overloaded (F5) | Logic.h:507-532; ServerHandler.cpp:429-436; disconnect_* | verified; transport documented-only |
| port connection limit increment-first (F5) | ServerHandler.cpp:171-190; port_limit_* | verified |
| constants digest | harness/model.py; constants_canonical_sha256_full | verified |
