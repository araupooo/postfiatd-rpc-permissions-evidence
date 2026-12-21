# Postfiatd RPC permissions and rate-limit evidence pack

RPC roles (admin, user, identified, proxy, guest, forbidden),
handler registration and dispatch order, parameter validation with
exact errors, subscription gates, and resource charges with
warning/drop thresholds at a pinned commit.
Evidence: `evidence/2026-12-22-rpc-permissions/` (REPORT.md,
INDEX.md, harness/model.py, scripts/verify-upstream-pin.sh,
unedited logs, MANIFEST.sha256, clean-clone transcript). CI:
harness, upstream pin, manifest, tamper detection, clean clone;
separate tamper-abort expected-failure workflow.
