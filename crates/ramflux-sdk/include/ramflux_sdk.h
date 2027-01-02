/* SPDX-License-Identifier: BSD-3-Clause */

#ifndef RAMFLUX_SDK_H
#define RAMFLUX_SDK_H

#pragma once

#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#ifdef RAMFLUX_WITH_CARD_RUNTIME
#include "ramflux_card.h"
#endif

/*
 Version 1 host storage operations. References are opaque UTF-8, without a terminating NUL.
 */
enum RamfluxV2CustodyOperation
#if defined(__cplusplus) || __STDC_VERSION__ >= 202311L
  : uint32_t
#endif // defined(__cplusplus) || __STDC_VERSION__ >= 202311L
 {
  RAMFLUX_V2_CUSTODY_OPERATION_PREFLIGHT = 0,
  RAMFLUX_V2_CUSTODY_OPERATION_STORE_PRIMARY = 1,
  RAMFLUX_V2_CUSTODY_OPERATION_LOAD_PRIMARY = 2,
  RAMFLUX_V2_CUSTODY_OPERATION_DELETE = 3,
  RAMFLUX_V2_CUSTODY_OPERATION_STORE_BRANCH = 4,
  RAMFLUX_V2_CUSTODY_OPERATION_LOAD_BRANCH = 5,
  RAMFLUX_V2_CUSTODY_OPERATION_STORE_PROVISIONING = 6,
  RAMFLUX_V2_CUSTODY_OPERATION_LOAD_PROVISIONING = 7,
};
#ifndef __cplusplus
#if __STDC_VERSION__ >= 202311L
typedef enum RamfluxV2CustodyOperation RamfluxV2CustodyOperation;
#else
typedef uint32_t RamfluxV2CustodyOperation;
#endif // __STDC_VERSION__ >= 202311L
#endif // __cplusplus

/*
 Permanent numeric codes shared by every generated product adapter.
 */
enum GeneratedErrorCode
#if defined(__cplusplus) || __STDC_VERSION__ >= 202311L
  : int32_t
#endif // defined(__cplusplus) || __STDC_VERSION__ >= 202311L
 {
  GENERATED_ERROR_CODE_INVALID_ARGUMENT = 1,
  GENERATED_ERROR_CODE_INVALID_JSON = 2,
  GENERATED_ERROR_CODE_PEER_UPGRADE_REQUIRED = 3,
  GENERATED_ERROR_CODE_STORAGE_CAPACITY = 4,
  GENERATED_ERROR_CODE_SCHEMA_RESET_REQUIRED = 5,
  GENERATED_ERROR_CODE_RESYNC_REQUIRED = 6,
  GENERATED_ERROR_CODE_EDIT_CONFLICT = 7,
  GENERATED_ERROR_CODE_NOT_AUTHORIZED = 8,
  GENERATED_ERROR_CODE_TARGET_NOT_FOUND = 9,
  GENERATED_ERROR_CODE_TARGET_DELETED = 10,
  GENERATED_ERROR_CODE_PAYLOAD_TOO_LARGE = 11,
  GENERATED_ERROR_CODE_RATE_LIMITED = 12,
  GENERATED_ERROR_CODE_EPHEMERAL_UNAVAILABLE = 13,
  GENERATED_ERROR_CODE_CRYPTO_FAILURE = 14,
  GENERATED_ERROR_CODE_NOT_CONNECTED = 15,
  GENERATED_ERROR_CODE_INTERNAL = 16,
};
#ifndef __cplusplus
#if __STDC_VERSION__ >= 202311L
typedef enum GeneratedErrorCode GeneratedErrorCode;
#else
typedef int32_t GeneratedErrorCode;
#endif // __STDC_VERSION__ >= 202311L
#endif // __cplusplus

enum RamfluxErrorCode
#if defined(__cplusplus) || __STDC_VERSION__ >= 202311L
  : int32_t
#endif // defined(__cplusplus) || __STDC_VERSION__ >= 202311L
 {
  RAMFLUX_ERROR_CODE_OK = 0,
  RAMFLUX_ERROR_CODE_INVALID_ARGUMENT = 1,
  RAMFLUX_ERROR_CODE_INVALID_CANONICAL_JSON = 2,
  RAMFLUX_ERROR_CODE_UNSUPPORTED_VERSION = 3,
  RAMFLUX_ERROR_CODE_CAPABILITY_REJECTED = 4,
  RAMFLUX_ERROR_CODE_AUTH_FAILED = 5,
  RAMFLUX_ERROR_CODE_DEVICE_REVOKED = 6,
  RAMFLUX_ERROR_CODE_CRYPTO_FAILED = 7,
  RAMFLUX_ERROR_CODE_STORAGE_FAILED = 8,
  RAMFLUX_ERROR_CODE_TRANSPORT_UNAVAILABLE = 9,
  RAMFLUX_ERROR_CODE_TIMEOUT = 10,
  RAMFLUX_ERROR_CODE_REPLAY_REJECTED = 11,
  RAMFLUX_ERROR_CODE_PERMISSION_DENIED = 12,
  RAMFLUX_ERROR_CODE_MCP_GRANT_REJECTED = 13,
  RAMFLUX_ERROR_CODE_OBJECT_TRANSFER_FAILED = 14,
  RAMFLUX_ERROR_CODE_RATE_LIMITED = 15,
  RAMFLUX_ERROR_CODE_INTERNAL = 16,
  RAMFLUX_ERROR_CODE_PANIC_ABORTED = 17,
  /*
   Another process owns the account writer. Retry after the owner releases it.
   */
  RAMFLUX_ERROR_CODE_ACCOUNT_BUSY = 18,
  RAMFLUX_ERROR_CODE_OBJECT_ERASED = 19,
  RAMFLUX_ERROR_CODE_OBJECT_IDENTITY_CONFLICT = 20,
  RAMFLUX_ERROR_CODE_OBJECT_OWNERSHIP_UNVERIFIED = 21,
  RAMFLUX_ERROR_CODE_CUSTODY_FORK_FENCED = 22,
  RAMFLUX_ERROR_CODE_SCHEMA_RESET_REQUIRED = 23,
  RAMFLUX_ERROR_CODE_PAIRING_REFUSED = 28,
  RAMFLUX_ERROR_CODE_PAIRING_STALE = 29,
};
#ifndef __cplusplus
#if __STDC_VERSION__ >= 202311L
typedef enum RamfluxErrorCode RamfluxErrorCode;
#else
typedef int32_t RamfluxErrorCode;
#endif // __STDC_VERSION__ >= 202311L
#endif // __cplusplus

/*
 Additional v2 transport statuses. Existing `RamfluxErrorCode` values 0..23 are unchanged.
 */
enum RamfluxV2Status
#if defined(__cplusplus) || __STDC_VERSION__ >= 202311L
  : int32_t
#endif // defined(__cplusplus) || __STDC_VERSION__ >= 202311L
 {
  /*
   No terminal completion or event is available. Poll again without resubmitting.
   */
  RAMFLUX_V2_STATUS_PENDING = 24,
  /*
   Cancellation won before carrier admission; no business effects occurred.
   */
  RAMFLUX_V2_STATUS_CANCELLED = 25,
  /*
   The client has closed. Admitted mutations may have effects; reconcile their keys.
   */
  RAMFLUX_V2_STATUS_CLOSED = 26,
  /*
   Event credit was exhausted. Re-read projections and reopen the subscription.
   */
  RAMFLUX_V2_STATUS_RESYNC_REQUIRED = 27,
  /*
   The client released its files. 28 and 29 belong to pairing on `RamfluxErrorCode`.
   A refused call had no business effects. An admitted call reports effects `unknown`.
   */
  RAMFLUX_V2_STATUS_SUSPENDED = 30,
  /*
   Host custody is locked, including before the first device unlock. No client was opened.
   */
  RAMFLUX_V2_STATUS_VAULT_LOCKED = 31,
};
#ifndef __cplusplus
#if __STDC_VERSION__ >= 202311L
typedef enum RamfluxV2Status RamfluxV2Status;
#else
typedef int32_t RamfluxV2Status;
#endif // __STDC_VERSION__ >= 202311L
#endif // __cplusplus

/*
 Numeric native video admission results. Existing generic ABI codes retain their meanings.
 */
enum RamfluxV2VideoResult
#if defined(__cplusplus) || __STDC_VERSION__ >= 202311L
  : int32_t
#endif // defined(__cplusplus) || __STDC_VERSION__ >= 202311L
 {
  /*
   Operation admitted; take may report an empty queue.
   */
  RAMFLUX_V2_VIDEO_RESULT_ADMITTED = 0,
  /*
   Bounded send queue full; request an IDR next.
   */
  RAMFLUX_V2_VIDEO_RESULT_DROPPED = 32,
  /*
   A prediction frame requires parameter sets and an IDR first.
   */
  RAMFLUX_V2_VIDEO_RESULT_KEYFRAME_NEEDED = 33,
  /*
   Frame is closer than 25 ms to the last admitted input.
   */
  RAMFLUX_V2_VIDEO_RESULT_TOO_FAST = 34,
  /*
   Invalid AVCC, metadata, revision, or non-increasing identity/PTS.
   */
  RAMFLUX_V2_VIDEO_RESULT_INVALID_FRAME = 35,
  /*
   The owner has not enabled the requested video direction.
   */
  RAMFLUX_V2_VIDEO_RESULT_NOT_ENABLED = 36,
  /*
   The media handle has been retired or superseded.
   */
  RAMFLUX_V2_VIDEO_RESULT_HANDLE_CLOSED = 37,
  /*
   A short control transition is in progress; no frame was queued.
   */
  RAMFLUX_V2_VIDEO_RESULT_BUSY = 38,
  /*
   The AU exceeds the currently available media budget; request an IDR next.
   */
  RAMFLUX_V2_VIDEO_RESULT_BANDWIDTH_LIMITED = 39,
};
#ifndef __cplusplus
#if __STDC_VERSION__ >= 202311L
typedef enum RamfluxV2VideoResult RamfluxV2VideoResult;
#else
typedef int32_t RamfluxV2VideoResult;
#endif // __STDC_VERSION__ >= 202311L
#endif // __cplusplus

struct RamfluxClient {
  uint8_t _private[0];
};

struct RamfluxBuffer {
  unsigned char *ptr;
  size_t len;
};

struct RamfluxEventQueue {
  uint8_t _private[0];
};

/*
 One synchronous storage request. Never write beyond `output_capacity` or retain pointers.
 Store inputs are secret bytes: primary=32, branch=64, provisioning<=4096 (the
 `device-unlock:<id>` item is a 32-byte provisioning entry).
 Loads write the same bytes and set `output_len`; other operations return length 0.
 SDK-owned output memory is erased after use. Hosts erase their own temporary copies.
 */
struct RamfluxV2CustodyRequest {
  RamfluxV2CustodyOperation operation;
  const uint8_t *reference;
  size_t reference_len;
  const uint8_t *input;
  size_t input_len;
  uint8_t *output;
  size_t output_capacity;
  size_t output_len;
};

/*
 Trusted host provider, copied during open. All callbacks are required, thread safe and
 synchronous. They must not unwind or reenter this client. `retain` is called once on
 acceptance; `release` once after the last SDK task using the provider has finished.
 `context` is a host token (for example a JNI global-reference registry id).
 */
struct RamfluxV2CustodyProvider {
  uint32_t abi_version;
  uint64_t context;
  void (*retain)(uint64_t);
  void (*release)(uint64_t);
  /*
   Return 0 on success; 1 missing, 2 corrupt, 3 permission, 4 locked, 5 busy,
   6 unavailable. Unknown statuses fail closed. The request is borrowed for this call.
   */
  int32_t (*invoke)(uint64_t context, struct RamfluxV2CustodyRequest *request);
};

/*
 Nullable host callback; null unregisters and drains outstanding uses.
 */
typedef int32_t (*CredentialProviderCallback)(const uint8_t*,
                                              size_t,
                                              uint8_t*,
                                              size_t,
                                              size_t*,
                                              uint8_t*,
                                              size_t,
                                              size_t*,
                                              void*);

/*
 Metadata of one access unit. `struct_size` is `size_of` of this struct.
 Flags: bit 0 IDR, bit 1 parameter sets. `rotation` is quarter turns, `0..=3`.
 */
struct RamfluxV2VideoFrame {
  uint32_t struct_size;
  uint32_t version;
  uint64_t frame_id;
  uint64_t pts_us;
  uint32_t track_revision;
  uint32_t config_revision;
  uint16_t rotation;
  uint16_t flags;
  /*
   Must be zero. Keeps the header a multiple of its alignment.
   */
  uint32_t reserved;
};

/*
 Redacted video status. The itest feeder counters are not here.
 */
struct RamfluxV2VideoStatus {
  uint32_t struct_size;
  uint32_t video_target_bps;
  uint32_t keyframe_request_revision;
  uint32_t keyframe_ack_revision;
};

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

uint32_t ramflux_sdk_abi_version_major(void);

uint32_t ramflux_sdk_abi_version_minor(void);

uint32_t ramflux_sdk_protocol_version(void);

int32_t ramflux_client_new(const unsigned char *config_json,
                           size_t config_json_len,
                           struct RamfluxClient **out_client,
                           struct RamfluxBuffer **out_error_json);

int32_t ramflux_client_close(struct RamfluxClient *client, struct RamfluxBuffer **out_error_json);

void ramflux_client_free(struct RamfluxClient *client);

void ramflux_buffer_free(struct RamfluxBuffer *buffer);

int32_t ramflux_client_event_queue_new(struct RamfluxClient *client,
                                       struct RamfluxEventQueue **out_queue,
                                       struct RamfluxBuffer **out_error_json);

int32_t ramflux_event_queue_poll(struct RamfluxEventQueue *queue,
                                 uint32_t max_events,
                                 struct RamfluxBuffer **out_events_json,
                                 struct RamfluxBuffer **out_error_json);

void ramflux_event_queue_free(struct RamfluxEventQueue *queue);

int32_t ramflux_client_negotiate_capabilities(struct RamfluxClient *client,
                                              const unsigned char *request_json,
                                              size_t request_json_len,
                                              struct RamfluxBuffer **out_decision_json,
                                              struct RamfluxBuffer **out_error_json);

int32_t ramflux_client_unlock_account(struct RamfluxClient *client,
                                      const unsigned char *request_json,
                                      size_t request_json_len,
                                      struct RamfluxBuffer **out_account_json,
                                      struct RamfluxBuffer **out_error_json);

int32_t ramflux_client_create_device_session(struct RamfluxClient *client,
                                             const unsigned char *request_json,
                                             size_t request_json_len,
                                             struct RamfluxBuffer **out_session_json,
                                             struct RamfluxBuffer **out_error_json);

int32_t ramflux_client_append_event(struct RamfluxClient *client,
                                    const unsigned char *event_json,
                                    size_t event_json_len,
                                    struct RamfluxBuffer **out_event_id_json,
                                    struct RamfluxBuffer **out_error_json);

int32_t ramflux_client_read_projection(struct RamfluxClient *client,
                                       const unsigned char *request_json,
                                       size_t request_json_len,
                                       struct RamfluxBuffer **out_projection_json,
                                       struct RamfluxBuffer **out_error_json);

int32_t ramflux_client_validate_mcp_grant(struct RamfluxClient *client,
                                          const unsigned char *request_json,
                                          size_t request_json_len,
                                          struct RamfluxBuffer **out_decision_json,
                                          struct RamfluxBuffer **out_error_json);

int32_t ramflux_client_submit_envelope(struct RamfluxClient *client,
                                       const unsigned char *envelope_json,
                                       size_t envelope_json_len,
                                       uint64_t *out_operation_id,
                                       struct RamfluxBuffer **out_error_json);

int32_t ramflux_client_put_object(struct RamfluxClient *client,
                                  const unsigned char *request_json,
                                  size_t request_json_len,
                                  uint64_t *out_operation_id,
                                  struct RamfluxBuffer **out_error_json);

/*
 Starts the process sink. The config carries the C-1 keys plus `dir`, the data root
 that holds `diag/`. Idempotent for the same policy.
 */
int32_t ramflux_v2_diag_init(const uint8_t *config_json, size_t len);

/*
 Writes one host record (`ui` or `bridge` layer) through the sink. With no sink open the
 record is dropped and the call succeeds: diagnostics never fail the application.
 */
int32_t ramflux_v2_diag_write(const uint8_t *record_json, size_t len);

/*
 Flushes the process sink to disk. Blocks at most five seconds (see `Session::flush`).
 */
int32_t ramflux_v2_diag_flush(void);

/*
 Sets the verbose window. `debug` and `trace` need `until_ms` within the next 24 hours;
 `error`, `warn` and `info` return to the configured level.
 */
int32_t ramflux_v2_diag_set_level(const char *level, uint64_t until_ms);

/*
 Return ABI v2 metadata, descriptor fingerprint, limits and the operation inventory.
 Pass major=2 and a minimum minor supported by the host. Does not open a data root.
 */
int32_t ramflux_v2_negotiate(uint32_t major, uint32_t min_minor, struct RamfluxBuffer **out);

/*
 Open one supervisor on a dedicated thread. Config is `{data_root,builtin_nodes?,allow_raw_messages?,allow_secret_exports?,session_lease?}`.
 The host must supply an existing private directory; see the shared-root contract.
 This may block during startup; invoke off the UI thread. Output is zero on failure.
 */
int32_t ramflux_v2_client_open(const uint8_t *config,
                               size_t len,
                               uint64_t *out_client);

/*
 Open with trusted host OS credential storage (provider ABI version 1).
 The table is borrowed only during this call; retained context lives through shutdown.
 Custody preflight runs before startup; locked custody returns `VaultLocked` (31).
 Mobile providers must allow background use after the first device unlock.
 */
int32_t ramflux_v2_client_open_with_custody(const uint8_t *config,
                                            size_t len,
                                            const struct RamfluxV2CustodyProvider *provider,
                                            uint64_t *out_client);

/*
 Stop the supervisor and release its writer lease. Call off the UI thread.
 The first wait expires with Timeout=10; retries return Pending=24 until completion.
 Pending/failed shutdown retains the handle and completion state; only Done=0 removes it.
 */
int32_t ramflux_v2_client_close(uint64_t handle);

/*
 Release a retained failed shutdown after the host has inspected its error.
 Returns Pending=24 until the owner thread has reported a terminal outcome.
 Ordinary successful close already releases its handle; repeated release is harmless.
 */
int32_t ramflux_v2_client_release(uint64_t handle);

/*
 Submit one request, copying input before return. Returns an explicit operation/cancel handle.
 `deadline_ms` is required; `operation_id` is supplied by the caller for lifecycle reconciliation.
 */
int32_t ramflux_v2_execute(uint64_t handle,
                           const uint8_t *request,
                           size_t len,
                           uint64_t *out_operation);

/*
 Poll a completion without blocking. Returns Pending=24 with a null buffer until terminal.
 A successful poll returns JSON {code,response?}; code is a stable numeric SDK error.
 Repeated polls return the same terminal value until `operation_release`.
 */
int32_t ramflux_v2_operation_poll(uint64_t handle, uint64_t id, struct RamfluxBuffer **out);

/*
 Cancel the waiter. Before admission: completion code=25 and effects=none.
 After admission: execution/receipts remain supervisor-owned; poll/reconcile the original key.
 */
int32_t ramflux_v2_operation_cancel(uint64_t handle, uint64_t id);

/*
 Release an operation handle. An admitted operation retains bounded internal credit until terminal.
 */
int32_t ramflux_v2_operation_release(uint64_t handle, uint64_t id);

/*
 Authorize a username draft with the account master recovery phrase.
 `phrase_bytes` is borrowed for this call and is not placed in JSON or logs.
 Cancellation writes no signed output and does not submit. A lost submit reply
 is reconciled with `username.status`; this function does not sign a replacement.
 */
int32_t ramflux_v2_username_authorize(uint64_t handle,
                                      const uint8_t *public_request_json,
                                      size_t public_request_len,
                                      const uint8_t *phrase_bytes,
                                      size_t phrase_len,
                                      struct RamfluxBuffer **out_signed_json,
                                      struct RamfluxBuffer **out_error_json);

/*
 Poll one subscription event without blocking. Subscribe using execute(subscription.open/bus.subscribe).
 ResyncRequired=27 explicitly signals event overflow; terminal completions use separate credit.
 */
int32_t ramflux_v2_event_poll(uint64_t handle,
                              struct RamfluxBuffer **out);

/*
 Erase and release a v2 output buffer exactly once. Null is accepted.
 All v2 output buffers, including secret ceremony responses, must use this function.
 Never use the v1 `ramflux_buffer_free`: it does not erase secret bytes.
 */
void ramflux_v2_buffer_free(struct RamfluxBuffer *buffer);

/*
 Clear the latched event gap only for the last successful subscription generation.
 Pass 0 only before the first subscription. Stale generations return InvalidArgument=1.
 Reopen bus.subscribe using the snapshot's journal cursor after this call.
 */
int32_t ramflux_v2_event_reset(uint64_t handle, uint64_t subscription_generation);

/*
 Project shared conversation rows, bounded pages and unread/attention totals without opening a client.
 Inputs are authoritative host snapshot facts; output buffers use `ramflux_v2_buffer_free`.
 */
int32_t ramflux_v2_conversation_project(const uint8_t *input_json,
                                        size_t len,
                                        struct RamfluxBuffer **out);

/*
 Present an authoritative receipt with the shared model; incoming receipts return JSON null.
 This never upgrades acceptance to delivery/read or authorizes an uncertain retry.
 */
int32_t ramflux_v2_receipt_present(const uint8_t *input_json,
                                   size_t len,
                                   struct RamfluxBuffer **out);

/*
 Return the SDK-bundled public card trust package, signed descriptor and host presentation assets.
 Hosts independently pin its manifest digest and policy in their signed application release.
 The owned JSON output uses `ramflux_v2_buffer_free`; no account or renderer is opened.
 */
int32_t ramflux_v2_card_trust_package(struct RamfluxBuffer **out);

/*
 Install or clear the in-process account-code callback.
 Host output capacities are 1024 bytes; SDK storage is zeroized on every path.
 Setup requires the code twice and the copies must match. Unlock and phrase take one copy.
 A null callback unregisters and drains. The host must not reenter this client from the
 callback. Close and replacement wait until the callback returns.
 */
int32_t ramflux_v2_set_credential_provider(uint64_t handle,
                                           CredentialProviderCallback callback,
                                           void *user_data);

/*
 Install or clear the provider-key callback for `agent.host.credential`.
 The callback receives the provider id and writes the key into `out`. Return 0 when provided
 and 1 when refused. A null callback clears the slot. The key is never placed in JSON.
 */
int32_t ramflux_v2_set_host_credential_provider(uint64_t handle,
                                                int32_t (*callback)(const uint8_t*,
                                                                    size_t,
                                                                    uint8_t*,
                                                                    size_t,
                                                                    size_t*,
                                                                    void*),
                                                void *user);

/*
 Return the build-pinned diagnostic support public key catalog, without opening an account.
 An unprovisioned build returns available=false. Free output with `ramflux_v2_buffer_free`.
 */
int32_t ramflux_v2_diag_support_key(struct RamfluxBuffer **out);

/*
 Capture one 20 ms frame of host PCM. Input is never altered.
 Callback touches: slot atomics, capture ring atomics and counters. No allocation, lock,
 registry, log, I/O, codec or wait.
 Threading (SPSC): at most one thread may call capture at a time for a given `media_token`.
 Capture and render may run concurrently with each other. Concurrent capture calls can
 overwrite a slot and garble a frame; memory stays safe.
 Returns 0, or 1 (shape/token/generation), 12 (closed gate), 15 (capture ring full), 26 (closed).
 */
int32_t ramflux_v2_media_capture(uint64_t client,
                                 uint64_t media_token,
                                 uint64_t io_generation,
                                 const int16_t *pcm,
                                 size_t samples);

/*
 Render one 20 ms frame into host memory. Underrun is zero-filled success (0).
 Threading (SPSC): at most one thread may call render at a time for a given `media_token`.
 Render and capture may run concurrently with each other.
 Callback touches: slot atomics, render ring atomics and counters, and the lent buffer only.
 No allocation, lock, registry, log, I/O, codec or wait. Every failure with a valid buffer
 zero-fills it; an invalid buffer is left untouched.
 */
int32_t ramflux_v2_media_render(uint64_t client,
                                uint64_t media_token,
                                uint64_t io_generation,
                                int16_t *pcm,
                                size_t samples);

/*
 Notify the client that the host operating system's default network changed.

 Non-blocking and safe to call from any OS network callback thread (`NWPathMonitor`,
 `ConnectivityManager.NetworkCallback`, Desktop reachability).
 `kind`: `RAMFLUX_V2_NETWORK_AVAILABLE` (0), `RAMFLUX_V2_NETWORK_CHANGED` (1),
 or `RAMFLUX_V2_NETWORK_LOST` (2).
 `label_ptr` / `label_len`: optional opaque interface/network label bytes (`0..=256`);
 hashed in memory and never logged or written to disk. Pass `NULL` and `0` when unknown.
 */
int32_t ramflux_v2_network_changed(uint64_t handle,
                                   uint32_t kind,
                                   const uint8_t *label_ptr,
                                   size_t label_len);

/*
 Read one committed account snapshot. Does not start a supervisor or take a writer lease.

 Config is `{data_root, account_id}`. The host supplies the shared OS custody provider.
 A locked account requires ordinary unlock; this call never checks an account code.
 Output JSON is `{account_id, direct_message_ids, message_ids}` and uses `ramflux_v2_buffer_free`.
 A root owned by another daemon is still readable. A second `ramflux_v2_client_open` of that
 root remains `AccountBusy`.
 */
int32_t ramflux_v2_shared_snapshot(const uint8_t *config,
                                   size_t config_len,
                                   const struct RamfluxV2CustodyProvider *provider,
                                   struct RamfluxBuffer **out);

/*
 Stop networking, flush databases, and close file descriptors.
 Unlocked account state, including the database key, stays in memory.
 Pending operations complete as `RAMFLUX_V2_STATUS_SUSPENDED` (30).
 A second call while already suspended returns 0.
 The call waits 10 seconds. The actor may drain for 30. A `Timeout`
 (`lifecycle_timed_out`) leaves the lifecycle `suspending` until that drain
 publishes `suspended` or rolls back to `active` (`account.suspend` carries
 `lifecycle`). A new call during `suspending` returns `AccountBusy` (18),
 reason `suspending`. A new call during `suspended` returns 30.
 A release failure rolls back parked files and returns `StorageFailed` (8).
 Diagnostics contain `SuspendFailed` and `suspend_release_failed` or `suspend_rollback_failed`.
 Call resume after any failure, then reopen the event subscription from its cursor.
 A live or pending call in any account is probed before anything is cancelled or parked and
 returns `AccountBusy` (18) from that probe. Known race: a call admitted after the probe and
 before the file release is refused by the release and returns `AccountBusy` (18) after the
 rollback, so operations cancelled in that window are lost and the event subscription must be
 reopened from its cursor after any 18. Idle suspend is unchanged. Call off the UI thread. A
 killed process is a cold start and must unlock again.
 */
int32_t ramflux_v2_client_suspend(uint64_t handle);

/*
 Reopen files and reconnect. Does not ask for the unlock code.
 Returns 0 when the client was not suspended.
 A data-root conflict leaves the client suspended.
 A timeout leaves the published lifecycle unchanged until the worker finishes.
 Call off the UI thread.
 */
int32_t ramflux_v2_client_resume(uint64_t handle);

/*
 Copy one AVCC access unit into the live in-process engine.
 An IDR acknowledges the peer's current keyframe request.
 Returns 0 on admission, 1 for a bad buffer, or a numeric `RamfluxV2VideoResult` refusal.
 */
int32_t ramflux_v2_video_submit(uint64_t client,
                                const uint8_t *account,
                                size_t account_len,
                                const uint8_t *call_id,
                                size_t call_len,
                                const struct RamfluxV2VideoFrame *frame,
                                const uint8_t *au,
                                size_t au_len);

/*
 Copy one complete access unit out. `written` is 0 when none is waiting; the buffer is unchanged.
 A unit larger than `capacity` stays queued and returns 1.
 */
int32_t ramflux_v2_video_take(uint64_t client,
                              const uint8_t *account,
                              size_t account_len,
                              const uint8_t *call_id,
                              size_t call_len,
                              struct RamfluxV2VideoFrame *frame,
                              uint8_t *au,
                              size_t capacity,
                              size_t *written);

/*
 Copy `video_target_bps`, the peer's keyframe request, and this side's ack.
 */
int32_t ramflux_v2_video_status(uint64_t client,
                                const uint8_t *account,
                                size_t account_len,
                                const uint8_t *call_id,
                                size_t call_len,
                                struct RamfluxV2VideoStatus *out);

/*
 Fetch and durably apply one inbox page, then ACK, without opening a full client.
 Config: `{data_root,account_id,deadline_ms,lease_wait_ms?}`; `deadline_ms` is absolute Unix
 milliseconds as a decimal string. Budget is capped at 20s; lease wait defaults to 50ms
 and cannot exceed 5s or the remaining deadline. Invoke off the UI thread.
 The root must already exist with owner-only permissions (0700 on Unix).
 Supply the same ABI-v1 custody provider as the app; callbacks must return promptly.
 On status 0, JSON has outcome fetched/busy/locked/deadline; fetched items contain only
 `envelope_id` and decimal-string `inbox_seq`. Empty items means no pending page.
 Entries use ordinary fenced receive policy: terminal application/refusal or durable hold.
 Only committed terminal intents are acknowledged; uncertain ACKs remain durable for replay.
 Deadline/error may follow partial durable progress. Fetched is not a notification result.
 No couriers, subscriptions, media, card runtime or downloads are started. No account code
 is checked and an explicitly locked account stays locked. Network/auth failures retain
 ordinary nonzero SDK statuses and leave output null. Free with `ramflux_v2_buffer_free`.
 */
int32_t ramflux_v2_wake_fetch(const uint8_t *config,
                              size_t config_len,
                              const struct RamfluxV2CustodyProvider *provider,
                              struct RamfluxBuffer **out);

/*
 Decode and re-encode a generated message request through the shared adapter core.
 */
int32_t ramflux_message_request_adapt(const unsigned char *request_json,
                                      size_t request_json_len,
                                      struct RamfluxBuffer **out_request_json,
                                      struct RamfluxBuffer **out_error_json);

/*
 Decode and re-encode a generated message update through the shared adapter core.
 */
int32_t ramflux_message_update_adapt(const unsigned char *update_json,
                                     size_t update_json_len,
                                     struct RamfluxBuffer **out_update_json,
                                     struct RamfluxBuffer **out_error_json);

/*
 Invoke one closed pairing/transfer DTO using the configured same-user local daemon.
 Configure `pairing_socket` and, for a new target, `pairing_account_id` in client JSON.
 `out` follows existing APIs: pass writable pointer storage, free the returned allocation
 with `ramflux_buffer_free`. Inputs remain readable and the client remains live throughout.
 */
int32_t ramflux_pairing_call(struct RamfluxClient *client,
                             const char *method_name,
                             const uint8_t *body,
                             size_t body_len,
                             struct RamfluxBuffer **out);

/*
 Return one queued public display snapshot or an empty SDK buffer. No callback runs here.
 The caller owns the returned buffer and frees it with `ramflux_buffer_free`.
 */
int32_t ramflux_pairing_event_poll(struct RamfluxClient *client, struct RamfluxBuffer **out);

/*
 Install or unregister (NULL callback) the client's attended input provider.
 Host output capacities are 1024 bytes; SDK storage is zeroized on every path.
 Replacement/unregister/close waits for previous callback invocations to finish.
 The host must keep `user_data` valid until that wait returns and must not reenter
 this client from its callback; cancel its own waiting UI before closing the client.
 */
int32_t ramflux_pairing_set_credential_provider(struct RamfluxClient *client,
                                                CredentialProviderCallback callback,
                                                void *user_data);

#ifdef __cplusplus
}  // extern "C"
#endif  // __cplusplus

#endif  /* RAMFLUX_SDK_H */
