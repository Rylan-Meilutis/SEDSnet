# Rust, C and Python binding parity

The C and Python bindings are thin layers over the same Rust `Router`, `Relay`,
schema registry and `crypto` module, so a frame one binding sends is decoded the
same way by the others. This page lists every feature area and its name in each
binding.

Two tests keep it true:

- `tests/test_binding_parity.py` maps every function in `C-Headers/sedsnet.h`
  to its Python counterpart (or a stated reason it cannot have one) and checks
  that `python-files/sedsnet/sedsnet.pyi` lists exactly what the extension
  exports.
- `tests/fixtures/cross_binding_vectors.txt` is shared by
  `tests/cross_binding_vectors.rs` (Rust), `c-system-test/src/cross_binding_test.c`
  (C) and `tests/cross_binding/python_node.py` (Python). Each registers the same
  schema and keys through its own API, regenerates every crypto output, managed
  credential, discovery announcement, plain/sealed data frame and FEC repair frame
  and requires them byte for byte, then decodes every frame, rebuilds lost frames
  from the FEC repairs, relays a sealed frame without the key, and checks that
  removing or rotating a key makes the frame fail.

## Conventions

| | Rust | C | Python |
|---|---|---|---|
| Errors | `TelemetryResult<T>` / `TelemetryError` | negative `SedsResult` | `RuntimeError("Telemetry error: <kind>")`, same kind as Rust/C; `TypeError` for wrong argument types, `ValueError` for bad enum codes |
| Units | `_ms`, `_us`, `_ns` suffixes | same | same |
| Optional values | `Option<T>` | `has_*` flags, `-1` side, zero-length strings | `None` |
| Strings out | `Arc<str>` / `String` | caller buffer, `NULL`/0 returns the size incl. NUL | `str` |
| Lifetimes | ownership | `*_free` | garbage collected |

Enum codes are identical everywhere: E2E policy `0` prefer off, `1` prefer on,
`2` require on (`SEDS_E2E_*`, `seds.E2E_*`); router E2E mode `0` disabled, `1`
required only, `2` preferred, `3` force all, `255` build default = preferred
(`SEDS_ROUTER_E2E_*`, `seds.ROUTER_E2E_*`).

## Matrix

Legend: **yes** present, **added** added by this change, **n/a** cannot apply
(reason given), **feature** needs a Cargo feature.

### E2E cryptography

| Feature | Rust (`sedsnet::crypto`) | C | Python | Before |
|---|---|---|---|---|
| Register / rotate software key | `register_software_key` | `seds_crypto_register_software_key` | `crypto_register_software_key(key_id, bytes)` **added** | Python missing |
| Remove one key (wiped) | `remove_software_key` **added** | `seds_crypto_remove_software_key` **added** | `crypto_remove_software_key` **added** | missing everywhere (only clear-all) |
| Key registered? | `software_key_registered` **added** | `seds_crypto_software_key_registered` **added** | `crypto_software_key_registered` **added** | missing everywhere |
| Clear all keys (wiped) | `clear_software_keys` | `seds_crypto_clear_software_keys` | `crypto_clear_software_keys` **added** | Python missing; keys were not wiped |
| Any key / any source available | `software_crypto_available`, `registered_crypto_available` | `seds_crypto_software_available`, `seds_crypto_available` **added** | `crypto_software_available`, `crypto_available` **added** | C, Python missing |
| Native provider | `register_rust_cryptography_provider` (trait) | `seds_crypto_register_provider` (callbacks) | `crypto_register_provider(seal, open)` **added** | Python missing |
| Clear / query provider | `clear_*_cryptography_provider`, `*_registered` | `seds_crypto_clear_provider`, `seds_crypto_provider_registered` **added** | `crypto_clear_provider`, `crypto_provider_registered` **added** | partial |
| Seal / open directly | `seal_with_registered_crypto`, `open_with_registered_crypto` | `seds_crypto_seal`, `seds_crypto_open` | `crypto_seal`, `crypto_open` **added** | Python missing |
| Managed credentials | `issue_managed_credential`, `verify_managed_credential` | `seds_crypto_issue/verify_managed_credential` | `crypto_issue/verify_managed_credential` **added** | Python missing |
| Limits | `SOFTWARE_KEY_MIN_LEN`, `SOFTWARE_KEY_SLOTS`, `SOFTWARE_TAG_LEN`, `MANAGED_CREDENTIAL_LEN` (now `pub`) | `SEDS_CRYPTO_*`, `SEDS_MANAGED_CREDENTIAL_LEN` **added** | `CRYPTO_*`, `MANAGED_CREDENTIAL_LEN` **added** | private / missing |
| Router E2E mode and key id | `RouterConfig::with_e2e_encryption/with_e2e_key_id` | `seds_router_new_ex`, `_new_with_memory` | `Router(e2e_mode=, e2e_key_id=)` | yes |
| Per-type E2E policy | `register_..._and_e2e_encryption`, `set_data_type_e2e_encryption_policy` | `seds_dtype_set_e2e_encryption_policy` | `register_data_type(e2e_encryption=)`, `set_data_type_e2e_encryption_policy` **added** | Python could not change it later |
| Relay sealed frames without the key | yes (fixed) | yes (fixed) | yes (fixed) | relays and handler-less routers refused RequireOn frames with `BadArg` in every binding |

Provider order is the same in every binding: C provider, then the Rust or
Python provider, then software keys. A Python provider callable that raises or
returns the wrong shape fails the seal/open exactly like a C callback returning
non-zero.

### Router identity, discovery and peers

| Feature | Rust | C | Python |
|---|---|---|---|
| Sender id get / set | `sender`, `set_sender` | `seds_router_sender_id` **added**, `seds_router_set_sender_id` | `sender_id`, `set_sender_id` |
| Preferred discovery master get / set | `preferred_discovery_master`, `set_preferred_discovery_master` | `seds_router_preferred_discovery_master` **added**, `seds_router_set_preferred_discovery_master` | `preferred_discovery_master` **added**, `set_preferred_discovery_master` |
| Address assignment | `set_address_assignment`, `current_address` | `seds_router_configure_address`, `seds_router_current_address` | `configure_address`, `current_address` |
| Resolve hostname / address | `resolve_hostname`, `resolve_address`, `address_book` | `seds_router_resolve_hostname_address`, `seds_router_resolve_address_hostname` **added** | `resolve_hostname`, `resolve_address` **added**, `address_book` **added** |
| Sender identity match | `sender_matches_hostname`, `sender_matches_station` | `seds_router_sender_matches_*` | `sender_matches_hostname`, `sender_matches_station` **added** |
| Forget a peer now | `forget_peer` | `seds_router_forget_peer` **added** | `forget_peer` **added** |
| Discovery announce / leave / poll | yes | yes | yes |
| Topology / schema request | `request_topology`, `request_schema` | `seds_router_request_topology/schema` **added** | `request_topology/schema` **added** |
| Relay sender id get | `Relay::sender` | `seds_relay_sender_id` **added** | `Relay.sender_id` |

### Sides, routes and queues

| Feature | Rust | C | Python |
|---|---|---|---|
| Packed / packet / profile sides | yes | yes | yes |
| Small-packet side | `add_side_packed_small_packets` | `seds_*_add_side_packed_small_packets` | `add_side_packed_small_packets` **added** (Router and Relay) |
| Profile side with priority callback | `add_side_packed_with_priority_and_options` | `seds_router_add_side_packed_profile_with_priority` | `add_side_packed_profile_with_priority` **added** |
| Point-to-point side | `set_side_point_to_point` | yes | **added** |
| Compact bundle side | `set_side_compact_bundle`, `side_compact_bundle_active` (feature `compact-bundle`) | yes | **added** |
| Latest-value egress side | `set_latest_value_side` (feature `latest-value-egress`) | yes | **added** (same feature) |
| Link probe sample | `note_side_link_probe_sample` | yes | **added** (Router and Relay) |
| Link estimate (rate, one-way latency) | `set_side_link_estimate` | `seds_*_set_side_link_estimate` | `set_side_link_estimate` (Router and Relay) |
| Per-side path estimates | `export_runtime_stats().sides[].adaptive` | runtime stats JSON `adaptive` | `export_runtime_stats()["sides"][]["adaptive"]` |
| Per-board path estimates (hosted) | `export_destination_paths` | `seds_*_export_destination_paths[_len]` (`[]` without std) | `export_destination_paths` (Router and Relay) |
| Route / typed route / mode / weight / priority | yes | yes | yes |
| Queue processing, timeouts, periodic | yes | yes | yes; `process_tx_queue`/`process_rx_queue` aliases **added** |
| Dispatch / drain with timeout | yes | yes | **added** (Router; Relay drain) |
| Relay clear RX / TX queue | yes | `seds_relay_clear_rx/tx_queue` **added** | yes |
| ISR-safe enqueue | `rx_packed_queue_isr`, `rx_packed_queue_from_side_isr` | `seds_router_rx_packed_packet_to_queue[_from_side]_isr` **added** | n/a: Python has no interrupt context (use `receive_packed_queue`) |
| Queued work / counters | `has_queued_work`, `queue_counters`, `memory_counters` | yes | **added** |
| Reliable pending / complete / exhausted | `export_reliable_pending_stats`, `complete_reliable`, `take_exhausted_reliable` | `seds_router_copy_reliable_pending`, `seds_router_complete_reliable` | `reliable_pending`, `complete_reliable`, `take_exhausted_reliable` **added** |
| Anti-replay (duplicate suppression by origin, every application frame) | `export_runtime_stats().reliable.anti_replay` (incl. `epoch_reuses`, `echoes`; `plaintext_downgrades`, `plaintext_refused`, `sealed_sources_untracked`, `old_epoch_frames` with `cryptography`), `router::set_boot_entropy`, `router::set_boot_epoch`, `Packet::origin` / `Packet::reliable_origin` | runtime stats JSON `reliable.anti_replay` (incl. `epoch_reuses`, `echoes`; the three `cryptography` counts likewise), `seds_set_boot_entropy`, `seds_set_boot_epoch` **added** | `export_runtime_stats()["reliable"]["anti_replay"]` (incl. `epoch_reuses`, `echoes`, `plaintext_downgrades`, `plaintext_refused`, `sealed_sources_untracked`, `old_epoch_frames`), `set_boot_entropy`, `set_boot_epoch` **added** |
| Relayed frame already satisfied | `relayed_frame_satisfied` | yes | **added** |
| Log bytes / f32 / typed / string | `log`, `log_ts`, `log_queue*` | `seds_router_log_*` | `log_bytes`, `log_f32`, `log`, `log_string` **added** |

### Time sync

| Feature | Rust | C | Python |
|---|---|---|---|
| Configure (all fields) | `set_timesync_config` | `seds_router_configure_timesync_ex` **added** (the old call lacks promotion, slew and step fields) | `configure_timesync` |
| Network time ms / µs / epoch / reading | yes | yes | `network_time_us` **added** |
| Local network time setters | `try_set_local_network_time` & helpers | yes (fallible) | yes; now raise on failure like C (they silently ignored errors before) |
| Named network-time sources | `update_network_time_source`, `clear_network_time_source` | **added** | **added** |
| Clear local network time | `clear_local_network_time` | **added** | **added** |
| Transport stamps (`note_frame_sent`, `receive_..._at`) | yes | yes | **added** |
| Side path / min delay / stamp uncertainty | yes | yes | **added** |
| UTC reference offset | yes | yes | **added** |
| Error code decode | `timesync_discipline::decode_error_code` (ns) | `seds_timesync_error_code_us` | `timesync_error_code_us` **added** (`None` for unknown) |
| Stamp compare | tuple ordering of `(epoch, ms)` | `seds_stamp_cmp` (inline) | `stamp_cmp` **added** |

### Schema, packets and frames

| Feature | Rust | C | Python |
|---|---|---|---|
| Register / query / remove endpoints and types | yes | yes | yes |
| Name identity | `DataType::identity`, `DataEndpoint::identity` | `seds_*_identity` | `*_identity` |
| Scheduling class | `set_type_scheduling_class` | `seds_dtype_set_scheduling_class` | `set_data_type_scheduling_class` **added** |
| Expected static size | `get_needed_message_size` | `seds_dtype_expected_size` | `data_type_expected_size` **added** |
| Validate a frame | `unpack_packet` + `validate` | `seds_pkt_validate_packed` | `validate_packed` **added** |
| Compact bundles pack / budget / unpack / frame ok / priority / node table | `wire_bundle::*` | yes; `seds_compact_bundle_unpack` **added** | **added** |
| `RouteSelectionMode` enum | yes | yes | members fixed (the Python enum was empty: the Rust range had min and max swapped) |

### Packet FEC (feature `fec`, SEDSnet 9.0)

| Feature | Rust | C (`SEDS_ENABLE_FEC`) | Python |
|---|---|---|---|
| Default on every side | `FecParams::AUTO` (`SideOptions::default()`, `FecParams::default()`) | `SEDS_FEC_PARAMS_AUTO_INIT` (every side) | `FEC_PARAMS_AUTO` (every side) |
| Presets | `FecParams::OFF`, `FecParams::RADIO`, `FecParams::for_link` | `SEDS_FEC_PARAMS_{OFF,RADIO}_INIT`, `seds_fec_params_for_link` **added** | `FEC_PARAMS_OFF`, `FEC_PARAMS_RADIO`, `fec_params_for_link` **added** |
| Router-wide off switch | `set_fec_enabled`, `fec_enabled` (Router and Relay) | `seds_{router,relay}_set_fec_enabled`, `_fec_enabled` **added** | `set_fec_enabled`, `fec_enabled` **added** |
| Side parameters | `SideOptions::with_fec`, `set_side_fec`, `side_fec` (Router and Relay) | `SedsFecParams`, `seds_{router,relay}_set_side_fec`, `seds_{router,relay}_side_fec` **added** | `set_side_fec(side, k, r, flush_ms, window, adaptive)`, `side_fec` -> dict **added** |
| Counters | `fec_side_stats` -> `FecStats` | `SedsFecStats`, `seds_{router,relay}_fec_side_stats` **added** | `fec_side_stats` -> dict (`loss_permille` `None` until measured) **added** |
| Loss hint for adaptive sides | `set_side_fec_loss_hint(side, Option<u16>)` | `seds_{router,relay}_set_side_fec_loss_hint` (negative clears) **added** | `set_side_fec_loss_hint(side, None)` **added** |
| Bundle-writer hooks | `fec_protect_frame`, `fec_flush_side` (emit callback) | `seds_{router,relay}_fec_protect_frame`, `seds_{router,relay}_fec_flush_side` (`SedsTransmitFn`) **added** | return `list[bytes]` **added** |
| Standalone encoder | `fec::FecEncoder` | `seds_fec_encoder_new/protect/due/emit_repairs/set_active_repairs/stats/free` **added** | `FecEncoder` **added** |
| Standalone decoder | `fec::FecDecoder` | `seds_fec_decoder_new/accept_source/accept_repair/stats/free` **added** | `FecDecoder` **added** |
| Helpers and constants | `is_repair`, `adapt_repairs`, `FEC_MAX_R`, `FEC_*`, `discovery::LINK_CAPABILITY_FEC`, `LINK_CAPABILITY_FEC_DECODE` | `seds_fec_is_repair`, `seds_fec_adapt_repairs`, `seds_fec_max_repairs`, `SEDS_FEC_*`, `SEDS_LINK_CAPABILITY_FEC`, `SEDS_LINK_CAPABILITY_FEC_DECODE` **added** | `fec_is_repair`, `fec_adapt_repairs`, `fec_max_repairs`, `FEC_*`, `LINK_CAPABILITY_FEC`, `LINK_CAPABILITY_FEC_DECODE` **added** |
| Receive-only build (`fec-decode-xor`) | `fec_side_stats`, `FecDecoder`, helpers | `SEDS_ENABLE_FEC_DECODE`: counters, decoder, helpers | - (Python always has full FEC) |
| Wire vectors | `fec <k> <r> <max frame> <sources> <repairs>` rows in `tests/fixtures/cross_binding_vectors.txt`: each binding regenerates the repairs (whole `0x68` and split `0x69`, XOR and Reed-Solomon) byte for byte and rebuilds every single loss (and every pair when r >= 2) | same | same |

### Not in every binding, on purpose

| Item | Where | Why |
|---|---|---|
| `seds_set_crc32_fn`, `seds_set_memory_admission_probe*`, `seds_set_clock_us` | C, Rust | embedded hardware/allocator hooks taking function pointers |
| `seds_packet_store_*` | C, Rust | `compact-packet-store` is an embedded allocator feature not built into Python wheels |
| `*_free`, owned views, `*_len` sizing calls, `seds_error_to_string` | C | Python objects are garbage collected, return Python values and raise exceptions |
| Generic typed APIs (`log::<T>`, `CryptographyProvider` trait, `Packet::new_with_nonce`, `*_by_name` handler helpers) | Rust | generics and borrowed handlers have no C/Python form; the bindings expose the same behaviour through typed calls |
| `memoryview` keys | — | Python keys are `bytes` or `bytearray`; other buffers raise `TypeError` |

### Post-quantum back ends (stage 1)

| Feature | Rust (`sedsnet::pq`) | C | Python |
|---|---|---|---|
| Register / clear the TRNG | `rng::register_trng`, `rng::register_c_trng`, `rng::clear_trng` | `seds_pq_register_trng`, `seds_pq_clear_trng` | n/a: firmware hook, not built into wheels |
| Health-checked random bytes | `rng::fill` | `seds_pq_random` | n/a in stage 1 |
| Per-device DRBG personalisation | `rng::set_personalization` | `seds_pq_set_personalization` | n/a: firmware hook |
| Hardware HASH / AES callbacks | `hw::register_hash`, `hw::register_aes`, `hw::clear` | `seds_pq_register_hw_hash`, `seds_pq_register_hw_aes`, `seds_pq_clear_hw` | n/a: firmware peripherals |
| Primitives (AEAD, HKDF, ML-KEM, ML-DSA, SLH-DSA) | `BoardBackend`, `kdf` | none yet (later stages use them inside the router) | none yet |
