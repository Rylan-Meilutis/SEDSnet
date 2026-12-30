#ifndef SEDSNET_C_H
#define SEDSNET_C_H
/* ============================================================================
    Static raw C/C++ ABI header for sedsnet.

    Runtime data types and endpoints are registered at runtime; this header only
    carries built-in IDs and ABI shapes. Optional convenience APIs live in
    c-wrapper/sedsnet_c_wrapper.h and c-wrapper/sedsnet_cpp_wrapper.hpp.
    Rust-side payload stack sizing is still controlled at build time with
    MAX_STACK_PAYLOAD / SEDSNET_MAX_STACK_PAYLOAD.
   ============================================================================ */
#include <stdint.h>
#include <stddef.h>
#include <string.h> /* for strlen in string macros */
#include <stdbool.h> /* for bool type */

/* Cryptography provider APIs are always built in. The macro stays defined so
 * existing `#if defined(SEDS_ENABLE_CRYPTOGRAPHY)` application code keeps working. */
#ifndef SEDS_ENABLE_CRYPTOGRAPHY
#define SEDS_ENABLE_CRYPTOGRAPHY 1
#endif

#ifdef __cplusplus
extern "C" {

#endif

/* Optional non-allocating, nonblocking allocator-headroom probe. Return false
 * to reject work with SEDS_IO before allocating. Must not call SEDSnet; NULL
 * disables it. Includes scratch headroom beyond queue byte limits. */
typedef bool (*SedsMemoryAdmissionProbe)(size_t additional_bytes, size_t largest_allocation);
#ifdef SEDS_ENABLE_COMPACT_PACKET_STORE
/* Configure once before worker startup; 0 capacity disables future parking.
 * Returns SEDS_OK / SEDS_IO. Existing handles remain valid after replacement. */
int32_t seds_packet_store_configure(size_t capacity, size_t handles, size_t movable_limit);
void seds_packet_store_compact(void);
typedef struct SedsPacketStoreStats {
    size_t capacity, live_bytes, largest_gap, live_handles, pinned_bytes;
    size_t moves, rejected, reserved_bytes;
} SedsPacketStoreStats;
int32_t seds_packet_store_stats(SedsPacketStoreStats *out);
#endif

void seds_set_memory_admission_probe(SedsMemoryAdmissionProbe probe);
/* Optional extended admission: 0=general/cold work, 1=fully cached small
 * packed transit, 2=bounded protected byte controls. Estimates remain the
 * full working requirement; the application selects spare headroom. The legacy
 * callback and default behavior are unchanged. */
#define SEDS_MEMORY_WORK_GENERAL 0U
#define SEDS_MEMORY_WORK_CACHED_TRANSIT 1U
#define SEDS_MEMORY_WORK_SMALL_PROTECTED 2U
typedef bool (*SedsMemoryAdmissionProbeV2)(size_t additional_bytes, size_t largest_allocation, uint32_t work);
void seds_set_memory_admission_probe_v2(SedsMemoryAdmissionProbeV2 probe);

size_t seds_memory_admission_rejected(void);

/* Optional CRC-32 implementation (e.g. a CRC peripheral) used to compute and
 * verify every frame CRC. zlib-compatible: `crc` is the CRC of the bytes
 * already processed (0 at the start) and the result is the CRC after `len`
 * more bytes. It must equal IEEE CRC-32 bit for bit: polynomial 0x04C11DB7,
 * reflected input and output, init 0xFFFFFFFF, final XOR 0xFFFFFFFF
 * ("123456789" -> 0xCBF43926). Called from every thread (and ISR, when the
 * ISR ingress APIs are used); must be reentrant or internally synchronized,
 * nonblocking, and must not call SEDSnet. `data` may be dangling when len is
 * 0. Install once before routers run; NULL restores the software default. */
typedef uint32_t (*SedsCrc32Fn)(uint32_t crc, const uint8_t *data, size_t len);
void seds_set_crc32_fn(SedsCrc32Fn fn);

/* =================================================================
   Public built-in enums / constants. User schema entries are registered at runtime.
   ================================================================= */
/* Registry identities have a fixed 32-bit ABI, including with -fshort-enums. */
typedef uint32_t SedsDataType;
enum {
  /* Time source announce (priority, time_ms). */
  SEDS_DT_TIME_SYNC_ANNOUNCE = 4,
  /* Time sync request (seq, t1_ms). */
  SEDS_DT_TIME_SYNC_REQUEST = 5,
  /* Time sync response (seq, t1_ms, t2_ms, t3_ms). */
  SEDS_DT_TIME_SYNC_RESPONSE = 6,
  /* Endpoint discovery advertisement (dynamic list of endpoint IDs). */
  SEDS_DT_DISCOVERY_ANNOUNCE = 7,
  /* Time sync source discovery advertisement (dynamic list of sender IDs). */
  SEDS_DT_DISCOVERY_TIMESYNC_SOURCES = 8,
  /* Full board-topology discovery advertisement (boards, endpoints, and connections). */
  SEDS_DT_DISCOVERY_TOPOLOGY = 9,
  /* Runtime schema snapshot advertisement. */
  SEDS_DT_DISCOVERY_SCHEMA = 10,
  /* Discovery request for current topology snapshot. */
  SEDS_DT_DISCOVERY_TOPOLOGY_REQUEST = 11,
  /* Discovery request for current runtime schema snapshot. */
  SEDS_DT_DISCOVERY_SCHEMA_REQUEST = 12,
  /* Request the latest cached value for a managed variable data type. */
  SEDS_DT_MANAGED_VARIABLE_REQUEST = 13,
  /* Reserved managed variable value control type. Values replay as their original data type. */
  SEDS_DT_MANAGED_VARIABLE_VALUE = 14,
  /* SEDSnet discovery leave announcement. */
  SEDS_DT_DISCOVERY_LEAVE = 15,
  /* Per-link compact transport capability advertisement. */
  SEDS_DT_DISCOVERY_LINK_CAPABILITIES = 16,
  /* Built-in TelemetryError */
  SEDS_DT_TELEMETRY_ERROR = 0,
};

typedef uint32_t SedsDataEndpoint;
enum {
  /* SEDSnet time sync routing endpoint (internal, always forwarded). */
  SEDS_EP_TIME_SYNC = 200,
  /* SEDSnet discovery control endpoint for internal route advertisements. */
  SEDS_EP_DISCOVERY = 201,
  /* SEDSnet error endpoint for internal error packets. */
  SEDS_EP_TELEMETRY_ERROR = 202,
};

/*
 * Status codes. Functions declared to return SedsResult return only these
 * values. Functions that can also return a count or a size (a required
 * buffer length, bytes written, a side ID) are declared to return int32_t:
 * a negative value is a SedsResult, a non-negative one is described with
 * the function. (Before 11.1.0 some of them were declared SedsResult; the
 * returned 32-bit value is the same.)
 *
 * Enum-valued parameters: the transport profile and the route selection
 * mode are declared with the integer type the library reads (uint32_t and
 * int32_t; pass the SedsSideTransportProfile / SedsRouteSelectionMode
 * constants). SedsElemKind parameters keep the enum type for source
 * compatibility; the library reads them as a 32-bit unsigned value (a C
 * enum argument is passed widened to at least int, also with short enums).
 * Every one is range-checked: an out-of-range value returns SEDS_BAD_ARG.
 */
typedef enum SedsResult {
  SEDS_OK = 0,
  SEDS_ERR = -1,
  SEDS_GENERIC_ERROR = -2,
  SEDS_INVALID_TYPE = -3,
  SEDS_SIZE_MISMATCH = -4,
  SEDS_SIZE_MISMATCH_ERROR = -5,
  SEDS_EMPTY_ENDPOINTS = -6,
  SEDS_TIMESTAMP_INVALID = -7,
  SEDS_MISSING_PAYLOAD = -8,
  SEDS_HANDLER_ERROR = -9,
  SEDS_BAD_ARG = -10,
  SEDS_PERMISSION_DENIED = -11,
  SEDS_SERIALIZE = -12,
  SEDS_DESERIALIZE = -13,
  SEDS_IO = -14,
  SEDS_INVALID_UTF8 = -15,
  SEDS_TYPE_MISMATCH = -16,
  SEDS_INVALID_LINK_ID = -17,
  SEDS_PACKET_TOO_LARGE = -18,
} SedsResult;

typedef enum SedsSideTransportProfile {
  SEDS_SIDE_TRANSPORT_PROFILE_CANONICAL = 0,
  SEDS_SIDE_TRANSPORT_PROFILE_TEMPLATE = 1,
  SEDS_SIDE_TRANSPORT_PROFILE_IPV6_LIKE = 2,
  SEDS_SIDE_TRANSPORT_PROFILE_IPV4_LIKE = 3,
} SedsSideTransportProfile;

typedef enum SedsLinkCapabilityFlags {
  SEDS_LINK_CAPABILITY_HEADER_TEMPLATES = 0x00000001U,
  SEDS_LINK_CAPABILITY_CHUNKING = 0x00000002U,
  SEDS_LINK_CAPABILITY_RELIABILITY = 0x00000004U,
  SEDS_LINK_CAPABILITY_CRYPTO = 0x00000008U,
  SEDS_LINK_CAPABILITY_END_TO_END_RELIABILITY = 0x00000010U,
  SEDS_LINK_CAPABILITY_OMIT_UNCHANGED_TIMESTAMPS = 0x00000020U,
  SEDS_LINK_CAPABILITY_PAYLOAD_COMPRESSION = 0x00000040U,
  /* The side sends FEC repair frames (SEDSnet 9.0); receivers arm early.
   * Not set by a side on the AUTO default (repairs off until loss is seen). */
  SEDS_LINK_CAPABILITY_FEC = 0x00000080U,
  /* The side decodes FEC repairs (any FEC build, decode-only included); an
   * AUTO side sends repairs or probes only to a single peer that sets it. */
  SEDS_LINK_CAPABILITY_FEC_DECODE = 0x00000100U,
} SedsLinkCapabilityFlags;

/* ======================================================================== */
typedef uint64_t (* SedsNowMsFn)(void * user);

typedef struct SedsRouter SedsRouter;

typedef struct SedsRelay SedsRelay;

typedef struct SedsName
{
    const char * ptr;
    size_t len;
} SedsName;

typedef struct SedsTypeRef
{
    SedsDataType id;
} SedsTypeRef;

typedef struct SedsEndpointRef
{
    SedsDataEndpoint id;
} SedsEndpointRef;

typedef struct SedsSideRef
{
    int32_t id;
} SedsSideRef;

typedef struct SedsRuntimeMemoryConfig
{
    size_t max_queue_budget;
    size_t max_recent_rx_ids;
    size_t starting_queue_size;
    double queue_grow_step;
} SedsRuntimeMemoryConfig;

typedef struct SedsRuntimeTuningConfig
{
    size_t payload_compress_threshold;
    size_t static_string_length;
    size_t static_hex_length;
    size_t string_precision;
    size_t max_handler_retries;
    uint32_t reliable_retransmit_ms;
    uint32_t reliable_max_retries;
    size_t reliable_max_pending;
    size_t reliable_max_return_routes;
    size_t reliable_max_end_to_end_pending;
    size_t reliable_max_end_to_end_ack_cache;
    /* Delta batching (SEDSnet built with batch-delta): longest a data frame
     * waits for a batch (0 = off), the transport priority from which frames
     * never wait, the largest batch frame (0 = the side's max_frame_bytes),
     * and the smallest batch given zstd (0 = never). Other builds ignore
     * them and read them back as the build defaults. */
    uint32_t batch_max_delay_ms;
    uint32_t batch_bypass_priority;
    size_t batch_max_bytes;
    size_t batch_zstd_min_items;
} SedsRuntimeTuningConfig;

#define SEDS_NAME_LITERAL(s_) ((SedsName){ (s_), sizeof(s_) - 1U })
#define SEDS_NAME_NULL ((SedsName){ NULL, 0U })
#define SEDS_TYPE_REF(id_) ((SedsTypeRef){ (SedsDataType)(id_) })
#define SEDS_ENDPOINT_REF(id_) ((SedsEndpointRef){ (SedsDataEndpoint)(id_) })
#define SEDS_SIDE_REF(id_) ((SedsSideRef){ (int32_t)(id_) })
#define SEDS_SIDE_INVALID ((SedsSideRef){ -1 })

#define SEDS_E2E_PREFER_OFF 0U
#define SEDS_E2E_PREFER_ON 1U
#define SEDS_E2E_REQUIRE_ON 2U
#define SEDS_ROUTER_E2E_DISABLED 0U
#define SEDS_ROUTER_E2E_REQUIRED_ONLY 1U
#define SEDS_ROUTER_E2E_PREFERRED 2U
#define SEDS_ROUTER_E2E_FORCE_ALL 3U

static inline SedsName seds_name_cstr(const char * s)
{
    return (SedsName){ s, s ? strlen(s) : 0U };
}

static inline bool seds_side_is_valid(SedsSideRef side)
{
    return side.id >= 0;
}

typedef struct SedsPacketView
{
    uint32_t ty;
    size_t data_size;

    const char * sender;
    size_t sender_len;

    const uint32_t * endpoints;
    size_t num_endpoints;

    uint64_t timestamp;
    const uint8_t * payload;
    size_t payload_len;

    /** Network time-base epoch of `timestamp` (SEDSnet 6): 0 until network
     *  time was first stepped. Order one sender's packets by
     *  (time_epoch, timestamp). Filled on views the library hands out. On a
     *  view passed in, nonzero states the epoch the timestamp was taken in;
     *  0 lets the router fill in its current epoch. */
    uint16_t time_epoch;
} SedsPacketView;

typedef struct SedsP2pMessageView
{
    const char * source_hostname;
    size_t source_hostname_len;
    uint32_t source_address;
    uint16_t source_port;
    uint16_t destination_port;
    const uint8_t * payload;
    size_t payload_len;
} SedsP2pMessageView;

#define SEDS_P2P_STREAM_ACCEPTED 1U
#define SEDS_P2P_STREAM_CONNECTED 2U
#define SEDS_P2P_STREAM_DATA 3U
#define SEDS_P2P_STREAM_CLOSED 4U
#define SEDS_P2P_STREAM_RESET 5U

typedef struct SedsP2pStreamEventView
{
    uint8_t kind;
    uint32_t stream_id;
    uint32_t peer_stream_id;
    uint32_t sequence;
    const char * peer_hostname;
    size_t peer_hostname_len;
    uint32_t peer_address;
    uint16_t local_port;
    uint16_t peer_port;
    const uint8_t * payload;
    size_t payload_len;
} SedsP2pStreamEventView;

typedef struct SedsEndpointInfo
{
    bool exists;
    uint32_t id;
    bool link_local_only;
    const char * name;
    size_t name_len;
    const char * description;
    size_t description_len;
} SedsEndpointInfo;

/* `name` and `description` are borrowed schema views. Do not free them. They remain valid until
 * the corresponding schema entry is removed or replaced. */

typedef struct SedsDataTypeInfo
{
    bool exists;
    uint32_t id;
    bool is_static;
    size_t element_count;
    uint8_t message_data_type;
    uint8_t message_class;
    uint8_t reliable;
    uint8_t priority;
    uint8_t e2e_encryption;
    size_t fixed_size;
    const uint32_t * endpoints;
    size_t num_endpoints;
    const char * name;
    size_t name_len;
    const char * description;
    size_t description_len;
} SedsDataTypeInfo;

/* `name` and `description` are borrowed schema views. Do not free them. `endpoints` points to the
 * caller-provided output buffer. Schema views remain valid until the entry is removed/replaced. */

typedef struct SedsNetworkTime
{
    bool has_unix_time_ms;
    uint64_t unix_time_ms;
    bool has_year;
    int32_t year;
    bool has_month;
    uint8_t month;
    bool has_day;
    uint8_t day;
    bool has_hour;
    uint8_t hour;
    bool has_minute;
    uint8_t minute;
    bool has_second;
    uint8_t second;
    bool has_nanosecond;
    uint32_t nanosecond;
} SedsNetworkTime;

typedef enum SedsElemKind
{
    SEDS_EK_UNSIGNED = 0,
    SEDS_EK_SIGNED = 1,
    SEDS_EK_FLOAT = 2
} SedsElemKind;


typedef enum SedsRouteSelectionMode
{
    Seds_RSM_Fanout = 0,
    Seds_RSM_Weighted = 1,
    Seds_RSM_Failover = 2,
} SedsRouteSelectionMode;


/* Side TX callbacks: SEDS_OK transfers ownership to the transport. SEDS_IO
 * refuses the frame temporarily; the router/relay retains it for retry.
 * A transport must never discard a frame after returning SEDS_OK.
 * Other errors are permanent failures. Applies to packet side callbacks too. */
typedef SedsResult (* SedsTransmitFn)(const uint8_t * bytes, size_t len, void * user);

/** Packed transmit callback with SEDSNet's logical transport priority. */
typedef SedsResult (* SedsTransmitPriorityFn)(const uint8_t * bytes,
                                              size_t len,
                                              uint8_t priority,
                                              void * user);

typedef SedsResult (* SedsEndpointHandlerFn)(const SedsPacketView * pkt, void * user);

typedef SedsResult (* SedsPackedHandlerFn)(const uint8_t * bytes, size_t len, void * user);

typedef SedsResult (* SedsP2pHandlerFn)(const SedsP2pMessageView * msg, void * user);

typedef SedsResult (* SedsP2pStreamHandlerFn)(const SedsP2pStreamEventView * event, void * user);

typedef struct SedsLocalEndpointDesc
{
    uint32_t endpoint;
    SedsEndpointHandlerFn packet_handler; /* optional */
    SedsPackedHandlerFn packed_handler; /* optional */
    void * user;
} SedsLocalEndpointDesc;

/* =================================================================
   Public ABI wrappers
   ================================================================= */

/** @brief Legacy byte logger without timestamp or queue flag. */
SedsResult seds_router_log_bytes(SedsRouter * r, SedsDataType ty, const uint8_t * data, size_t len);

/** @brief Legacy f32 logger without timestamp or queue flag. */
SedsResult seds_router_log_f32(SedsRouter * r, SedsDataType ty, const float * vals, size_t n_vals);

/** @brief Legacy typed logger without timestamp or queue flag. */
SedsResult seds_router_log_typed(SedsRouter * r,
                                 SedsDataType ty,
                                 const void * data,
                                 size_t count,
                                 size_t elem_size,
                                 SedsElemKind elem_kind);

/** @brief Legacy typed logger that enqueues instead of sending immediately. */
SedsResult seds_router_log_queue_typed(SedsRouter * r,
                                       SedsDataType ty,
                                       const void * data,
                                       size_t count,
                                       size_t elem_size,
                                       SedsElemKind elem_kind);

/** @brief Byte logger with optional timestamp + queue flag (@p queue: 0 = send now,
 *  any other value = queue). */
SedsResult seds_router_log_bytes_ex(SedsRouter * r,
                                    SedsDataType ty,
                                    const uint8_t * data,
                                    size_t len,
                                    const uint64_t * timestamp_ms_opt,
                                    int queue);

/** @brief f32 logger with optional timestamp + queue flag (@p queue: 0 = send now,
 *  any other value = queue). */
SedsResult seds_router_log_f32_ex(SedsRouter * r,
                                  SedsDataType ty,
                                  const float * vals,
                                  size_t n_vals,
                                  const uint64_t * timestamp_ms_opt,
                                  int queue);

/* ==============================
   String / error formatting
   ============================== */

/** @brief Return required buffer length for formatting packet header text. */
int32_t seds_pkt_header_string_len(const SedsPacketView * pkt);

/** @brief Return required buffer length for formatting full packet text. */
int32_t seds_pkt_to_string_len(const SedsPacketView * pkt);

/** @brief Return required buffer length for formatting an error code string. */
int32_t seds_error_to_string_len(const int32_t error_code);

/**
 * @brief Format only packet header fields into @p buf.
 * @return SEDS_OK (0) when the text fit; the length it needs, NUL included
 *         (> 0), when @p buf is NULL, @p buf_len is 0 or the text was cut
 *         (a NUL-terminated prefix is written); a negative SedsResult on error.
 */
int32_t seds_pkt_header_string(const SedsPacketView * pkt, char * buf, size_t buf_len);

/**
 * @brief Format full packet fields (header + payload) into @p buf.
 * @return SEDS_OK (0) when the text fit; the length it needs, NUL included
 *         (> 0), when @p buf is NULL, @p buf_len is 0 or the text was cut
 *         (a NUL-terminated prefix is written); a negative SedsResult on error.
 */
int32_t seds_pkt_to_string(const SedsPacketView * pkt, char * buf, size_t buf_len);

/**
 * @brief Convert a SedsResult / TelemetryError code to text.
 * @return SEDS_OK (0) when the text fit; the length it needs, NUL included
 *         (> 0), when @p buf is NULL, @p buf_len is 0 or the text was cut
 *         (a NUL-terminated prefix is written); a negative SedsResult on error.
 */
int32_t seds_error_to_string(int32_t error_code, char * buf, size_t buf_len);

/**
 * @brief Read the process-wide default device identifier used by packet helpers.
 * @return SEDS_OK (0) when the text fit; the length it needs, NUL included
 *         (> 0), when @p buf is NULL, @p buf_len is 0 or the text was cut
 *         (a NUL-terminated prefix is written); a negative SedsResult on error.
 */
int32_t seds_runtime_device_identifier(char * buf, size_t buf_len);

/** @brief Set the process-wide default device identifier used by packet helpers. */
SedsResult seds_set_runtime_device_identifier(const char * sender, size_t sender_len);

/** @brief Read process-wide runtime tuning values. */
SedsResult seds_get_runtime_tuning_config(SedsRuntimeTuningConfig * out);

/** @brief Replace process-wide runtime tuning values. */
SedsResult seds_set_runtime_tuning_config(const SedsRuntimeTuningConfig * cfg);

/* ==============================
   Router lifecycle
   ============================== */

/**
 * @brief Create a router instance.
 *
 * `now_ms_cb` is optional. On `std` builds, passing `NULL` makes the router use its own internal
 * monotonic clock. On `no_std` builds, provide a monotonic clock callback.
 *
 * @return Non-NULL handle on success; NULL on failure.
 */
SedsRouter * seds_router_new(
                             SedsNowMsFn now_ms_cb,
                             void * user,
                             const SedsLocalEndpointDesc * handlers,
                             size_t n_handlers
                             );

/**
 * @brief Create a router with explicit end-to-end cryptography settings.
 *
 * `e2e_mode`: SEDS_ROUTER_E2E_DISABLED, SEDS_ROUTER_E2E_REQUIRED_ONLY,
 * SEDS_ROUTER_E2E_PREFERRED, or SEDS_ROUTER_E2E_FORCE_ALL.
 * `e2e_key_id` is application-defined and passed through to the registered cryptography provider.
 */
SedsRouter * seds_router_new_ex(
                                SedsNowMsFn now_ms_cb,
                                void * user,
                                const SedsLocalEndpointDesc * handlers,
                                size_t n_handlers,
                                uint8_t e2e_mode,
                                uint32_t e2e_key_id
                                );

/**
 * @brief Create a router with explicit memory limits and end-to-end cryptography settings.
 */
SedsRouter * seds_router_new_with_memory(
                                         SedsNowMsFn now_ms_cb,
                                         void * user,
                                         const SedsLocalEndpointDesc * handlers,
                                         size_t n_handlers,
                                         uint8_t e2e_mode,
                                         uint32_t e2e_key_id,
                                         const SedsRuntimeMemoryConfig * memory
                                         );

/** @brief Destroy a router created by seds_router_new(). */
void seds_router_free(SedsRouter * r);
SedsResult seds_router_set_sender_id(SedsRouter * r, const char * sender, size_t sender_len);

/** Prefer a named discovery master independently of time-sync leadership.
 * Pass a zero-length hostname to restore topology-based election. */
SedsResult seds_router_set_preferred_discovery_master(SedsRouter *r,
                                                       const char *hostname,
                                                       size_t hostname_len);
SedsResult seds_router_current_address(SedsRouter * r, uint32_t * out_address);
SedsResult seds_router_configure_address(SedsRouter * r,
                                         uint8_t address_mode,
                                         uint32_t requested_address);
/** Match counted UTF-8 packet sender identity to an expected literal hostname.
 * Numeric aliases require retained, unambiguous discovery/address metadata.
 * Returns false for null, empty, invalid, unknown or ambiguous inputs.
 * Preserves existing assigned-address precedence; does not authenticate packets.
 * Does not allocate. Spans need not be NUL-terminated. */
bool seds_router_sender_matches_hostname(const SedsRouter *r,
                                          const char *sender, size_t sender_len,
                                          const char *expected_hostname, size_t hostname_len);
/** Match counted UTF-8 packet sender identity to a fixed station name ("N0",
 * "N7") a receiver checks by literal name. As seds_router_sender_matches_hostname,
 * plus: a compact sender equal to the station name's deterministic identity
 * matches when the receiver knows no other identity for that address (a board
 * that never learned the station's address). An assigned address still decides
 * alone, and a compact collision with any other known name fails closed.
 * Does not authenticate packets. Does not allocate. */
bool seds_router_sender_matches_station(const SedsRouter *r,
                                         const char *sender, size_t sender_len,
                                         const char *station, size_t station_len);
SedsResult seds_router_resolve_hostname_address(SedsRouter * r,
                                                const char * hostname,
                                                size_t hostname_len,
                                                uint32_t * out_address);
/* Copy the hostname known for `address`; SEDS_BAD_ARG when unknown. String buffer contract as
 * seds_router_export_topology: NULL/0 returns the size including the NUL. */
int32_t seds_router_resolve_address_hostname(SedsRouter * r, uint32_t address, char * buf, size_t buf_len);
/* Copy the router's sender id (hostname); same string buffer contract. */
int32_t seds_router_sender_id(SedsRouter * r, char * buf, size_t buf_len);
/* Copy the preferred discovery master ("" when topology-based election is in effect). */
int32_t seds_router_preferred_discovery_master(SedsRouter * r, char * buf, size_t buf_len);
/* Drop a peer now instead of waiting for its routes to expire. Returns how many pending
 * end-to-end reliable frames it was retired from, or a negative SedsResult. */
int32_t seds_router_forget_peer(SedsRouter * r, const char * hostname, size_t hostname_len);
/* Broadcast a discovery topology / schema request. */
SedsResult seds_router_request_topology(SedsRouter * r);
SedsResult seds_router_request_schema(SedsRouter * r);
SedsResult seds_router_bind_p2p_port(SedsRouter * r,
                                     uint16_t port,
                                     SedsP2pHandlerFn cb,
                                     void * user);
SedsResult seds_router_clear_p2p_port(SedsRouter * r, uint16_t port);
SedsResult seds_router_send_p2p_to_hostname(SedsRouter * r,
                                            const char * hostname,
                                            size_t hostname_len,
                                            uint16_t dst_port,
                                            uint16_t src_port,
                                            const uint8_t * payload,
                                            size_t payload_len);
SedsResult seds_router_send_p2p_to_address(SedsRouter * r,
                                           uint32_t address,
                                           uint16_t dst_port,
                                           uint16_t src_port,
                                           const uint8_t * payload,
                                           size_t payload_len);
SedsResult seds_router_bind_p2p_stream_port(SedsRouter * r,
                                            uint16_t port,
                                            SedsP2pStreamHandlerFn cb,
                                            void * user);
SedsResult seds_router_clear_p2p_stream_port(SedsRouter * r, uint16_t port);
SedsResult seds_router_open_p2p_stream_to_hostname(SedsRouter * r,
                                                   const char * hostname,
                                                   size_t hostname_len,
                                                   uint16_t dst_port,
                                                   uint16_t src_port,
                                                   uint32_t * out_stream_id);
SedsResult seds_router_open_p2p_stream_to_address(SedsRouter * r,
                                                  uint32_t address,
                                                  uint16_t dst_port,
                                                  uint16_t src_port,
                                                  uint32_t * out_stream_id);
SedsResult seds_router_send_p2p_stream(SedsRouter * r,
                                       uint32_t stream_id,
                                       const uint8_t * payload,
                                       size_t payload_len);
SedsResult seds_router_close_p2p_stream(SedsRouter * r, uint32_t stream_id);
SedsResult seds_router_reset_p2p_stream(SedsRouter * r, uint32_t stream_id);

/**
 * @brief Read the router's current internally-synthesized network time in Unix milliseconds.
 *
 * Requires a build with the `timesync` feature and an available network time estimate.
 */
SedsResult seds_router_get_network_time_ms(SedsRouter * r, uint64_t * out_ms);

/**
 * @brief Read the router's current internally-synthesized network time components.
 *
 * Requires a build with the `timesync` feature. Presence flags indicate which
 * components are currently known.
 */
SedsResult seds_router_get_network_time(SedsRouter * r, SedsNetworkTime * out);

/**
 * @brief Configure the router's internal time-sync runtime.
 *
 * `role`: 0=Consumer, 1=Source, 2=Auto.
 * Requires a build with the `timesync` feature.
 */
SedsResult seds_router_configure_timesync(
    SedsRouter * r,
    bool enabled,
    uint32_t role,
    uint64_t priority,
    uint64_t source_timeout_ms,
    uint64_t announce_interval_ms,
    uint64_t request_interval_ms
);

/**
 * @brief seds_router_configure_timesync with every TimeSyncConfig field (same parameters as the
 * Python Router.configure_timesync and Rust Router::set_timesync_config). Requires `timesync`.
 */
SedsResult seds_router_configure_timesync_ex(SedsRouter * r,
                                             bool enabled,
                                             uint32_t role,
                                             uint64_t priority,
                                             uint64_t source_timeout_ms,
                                             uint64_t announce_interval_ms,
                                             uint64_t request_interval_ms,
                                             bool consumer_promotion_enabled,
                                             uint32_t max_slew_ppm,
                                             uint64_t step_threshold_ms,
                                             uint32_t reference_slew_ppm);

/**
 * @brief Supply or refresh a named network-time source. Fields whose has_* flag is false are left
 * to other sources; has_ttl == false keeps the source until
 * seds_router_clear_network_time_source(). Requires `timesync`.
 */
SedsResult seds_router_update_network_time_source(SedsRouter * r,
                                                  const char * source,
                                                  size_t source_len,
                                                  uint64_t priority,
                                                  bool has_year, int32_t year,
                                                  bool has_month, uint8_t month,
                                                  bool has_day, uint8_t day,
                                                  bool has_hour, uint8_t hour,
                                                  bool has_minute, uint8_t minute,
                                                  bool has_second, uint8_t second,
                                                  bool has_nanosecond, uint32_t nanosecond,
                                                  bool has_ttl, uint64_t ttl_ms);

/**
 * @brief Time sync quality of this node (SEDSnet 4.4).
 */
typedef struct SedsTimeSyncStatus {
    uint8_t state;            /**< 0 unsynced, 1 acquiring, 2 locked, 3 holdover */
    uint8_t stratum;          /**< hops from the reference; 0 = this node is the reference */
    uint8_t is_reference;     /**< 1 when others follow this node */
    uint8_t health_byte;      /**< bit 7 synced; bits 0..6: 0 not reported, 1..126 error code + 1, 127 unknown */
    uint32_t error_bound_us;  /**< error bound of network time; UINT32_MAX when unknown */
    int32_t offset_us;        /**< correction still being slewed out (positive: behind) */
    int32_t rate_ppb;         /**< learned oscillator frequency correction */
    uint32_t last_sample_age_ms; /**< age of newest exchange sample; UINT32_MAX when none */
    /* SEDSnet 6: network time-base epoch and steps. */
    uint16_t epoch;               /**< time-base epoch of this node's clock */
    uint16_t newest_seen_epoch;   /**< newest epoch on any received packet (above epoch: re-anchoring) */
    uint8_t holding;              /**< 1 while held for a source in an older epoch */
    uint8_t steps_allowed;        /**< 1 when local sources may step this clock */
    uint8_t last_step_reason;     /**< 0 none, 1 local source, 2 explicit, 3 UTC anchor, 4 source epoch, 5 resync, 6 diverged, 7 renamed, 8 joined, 9 raised */
    uint8_t _reserved;
    uint32_t steps;               /**< steps and epoch changes since start */
    uint32_t last_step_age_ms;    /**< UINT32_MAX when none */
    int64_t last_step_delta_ms;   /**< new minus old reading at the last step */
    uint16_t last_step_from_epoch;
    uint16_t last_step_to_epoch;
} SedsTimeSyncStatus;

/**
 * @brief Mix board entropy into the boot epoch of routers created afterwards
 * (SEDSnet 9).
 *
 * Every application frame a router originates (best-effort and reliable,
 * SEDSnet 10) carries its boot epoch and an origin sequence; receivers
 * suppress duplicates per source with them and treat a new epoch as a
 * restart of that source. Host builds draw the epoch from the OS; embedded
 * boards should call this before creating routers with a hardware RNG value,
 * ADC noise or a boot counter kept in flash, so a reboot always gets a new
 * epoch (a restart with the previous epoch is only recognised once the
 * board's frame timestamps pass its previous run's newest). An embedded build
 * that calls neither this nor seds_set_boot_epoch refuses to seal E2E frames
 * (their nonces could repeat at every identical boot). The value must differ
 * at every boot: a constant one (such as the chip's unique ID alone) gives
 * the same epoch and seal salt at every boot and so repeats AEAD nonces,
 * which breaks sealing. Mix a unique ID with a boot counter or RNG value.
 */
void seds_set_boot_entropy(uint32_t entropy);

/**
 * @brief Give routers created afterwards exactly @p epoch as their boot epoch
 * (0: draw one from the entropy above) (SEDSnet 10).
 *
 * For a board that keeps a boot counter in flash or backup RAM: pass
 * (counter % 65535) + 1 and every boot gets a different epoch than the one
 * before. Also makes frames reproducible (test vectors). A constant epoch
 * on an embedded board repeats AEAD nonces at every boot (the seal salt
 * follows from it): use it with a boot counter, or for test vectors only.
 */
void seds_set_boot_epoch(uint16_t epoch);

/**
 * @brief Install a microsecond clock for all C-created routers (SEDSnet 5).
 *
 * Must use the same epoch as each router's millisecond now callback (e.g.
 * board microseconds since the router started) and be callable from any
 * context. Time sync stamps (`*_at`, `note_frame_sent`) are then taken at
 * microsecond resolution. NULL removes it.
 */
void seds_set_clock_us(uint64_t (*now_us)(void));

/** @brief Current network time in Unix microseconds. */
SedsResult seds_router_get_network_time_us(SedsRouter * r, uint64_t * out_us);

/** @brief Read this node's time sync quality. */
SedsResult seds_router_get_timesync_status(SedsRouter * r, SedsTimeSyncStatus * out);

/**
 * @brief Set the step policy in place (SEDSnet 6), keeping time sync state.
 *
 * A local time source that disagrees with a leading clock by more than
 * `step_threshold_ms` steps it and starts a new time-base epoch (while steps
 * are allowed); smaller corrections, and all while inhibited, slew at most at
 * `reference_slew_ppm`. 0 keeps the current value. Defaults: 1000 ms, 20 ppm (keep the slew below
 * the followers' 50 ppm drift allowance so they track it).
 */
SedsResult seds_router_set_timesync_step_policy(SedsRouter * r, uint64_t step_threshold_ms, uint32_t reference_slew_ppm);

/** @brief Allow or inhibit steps of this node's clock by local sources (inhibit in flight). */
SedsResult seds_router_set_timesync_steps_allowed(SedsRouter * r, bool allowed);

/** @brief Current network time (Unix ms) and its time-base epoch, read together. */
SedsResult seds_router_get_network_time_ms_with_epoch(SedsRouter * r, uint64_t * out_ms, uint16_t * out_epoch);

/**
 * @brief Age of a (time_epoch, timestamp_ms) stamp against this node's network
 * time, translated across the steps it remembers (use for command freshness).
 *
 * `out_kind`: 0 `out_age_ms` valid (negative: future), 1 newer epoch than this
 * node's clock (re-anchoring; `out_age_ms` is how long ago this node first
 * heard of a newer epoch), 2 older epoch that cannot be translated (stale),
 * 3 no network time.
 */
SedsResult seds_router_network_stamp_age_ms(SedsRouter * r, uint16_t time_epoch, uint64_t timestamp_ms, uint8_t * out_kind, int64_t * out_age_ms);

/**
 * @brief Command-validity window: `*out_fresh` is true when the stamp is at
 * most `max_age_ms` old and at most `max_ahead_ms` ahead of this node's network
 * time, judged across remembered steps. A stamp from a newer epoch passes
 * while this node has known of that epoch for at most `max_age_ms` (it is
 * re-anchoring); an untranslatable older epoch, or no network time, never
 * passes. Use this instead of comparing a timestamp with the local clock.
 */
SedsResult seds_router_network_stamp_fresh(SedsRouter * r, uint16_t time_epoch, uint64_t timestamp_ms, uint64_t max_age_ms, uint64_t max_ahead_ms, bool * out_fresh);

/**
 * @brief Raise this node's time-base epoch to at least `min_epoch` without
 * changing its clock (restore an epoch persisted with an ordering mark such as
 * a replay floor at boot, so the network's epoch never falls below it).
 * `out_epoch` (may be NULL) receives the epoch after the call.
 */
SedsResult seds_router_raise_time_epoch(SedsRouter * r, uint16_t min_epoch, uint16_t * out_epoch);

/**
 * @brief Order two (time_epoch, timestamp) stamps: <0, 0 or >0 as a is older,
 * equal or newer than b. One sender's stamps order this way across network
 * time steps in either direction (epochs only grow; no node steps back inside
 * one), as do different senders' stamps in the network's shared epochs.
 */
static inline int seds_stamp_cmp(uint16_t a_epoch, uint64_t a_ms, uint16_t b_epoch, uint64_t b_ms)
{
    if (a_epoch != b_epoch) return a_epoch < b_epoch ? -1 : 1;
    return a_ms < b_ms ? -1 : (a_ms > b_ms ? 1 : 0);
}

/**
 * @brief Report that the transport finished sending a frame.
 *
 * `bytes`/`len` are exactly the frame the side callback received; `sent_us` is
 * the transmit-complete instant on the router clock in microseconds (a
 * millisecond router clock passes ms * 1000). Call from task context; the
 * interrupt only records the instant. Non-time-sync frames cost a length compare.
 */
SedsResult seds_router_note_frame_sent(SedsRouter * r, uint32_t side_id, const uint8_t * bytes, size_t len, uint64_t sent_us);

/**
 * @brief `seds_router_receive_packed_from_side` with the transport's receive
 * instant (router clock, microseconds), e.g. captured in the RX interrupt.
 */
SedsResult seds_router_receive_packed_from_side_at(SedsRouter * r, uint32_t side_id, const uint8_t * bytes, size_t len, uint64_t rx_us);

/**
 * @brief Describe a side's time sync path: delay per frame byte between the
 * transmit and receive stamps (ns; radio = air + receiving UART per byte) and a
 * fixed (response - request) / 2 one-way asymmetry (ns).
 */
SedsResult seds_router_set_side_timesync_path(SedsRouter * r, uint32_t side_id, uint32_t byte_ns, int32_t fixed_asymmetry_ns);

/**
 * @brief Describe a side's physical minimum one-way delay between the transmit
 * and receive stamps, excluding the per-byte part (ns; radio = modem packet
 * close + TX setup + air framing). Must be a true lower bound: the reported
 * error bound rests on it. Without it a sample counts as off by up to its
 * whole half round trip.
 */
SedsResult seds_router_set_side_timesync_min_delay(SedsRouter * r, uint32_t side_id, uint32_t min_one_way_ns);

/**
 * @brief Describe how far each end's time sync stamp on a side may be off
 * (UART/DMA/ISR latency, ns). The reported error bound carries it, and a round
 * trip may measure up to twice it (plus 1 ms) below the physical minimum
 * before the exchange is rejected as proof of a wrong stamp.
 */
SedsResult seds_router_set_side_timesync_stamp_uncertainty(SedsRouter * r, uint32_t side_id, uint32_t stamp_ns);

/**
 * @brief Report this node's absolute-time reference (e.g. GPS UTC minus network
 * time, microseconds, measured at the fix) to its time source. Sent in the
 * existing request words while fresh (5 s); `valid = false` stops it.
 */
SedsResult seds_router_set_utc_reference_offset(SedsRouter * r, bool valid, int64_t offset_us, uint32_t error_us);

/* Remove every locally supplied network-time fragment / one named network-time source. */
SedsResult seds_router_clear_local_network_time(SedsRouter * r);
SedsResult seds_router_clear_network_time_source(SedsRouter * r, const char * source, size_t source_len);

/**
 * @brief Complete one pending end-to-end reliable send by packet id (other proof
 * of delivery, e.g. a board's state reply). Types declared urgent are refused.
 */
SedsResult seds_router_complete_reliable(SedsRouter * r, uint64_t packet_id);

/**
 * @brief True when a frame a driver still holds is a relayed reliable copy that
 * every destination owner already acknowledged: drop it instead of writing.
 */
bool seds_router_relayed_frame_satisfied(SedsRouter * r, uint32_t side_id, const uint8_t * bytes, size_t len);

/** @brief Decode a 7-bit time sync error code to microseconds (UINT32_MAX = unknown). */
uint32_t seds_timesync_error_code_us(uint8_t code);

/**
 * @brief Poll the router's internal time-sync runtime and queue any due announce/request traffic.
 *
 * This is the non-blocking hook intended for the application's main loop. Call it periodically,
 * then run the normal queue processing functions. If `out_did_queue` is non-NULL, it is set to
 * `true` when a time-sync packet was queued during this call.
 *
 * Requires a build with the `timesync` feature.
 */
SedsResult seds_router_poll_timesync(SedsRouter * r, bool * out_did_queue);

/**
 * @brief Queue a built-in discovery advertisement immediately.
 *
 * This advertises the router's locally reachable endpoints and, when time sync is
 * enabled, any local time source sender IDs.
 */
SedsResult seds_router_announce_discovery(SedsRouter * r);
SedsResult seds_router_announce_leave(SedsRouter * r);

/**
 * @brief Poll the router's internal discovery runtime and queue any due discovery traffic.
 *
 * This is the non-blocking hook intended for the application's main loop. Call it periodically,
 * then run the normal queue processing functions. If `out_did_queue` is non-NULL, it is set to
 * `true` when a discovery packet was queued during this call.
 */
SedsResult seds_router_poll_discovery(SedsRouter * r, bool * out_did_queue);

/**
 * @brief Enable latest-value caching for a user data type.
 *
 * Once enabled, the router remembers the latest packet for this data type when it is locally
 * transmitted or received from the network. Managed variables cannot be internal control types.
 */
SedsResult seds_router_enable_managed_variable(SedsRouter * r, SedsDataType ty);

/**
 * @brief Enable a network variable with local read/write permissions.
 *
 * Network variables use internal SEDSnet control packets. Users do not register a separate
 * endpoint for network-variable synchronization.
 */
SedsResult seds_router_enable_network_variable(
    SedsRouter * r,
    SedsDataType ty,
    bool can_read,
    bool can_write
);

/**
 * @brief Register a callback for inbound network-variable cache changes.
 *
 * Local setters/seeds update the cache without invoking this callback. Inbound updates and refresh
 * replies invoke it only when the cached packet changes. The callback uses SedsPacketView, matching
 * normal packet endpoint handlers, and may call back into the router.
 */
SedsResult seds_router_on_network_variable_update(
    SedsRouter * r,
    SedsDataType ty,
    SedsEndpointHandlerFn cb,
    void * user
);

/**
 * @brief Disable and clear latest-value caching for a user data type.
 */
void seds_router_disable_managed_variable(SedsRouter * r, SedsDataType ty);

/**
 * @brief Forget one cached observation without changing variable registration.
 *
 * Permissions, callbacks and service advertisements are retained. No replacement
 * value or refresh request is sent. out_invalidated is optional and reports
 * whether a cached packet was removed. Routers without local services are a no-op.
 * A null router returns SEDS_BAD_ARG and leaves the output untouched.
 */
SedsResult seds_router_invalidate_network_variable_cache(
    SedsRouter * r,
    SedsDataType ty,
    bool * out_invalidated
);

/**
 * @brief Forget every cached network-variable observation, retaining registration.
 *
 * This affects all cached types, including unrelated variables. Permissions,
 * callbacks and service advertisements are retained. No replacement values or
 * refresh requests are sent. out_count is optional. Routers without local
 * services return zero removed observations without creating local services.
 * A null router returns SEDS_BAD_ARG and leaves the output untouched.
 */
SedsResult seds_router_clear_network_variable_caches(SedsRouter * r, size_t * out_count);

/**
 * @brief Ask the network to replay the latest cached value for a managed variable data type.
 *
 * Responders send the original value packet, so normal endpoint handlers are invoked exactly as if
 * an update had just occurred.
 */
SedsResult seds_router_request_managed_variable(SedsRouter * r, SedsDataType ty);

/**
 * @brief Set a network variable for the whole network from a packed packet.
 *
 * Returns SEDS_PERMISSION_DENIED if the local router policy does not allow writes.
 */
SedsResult seds_router_set_network_variable_packed(
    SedsRouter * r,
    const uint8_t * bytes,
    size_t len
);

/**
 * @brief Seed a managed variable cache entry from an already packed packet.
 */
SedsResult seds_router_seed_managed_variable_packed(
    SedsRouter * r,
    const uint8_t * bytes,
    size_t len
);

/**
 * @brief Return the packed size of the cached value for `ty`, or 0 if none is cached.
 */
int32_t seds_router_cached_managed_variable_packed_len(SedsRouter * r, SedsDataType ty);

/**
 * @brief Return packed cached network-variable size, requesting refresh if missing/stale.
 *
 * `stale_after_ms == 0` disables stale-age checks. Returns 0 if no value is currently cached.
 */
int32_t seds_router_get_network_variable_packed_len(
    SedsRouter * r,
    SedsDataType ty,
    uint32_t stale_after_ms
);

/**
 * @brief Copy the cached managed-variable packet as packed bytes.
 *
 * Returns the copied byte count, 0 when no value is cached, or a negative SedsResult error.
 */
int32_t seds_router_cached_managed_variable_packed(
    SedsRouter * r,
    SedsDataType ty,
    uint8_t * out,
    size_t out_len
);

/**
 * @brief Copy cached network-variable bytes, requesting refresh if missing/stale.
 *
 * Returns copied byte count, 0 when no value is cached yet, or a negative SedsResult.
 */
int32_t seds_router_get_network_variable_packed(
    SedsRouter * r,
    SedsDataType ty,
    uint32_t stale_after_ms,
    uint8_t * out,
    size_t out_len
);

/**
 * @brief Return the required buffer length for the router topology export JSON.
 *
 * The returned size includes the trailing NUL byte.
 */
int32_t seds_router_export_topology_len(SedsRouter * r);

/**
 * @brief Export the current router discovery topology as JSON.
 *
 * Use `seds_router_export_topology_len()` to size the destination buffer.
 *
 * @return SEDS_OK (0) when the text fit; the length it needs, NUL included
 *         (> 0), when @p buf is NULL, @p buf_len is 0 or the text was cut
 *         (a NUL-terminated prefix is written); a negative SedsResult on error.
 */
int32_t seds_router_export_topology(SedsRouter * r, char * buf, size_t buf_len);

/**
 * @brief Return the required buffer length for a discovered client stats JSON export.
 *
 * The returned size includes the trailing NUL byte. Unknown senders export as JSON `null`.
 * Packet and byte counters are aggregated from the side(s) currently reaching that client.
 */
int32_t seds_router_export_client_stats_len(
    SedsRouter * r,
    const char * sender,
    size_t sender_len
);

/**
 * @brief Export stats for one discovered client as JSON.
 *
 * Use `seds_router_export_client_stats_len()` to size the destination buffer.
 * Unknown senders export as JSON `null`.
 *
 * @return SEDS_OK (0) when the text fit; the length it needs, NUL included
 *         (> 0), when @p buf is NULL, @p buf_len is 0 or the text was cut
 *         (a NUL-terminated prefix is written); a negative SedsResult on error.
 */
int32_t seds_router_export_client_stats(
    SedsRouter * r,
    const char * sender,
    size_t sender_len,
    char * buf,
    size_t buf_len
);

/**
 * @brief Return the required buffer length for the router runtime stats JSON export.
 *
 * The returned size includes the trailing NUL byte.
 */
int32_t seds_router_export_runtime_stats_len(SedsRouter * r);

/**
 * @brief Export the current router runtime stats as JSON.
 *
 * This includes per-side traffic, retry/failure counters, adaptive link estimates,
 * route policy state, queue usage, and discovery runtime state.
 * Use `seds_router_export_runtime_stats_len()` to size the destination buffer.
 * The stats are live (rates, deadlines and link health are read from the
 * clock), so they can be longer than the length call reported: if `buf_len`
 * is too small the call writes a truncated, NUL-terminated string and returns
 * the required size (positive, including the NUL) instead of `SEDS_OK`; size
 * the buffer again and retry (or allocate some slack up front).
 *
 * @return SEDS_OK (0) when the text fit; the length it needs, NUL included
 *         (> 0), when @p buf is NULL, @p buf_len is 0 or the text was cut
 *         (a NUL-terminated prefix is written); a negative SedsResult on error.
 */
int32_t seds_router_export_runtime_stats(SedsRouter * r, char * buf, size_t buf_len);

/** @brief Required buffer length (with NUL) for the per-board path estimates JSON. */
int32_t seds_router_export_destination_paths_len(SedsRouter * r);

/**
 * @brief Export per-board path estimates as a JSON array.
 *
 * Each row is one board (sender hash, sender id when known) over one first-hop
 * side: one-way latency learned from end-to-end receipts and time-sync
 * exchanges, sample count, and the first hop's capacity estimate. Hosted
 * builds track these; embedded builds return `[]`.
 *
 * @return SEDS_OK (0) when the text fit; the length it needs, NUL included
 *         (> 0), when @p buf is NULL, @p buf_len is 0 or the text was cut
 *         (a NUL-terminated prefix is written); a negative SedsResult on error.
 */
int32_t seds_router_export_destination_paths(SedsRouter * r, char * buf, size_t buf_len);

/** Allocation-free delivery summary. Flags: queued=1, waiting=2, proxy=4,
 * tracked owners=8. pending_count may exceed the four copied owner hashes. */
typedef struct SedsReliablePendingRow {
    uint64_t packet_id;
    uint64_t last_send_ms;
    uint32_t data_type;
    uint32_t pending_count;
    uint32_t retries;
    uint32_t flags;
    uint64_t pending_owners[4];
} SedsReliablePendingRow;
/** Copy up to capacity rows starting at first into caller storage without
 * allocating or changing delivery. Return the total pending count across all
 * pages (possibly >capacity), or negative error.
 * Zero capacity with NULL rows queries the count. Valid rows must be aligned
 * and writable; unused output rows and owner slots are zeroed. */
int32_t seds_router_copy_reliable_pending(SedsRouter *r, size_t first, SedsReliablePendingRow *rows, size_t capacity);

/** Allocation-free uint32 memory counters, version 1; saturate at UINT32_MAX.
 * Index: 0 version; 1 shared budget; 2 logical shared bytes; 3 RX bytes;
 * 4 TX bytes; 5 retained RX/TX/recent-ID ring storage (excludes ISR ring);
 * 6 reliable RX bytes; 7 discovery bytes; 8 dynamic schema bytes;
 * 9 managed cache bytes; 10 pending end-to-end payload bytes;
 * 11 template count; 12 template header+payload bytes; 13 RX chunk bytes;
 * 14 per-type statistic entries; 15 per-type statistic value bytes.
 * These approximate component costs exclude allocator headers/B-tree nodes
 * and can share underlying payloads. Do not sum them as total heap usage.
 * Copies min(capacity,16) words; returns required count, or negative error.
 * NULL words allowed only with zero capacity. Output aligned/writable. */
int32_t seds_router_copy_memory_counters(SedsRouter *r, uint32_t *words, size_t capacity);
/* Return1 if work remains,0 if idle, negative status for an invalid router.
 * Workers must bound consecutive active passes to preserve scheduler fairness. */
int32_t seds_router_has_queued_work(SedsRouter *r);
/* Opt one packed egress into latest pending reports; -1 disables, IDs 0..126.
 * Only never-attempted plaintext best-effort data below priority 200 is eligible. */
/* Defined by the CMake interface only when the matching Cargo feature is built. */
#if defined(SEDS_ENABLE_LATEST_VALUE_EGRESS) && SEDS_ENABLE_LATEST_VALUE_EGRESS
int32_t seds_router_set_latest_value_side(SedsRouter *r, int32_t side);
int32_t seds_relay_set_latest_value_side(SedsRelay *r, int32_t side);
#endif
/* Declare a side point to point (exactly one peer). Header templates are then
 * used before discovery has heard the peer; otherwise only once discovery
 * shows exactly one live hop-local peer on the side. */
int32_t seds_router_set_side_point_to_point(SedsRouter *r, uint32_t side_id, bool enabled);
/* Compact bundles. Every node on a bundle side runs a bundle-capable build
 * (no negotiation). The writer packs canonical frames it already holds, in
 * its priority order, and keeps urgent frames (Abort, turn-bypass traffic)
 * standalone; those decode with no prior state. */
#if defined(SEDS_ENABLE_COMPACT_BUNDLE) && SEDS_ENABLE_COMPACT_BUNDLE
/* Switch a side to (true) or from compact bundles. */
int32_t seds_router_set_side_compact_bundle(SedsRouter *r, uint32_t side_id, bool enabled);
/* 1 when the side uses compact bundles, else 0. */
int32_t seds_router_side_compact_bundle_active(SedsRouter *r, uint32_t side_id);
/* The ordered node-name table every node shares (same list and order on
 * every build; string literals). Lets bundle records name sources and frozen
 * targets in 1 byte; a node with a different table drops such bundles. */
int32_t seds_set_node_table(const char *const *names, size_t count);
/* 1 when the frame may join a bundle (canonical, CRC-valid, unsealed). */
int32_t seds_compact_bundle_frame_ok(const uint8_t *frame, size_t len);
/* Pack frames base+offsets[i] (lengths[i] bytes) in order into out (may
 * overlap the input). Returns bundle length or negative status. */
int32_t seds_compact_bundle_pack(const uint8_t *base, const uint16_t *offsets,
                                 const uint16_t *lengths, size_t count,
                                 uint8_t *out, size_t cap);
/* Pack frames in order into one bundle of at most `budget` bytes, stopping
 * at the first frame that does not fit; *packed receives how many frames it
 * holds. record_crc: every record carries its own CRC32 (a damaged record is
 * dropped alone) instead of one CRC32 for the bundle. Returns the bundle
 * length, 0 when not even the first frame fits, or a negative status. */
int32_t seds_compact_bundle_pack_budget(const uint8_t *base, const uint16_t *offsets,
                                        const uint16_t *lengths, size_t count,
                                        size_t budget, bool record_crc,
                                        uint8_t *out, size_t cap, size_t *packed);
/* Transport priority of a canonical frame (higher is more urgent), for
 * ordering waiting frames before bundling; negative when not canonical. */
int32_t seds_frame_priority(const uint8_t *frame, size_t len);
/* Verify a bundle and pass each rebuilt canonical frame to `each` in order; a non-SEDS_OK
 * return refuses that frame only. Returns how many frames `each` accepted, or a negative
 * status for a malformed bundle. */
int32_t seds_compact_bundle_unpack(const uint8_t *bundle, size_t len, SedsTransmitFn each, void *user);
#endif
/* Delta batching (SEDSnet built with SEDSNET_BATCH_DELTA). The router
 * batches data frames per side by itself, from the peers' capability bits
 * and the batch_* fields of SedsRuntimeTuningConfig; nothing else to call. */
#if defined(SEDS_ENABLE_BATCH_DELTA) && SEDS_ENABLE_BATCH_DELTA
/* Send every side's waiting batch now (for example before sleeping). */
int32_t seds_router_flush_side_batches(SedsRouter *r);
/* Frames waiting in a side's batch, or a negative status. */
int32_t seds_router_side_batch_pending(SedsRouter *r, uint32_t side_id);
/* Milliseconds until the next waiting batch is due (0 = due now), -1 when
 * none waits, or another negative status: how long a service loop may sleep
 * before its next seds_router_process_* call. Batches still waiting when the
 * router is freed are dropped: flush first when shutting down. */
int64_t seds_router_next_batch_deadline_ms(SedsRouter *r);
#endif
/* zstd contexts from SEDSnet's allocator (SEDSNET_ZSTD_WORKSPACE). Without
 * a decoder context the node neither decodes zstd nor advertises it; without
 * an encoder context it never compresses with zstd. window_log 10..17 sizes
 * the encoder (matches reach back 2^window_log bytes). */
#if defined(SEDS_ENABLE_ZSTD_WORKSPACE) && SEDS_ENABLE_ZSTD_WORKSPACE
/* Bytes the contexts would take; either out pointer may be NULL. */
int32_t seds_zstd_workspace_sizes(bool decode, bool encode, uint32_t window_log,
                                  size_t *decoder_bytes, size_t *encoder_bytes);
/* Reserve the contexts (replacing earlier ones). */
int32_t seds_init_zstd_workspace(bool decode, bool encode, uint32_t window_log);
/* Free them; an embedded node stops advertising zstd decoding (peers learn
 * it from the next discovery announcement). The contexts are guarded by
 * telemetry_lock(): zstd runs with it held, so never call SEDSnet from an
 * interrupt handler that can preempt a holder of that lock. */
void seds_release_zstd_workspace(void);
#endif
/* Honest codec capabilities (every embedded build; host builds with
 * SEDSNET_HONEST_CODEC_CAPS=ON): discovery advertises zstd payload decoding
 * (and, with batching, zstd batches) only while the node says it can decode,
 * and peers compress only toward nodes that advertise it. Embedded builds
 * start unable; call seds_set_zstd_decode_capable(true) at start-up, before
 * sides are added, only when the C heap has room for the ~31 KB decoder
 * context (seds_init_zstd_workspace sets it from the reserved decoder). A
 * node that receives zstd it does not advertise announces itself at its next
 * discovery poll (then at most once a second, backing off to every 120 s
 * while zstd keeps arriving), so a sender that has not heard it
 * yet, such as one on a shared bus it just joined, switches to plain
 * payloads. */
#if defined(SEDS_ENABLE_HONEST_CODEC_CAPS) && SEDS_ENABLE_HONEST_CODEC_CAPS
void seds_set_zstd_decode_capable(bool capable);
bool seds_zstd_decode_capable(void);
#endif
/* Packet FEC (SEDSnet 9.0). A side sends r repair frames after every block
 * of k frames it sends; a receiver rebuilds up to r lost frames per block.
 * Protected frames are unchanged; repairs are new frames (first byte 0x68,
 * or 0x69 for pieces of a repair split to the side's max_frame_bytes).
 * Receiving needs no setting. Hop by hop: a relay rebuilds on ingress and
 * re-protects on egress; repairs are never forwarded. Hop-reliable
 * retransmissions are not protected.
 *
 * Every side defaults to SEDS_FEC_PARAMS_AUTO_INIT: adaptive repairs sized
 * for the link (seds_fec_params_for_link), off until the measured loss
 * reaches 3 %, sent only to a single hop-local peer that decodes them; a
 * clean link carries at most one probe repair per 8 blocks and per second.
 * Off switches: per side seds_router_set_side_fec(r, side, NULL), per router
 * seds_router_set_fec_enabled(r, false), per build: no FEC feature.
 *
 * SEDS_ENABLE_FEC_DECODE: the library decodes repairs (Cargo `fec`,
 * `fec-xor` or `fec-decode-xor`; CMake SEDSNET_FEC, SEDSNET_FEC_XOR or
 * SEDSNET_FEC_DECODE_XOR; host builds always). SEDS_ENABLE_FEC: it also
 * sends them (not with SEDSNET_FEC_DECODE_XOR alone). The CMake interface
 * defines both from the options. */
#if (defined(SEDS_ENABLE_FEC) && SEDS_ENABLE_FEC) || \
    (defined(SEDS_ENABLE_FEC_DECODE) && SEDS_ENABLE_FEC_DECODE)
#define SEDS_FEC_REPAIR_MARKER 0x68U
#define SEDS_FEC_REPAIR_PIECE_MARKER 0x69U
#define SEDS_FEC_MAX_K 32U
#define SEDS_FEC_WIRE_MAX_R 4U
#define SEDS_FEC_MAX_WINDOW 48U
#define SEDS_FEC_LOSS_UNKNOWN 0xFFFFU
/* Adaptive senders with repairs off probe at most once per this many blocks
 * and this many milliseconds. */
#define SEDS_FEC_PROBE_BLOCKS 8U
#define SEDS_FEC_PROBE_INTERVAL_MS 1000U
/* k: frames per block (1..32; 0 with r > 0 = AUTO, chosen for the link),
 * r: repairs per block (0..seds_fec_max_repairs()), window: smallest
 * receive window (0 = automatic), adaptive: follow the measured loss (none
 * below 2 %, one more above 15 %), flush_ms: close a partial block after
 * this long (0 = only when full). */
typedef struct SedsFecParams {
  uint8_t k;
  uint8_t r;
  uint8_t window;
  bool adaptive;
  uint32_t flush_ms;
} SedsFecParams;
/* Initialisers: `SedsFecParams p = SEDS_FEC_PARAMS_RADIO_INIT;`. */
#define SEDS_FEC_PARAMS_OFF_INIT {0U, 0U, 0U, false, 0U}
#define SEDS_FEC_PARAMS_AUTO_INIT {0U, 1U, 0U, true, 0U}
#define SEDS_FEC_PARAMS_RADIO_INIT {2U, 1U, 0U, true, 400U}
/* loss_permille is SEDS_FEC_LOSS_UNKNOWN until measured. */
typedef struct SedsFecStats {
  uint32_t protected_frames;
  uint32_t repair_frames_sent;
  uint32_t repair_bytes_sent;
  uint32_t repair_frames_received;
  uint32_t recovered_frames;
  uint32_t unrecoverable_blocks;
  uint16_t loss_permille;
  uint8_t active_repairs;
} SedsFecStats;
typedef struct SedsFecDecoder SedsFecDecoder;
/* Largest r this build sends and solves: 1 with fec-xor or
 * fec-decode-xor, else 4. */
int32_t seds_fec_max_repairs(void);
/* 1 when bytes is a repair frame or piece, else 0. */
int32_t seds_fec_is_repair(const uint8_t *bytes, size_t len);
/* Repairs an adaptive sender uses next; loss_permille < 0 = unknown. */
int32_t seds_fec_adapt_repairs(uint8_t base, uint8_t current, int32_t loss_permille);
/* The AUTO parameters of a link: max_frame_bytes 0 = no limit (UART, IP):
 * k = 16, r = 1, flush 100 ms, adaptive; CAN FD 64 B: the same (a repair is
 * two frames); 29..52 B: smaller k; under 29 B (classic CAN): off;
 * compact_bundle (radio): SEDS_FEC_PARAMS_RADIO_INIT. */
int32_t seds_fec_params_for_link(size_t max_frame_bytes, bool compact_bundle, SedsFecParams *out);
int32_t seds_router_fec_side_stats(SedsRouter *r, uint32_t side_id, SedsFecStats *out);
int32_t seds_relay_fec_side_stats(SedsRelay *r, uint32_t side_id, SedsFecStats *out);
/* Standalone decoder: record every source frame whose CRC checked, pass
 * every repair; accept_repair returns how many frames it rebuilt (each
 * CRC-checked, handed to out). */
SedsFecDecoder *seds_fec_decoder_new(uint8_t window);
void seds_fec_decoder_free(SedsFecDecoder *dec);
int32_t seds_fec_decoder_accept_source(SedsFecDecoder *dec, const uint8_t *frame, size_t len);
int32_t seds_fec_decoder_accept_repair(SedsFecDecoder *dec, const uint8_t *bytes, size_t len,
                                       SedsTransmitFn out, void *user);
int32_t seds_fec_decoder_stats(const SedsFecDecoder *dec, SedsFecStats *out);
#endif
#if defined(SEDS_ENABLE_FEC) && SEDS_ENABLE_FEC
typedef struct SedsFecEncoder SedsFecEncoder;
/* Router-wide off switch for sending repairs (on by default); receiving is
 * unaffected. seds_router_fec_enabled returns 1 or 0. */
int32_t seds_router_set_fec_enabled(SedsRouter *r, bool enabled);
int32_t seds_router_fec_enabled(const SedsRouter *r);
int32_t seds_relay_set_fec_enabled(SedsRelay *r, bool enabled);
int32_t seds_relay_fec_enabled(const SedsRelay *r);
/* Set the repairs a side sends (params NULL = off; AUTO restores the
 * default). SEDS_BAD_ARG for an unknown side or parameters this build
 * cannot send. side_fec reports the parameters set (AUTO unless changed). */
int32_t seds_router_set_side_fec(SedsRouter *r, uint32_t side_id, const SedsFecParams *params);
int32_t seds_router_side_fec(SedsRouter *r, uint32_t side_id, SedsFecParams *out);
/* Measured loss for an adaptive side (per mille); negative clears it. */
int32_t seds_router_set_side_fec_loss_hint(SedsRouter *r, uint32_t side_id, int32_t loss_permille);
/* Compact-bundle writers: protect each frame written to the side (a bundle)
 * and send the repairs `emit` receives right after it; at the end of the
 * turn call seds_router_fec_flush_side (force = true closes the block). */
int32_t seds_router_fec_protect_frame(SedsRouter *r, uint32_t side_id, const uint8_t *frame,
                                      size_t len, SedsTransmitFn emit, void *user);
int32_t seds_router_fec_flush_side(SedsRouter *r, uint32_t side_id, bool force,
                                   SedsTransmitFn emit, void *user);
int32_t seds_relay_set_side_fec(SedsRelay *r, uint32_t side_id, const SedsFecParams *params);
int32_t seds_relay_side_fec(SedsRelay *r, uint32_t side_id, SedsFecParams *out);
int32_t seds_relay_set_side_fec_loss_hint(SedsRelay *r, uint32_t side_id, int32_t loss_permille);
int32_t seds_relay_fec_protect_frame(SedsRelay *r, uint32_t side_id, const uint8_t *frame,
                                     size_t len, SedsTransmitFn emit, void *user);
int32_t seds_relay_fec_flush_side(SedsRelay *r, uint32_t side_id, bool force,
                                  SedsTransmitFn emit, void *user);
/* Standalone encoder: NULL for invalid params. protect returns 1 when the
 * block is full (emit now), 0 otherwise; emit_repairs splits repairs into
 * pieces of at most max_frame bytes (0 = whole) and returns the frames sent.
 * An adaptive encoder with repairs off probes only when now_ms advances. */
SedsFecEncoder *seds_fec_encoder_new(const SedsFecParams *params);
void seds_fec_encoder_free(SedsFecEncoder *enc);
int32_t seds_fec_encoder_protect(SedsFecEncoder *enc, const uint8_t *frame, size_t len, uint64_t now_ms);
int32_t seds_fec_encoder_due(SedsFecEncoder *enc, uint64_t now_ms);
int32_t seds_fec_encoder_emit_repairs(SedsFecEncoder *enc, size_t max_frame, SedsTransmitFn emit, void *user);
int32_t seds_fec_encoder_set_active_repairs(SedsFecEncoder *enc, uint8_t r);
int32_t seds_fec_encoder_stats(const SedsFecEncoder *enc, SedsFecStats *out);
#endif
/* Allocation-free versioned queue accounting; required word count is16. */
int32_t seds_router_copy_queue_counters(SedsRouter *r, uint32_t *words, size_t capacity);

/** @brief Return required buffer length for router memory-layout JSON. */
int32_t seds_router_export_memory_layout_len(SedsRouter * r);

/**
 * @brief Export router memory-layout JSON.
 *
 * Includes shared budget, total used bytes, and per-section used/allocated bytes for RX, TX,
 * reliable buffers, discovery, schema, and network-variable cache state.
 *
 * @return SEDS_OK (0) when the text fit; the length it needs, NUL included
 *         (> 0), when @p buf is NULL, @p buf_len is 0 or the text was cut
 *         (a NUL-terminated prefix is written); a negative SedsResult on error.
 */
int32_t seds_router_export_memory_layout(SedsRouter * r, char * buf, size_t buf_len);

/**
 * @brief Run one router maintenance cycle.
 *
 * This polls time sync, polls discovery when enabled in the build, and then
 * processes RX/TX queues for up to @p timeout_ms milliseconds.
 */
SedsResult seds_router_periodic(SedsRouter * r, uint32_t timeout_ms);

/**
 * @brief Run one router maintenance cycle without polling time sync.
 *
 * This still polls discovery when enabled in the build, then processes RX/TX
 * queues for up to @p timeout_ms milliseconds.
 */
SedsResult seds_router_periodic_no_timesync(SedsRouter * r, uint32_t timeout_ms);

/**
 * @brief Set the router's local/master network time source with partial fields.
 *
 * Requires a build with the `timesync` feature. Presence flags indicate which
 * components are being updated. Complete date+time values are anchored at the
 * commit point so brief context switches during the call do not stale the clock.
 *
 * This and every seds_router_set_local_network_date/time_* and
 * seds_router_set_local_network_datetime* call return SEDS_BAD_ARG and change
 * nothing when a given field is out of range: month 1..12, day 1 to the
 * month's length (February 29 only in a leap year; up to 29 or 31 when the
 * year or month is not given), hour 0..23, minute and second 0..59,
 * millisecond 0..999, nanosecond below one second.
 */
SedsResult seds_router_set_local_network_time(
    SedsRouter * r,
    bool has_year,
    int32_t year,
    bool has_month,
    uint8_t month,
    bool has_day,
    uint8_t day,
    bool has_hour,
    uint8_t hour,
    bool has_minute,
    uint8_t minute,
    bool has_second,
    uint8_t second,
    bool has_nanosecond,
    uint32_t nanosecond
);

SedsResult seds_router_set_local_network_date(
    SedsRouter * r,
    int32_t year,
    uint8_t month,
    uint8_t day
);

SedsResult seds_router_set_local_network_time_hm(
    SedsRouter * r,
    uint8_t hour,
    uint8_t minute
);

SedsResult seds_router_set_local_network_time_hms(
    SedsRouter * r,
    uint8_t hour,
    uint8_t minute,
    uint8_t second
);

SedsResult seds_router_set_local_network_time_hms_millis(
    SedsRouter * r,
    uint8_t hour,
    uint8_t minute,
    uint8_t second,
    uint16_t millisecond
);

SedsResult seds_router_set_local_network_time_hms_nanos(
    SedsRouter * r,
    uint8_t hour,
    uint8_t minute,
    uint8_t second,
    uint32_t nanosecond
);

SedsResult seds_router_set_local_network_datetime(
    SedsRouter * r,
    int32_t year,
    uint8_t month,
    uint8_t day,
    uint8_t hour,
    uint8_t minute,
    uint8_t second
);

SedsResult seds_router_set_local_network_datetime_millis(
    SedsRouter * r,
    int32_t year,
    uint8_t month,
    uint8_t day,
    uint8_t hour,
    uint8_t minute,
    uint8_t second,
    uint16_t millisecond
);

SedsResult seds_router_set_local_network_datetime_nanos(
    SedsRouter * r,
    int32_t year,
    uint8_t month,
    uint8_t day,
    uint8_t hour,
    uint8_t minute,
    uint8_t second,
    uint32_t nanosecond
);

/* ==============================
   Router side registration
   ============================== */

/**
 * @brief Add a packed router side.
 *
 * @param r                 Router handle.
 * @param name              Optional UTF-8 side name used for topology/debug output.
 * @param name_len          Length of @p name in bytes.
 * @param tx                Side TX callback that receives packed packet bytes.
 * @param tx_user           Opaque pointer passed back into @p tx.
 * @param reliable_enabled  Enable the router's hop-level reliable framing on this side.
 *                          When true, reliable schema traffic on this packed side uses
 *                          router-managed sequence numbers, ACKs, packet requests, and retransmits.
 *                          When false, the router sends the application packet once on this side
 *                          without that hop-level reliable wrapper.
 *
 * @return Non-negative side id on success; negative SedsResult on failure.
 */
int32_t seds_router_add_side_packed(
    SedsRouter * r,
    const char * name,
    size_t name_len,
    SedsTransmitFn tx,
    void * tx_user,
    bool reliable_enabled
);

/**
 * @brief Add a packed router side with compact/bounded side transport enabled.
 *
 * `max_frame_bytes == 0` enables compact header-template transport without chunking.
 * Values greater than zero also split outgoing packed frames so each TX callback
 * receives at most that many bytes.
 */
int32_t seds_router_add_side_packed_small_packets(
    SedsRouter * r,
    const char * name,
    size_t name_len,
    SedsTransmitFn tx,
    void * tx_user,
    bool reliable_enabled,
    size_t max_frame_bytes
);

/**
 * @brief Add a packed router side using a named compact wire profile.
 *
 * Profiles:
 *  - SEDS_SIDE_TRANSPORT_PROFILE_CANONICAL: canonical packet bytes, no side header templates.
 *  - SEDS_SIDE_TRANSPORT_PROFILE_TEMPLATE: compact side header-template transport.
 *  - SEDS_SIDE_TRANSPORT_PROFILE_IPV6_LIKE: template transport targeting a 40-byte compact header.
 *  - SEDS_SIDE_TRANSPORT_PROFILE_IPV4_LIKE: template transport targeting a 20-byte compact header
 *    and omitting unchanged compact timestamps.
 *
 * A compact_header_target_bytes value of 0 uses the profile default target.
 * max_frame_bytes may be 0 for template-only transport without chunking.
 */
int32_t seds_router_add_side_packed_profile(
    SedsRouter * r,
    const char * name,
    size_t name_len,
    SedsTransmitFn tx,
    void * tx_user,
    bool reliable_enabled,
    uint32_t profile /* SedsSideTransportProfile */,
    size_t max_frame_bytes,
    size_t compact_header_target_bytes,
    size_t max_side_transport_templates
);

/**
 * @brief Add a profiled packed side and pass the logical packet priority to TX.
 *
 * Compact and chunk frames inherit their logical packet's priority. Transport
 * drivers should use this value directly instead of parsing framed bytes.
 */
int32_t seds_router_add_side_packed_profile_with_priority(
    SedsRouter * r,
    const char * name,
    size_t name_len,
    SedsTransmitPriorityFn tx,
    void * tx_user,
    bool reliable_enabled,
    uint32_t profile /* SedsSideTransportProfile */,
    size_t max_frame_bytes,
    size_t compact_header_target_bytes,
    size_t max_side_transport_templates
);

/**
 * @brief Add a packet-view router side.
 *
 * @param r                 Router handle.
 * @param name              Optional UTF-8 side name used for topology/debug output.
 * @param name_len          Length of @p name in bytes.
 * @param tx                Side TX callback that receives a decoded packet view.
 * @param tx_user           Opaque pointer passed back into @p tx.
 * @param reliable_enabled  Declares whether this side should be considered reliable-capable.
 *                          Packet-view callbacks receive decoded packets rather than packed
 *                          hop-level reliable framing, so the router's per-hop reliable wrapper is
 *                          most meaningful on packed sides.
 *
 * @return Non-negative side id on success; negative SedsResult on failure.
 */
int32_t seds_router_add_side_packet(
    SedsRouter * r,
    const char * name,
    size_t name_len,
    SedsEndpointHandlerFn tx,
    void * tx_user,
    bool reliable_enabled
);

/** @brief Remove a router side by its previously returned side id. Remaining side ids do not move. */
SedsResult seds_router_remove_side(SedsRouter * r, int32_t side_id);

/** @brief Enable or disable packet ingress from a router side. */
SedsResult seds_router_set_side_ingress_enabled(SedsRouter * r, int32_t side_id, bool enabled);

/** @brief Enable or disable packet egress toward a router side. */
SedsResult seds_router_set_side_egress_enabled(SedsRouter * r, int32_t side_id, bool enabled);

/** @brief Seed adaptive router link stats from a transport-measured probe/sample. */
SedsResult seds_router_note_side_link_probe_sample(SedsRouter * r,
                                                   int32_t side_id,
                                                   size_t bytes,
                                                   uint64_t duration_ms);

/**
 * @brief Declare a router side's link for path scheduling.
 *
 * @p rate_bps is the side's serialization rate in bytes per second and
 * @p latency_us its one-way latency in microseconds; either may be 0 to leave
 * it to learning. Among redundant discovered paths each frame goes where it is
 * expected to arrive first (backlog + serialization + latency); measurement
 * keeps refining both values.
 */
SedsResult seds_router_set_side_link_estimate(SedsRouter * r,
                                              int32_t side_id,
                                              uint64_t rate_bps,
                                              uint32_t latency_us);

/**
 * @brief Override whether traffic from @p src_side_id may be routed to @p dst_side_id.
 *
 * @param r            Router handle.
 * @param src_side_id  Source/ingress side id. Pass -1 to target locally-originated router TX.
 * @param dst_side_id  Candidate destination/egress side id.
 * @param enabled      Whether this route is allowed.
 */
SedsResult seds_router_set_route(SedsRouter * r, int32_t src_side_id, int32_t dst_side_id, bool enabled);

/**
 * @brief Clear a route override so the router falls back to its default routing behavior.
 *
 * @param r            Router handle.
 * @param src_side_id  Source/ingress side id. Pass -1 to target locally-originated router TX.
 * @param dst_side_id  Candidate destination/egress side id.
 */
SedsResult seds_router_clear_route(SedsRouter * r, int32_t src_side_id, int32_t dst_side_id);
/** @brief Set a per-DataType route override for traffic from @p src_side_id toward @p dst_side_id. */
SedsResult seds_router_set_typed_route(SedsRouter * r, int32_t src_side_id, uint32_t ty, int32_t dst_side_id, bool enabled);
/** @brief Clear a per-DataType route override for traffic from @p src_side_id toward @p dst_side_id. */
SedsResult seds_router_clear_typed_route(SedsRouter * r, int32_t src_side_id, uint32_t ty, int32_t dst_side_id);

/** @brief Set the multi-path selection mode used for traffic from @p src_side_id (-1 => local TX). */
SedsResult seds_router_set_source_route_mode(SedsRouter * r, int32_t src_side_id, int32_t mode /* SedsRouteSelectionMode */);
/** @brief Clear the source-specific multi-path selection override for @p src_side_id (-1 => local TX). */
SedsResult seds_router_clear_source_route_mode(SedsRouter * r, int32_t src_side_id);
/** @brief Set the weighted-routing weight from @p src_side_id to @p dst_side_id. Used by Seds_RSM_Weighted. */
SedsResult seds_router_set_route_weight(SedsRouter * r, int32_t src_side_id, int32_t dst_side_id, uint32_t weight);
/** @brief Clear a weighted-routing weight override. */
SedsResult seds_router_clear_route_weight(SedsRouter * r, int32_t src_side_id, int32_t dst_side_id);
/** @brief Set the failover priority from @p src_side_id to @p dst_side_id. Lower numbers win in Seds_RSM_Failover. */
SedsResult seds_router_set_route_priority(SedsRouter * r, int32_t src_side_id, int32_t dst_side_id, uint32_t priority);
/** @brief Clear a failover priority override. */
SedsResult seds_router_clear_route_priority(SedsRouter * r, int32_t src_side_id, int32_t dst_side_id);

/* ==============================
   NEW: schema helper
   ============================== */

/**
 * @brief Return the fixed schema payload size (in bytes) required for a type.
 * @return size (>=0) on success; negative SedsResult on error (e.g., invalid type).
 */
int32_t seds_dtype_expected_size(SedsDataType ty);
bool seds_endpoint_exists(uint32_t endpoint);
bool seds_dtype_exists(uint32_t ty);
/* Signed scheduling class (SEDSnet 4.4): < 0 = urgent, above SEDSnet network
 * control (discovery/time sync, class 0), e.g. an emergency stop; >= 0 = ordinary data in
 * schema priority order. Local policy only, never on the wire. Returns false
 * when the urgent table (8 types) is full. */
bool seds_dtype_set_scheduling_class(uint32_t ty, int8_t scheduling_class);
/* Stable wire identities for runtime declarations and unresolved references.
 * These do not register a definition and work with or without a schema seed. */
SedsResult seds_endpoint_identity(const char *name, size_t name_len, uint32_t *out_id);
SedsResult seds_dtype_identity(const char *name, size_t name_len, uint32_t *out_id);

SedsResult seds_endpoint_register(uint32_t endpoint, const char * name, size_t name_len, bool link_local_only);
SedsResult seds_endpoint_register_ex(uint32_t endpoint,
                                     const char * name,
                                     size_t name_len,
                                     const char * description,
                                     size_t description_len,
                                     bool link_local_only);
SedsResult seds_dtype_register(uint32_t ty,
                               const char * name,
                               size_t name_len,
                               bool is_static,
                               size_t element_count,
                               uint8_t message_data_type,
                               uint8_t message_class,
                               uint8_t reliable,
                               uint8_t priority,
                               const uint32_t * endpoints,
                               size_t num_endpoints);
SedsResult seds_dtype_register_ex(uint32_t ty,
                                  const char * name,
                                  size_t name_len,
                                  const char * description,
                                  size_t description_len,
                                  bool is_static,
                                  size_t element_count,
                                  uint8_t message_data_type,
                                  uint8_t message_class,
                                  uint8_t reliable,
                                  uint8_t priority,
                                  const uint32_t * endpoints,
                                  size_t num_endpoints);
SedsResult seds_dtype_set_e2e_encryption_policy(uint32_t ty, uint8_t policy);
SedsResult seds_schema_register_json_bytes(const uint8_t * json, size_t json_len);
SedsResult seds_schema_register_json_file(const char * path, size_t path_len);
SedsResult seds_endpoint_get_info(uint32_t endpoint, SedsEndpointInfo * out);
SedsResult seds_endpoint_get_info_by_name(const char * name, size_t name_len, SedsEndpointInfo * out);
SedsResult seds_dtype_get_info(uint32_t ty, uint32_t * endpoints_out, size_t endpoints_cap, SedsDataTypeInfo * out);
SedsResult seds_dtype_get_info_by_name(const char * name,
                                       size_t name_len,
                                       uint32_t * endpoints_out,
                                       size_t endpoints_cap,
                                       SedsDataTypeInfo * out);
SedsResult seds_endpoint_remove(uint32_t endpoint);
SedsResult seds_endpoint_remove_by_name(const char * name, size_t name_len);
SedsResult seds_dtype_remove(uint32_t ty);
SedsResult seds_dtype_remove_by_name(const char * name, size_t name_len);

/* ==============================
   NEW: unified logging entry points
   ============================== */

/**
 * @brief Unified typed logger with optional timestamp + queue flag.
 *
 * If @p timestamp_ms_opt is NULL, the router’s monotonic clock will be used.
 * If @p queue is non-zero, the packet is queued instead of sent immediately.
 *
 * For multi-byte element types, values are encoded in little-endian.
 * The total bytes (count * elem_size) MUST equal the schema size.
 */
SedsResult seds_router_log_typed_ex(SedsRouter * r,
                                    SedsDataType ty,
                                    const void * data,
                                    size_t count,
                                    size_t elem_size,
                                    SedsElemKind elem_kind,
                                    const uint64_t * timestamp_ms_opt, /* NULL => now */
                                    int queue /* 0 = immediate, non-zero = queue */);

/**
 * @brief String/byte logger that pads or truncates to the schema’s size.
 *
 * Copies at most @p len bytes from @p bytes into an internal buffer sized to the
 * schema’s fixed size for @p ty. If @p len < schema, remaining bytes are zeroed.
 * If @p len > schema, input is truncated.
 *
 * This avoids SEDS_SIZE_MISMATCH for fixed-size “message” types while preserving
 * the Router’s size invariants.
 */
SedsResult seds_router_log_string_ex(SedsRouter * r,
                                     SedsDataType ty,
                                     const char * bytes,
                                     size_t len,
                                     const uint64_t * timestamp_ms_opt, /* NULL => now */
                                     int queue /* 0 = immediate, non-zero = queue */);

/* ==============================
   Legacy convenience (still supported)
   ============================== */

/** @brief Receive packed packet bytes immediately (non-queued, treated as locally-originated input). */
SedsResult seds_router_receive_packed(SedsRouter * r, const uint8_t * bytes, size_t len);

/** @brief Receive a packet view immediately (non-queued, treated as locally-originated input). */
SedsResult seds_router_receive(SedsRouter * r, const SedsPacketView * view);

/** @brief Transmit a packet view immediately. */
SedsResult seds_router_transmit_message(SedsRouter * r, const SedsPacketView * view);

/** @brief Process TX queue until empty. */
SedsResult seds_router_process_tx_queue(SedsRouter * r);

/** @brief Enqueue a packet view for TX processing. */
SedsResult seds_router_transmit_message_queue(SedsRouter * r, const SedsPacketView * view);

/** @brief Enqueue packed bytes for TX processing. */
SedsResult seds_router_transmit_packed_message_queue(SedsRouter * r, const uint8_t * bytes, size_t len);

/** @brief Transmit packed bytes immediately. */
SedsResult seds_router_transmit_packed_message(SedsRouter * r, const uint8_t * bytes, size_t len);

/** @brief Process RX queue until empty. */
SedsResult seds_router_process_rx_queue(SedsRouter * r);

/** @brief Enqueue packed bytes for RX processing. */
SedsResult seds_router_rx_packed_packet_to_queue(SedsRouter * r, const uint8_t * bytes, size_t len);

/** @brief Enqueue a packet view for RX processing. */
SedsResult seds_router_rx_packet_to_queue(SedsRouter * r, const SedsPacketView * view);

/** @brief Process TX queue for up to @p timeout_ms (0 drains fully). */
SedsResult seds_router_process_tx_queue_with_timeout(SedsRouter * r, uint32_t timeout_ms);

/* Drain TX without generating periodic discovery/time-sync announcements.
 * Reliable retries still run. Call periodic/normal queue maintenance regularly. */
SedsResult seds_router_dispatch_tx_queue_with_timeout(SedsRouter * r, uint32_t timeout_ms);

/** @brief Process RX queue for up to @p timeout_ms (0 drains fully). */
SedsResult seds_router_process_rx_queue_with_timeout(SedsRouter * r, uint32_t timeout_ms);

/** @brief Process TX and RX queues for up to @p timeout_ms (0 drains fully). */
SedsResult seds_router_process_all_queues_with_timeout(SedsRouter * r, uint32_t timeout_ms);

/* Drain queued RX/TX without periodic announcements; poll maintenance separately. */
SedsResult seds_router_drain_queues_with_timeout(SedsRouter * r, uint32_t timeout_ms);

/** @brief Process TX and RX queues until empty. */
SedsResult seds_router_process_all_queues(SedsRouter * r);

/** @brief Clear TX and RX queues without processing. */
SedsResult seds_router_clear_queues(SedsRouter * r);

/** @brief Clear RX queue without processing. */
SedsResult seds_router_clear_rx_queue(SedsRouter * r);

/** @brief Clear TX queue without processing. */
SedsResult seds_router_clear_tx_queue(SedsRouter * r);

/** @brief Immediate receive with explicit ingress side id. */
SedsResult seds_router_receive_packed_from_side(
    SedsRouter* r, uint32_t side_id, const uint8_t* bytes, size_t len);

/** @brief Immediate packet receive with explicit ingress side id. */
SedsResult seds_router_receive_from_side(
    SedsRouter* r, uint32_t side_id, const SedsPacketView* view);

/** @brief Enqueue packed receive with explicit ingress side id. */
SedsResult seds_router_rx_packed_packet_to_queue_from_side(
    SedsRouter* r, uint32_t side_id, const uint8_t* bytes, size_t len);

/** @brief Interrupt-safe enqueue of a packed frame (never takes the router state lock); handled by
 * the next queue processing call. A permission-denied status means this router has no ISR queue. */
SedsResult seds_router_rx_packed_packet_to_queue_isr(SedsRouter * r, const uint8_t * bytes, size_t len);
SedsResult seds_router_rx_packed_packet_to_queue_from_side_isr(SedsRouter * r,
                                                               uint32_t side_id,
                                                               const uint8_t * bytes,
                                                               size_t len);

/** @brief Enqueue packet receive with explicit ingress side id. */
SedsResult seds_router_rx_packet_to_queue_from_side(
    SedsRouter* r, uint32_t side_id, const SedsPacketView* view);


/* ==============================
   Payload extraction / packing helpers
   ============================== */

/** @brief Borrow raw payload bytes and optionally return length in bytes. */
const void * seds_pkt_bytes_ptr(const SedsPacketView * pkt, size_t * out_len);

/** @brief Borrow payload as elements of @p elem_size and optionally return count. */
const void * seds_pkt_data_ptr(const SedsPacketView * pkt, size_t elem_size, size_t * out_count);

/** @brief Copy raw payload bytes to @p dst. */
int32_t seds_pkt_copy_bytes(const SedsPacketView * pkt, void * dst, size_t dst_len);

/** @brief Copy payload elements to @p dst using caller-supplied element size. */
int32_t seds_pkt_copy_data(const SedsPacketView * pkt, size_t elem_size, void * dst, size_t dst_elems);


/**
 * Typed payload getters using Packet::data_as_* helpers.
 *
 * Semantics (matching seds_pkt_copy_data / Rust side):
 *  - If out is NULL or out_elems == 0 or out_elems < needed:
 *       returns the required element count (>= 0), performs NO copy.
 *  - On success:
 *       returns the number of elements written (>= 0).
 *  - On error:
 *       returns a negative SedsResult error code.
 */

int32_t seds_pkt_get_f32 (const SedsPacketView * pkt, float    * out, size_t out_elems);
int32_t seds_pkt_get_f64 (const SedsPacketView * pkt, double   * out, size_t out_elems);

int32_t seds_pkt_get_u8  (const SedsPacketView * pkt, uint8_t  * out, size_t out_elems);
int32_t seds_pkt_get_u16 (const SedsPacketView * pkt, uint16_t * out, size_t out_elems);
int32_t seds_pkt_get_u32 (const SedsPacketView * pkt, uint32_t * out, size_t out_elems);
int32_t seds_pkt_get_u64 (const SedsPacketView * pkt, uint64_t * out, size_t out_elems);

int32_t seds_pkt_get_i8  (const SedsPacketView * pkt, int8_t   * out, size_t out_elems);
int32_t seds_pkt_get_i16 (const SedsPacketView * pkt, int16_t  * out, size_t out_elems);
int32_t seds_pkt_get_i32 (const SedsPacketView * pkt, int32_t  * out, size_t out_elems);
int32_t seds_pkt_get_i64 (const SedsPacketView * pkt, int64_t  * out, size_t out_elems);

int32_t seds_pkt_get_bool(const SedsPacketView * pkt, bool     * out, size_t out_elems);

/**
 * String getter for MessageDataType::String payloads.
 *
 * Semantics:
 *  - If buf is NULL or buf_len == 0:
 *       returns required length INCLUDING terminating NUL (>= 1), no copy.
 *  - If buf_len is too small:
 *       writes as much as fits (buf_len-1 chars), NUL-terminates,
 *       returns required length (>= 1).
 *  - On success:
 *       returns 0.
 *  - On error:
 *       returns negative SedsResult error code.
 */
int32_t seds_pkt_get_string(const SedsPacketView * pkt, char * buf, size_t buf_len);

/* @brief Get the length of a string payload (Including NUL terminator).
 * @return length (>=0) on success; SedsResult on error.
 */
int32_t seds_pkt_get_string_len(const SedsPacketView * pkt);


/** @brief Generic typed payload extraction helper.
 * @return the number of elements copied (>= 0), or the number needed (> 0,
 *         nothing copied) when @p out is NULL or @p count is too small; a
 *         negative SedsResult on error. */
int32_t seds_pkt_get_typed(const SedsPacketView * pkt,
                              void * out,
                              size_t count,
                              size_t elem_size,
                              SedsElemKind elem_kind);

/** @brief Buffer size that always holds the frame seds_pkt_pack() writes for @p view.
 *
 * An upper bound: packing adds a packet nonce (up to two bytes) when the
 * timestamp is not newer than an earlier packet of the process, and this
 * size counts it, so the packed frame can be up to two bytes shorter.
 * Asking for the size does not change what a later pack emits.
 * @return size in bytes (> 0), or a negative SedsResult. */
int32_t seds_pkt_pack_len(const SedsPacketView * view);

/** @brief Pack packet view into @p out.
 *
 * @p out_len must be at least seds_pkt_pack_len(view).
 * @return bytes written (> 0, at most seds_pkt_pack_len()); with @p out NULL
 * or @p out_len 0, seds_pkt_pack_len(view) (nothing written, nothing
 * changed); SEDS_SIZE_MISMATCH when @p out_len is smaller than that (nothing
 * written, nothing changed); another negative SedsResult on error. */
int32_t seds_pkt_pack(const SedsPacketView * view, uint8_t * out, size_t out_len);

typedef struct SedsOwnedPacket SedsOwnedPacket;

/** @brief Unpack bytes into an owned packet object. */
SedsOwnedPacket * seds_pkt_unpack_owned(const uint8_t * bytes, size_t len);

/** @brief Convert owned packet into borrowed packet view fields. */
SedsResult seds_owned_pkt_view(const SedsOwnedPacket * pkt, SedsPacketView * out_view);

/** @brief Free owned packet object. */
void seds_owned_pkt_free(SedsOwnedPacket * pkt);

/** @brief Validate packed packet bytes. */
SedsResult seds_pkt_validate_packed(const uint8_t * bytes, size_t len);

typedef struct SedsOwnedHeader SedsOwnedHeader;

/** @brief Unpack only packet header fields into an owned header object. */
SedsOwnedHeader * seds_pkt_unpack_header_owned(const uint8_t * bytes, size_t len);

/** @brief Convert owned header into borrowed packet-view-compatible fields. */
SedsResult seds_owned_header_view(const SedsOwnedHeader * h, SedsPacketView * out_view);

/** @brief Free owned header object. */
void seds_owned_header_free(SedsOwnedHeader * h);

/* ==============================
   Relay lifecycle
   ============================== */

/**
 * @brief Create a new relay instance.
 *
 * @param now_ms_cb  Monotonic clock callback. NULL uses an internal clock on
 *                   std builds; no_std clients must provide an advancing clock.
 * @param user       Opaque user pointer passed back into @p now_ms_cb.
 *
 * @return Non-NULL relay handle on success; NULL on failure.
 */
SedsRelay * seds_relay_new(SedsNowMsFn now_ms_cb, void * user);
SedsRelay * seds_relay_new_with_memory(SedsNowMsFn now_ms_cb,
                                       void * user,
                                       const SedsRuntimeMemoryConfig * memory);

/**
 * @brief Destroy a relay previously returned by seds_relay_new().
 */
void seds_relay_free(SedsRelay * r);
SedsResult seds_relay_set_sender_id(SedsRelay * r, const char * sender, size_t sender_len);

/**
 * @brief Queue a built-in discovery advertisement immediately for this relay.
 */
SedsResult seds_relay_announce_discovery(SedsRelay * r);
SedsResult seds_relay_announce_leave(SedsRelay * r);

/**
 * @brief Poll the relay's internal discovery runtime and queue any due discovery traffic.
 *
 * If `out_did_queue` is non-NULL, it is set to `true` when a discovery packet was
 * queued during this call.
 */
SedsResult seds_relay_poll_discovery(SedsRelay * r, bool * out_did_queue);

/**
 * @brief Return the required buffer length for the relay topology export JSON.
 *
 * The returned size includes the trailing NUL byte.
 */
int32_t seds_relay_export_topology_len(SedsRelay * r);

/**
 * @brief Export the current relay discovery topology as JSON.
 *
 * Use `seds_relay_export_topology_len()` to size the destination buffer.
 *
 * @return SEDS_OK (0) when the text fit; the length it needs, NUL included
 *         (> 0), when @p buf is NULL, @p buf_len is 0 or the text was cut
 *         (a NUL-terminated prefix is written); a negative SedsResult on error.
 */
int32_t seds_relay_export_topology(SedsRelay * r, char * buf, size_t buf_len);

/**
 * @brief Return the required buffer length for a discovered client stats JSON export.
 *
 * The returned size includes the trailing NUL byte. Unknown senders export as JSON `null`.
 * Packet and byte counters are aggregated from the side(s) currently reaching that client.
 */
int32_t seds_relay_export_client_stats_len(
    SedsRelay * r,
    const char * sender,
    size_t sender_len
);

/**
 * @brief Export stats for one discovered client as JSON.
 *
 * Use `seds_relay_export_client_stats_len()` to size the destination buffer.
 * Unknown senders export as JSON `null`.
 *
 * @return SEDS_OK (0) when the text fit; the length it needs, NUL included
 *         (> 0), when @p buf is NULL, @p buf_len is 0 or the text was cut
 *         (a NUL-terminated prefix is written); a negative SedsResult on error.
 */
int32_t seds_relay_export_client_stats(
    SedsRelay * r,
    const char * sender,
    size_t sender_len,
    char * buf,
    size_t buf_len
);

/**
 * @brief Return the required buffer length for the relay runtime stats JSON export.
 *
 * The returned size includes the trailing NUL byte.
 */
int32_t seds_relay_export_runtime_stats_len(SedsRelay * r);

/**
 * @brief Export the current relay runtime stats as JSON.
 *
 * This includes per-side traffic, retry/failure counters, adaptive link estimates,
 * route policy state, queue usage, and discovery runtime state.
 * Use `seds_relay_export_runtime_stats_len()` to size the destination buffer.
 * The stats are live (rates, deadlines and link health are read from the
 * clock), so they can be longer than the length call reported: if `buf_len`
 * is too small the call writes a truncated, NUL-terminated string and returns
 * the required size (positive, including the NUL) instead of `SEDS_OK`; size
 * the buffer again and retry (or allocate some slack up front).
 *
 * @return SEDS_OK (0) when the text fit; the length it needs, NUL included
 *         (> 0), when @p buf is NULL, @p buf_len is 0 or the text was cut
 *         (a NUL-terminated prefix is written); a negative SedsResult on error.
 */
int32_t seds_relay_export_runtime_stats(SedsRelay * r, char * buf, size_t buf_len);

/** @brief Required buffer length (with NUL) for the relay per-board path estimates JSON. */
int32_t seds_relay_export_destination_paths_len(SedsRelay * r);

/**
 * @brief Export relay per-board path estimates as JSON (see seds_router_export_destination_paths).
 * @return SEDS_OK (0) when the text fit; the length it needs, NUL included
 *         (> 0), when @p buf is NULL, @p buf_len is 0 or the text was cut
 *         (a NUL-terminated prefix is written); a negative SedsResult on error.
 */
int32_t seds_relay_export_destination_paths(SedsRelay * r, char * buf, size_t buf_len);

/** @brief Return required buffer length for relay memory-layout JSON. */
int32_t seds_relay_export_memory_layout_len(SedsRelay * r);

/**
 * @brief Export relay memory-layout JSON.
 *
 * Includes shared budget, total used bytes, and per-section used/allocated bytes for RX, TX,
 * replay, reliable buffers, discovery, and schema state.
 *
 * @return SEDS_OK (0) when the text fit; the length it needs, NUL included
 *         (> 0), when @p buf is NULL, @p buf_len is 0 or the text was cut
 *         (a NUL-terminated prefix is written); a negative SedsResult on error.
 */
int32_t seds_relay_export_memory_layout(SedsRelay * r, char * buf, size_t buf_len);

/**
 * @brief Run one relay maintenance cycle.
 *
 * This polls discovery when enabled in the build, then processes RX/TX queues
 * for up to @p timeout_ms milliseconds.
 */
SedsResult seds_relay_periodic(SedsRelay * r, uint32_t timeout_ms);

/**
 * @brief Add a new side/network to the relay.
 *
 * The side is identified by a small integer ID (0,1,2,...) returned from
 * this function. The same SedsTransmitFn type is used as for SedsRouter.
 *
 * @param r         Relay handle.
 * @param name      Optional UTF-8 name (may be NULL).
 * @param name_len  Length of @p name in bytes (0 if unused).
 * @param tx        TX callback for this side (must not be NULL).
 * @param tx_user   Opaque user pointer passed to @p tx.
 * @param reliable_enabled  Enable the relay's hop-level reliable framing on this packed side.
 *                          When true, reliable schema traffic on this side uses relay-managed
 *                          sequence numbers, ACKs, packet requests, and retransmits. When false,
 *                          the relay sends the application packet once on this side without that
 *                          hop-level reliable wrapper.
 *
 * @return On success: non-negative side ID.
 *         On error:   negative SedsResult error code.
 */
int32_t seds_relay_add_side_packed(SedsRelay * r,
                            const char * name,
                            size_t name_len,
                            SedsTransmitFn tx,
                            void * tx_user,
                            bool reliable_enabled);

/**
 * @brief Add a packed relay side with bounded side transport enabled.
 *
 * `max_frame_bytes == 0` leaves relay frames unbounded. Values greater than zero split outgoing
 * packed frames so each TX callback receives at most that many bytes.
 */
int32_t seds_relay_add_side_packed_small_packets(SedsRelay * r,
                            const char * name,
                            size_t name_len,
                            SedsTransmitFn tx,
                            void * tx_user,
                            bool reliable_enabled,
                            size_t max_frame_bytes);

/**
 * @brief Add a packed relay side using a named compact wire profile.
 *
 * SEDS_SIDE_TRANSPORT_PROFILE_IPV4_LIKE targets a 20-byte compact header and omits unchanged
 * compact timestamps.
 *
 * A compact_header_target_bytes value of 0 uses the profile default target.
 * max_frame_bytes may be 0 for template-only transport without chunking.
 */
int32_t seds_relay_add_side_packed_profile(SedsRelay * r,
                            const char * name,
                            size_t name_len,
                            SedsTransmitFn tx,
                            void * tx_user,
                            bool reliable_enabled,
                            uint32_t profile /* SedsSideTransportProfile */,
                            size_t max_frame_bytes,
                            size_t compact_header_target_bytes,
                            size_t max_side_transport_templates);

/**
 * @brief Add a new side/network to the relay whose TX callback receives packets.
 *
 * The callback uses the same SedsPacketView shape as router endpoint handlers.
 * This is useful when the “side” is an in-process consumer instead of a raw
 * network link.
 *
 * @param r         Relay handle.
 * @param name      Optional UTF-8 name (may be NULL).
 * @param name_len  Length of @p name in bytes (0 if unused).
 * @param tx        TX callback for this side (packet-based, must not be NULL).
 * @param tx_user   Opaque user pointer passed to @p tx.
 * @param reliable_enabled  Declares whether this side should be considered reliable-capable.
 *                          Packet-view callbacks receive decoded packets rather than packed
 *                          hop-level reliable framing, so the relay's per-hop reliable wrapper is
 *                          most meaningful on packed sides.
 *
 * @return On success: non-negative side ID.
 *         On error:   negative SedsResult error code.
 */
int32_t seds_relay_add_side_packet(SedsRelay *r,
                                   const char *name,
                                   size_t name_len,
                                   SedsEndpointHandlerFn tx,
                                   void *tx_user,
                                   bool reliable_enabled);

/** @brief Remove a relay side by its previously returned side id. Remaining side ids do not move. */
SedsResult seds_relay_remove_side(SedsRelay * r, int32_t side_id);
/** @brief Enable or disable packet ingress from a relay side. */
SedsResult seds_relay_set_side_ingress_enabled(SedsRelay * r, int32_t side_id, bool enabled);
/** @brief Enable or disable packet egress toward a relay side. */
SedsResult seds_relay_set_side_egress_enabled(SedsRelay * r, int32_t side_id, bool enabled);
/** @brief Seed adaptive relay link stats from a transport-measured probe/sample. */
SedsResult seds_relay_note_side_link_probe_sample(SedsRelay * r,
                                                  int32_t side_id,
                                                  size_t bytes,
                                                  uint64_t duration_ms);
/** @brief Declare a relay side's link (bytes/s, one-way us; 0 = learn). See seds_router_set_side_link_estimate. */
SedsResult seds_relay_set_side_link_estimate(SedsRelay * r,
                                             int32_t side_id,
                                             uint64_t rate_bps,
                                             uint32_t latency_us);
/** @brief Allow or block routing from @p src_side_id toward @p dst_side_id (-1 => locally-originated relay TX). */
SedsResult seds_relay_set_route(SedsRelay * r, int32_t src_side_id, int32_t dst_side_id, bool enabled);
/** @brief Clear a route override so the relay falls back to its default routing behavior. */
SedsResult seds_relay_clear_route(SedsRelay * r, int32_t src_side_id, int32_t dst_side_id);
/** @brief Set a per-DataType route override for traffic from @p src_side_id toward @p dst_side_id. */
SedsResult seds_relay_set_typed_route(SedsRelay * r, int32_t src_side_id, uint32_t ty, int32_t dst_side_id, bool enabled);
/** @brief Clear a per-DataType route override for traffic from @p src_side_id toward @p dst_side_id. */
SedsResult seds_relay_clear_typed_route(SedsRelay * r, int32_t src_side_id, uint32_t ty, int32_t dst_side_id);
/** @brief Set the multi-path selection mode used for traffic from @p src_side_id (-1 => local relay TX). */
SedsResult seds_relay_set_source_route_mode(SedsRelay * r, int32_t src_side_id, int32_t mode /* SedsRouteSelectionMode */);
/** @brief Clear the source-specific multi-path selection override for @p src_side_id (-1 => local relay TX). */
SedsResult seds_relay_clear_source_route_mode(SedsRelay * r, int32_t src_side_id);
/** @brief Set the weighted-routing weight from @p src_side_id to @p dst_side_id. Used by Seds_RSM_Weighted. */
SedsResult seds_relay_set_route_weight(SedsRelay * r, int32_t src_side_id, int32_t dst_side_id, uint32_t weight);
/** @brief Clear a weighted-routing weight override. */
SedsResult seds_relay_clear_route_weight(SedsRelay * r, int32_t src_side_id, int32_t dst_side_id);
/** @brief Set the failover priority from @p src_side_id to @p dst_side_id. Lower numbers win in Seds_RSM_Failover. */
SedsResult seds_relay_set_route_priority(SedsRelay * r, int32_t src_side_id, int32_t dst_side_id, uint32_t priority);
/** @brief Clear a failover priority override. */
SedsResult seds_relay_clear_route_priority(SedsRelay * r, int32_t src_side_id, int32_t dst_side_id);


/**
 * @brief Feed packed bytes that arrived on a given side into the relay.
 *
 * This corresponds to “RX from network into relay”. The relay will fan-out
 * the packet to all other sides when you later call the process_* functions.
 *
 * @param r        Relay handle.
 * @param side_id  Side ID returned by seds_relay_add_side().
 * @param bytes    Packed packet bytes.
 * @param len      Length of @p bytes.
 *
 * @return SEDS_OK on success or a negative SedsResult on error.
 */
SedsResult seds_relay_rx_packed_from_side(SedsRelay * r,
                                              uint32_t side_id,
                                              const uint8_t * bytes,
                                              size_t len);


/**
 * @brief Feed a Packet (described by SedsPacketView) that arrived on
 *        a given side into the relay.
 *
 * This is the packet-based counterpart to seds_relay_rx_packed_from_side().
 *
 * @param r        Relay handle.
 * @param side_id  Side ID returned by seds_relay_add_side*().
 * @param view     Packet view describing the incoming packet.
 *
 * @return SEDS_OK on success or a negative SedsResult on error.
 */
SedsResult seds_relay_rx_packet_from_side(SedsRelay *r,
                                          uint32_t side_id,
                                          const SedsPacketView *view);


/* --- Relay queue processing (matching router style) --- */

/**
 * @brief Process all pending RX in the relay RX queue (expand into TX).
 */
SedsResult seds_relay_process_rx_queue(SedsRelay * r);

/**
 * @brief Process all pending TX in the relay TX queue (invoke side TX callbacks).
 *
 * If called from inside a relay side TX callback, this becomes a no-op so a side callback cannot
 * recursively drive nested relay TX on the same stack.
 */
SedsResult seds_relay_process_tx_queue(SedsRelay * r);

/**
 * @brief Process both RX and TX queues until they are empty.
 */
SedsResult seds_relay_process_all_queues(SedsRelay * r);

/**
 * @brief Clear both RX and TX queues without processing.
 */
SedsResult seds_relay_clear_queues(SedsRelay * r);
SedsResult seds_relay_clear_rx_queue(SedsRelay * r);
SedsResult seds_relay_clear_tx_queue(SedsRelay * r);
/* Copy the relay's sender id; string buffer contract as seds_router_sender_id. */
int32_t seds_relay_sender_id(SedsRelay * r, char * buf, size_t buf_len);

/* --- Relay queue processing with time budget (ms) --- */

/**
 * @brief Process RX queue until timeout (ms) or completion.
 *
 * If @p timeout_ms is 0, drains the queue fully.
 */
SedsResult seds_relay_process_rx_queue_with_timeout(SedsRelay * r, uint32_t timeout_ms);

/**
 * @brief Process TX queue until timeout (ms) or completion.
 *
 * If @p timeout_ms is 0, drains the queue fully.
 * If called from inside a relay side TX callback, this becomes a no-op so a side callback cannot
 * recursively drive nested relay TX on the same stack.
 */
SedsResult seds_relay_process_tx_queue_with_timeout(SedsRelay * r, uint32_t timeout_ms);

/**
 * @brief Process RX and TX queues until timeout (ms) or completion.
 *
 * If @p timeout_ms is 0, drains both queues fully.
 * If called from inside a relay side TX callback, this becomes a no-op so a side callback cannot
 * recursively drive nested relay TX on the same stack.
 */
SedsResult seds_relay_process_all_queues_with_timeout(SedsRelay * r, uint32_t timeout_ms);

/* Drain queued RX/TX without periodic announcements; poll maintenance separately. */
SedsResult seds_relay_drain_queues_with_timeout(SedsRelay * r, uint32_t timeout_ms);

typedef SedsResult (* SedsCryptoSealFn)(
    uint32_t key_id,
    const uint8_t * nonce,
    size_t nonce_len,
    const uint8_t * aad,
    size_t aad_len,
    const uint8_t * plaintext,
    size_t plaintext_len,
    uint8_t * ciphertext_out,
    size_t ciphertext_cap,
    size_t * ciphertext_len_out,
    uint8_t * tag_out,
    size_t tag_cap,
    size_t * tag_len_out,
    void * user);

typedef SedsResult (* SedsCryptoOpenFn)(
    uint32_t key_id,
    const uint8_t * nonce,
    size_t nonce_len,
    const uint8_t * aad,
    size_t aad_len,
    const uint8_t * ciphertext,
    size_t ciphertext_len,
    const uint8_t * tag,
    size_t tag_len,
    uint8_t * plaintext_out,
    size_t plaintext_cap,
    size_t * plaintext_len_out,
    void * user);

/* Software fallback limits (see seds_crypto_register_software_key). Keys shorter than
 * SEDS_CRYPTO_SOFTWARE_KEY_MIN_LEN bytes are rejected with SEDS_BAD_ARG; a 32-byte key is used as is
 * and any other length is SHA-256 hashed. Re-registering a key_id rotates it in place. A key beyond
 * SEDS_CRYPTO_SOFTWARE_KEY_SLOTS distinct ids fails with SEDS_SIZE_MISMATCH_ERROR. */
#define SEDS_CRYPTO_SOFTWARE_KEY_MIN_LEN 16U
#define SEDS_CRYPTO_SOFTWARE_KEY_SLOTS 8U
#define SEDS_CRYPTO_SOFTWARE_TAG_LEN 16U
#define SEDS_MANAGED_CREDENTIAL_LEN 80U

typedef struct SedsManagedCredentialInfo {
    uint64_t subject_id;
    uint32_t key_id;
    uint64_t epoch;
    uint64_t not_before_ms;
    uint64_t not_after_ms;
    uint32_t permissions;
} SedsManagedCredentialInfo;

SedsResult seds_crypto_register_provider(SedsCryptoSealFn seal, SedsCryptoOpenFn open, void * user);
void seds_crypto_clear_provider(void);
SedsResult seds_crypto_register_software_key(uint32_t key_id,
                                             const uint8_t * key,
                                             size_t key_len);
void seds_crypto_clear_software_keys(void);
/* Remove and wipe one software key; true when a key was registered under `key_id`. */
bool seds_crypto_remove_software_key(uint32_t key_id);
bool seds_crypto_software_key_registered(uint32_t key_id);
/* True when at least one software key is registered. */
bool seds_crypto_software_available(void);
/* True when a C provider (seal and open) is registered. */
bool seds_crypto_provider_registered(void);

/* Post-quantum crypto back-end hooks (Cargo feature `pq-symmetric`, CMake
 * SEDSNET_PQ_SYMMETRIC and the other SEDSNET_PQ_* options; design note
 * docs/design/pq-crypto.md). Nothing in the router uses them yet.
 *
 * TRNG: `fill` writes `len` bytes from the hardware RNG and returns 0 (ok),
 * 1 (seed error flag, e.g. STM32 SECS), 2 (clock error flag, e.g. CECS) or
 * any other value (failure). `reinit` (may be NULL) restarts the peripheral
 * and returns 0 on success. SEDSnet never uses TRNG bytes directly: it
 * discards a failed fill, calls `reinit`, retries up to 3 times, applies
 * health tests (repetition across draws, adaptive proportion, a repeated
 * seed) and seeds an HMAC-DRBG (SHA-256) from 64 raw bytes per seed. The
 * TRNG must deliver at least 4 bits of min-entropy per byte (64 bytes then
 * carry 256 bits); the health tests only catch gross failures (stuck,
 * repeating, heavily biased or stale output), not a source below that.
 *
 * All crypto callbacks (TRNG, HASH, AES) run without any SEDSnet lock held
 * and must not call into SEDSnet. A TRNG callback of the old source may still
 * be running in another caller when seds_pq_register_trng or
 * seds_pq_clear_trng returns (its bytes are then discarded): do not free or
 * reuse the old `user` context until no draw can be in progress. */
#if defined(SEDS_ENABLE_PQ) && SEDS_ENABLE_PQ
typedef int32_t (* SedsPqTrngFillFn)(uint8_t * out, size_t len, void * user);
typedef int32_t (* SedsPqTrngReinitFn)(void * user);
SedsResult seds_pq_register_trng(SedsPqTrngFillFn fill, SedsPqTrngReinitFn reinit, void * user);
void seds_pq_clear_trng(void);
/* DRBG output; SEDS_IO when the TRNG failed its checks (buffer zeroed),
 * SEDS_PACKET_TOO_LARGE above 65536 bytes per call. */
SedsResult seds_pq_random(uint8_t * out, size_t len);
/* Per-device personalisation mixed into every DRBG instantiation (at most 64
 * bytes, e.g. the device UID followed by a boot counter); not secret. Makes
 * two boots or two devices produce different streams even from equal TRNG
 * bytes. Forces a fresh instantiation; SEDS_PACKET_TOO_LARGE above 64. */
SedsResult seds_pq_set_personalization(const uint8_t * data, size_t len);
#endif

/* Hardware SHA-256 (`crypto-hw-hash`, SEDSNET_CRYPTO_HW_HASH): `sha256` hashes
 * `count` chunks into `out[32]` and returns 0 on success; `hmac` (may be NULL;
 * HMAC is then built on `sha256`) is the peripheral's HMAC mode. */
#if defined(SEDS_ENABLE_CRYPTO_HW_HASH) && SEDS_ENABLE_CRYPTO_HW_HASH
typedef int32_t (* SedsPqHwSha256Fn)(const uint8_t * const * chunks, const size_t * lens,
                                     size_t count, uint8_t * out, void * user);
typedef int32_t (* SedsPqHwHmacSha256Fn)(const uint8_t * key, size_t key_len,
                                         const uint8_t * const * chunks, const size_t * lens,
                                         size_t count, uint8_t * out, void * user);
SedsResult seds_pq_register_hw_hash(SedsPqHwSha256Fn sha256, SedsPqHwHmacSha256Fn hmac, void * user);
#endif

/* Hardware AES-256-GCM (`crypto-hw-aes`/`crypto-hw-cryp`, SEDSNET_CRYPTO_HW_AES):
 * 32-byte key, 12-byte nonce, 16-byte tag, in place. `open` returns 0 when the
 * tag verifies, 1 when it does not, anything else on a peripheral error.
 * `open` must compare the computed tag with `tag` in constant time (all 16
 * bytes, no early exit) and return 0 only after that comparison; on any
 * non-zero return SEDSnet wipes `buf`, so unverified plaintext never reaches
 * the caller. */
#if defined(SEDS_ENABLE_CRYPTO_HW_AES) && SEDS_ENABLE_CRYPTO_HW_AES
typedef int32_t (* SedsPqHwGcmSealFn)(const uint8_t * key, const uint8_t * nonce,
                                      const uint8_t * aad, size_t aad_len,
                                      uint8_t * buf, size_t len, uint8_t * tag_out, void * user);
typedef int32_t (* SedsPqHwGcmOpenFn)(const uint8_t * key, const uint8_t * nonce,
                                      const uint8_t * aad, size_t aad_len,
                                      uint8_t * buf, size_t len, const uint8_t * tag, void * user);
SedsResult seds_pq_register_hw_aes(SedsPqHwGcmSealFn seal, SedsPqHwGcmOpenFn open, void * user);
#endif

#if (defined(SEDS_ENABLE_CRYPTO_HW_HASH) && SEDS_ENABLE_CRYPTO_HW_HASH) || \
    (defined(SEDS_ENABLE_CRYPTO_HW_AES) && SEDS_ENABLE_CRYPTO_HW_AES)
/* Removes every hardware crypto callback (software from then on). */
void seds_pq_clear_hw(void);
#endif
/* True when any source can seal: C provider, Rust/Python provider, or a software key. */
bool seds_crypto_available(void);
/* Managed credentials: an 80-byte record (48-byte body, 32-byte HMAC-SHA256 tag under root_key).
 * The tag is a group MAC, not a signature: every node holding root_key can verify credentials and
 * can equally issue (forge) them, so provision root_key only where minting would be acceptable. */
SedsResult seds_crypto_issue_managed_credential(const uint8_t * root_key,
                                                size_t root_key_len,
                                                uint64_t subject_id,
                                                uint32_t key_id,
                                                uint64_t epoch,
                                                uint64_t not_before_ms,
                                                uint64_t not_after_ms,
                                                uint32_t permissions,
                                                uint8_t * out,
                                                size_t out_cap,
                                                size_t * out_len);
SedsResult seds_crypto_verify_managed_credential(const uint8_t * root_key,
                                                 size_t root_key_len,
                                                 const uint8_t * credential,
                                                 size_t credential_len,
                                                 uint64_t now_ms,
                                                 SedsManagedCredentialInfo * out_info);
SedsResult seds_crypto_seal(uint32_t key_id,
                            const uint8_t * nonce,
                            size_t nonce_len,
                            const uint8_t * aad,
                            size_t aad_len,
                            const uint8_t * plaintext,
                            size_t plaintext_len,
                            uint8_t * ciphertext_out,
                            size_t ciphertext_cap,
                            size_t * ciphertext_len_out,
                            uint8_t * tag_out,
                            size_t tag_cap,
                            size_t * tag_len_out);
SedsResult seds_crypto_open(uint32_t key_id,
                            const uint8_t * nonce,
                            size_t nonce_len,
                            const uint8_t * aad,
                            size_t aad_len,
                            const uint8_t * ciphertext,
                            size_t ciphertext_len,
                            const uint8_t * tag,
                            size_t tag_len,
                            uint8_t * plaintext_out,
                            size_t plaintext_cap,
                            size_t * plaintext_len_out);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* SEDSNET_C_H */
