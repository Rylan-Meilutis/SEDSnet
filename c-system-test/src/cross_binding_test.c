/* C side of the cross-binding wire test (see tests/fixtures/cross_binding_vectors.txt).
 *
 * Registers the shared schema and keys through the C API, regenerates every
 * output column from the inputs on its line (requiring byte-identical results
 * with the Rust and Python bindings), then decodes, relays and rejects frames
 * the same way tests/cross_binding_vectors.rs and
 * tests/cross_binding/python_node.py do. Runs as its own process: packet
 * nonces and discovery stamps depend on what the process sent before.
 * Never prints key material. */
#include "sedsnet.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef SEDSNET_XB_VECTORS
#define SEDSNET_XB_VECTORS "../tests/fixtures/cross_binding_vectors.txt"
#endif

#define CLOCK_MS 1000ULL
#define MAX_ROWS 64
#define MAX_FIELDS 12
#define MAX_TYPES 8
#define MAX_KEYS 8
#define MDT_UINT8 2U
#define CLASS_DATA 0U

static const char TX_HOSTNAME[] = "XB_TX";
static const char RX_HOSTNAME[] = "XB_RX";

static int failures = 0;

#define FAIL(...)                                          \
    do {                                                   \
        fprintf(stderr, "c cross-binding: " __VA_ARGS__);  \
        fputc('\n', stderr);                               \
        failures += 1;                                     \
    } while (0)

typedef struct Row {
    char *f[MAX_FIELDS];
    int n;
} Row;

typedef struct Bytes {
    uint8_t *p;
    size_t n;
} Bytes;

typedef struct FrameList {
    Bytes items[64];
    size_t count;
} FrameList;

typedef struct Delivery {
    uint32_t ty;
    char sender[32];
    uint8_t payload[64];
    size_t payload_len;
} Delivery;

typedef struct DeliveryList {
    Delivery items[16];
    size_t count;
} DeliveryList;

static Row rows[MAX_ROWS];
static int row_count = 0;
static uint32_t sink = 0;
static const char *type_names[MAX_TYPES];
static uint32_t type_ids[MAX_TYPES];
static int type_count = 0;
static uint32_t key_ids[MAX_KEYS];
static Bytes key_bytes[MAX_KEYS];
static int key_count = 0;

static uint64_t fixed_clock(void *user)
{
    (void)user;
    return CLOCK_MS;
}

static Bytes unhex(const char *text)
{
    Bytes out = {NULL, 0};
    if (strcmp(text, "-") == 0) {
        return out;
    }
    size_t len = strlen(text) / 2U;
    out.p = (uint8_t *)malloc(len ? len : 1U);
    for (size_t i = 0; i < len; ++i) {
        unsigned value = 0;
        sscanf(text + 2U * i, "%2x", &value);
        out.p[i] = (uint8_t)value;
    }
    out.n = len;
    return out;
}

static char *tohex(const uint8_t *bytes, size_t len)
{
    if (len == 0) {
        char *dash = (char *)malloc(2);
        strcpy(dash, "-");
        return dash;
    }
    char *out = (char *)malloc(2U * len + 1U);
    for (size_t i = 0; i < len; ++i) {
        sprintf(out + 2U * i, "%02x", bytes[i]);
    }
    return out;
}

static bool bytes_eq(Bytes a, const uint8_t *b, size_t n)
{
    return a.n == n && (n == 0 || memcmp(a.p, b, n) == 0);
}

/* Portable strtok_r: split *cursor at any of `delims`, skipping empty tokens. */
static char *next_token(char **cursor, const char *delims)
{
    char *start = *cursor + strspn(*cursor, delims);
    if (*start == '\0') {
        *cursor = start;
        return NULL;
    }
    char *end = start + strcspn(start, delims);
    if (*end != '\0') {
        *end++ = '\0';
    }
    *cursor = end;
    return start;
}

static void load_rows(const char *path)
{
    FILE *file = fopen(path, "rb");
    if (!file) {
        fprintf(stderr, "c cross-binding: cannot open %s\n", path);
        exit(2);
    }
    fseek(file, 0, SEEK_END);
    long size = ftell(file);
    fseek(file, 0, SEEK_SET);
    char *text = (char *)malloc((size_t)size + 1U);
    size_t got = fread(text, 1, (size_t)size, file);
    text[got] = '\0';
    fclose(file);
    char *line_cursor = text;
    for (char *line = next_token(&line_cursor, "\n"); line; line = next_token(&line_cursor, "\n")) {
        while (*line == ' ' || *line == '\t') {
            line++;
        }
        if (*line == '\0' || *line == '#' || *line == '\r') {
            continue;
        }
        Row *row = &rows[row_count++];
        char *field_cursor = line;
        for (char *field = next_token(&field_cursor, " \t\r"); field && row->n < MAX_FIELDS;
             field = next_token(&field_cursor, " \t\r")) {
            row->f[row->n++] = field;
        }
    }
}

static uint32_t type_id(const char *name)
{
    for (int i = 0; i < type_count; ++i) {
        if (strcmp(type_names[i], name) == 0) {
            return type_ids[i];
        }
    }
    FAIL("unknown type %s", name);
    return 0;
}

static Bytes key_for(uint32_t key_id)
{
    for (int i = 0; i < key_count; ++i) {
        if (key_ids[i] == key_id) {
            return key_bytes[i];
        }
    }
    Bytes none = {NULL, 0};
    return none;
}

static SedsResult capture_frame(const uint8_t *bytes, size_t len, void *user)
{
    FrameList *list = (FrameList *)user;
    if (list->count < sizeof(list->items) / sizeof(list->items[0])) {
        Bytes *slot = &list->items[list->count++];
        slot->p = (uint8_t *)malloc(len);
        memcpy(slot->p, bytes, len);
        slot->n = len;
    }
    return SEDS_OK;
}

static SedsResult drop_frame(const uint8_t *bytes, size_t len, void *user)
{
    (void)bytes;
    (void)len;
    (void)user;
    return SEDS_OK;
}

static void free_frames(FrameList *list)
{
    for (size_t i = 0; i < list->count; ++i) {
        free(list->items[i].p);
    }
    list->count = 0;
}

static bool frame_type(const Bytes *frame, uint32_t *out)
{
    SedsOwnedHeader *header = seds_pkt_unpack_header_owned(frame->p, frame->n);
    if (!header) {
        return false;
    }
    SedsPacketView view;
    bool ok = seds_owned_header_view(header, &view) == SEDS_OK;
    if (ok) {
        *out = view.ty;
    }
    seds_owned_header_free(header);
    return ok;
}

static const Bytes *first_of_type(const FrameList *list, uint32_t ty)
{
    for (size_t i = 0; i < list->count; ++i) {
        uint32_t got = 0;
        if (frame_type(&list->items[i], &got) && got == ty) {
            return &list->items[i];
        }
    }
    return NULL;
}

/* Same construction as Rust `cross_binding_vectors.rs` and the Python Router defaults. */
static SedsRouter *sender_router(uint32_t key_id, FrameList *frames)
{
    SedsRouter *router = seds_router_new_ex(fixed_clock, NULL, NULL, 0, SEDS_ROUTER_E2E_REQUIRED_ONLY, key_id);
    seds_router_set_sender_id(router, TX_HOSTNAME, strlen(TX_HOSTNAME));
    seds_router_add_side_packed(router, "wire", 4, capture_frame, frames, false);
    return router;
}

static void register_schema(void)
{
    for (int i = 0; i < row_count; ++i) {
        Row *row = &rows[i];
        if (strcmp(row->f[0], "endpoint") == 0) {
            seds_endpoint_identity(row->f[1], strlen(row->f[1]), &sink);
            if (seds_endpoint_register(sink, row->f[1], strlen(row->f[1]), false) != SEDS_OK) {
                FAIL("register endpoint %s", row->f[1]);
            }
        }
    }
    for (int i = 0; i < row_count; ++i) {
        Row *row = &rows[i];
        if (strcmp(row->f[0], "type") == 0) {
            uint32_t id = 0;
            seds_dtype_identity(row->f[1], strlen(row->f[1]), &id);
            if (seds_dtype_register(id, row->f[1], strlen(row->f[1]), true, (size_t)atoi(row->f[2]), MDT_UINT8,
                                    CLASS_DATA, 0, 0, &sink, 1) != SEDS_OK ||
                seds_dtype_set_e2e_encryption_policy(id, (uint8_t)atoi(row->f[3])) != SEDS_OK) {
                FAIL("register type %s", row->f[1]);
            }
            type_names[type_count] = row->f[1];
            type_ids[type_count++] = id;
        }
    }
    for (int i = 0; i < row_count; ++i) {
        Row *row = &rows[i];
        if (strcmp(row->f[0], "identity") == 0) {
            uint32_t got = strcmp(row->f[1], "endpoint") == 0 ? sink : type_id(row->f[2]);
            if (got != (uint32_t)strtoul(row->f[3], NULL, 10)) {
                FAIL("identity %s %s: got %u, expected %s", row->f[1], row->f[2], got, row->f[3]);
            }
        }
    }
}

static void register_keys(void)
{
    for (int i = 0; i < row_count; ++i) {
        Row *row = &rows[i];
        if (strcmp(row->f[0], "key") == 0) {
            key_ids[key_count] = (uint32_t)strtoul(row->f[1], NULL, 10);
            key_bytes[key_count] = unhex(row->f[2]);
            if (seds_crypto_register_software_key(key_ids[key_count], key_bytes[key_count].p,
                                                  key_bytes[key_count].n) != SEDS_OK) {
                FAIL("register key %s", row->f[1]);
            }
            key_count++;
        }
    }
}

static void check_hex(const char *what, const uint8_t *bytes, size_t len, const char *expected)
{
    char *got = tohex(bytes, len);
    if (strcmp(got, expected) != 0) {
        FAIL("%s: got %s, expected %s", what, got, expected);
    }
    free(got);
}

static void generate(void)
{
    /* Discovery first: its stamps depend on what the process sent before. */
    for (int i = 0; i < row_count; ++i) {
        Row *row = &rows[i];
        if (strcmp(row->f[0], "discovery") != 0) {
            continue;
        }
        FrameList frames = {0};
        SedsRouter *router = sender_router(0, &frames);
        seds_router_set_sender_id(router, row->f[1], strlen(row->f[1]));
        free_frames(&frames);
        seds_router_announce_discovery(router);
        seds_router_process_all_queues(router);
        /* The schema advertisement lists the build's seed schema, which differs between test
         * environments; the other frames do not. */
        static const char schema_name[] = "SEDSNET_DISCOVERY_SCHEMA";
        SedsDataTypeInfo schema_info;
        memset(&schema_info, 0, sizeof(schema_info));
        seds_dtype_get_info_by_name(schema_name, strlen(schema_name), NULL, 0, &schema_info);
        size_t kept = 0;
        for (size_t f = 0; f < frames.count; ++f) {
            uint32_t ty = 0;
            if (frame_type(&frames.items[f], &ty) && schema_info.exists && ty == schema_info.id) {
                free(frames.items[f].p);
            } else {
                frames.items[kept++] = frames.items[f];
            }
        }
        frames.count = kept;
        size_t total = 0;
        for (size_t f = 0; f < frames.count; ++f) {
            total += 2U * frames.items[f].n + 1U;
        }
        char *joined = (char *)calloc(total + 1U, 1);
        for (size_t f = 0; f < frames.count; ++f) {
            char *hex = tohex(frames.items[f].p, frames.items[f].n);
            if (f) {
                strcat(joined, ",");
            }
            strcat(joined, hex);
            free(hex);
        }
        if (strcmp(joined, row->f[2]) != 0) {
            FAIL("discovery %s differs from the shared vector", row->f[1]);
        }
        free(joined);
        free_frames(&frames);
        seds_router_free(router);
    }

    for (int i = 0; i < row_count; ++i) {
        Row *row = &rows[i];
        if (strcmp(row->f[0], "crypto") == 0) {
            uint32_t key_id = (uint32_t)strtoul(row->f[1], NULL, 10);
            Bytes nonce = unhex(row->f[2]), aad = unhex(row->f[3]), plain = unhex(row->f[4]);
            uint8_t ciphertext[256], tag[SEDS_CRYPTO_SOFTWARE_TAG_LEN * 2U], opened[256];
            size_t clen = 0, tlen = 0, olen = 0;
            if (seds_crypto_seal(key_id, nonce.p, nonce.n, aad.p, aad.n, plain.p, plain.n, ciphertext, plain.n,
                                 &clen, tag, sizeof(tag), &tlen) != SEDS_OK) {
                FAIL("crypto %u seal", key_id);
            } else {
                check_hex("crypto ciphertext", ciphertext, clen, row->f[5]);
                check_hex("crypto tag", tag, tlen, row->f[6]);
                if (seds_crypto_open(key_id, nonce.p, nonce.n, aad.p, aad.n, ciphertext, clen, tag, tlen, opened,
                                     sizeof(opened), &olen) != SEDS_OK ||
                    !bytes_eq(plain, opened, olen)) {
                    FAIL("crypto %u open", key_id);
                }
            }
            free(nonce.p);
            free(aad.p);
            free(plain.p);
        } else if (strcmp(row->f[0], "credential") == 0) {
            Bytes root = unhex(row->f[1]);
            uint8_t cred[SEDS_MANAGED_CREDENTIAL_LEN];
            size_t len = 0;
            SedsManagedCredentialInfo info;
            uint64_t subject = strtoull(row->f[2], NULL, 10), epoch = strtoull(row->f[4], NULL, 10);
            uint64_t not_before = strtoull(row->f[5], NULL, 10), not_after = strtoull(row->f[6], NULL, 10);
            uint32_t key_id = (uint32_t)strtoul(row->f[3], NULL, 10), perms = (uint32_t)strtoul(row->f[7], NULL, 10);
            if (seds_crypto_issue_managed_credential(root.p, root.n, subject, key_id, epoch, not_before, not_after,
                                                     perms, cred, sizeof(cred), &len) != SEDS_OK) {
                FAIL("credential issue");
            } else {
                check_hex("credential", cred, len, row->f[9]);
                if (seds_crypto_verify_managed_credential(root.p, root.n, cred, len, strtoull(row->f[8], NULL, 10),
                                                          &info) != SEDS_OK ||
                    info.subject_id != subject || info.key_id != key_id || info.epoch != epoch ||
                    info.not_before_ms != not_before || info.not_after_ms != not_after || info.permissions != perms) {
                    FAIL("credential verify");
                }
            }
            free(root.p);
        } else if (strcmp(row->f[0], "frame") == 0) {
            FrameList frames = {0};
            SedsRouter *router = sender_router((uint32_t)strtoul(row->f[2], NULL, 10), &frames);
            uint32_t ty = type_id(row->f[1]);
            Bytes payload = unhex(row->f[4]);
            SedsPacketView view;
            memset(&view, 0, sizeof(view));
            view.ty = ty;
            view.data_size = payload.n;
            view.sender = TX_HOSTNAME;
            view.sender_len = strlen(TX_HOSTNAME);
            view.endpoints = &sink;
            view.num_endpoints = 1;
            view.timestamp = strtoull(row->f[3], NULL, 10);
            view.payload = payload.p;
            view.payload_len = payload.n;
            if (seds_router_transmit_message(router, &view) != SEDS_OK) {
                FAIL("transmit %s", row->f[1]);
            }
            seds_router_process_all_queues(router);
            const Bytes *frame = first_of_type(&frames, ty);
            if (!frame) {
                FAIL("frame %s %s: none sent", row->f[1], row->f[3]);
            } else {
                char what[96];
                snprintf(what, sizeof(what), "frame %s %s", row->f[1], row->f[3]);
                check_hex(what, frame->p, frame->n, row->f[5]);
            }
            free(payload.p);
            free_frames(&frames);
            seds_router_free(router);
        }
    }
}

static SedsResult on_packet(const SedsPacketView *pkt, void *user)
{
    DeliveryList *list = (DeliveryList *)user;
    if (list->count < sizeof(list->items) / sizeof(list->items[0])) {
        Delivery *d = &list->items[list->count++];
        d->ty = pkt->ty;
        size_t sender_len = pkt->sender_len < sizeof(d->sender) - 1U ? pkt->sender_len : sizeof(d->sender) - 1U;
        memcpy(d->sender, pkt->sender, sender_len);
        d->sender[sender_len] = '\0';
        d->payload_len = pkt->payload_len < sizeof(d->payload) ? pkt->payload_len : sizeof(d->payload);
        memcpy(d->payload, pkt->payload, d->payload_len);
    }
    return SEDS_OK;
}

static SedsRouter *receiver(uint32_t key_id, DeliveryList *delivered, int32_t *side)
{
    SedsLocalEndpointDesc handler = {sink, on_packet, NULL, delivered};
    SedsRouter *router = seds_router_new_ex(fixed_clock, NULL, &handler, 1, SEDS_ROUTER_E2E_REQUIRED_ONLY, key_id);
    seds_router_set_sender_id(router, RX_HOSTNAME, strlen(RX_HOSTNAME));
    *side = seds_router_add_side_packed(router, "wire", 4, drop_frame, NULL, false);
    return router;
}

static bool try_receive(SedsRouter *router, int32_t side, const char *hex)
{
    Bytes frame = unhex(hex);
    bool ok = seds_router_receive_packed_from_side(router, (uint32_t)side, frame.p, frame.n) == SEDS_OK &&
              seds_router_process_all_queues(router) == SEDS_OK;
    free(frame.p);
    return ok;
}

static void consume(void)
{
    Row *frames[MAX_ROWS];
    int frame_count = 0;
    for (int i = 0; i < row_count; ++i) {
        if (strcmp(rows[i].f[0], "frame") == 0) {
            frames[frame_count++] = &rows[i];
        }
    }
    uint32_t first_key = (uint32_t)strtoul(frames[0]->f[2], NULL, 10);
    DeliveryList delivered = {0};
    int32_t side = -1;
    SedsRouter *router = receiver(first_key, &delivered, &side);
    for (int i = 0; i < row_count; ++i) {
        Row *row = &rows[i];
        if (strcmp(row->f[0], "discovery") != 0) {
            continue;
        }
        char *copy = (char *)malloc(strlen(row->f[2]) + 1U);
        strcpy(copy, row->f[2]);
        char *cursor = copy;
        for (char *hex = next_token(&cursor, ","); hex; hex = next_token(&cursor, ",")) {
            if (!try_receive(router, side, hex)) {
                FAIL("discovery frame rejected");
            }
        }
        free(copy);
        uint32_t address = 0;
        if (seds_router_resolve_hostname_address(router, row->f[1], strlen(row->f[1]), &address) != SEDS_OK) {
            FAIL("discovery did not learn %s", row->f[1]);
        }
    }
    for (int i = 0; i < frame_count; ++i) {
        if (!try_receive(router, side, frames[i]->f[5])) {
            FAIL("frame %s %s rejected", frames[i]->f[1], frames[i]->f[3]);
        }
    }
    if ((int)delivered.count != frame_count) {
        FAIL("decoded %zu frames, expected %d", delivered.count, frame_count);
    }
    for (int i = 0; i < frame_count && i < (int)delivered.count; ++i) {
        Bytes payload = unhex(frames[i]->f[4]);
        if (delivered.items[i].ty != type_id(frames[i]->f[1]) || strcmp(delivered.items[i].sender, TX_HOSTNAME) != 0 ||
            !bytes_eq(payload, delivered.items[i].payload, delivered.items[i].payload_len)) {
            FAIL("decoded frame %d differs", i);
        }
        free(payload.p);
    }
    seds_router_free(router);

    /* A relay forwards sealed frames unchanged; it never needs the key. */
    FrameList forwarded = {0};
    SedsRelay *relay = seds_relay_new(fixed_clock, NULL);
    int32_t ingress = seds_relay_add_side_packed(relay, "in", 2, drop_frame, NULL, false);
    seds_relay_add_side_packed(relay, "out", 3, capture_frame, &forwarded, false);
    Bytes sealed_first = unhex(frames[0]->f[5]);
    if (seds_relay_rx_packed_from_side(relay, (uint32_t)ingress, sealed_first.p, sealed_first.n) != SEDS_OK ||
        seds_relay_process_all_queues(relay) != SEDS_OK) {
        FAIL("relay rejected sealed frame");
    }
    const Bytes *out = first_of_type(&forwarded, type_id(frames[0]->f[1]));
    if (!out || !bytes_eq(sealed_first, out->p, out->n)) {
        FAIL("relay did not forward the sealed frame unchanged");
    }
    free(sealed_first.p);
    free_frames(&forwarded);
    seds_relay_free(relay);

    /* Removing a key stops decryption; registering it again restores it. */
    Row *sealed = NULL;
    for (int i = 0; i < frame_count; ++i) {
        if (strcmp(frames[i]->f[1], frames[0]->f[1]) == 0 &&
            (uint32_t)strtoul(frames[i]->f[2], NULL, 10) != first_key) {
            sealed = frames[i];
            break;
        }
    }
    if (!sealed) {
        FAIL("no frame sealed with a second key");
        return;
    }
    uint32_t key_id = (uint32_t)strtoul(sealed->f[2], NULL, 10);
    Bytes key = key_for(key_id);
    if (!seds_crypto_remove_software_key(key_id) || seds_crypto_software_key_registered(key_id)) {
        FAIL("remove key");
    }
    delivered.count = 0;
    router = receiver(first_key, &delivered, &side);
    if (try_receive(router, side, sealed->f[5]) || delivered.count != 0) {
        FAIL("frame accepted without its key");
    }
    seds_router_free(router);
    seds_crypto_register_software_key(key_id, key.p, key.n);
    delivered.count = 0;
    router = receiver(first_key, &delivered, &side);
    if (!try_receive(router, side, sealed->f[5]) || delivered.count != 1) {
        FAIL("frame rejected after re-registering its key");
    }
    seds_router_free(router);

    /* A rotated (different) key under the same id fails authentication. */
    uint8_t rotated[32] = {0};
    seds_crypto_register_software_key(key_id, rotated, sizeof(rotated));
    delivered.count = 0;
    router = receiver(first_key, &delivered, &side);
    if (try_receive(router, side, sealed->f[5])) {
        FAIL("frame accepted after key rotation");
    }
    seds_router_free(router);
    seds_crypto_register_software_key(key_id, key.p, key.n);
}

#if defined(SEDS_ENABLE_FEC) && SEDS_ENABLE_FEC
#define MAX_FEC_FRAMES 16

typedef struct HexList {
    char buf[4096];
    size_t len;
} HexList;

static SedsResult append_hex(const uint8_t *bytes, size_t len, void *user)
{
    HexList *list = (HexList *)user;
    char *hex = tohex(bytes, len);
    size_t n = strlen(hex);
    if (list->len + n + 2U < sizeof(list->buf)) {
        if (list->len) {
            list->buf[list->len++] = ',';
        }
        memcpy(list->buf + list->len, hex, n + 1U);
        list->len += n;
    }
    free(hex);
    return SEDS_OK;
}

static size_t split_frames(const char *field, Bytes *out)
{
    char *copy = (char *)malloc(strlen(field) + 1U);
    strcpy(copy, field);
    size_t count = 0;
    char *cursor = copy;
    for (char *hex = next_token(&cursor, ","); hex && count < MAX_FEC_FRAMES; hex = next_token(&cursor, ",")) {
        out[count++] = unhex(hex);
    }
    free(copy);
    return count;
}

typedef struct Rebuilt {
    Bytes items[4];
    size_t count;
} Rebuilt;

static SedsResult keep_rebuilt(const uint8_t *bytes, size_t len, void *user)
{
    Rebuilt *list = (Rebuilt *)user;
    if (list->count < 4U) {
        Bytes b = {(uint8_t *)malloc(len), len};
        memcpy(b.p, bytes, len);
        list->items[list->count++] = b;
    }
    return SEDS_OK;
}

/* Regenerate each fec row's repairs with the standalone encoder, then lose
 * every source (and every pair when r >= 2) and rebuild it with the decoder. */
static void fec_vectors(void)
{
    for (int i = 0; i < row_count; ++i) {
        Row *row = &rows[i];
        if (strcmp(row->f[0], "fec") != 0) {
            continue;
        }
        SedsFecParams params = {(uint8_t)atoi(row->f[1]), (uint8_t)atoi(row->f[2]), 0, false, 0};
        size_t mtu = (size_t)atoi(row->f[3]);
        Bytes sources[MAX_FEC_FRAMES], repairs[MAX_FEC_FRAMES];
        size_t n = split_frames(row->f[4], sources);
        size_t nr = split_frames(row->f[5], repairs);
        SedsFecEncoder *enc = seds_fec_encoder_new(&params);
        HexList got = {{0}, 0};
        for (size_t s = 0; s < n; ++s) {
            seds_fec_encoder_protect(enc, sources[s].p, sources[s].n, 0);
        }
        if (seds_fec_encoder_emit_repairs(enc, mtu, append_hex, &got) != (int32_t)nr) {
            FAIL("fec %s %s %s: repair count", row->f[1], row->f[2], row->f[3]);
        }
        if (strcmp(got.buf, row->f[5]) != 0) {
            FAIL("fec %s %s %s: got %s, expected %s", row->f[1], row->f[2], row->f[3], got.buf, row->f[5]);
        }
        seds_fec_encoder_free(enc);
        for (size_t a = 0; a < n; ++a) {
            for (size_t b = a; b < n; ++b) {
                if (b != a && params.r < 2U) {
                    continue;
                }
                SedsFecDecoder *dec = seds_fec_decoder_new(0);
                for (size_t s = 0; s < n; ++s) {
                    if (s != a && s != b) {
                        seds_fec_decoder_accept_source(dec, sources[s].p, sources[s].n);
                    }
                }
                Rebuilt rebuilt = {{{0}}, 0};
                for (size_t r = 0; r < nr; ++r) {
                    seds_fec_decoder_accept_repair(dec, repairs[r].p, repairs[r].n, keep_rebuilt, &rebuilt);
                }
                size_t lost = b == a ? 1U : 2U;
                bool ok = rebuilt.count == lost;
                for (size_t x = 0; ok && x < rebuilt.count; ++x) {
                    ok = bytes_eq(rebuilt.items[x], sources[a].p, sources[a].n) ||
                         bytes_eq(rebuilt.items[x], sources[b].p, sources[b].n);
                }
                if (!ok) {
                    FAIL("fec %s %s %s: lost %zu,%zu not rebuilt", row->f[1], row->f[2], row->f[3], a, b);
                }
                for (size_t x = 0; x < rebuilt.count; ++x) {
                    free(rebuilt.items[x].p);
                }
                seds_fec_decoder_free(dec);
            }
        }
        for (size_t s = 0; s < n; ++s) {
            free(sources[s].p);
        }
        for (size_t r = 0; r < nr; ++r) {
            free(repairs[r].p);
        }
    }
}

/* The FEC defaults match Rust and Python: AUTO on every side, the same link
 * parameters, and the per-side and router-wide off switches. */
static void fec_defaults(void)
{
    const SedsFecParams want_auto = SEDS_FEC_PARAMS_AUTO_INIT;
    const SedsFecParams want_radio = SEDS_FEC_PARAMS_RADIO_INIT;
    SedsFecParams got;
    SedsRouter *router = seds_router_new_ex(fixed_clock, NULL, NULL, 0, SEDS_ROUTER_E2E_REQUIRED_ONLY, 0);
    int32_t side = seds_router_add_side_packed_small_packets(router, "can", 3, drop_frame, NULL, false, 64);
    if (seds_router_side_fec(router, (uint32_t)side, &got) != SEDS_OK
        || memcmp(&got, &want_auto, sizeof got) != 0) {
        FAIL("fec: side default is not AUTO");
    }
    if (seds_fec_params_for_link(64, false, &got) != SEDS_OK || got.k != 16 || got.r != 1
        || got.flush_ms != 100 || !got.adaptive) {
        FAIL("fec: CAN FD link parameters");
    }
    if (seds_fec_params_for_link(8, false, &got) != SEDS_OK || got.r != 0) {
        FAIL("fec: classic CAN is not off");
    }
    if (seds_fec_params_for_link(0, true, &got) != SEDS_OK
        || memcmp(&got, &want_radio, sizeof got) != 0) {
        FAIL("fec: radio link parameters");
    }
    if (seds_router_set_side_fec(router, (uint32_t)side, NULL) != SEDS_OK
        || seds_router_side_fec(router, (uint32_t)side, &got) != SEDS_OK || got.r != 0) {
        FAIL("fec: per-side off");
    }
    if (seds_router_fec_enabled(router) != 1 || seds_router_set_fec_enabled(router, false) != SEDS_OK
        || seds_router_fec_enabled(router) != 0) {
        FAIL("fec: router-wide switch");
    }
    seds_router_free(router);
}
#endif

int main(int argc, char **argv)
{
    load_rows(argc > 1 ? argv[1] : SEDSNET_XB_VECTORS);
    /* Sealed frames are part of the vectors: reproducible seal salts. */
#ifdef _WIN32
    _putenv_s("SEDSNET_DETERMINISTIC_SEALS", "1");
#else
    setenv("SEDSNET_DETERMINISTIC_SEALS", "1", 1);
#endif
    seds_set_boot_epoch(0x5EED); /* frame origins are part of the vectors */
    seds_crypto_clear_provider();
    seds_crypto_clear_software_keys();
    register_schema();
    register_keys();
    generate();
    consume();
#if defined(SEDS_ENABLE_FEC) && SEDS_ENABLE_FEC
    fec_vectors();
    fec_defaults();
#endif
    seds_crypto_clear_software_keys();
    if (seds_crypto_available()) {
        FAIL("keys remain after clearing");
    }
    for (int i = 0; i < key_count; ++i) {
        free(key_bytes[i].p);
    }
    if (failures == 0) {
        printf("c cross-binding: ok\n");
        return 0;
    }
    return 1;
}
