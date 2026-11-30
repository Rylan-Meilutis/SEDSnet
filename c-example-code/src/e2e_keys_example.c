/* Register, rotate and remove end-to-end encryption keys from C.
 *
 * Same keyring and rules as Python (`seds.crypto_register_software_key`) and
 * Rust (`sedsnet::crypto::register_software_key`): keys of at least
 * SEDS_CRYPTO_SOFTWARE_KEY_MIN_LEN bytes, SEDS_CRYPTO_SOFTWARE_KEY_SLOTS ids,
 * re-registering an id rotates it, removed keys are wiped. Load real keys from
 * your key exchange or secure element; never log them. */
#include "sedsnet.h"

#include <string.h>

#define EXAMPLE_KEY_ID 7U

static SedsResult radio_tx(const uint8_t *bytes, size_t len, void *user)
{
    (void)bytes;
    (void)len;
    (void)user;
    return SEDS_OK; /* hand the sealed frame to the radio */
}

void e2e_keys_example(const uint8_t key[32], const uint8_t rotated_key[32])
{
    static const char ep_name[] = "EXAMPLE_SINK";
    static const char ty_name[] = "EXAMPLE_SECRET";
    uint32_t sink = 0;
    uint32_t secret = 0;
    const uint8_t payload[4] = {1, 2, 3, 4};

    (void)seds_endpoint_identity(ep_name, strlen(ep_name), &sink);
    (void)seds_endpoint_register(sink, ep_name, strlen(ep_name), false);
    (void)seds_dtype_identity(ty_name, strlen(ty_name), &secret);
    (void)seds_dtype_register(secret, ty_name, strlen(ty_name), true, 4U, 2U /* UInt8 */, 0U, 0U, 0U, &sink, 1U);
    (void)seds_dtype_set_e2e_encryption_policy(secret, SEDS_E2E_REQUIRE_ON);

    if (seds_crypto_register_software_key(EXAMPLE_KEY_ID, key, 32U) != SEDS_OK) {
        return;
    }

    SedsRouter *router = seds_router_new_ex(NULL, NULL, NULL, 0U, SEDS_ROUTER_E2E_REQUIRED_ONLY, EXAMPLE_KEY_ID);
    (void)seds_router_set_sender_id(router, "EXAMPLE_TX", 10U);
    (void)seds_router_add_side_packed(router, "radio", 5U, radio_tx, NULL, false);
    (void)seds_router_log_bytes(router, secret, payload, sizeof(payload)); /* sealed with key 7 */

    /* Rotate in place: later frames use the new key; old frames stop opening. */
    (void)seds_crypto_register_software_key(EXAMPLE_KEY_ID, rotated_key, 32U);

    /* Remove (wiped): RequireOn traffic now fails closed with SEDS_BAD_ARG. */
    if (seds_crypto_remove_software_key(EXAMPLE_KEY_ID) && !seds_crypto_available()) {
        (void)seds_router_log_bytes(router, secret, payload, sizeof(payload));
    }

    seds_router_free(router);
}
