/*
 * SEDSnet build configuration for the vendored mlkem-native (ML-KEM-768).
 * Selected with -DMLK_CONFIG_FILE="seds_mlkem_config.h"; everything not set
 * here keeps the upstream default from mlkem-native/mlkem_native_config.h.
 * SPDX-License-Identifier: MIT
 */
#ifndef SEDS_MLKEM_CONFIG_H
#define SEDS_MLKEM_CONFIG_H

#define MLK_CONFIG_PARAMETER_SET 768
#define MLK_CONFIG_NAMESPACE_PREFIX seds_mlkem768

/* Randomness comes from SEDSnet's RNG (src/pq_crypto/rng.rs), which applies
 * the hardware RNG health handling before any byte reaches the library. */
#define MLK_CONFIG_CUSTOM_RANDOMBYTES
#if !defined(__ASSEMBLER__)
#include <stddef.h>
#include <stdint.h>
int seds_pq_randombytes(uint8_t *out, size_t len);
#define mlk_randombytes(out, len) seds_pq_randombytes((out), (len))
#endif

#include "mlkem-native/mlkem_native_config.h"

#endif
