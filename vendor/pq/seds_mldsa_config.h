/*
 * SEDSnet build configuration for the vendored mldsa-native (ML-DSA-44).
 * Selected with -DMLD_CONFIG_FILE="seds_mldsa_config.h"; everything not set
 * here keeps the upstream default from mldsa-native/mldsa_native_config.h.
 * SEDS_MLDSA_REDUCE_RAM selects upstream's MLD_CONFIG_REDUCE_RAM (smaller
 * stack, slower signing) for boards that need it.
 * SPDX-License-Identifier: MIT
 */
#ifndef SEDS_MLDSA_CONFIG_H
#define SEDS_MLDSA_CONFIG_H

#define MLD_CONFIG_PARAMETER_SET 44
#define MLD_CONFIG_NAMESPACE_PREFIX seds_mldsa44
#if defined(SEDS_MLDSA_REDUCE_RAM)
#define MLD_CONFIG_REDUCE_RAM
#endif

#define MLD_CONFIG_CUSTOM_RANDOMBYTES
#if !defined(__ASSEMBLER__)
#include <stddef.h>
#include <stdint.h>
int seds_pq_randombytes(uint8_t *out, size_t len);
#define mld_randombytes(out, len) seds_pq_randombytes((out), (len))
#endif

#include "mldsa-native/mldsa_native_config.h"

#endif
