/* Links the C functions the header declares for SEDSNET_ZSTD_WORKSPACE
 * (and the honest codec capability calls it implies) against a SEDSnet built with it but without compact bundles or batching
 * (batch-delta implies compact-bundle), so a declaration without a built
 * definition fails the link. build.py test builds and runs it. */
#include <stdio.h>
#include "sedsnet.h"

int main(void) {
    size_t dec = 0, enc = 0;
    if (seds_zstd_workspace_sizes(true, true, 11, &dec, &enc) != 0 || dec == 0 || enc == 0) {
        fprintf(stderr, "zstd workspace sizes failed\n");
        return 1;
    }
    if (seds_init_zstd_workspace(true, false, 11) != 0) {
        fprintf(stderr, "zstd workspace init failed\n");
        return 1;
    }
    seds_release_zstd_workspace();
    seds_set_zstd_decode_capable(false);
    if (seds_zstd_decode_capable()) {
        fprintf(stderr, "zstd decode capability not cleared\n");
        return 1;
    }
    seds_set_zstd_decode_capable(true);
    if (!seds_zstd_decode_capable()) {
        fprintf(stderr, "zstd decode capability not set\n");
        return 1;
    }
    printf("feature link check: ok (decoder %zu B, encoder %zu B)\n", dec, enc);
    return 0;
}
