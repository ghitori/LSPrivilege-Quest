#ifndef LSPRIVILEGE_DIRTY_FRAG_CONFIG_H
#define LSPRIVILEGE_DIRTY_FRAG_CONFIG_H

#include <stdint.h>

/* Device/kernel-dependent configuration for the Dirty Frag/CVE-2026-43284
 * backend, loaded at runtime from route.dirty_frag in the PRIV1 profile. */
typedef struct lspriv_dirty_frag_config {
    /* Index into the backend's ordered vendor target list. */
    uint64_t vendor_target_index;
    /* Index into the backend's ordered libc++/libbase hook list. */
    uint64_t hook_target_index;
    /* Page-cache write verify/retry policy. */
    uint64_t patch_retry_limit;
    uint64_t patch_retry_delay_us;
    /* Marker wait and trigger delay. */
    uint64_t marker_timeout_ms;
    uint64_t trigger_delay_us;
    /* Bootstrap flags (written to the prefs XML consumed by bootstrap). */
    uint64_t soft_reboot;
    uint64_t disable_modules;
} lspriv_dirty_frag_config;

#endif /* LSPRIVILEGE_DIRTY_FRAG_CONFIG_H */
