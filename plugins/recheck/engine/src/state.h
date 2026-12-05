#ifndef STEER_DPI_STATE_H
#define STEER_DPI_STATE_H
#include "picker.h"
/* Portable text; independent active lease and retained candidate; no size limit.
 * Clock rollback restores only short candidate hints, never active leases.
 * Import is transactional on truncation/read failure. DPI1..8 are migrated on read; DPI9 is written.
 * The caller supplies the same path epoch only while WAN identity is unchanged. */
int dpi_state_save(const char *path, const struct dpi_picker *picker, uint64_t monotonic_ms, uint64_t wall_ms);
int dpi_state_load(const char *path, struct dpi_picker *picker, uint32_t epoch, uint64_t monotonic_ms, uint64_t wall_ms);
#endif
