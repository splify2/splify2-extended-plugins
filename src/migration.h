#ifndef RECHECK_MIGRATION_H
#define RECHECK_MIGRATION_H
#include "ctwire.h"
#define DPI_MIGRATION_JOBS 2u
enum dpi_migration_stage {
    DPI_MIGRATION_UNUSED,
    DPI_MIGRATION_QUERY,
    DPI_MIGRATION_REMOVE,
    DPI_MIGRATION_CREATE,
    DPI_MIGRATION_RESTORE
};
struct dpi_migration_job {
    enum dpi_migration_stage stage;
    uint64_t tag, deadline;
    uint32_t sequence;
    struct dpi_ct_snapshot expected, current;
    uint16_t port;
    int reservation;
    bool queried, acked, deleted;
};
struct dpi_migrations {
    int fd;
    uint32_t sequence;
    struct dpi_migration_job jobs[DPI_MIGRATION_JOBS];
    uint64_t completed, failed, restored;
    _Alignas(8) uint8_t buffer[8192];
};
/* Guards run before deletion/creation; the original QUIC must still be silent. */
typedef bool (*dpi_migration_guard)(void *, uint64_t);
typedef void (*dpi_migration_done)(void *, uint64_t, bool, uint16_t);
int dpi_migration_open(struct dpi_migrations *);
void dpi_migration_close(struct dpi_migrations *);
int dpi_migration_start(struct dpi_migrations *, const struct dpi_ct_snapshot *, uint64_t tag,
                        uint64_t now);
bool dpi_migration_active(const struct dpi_migrations *);
/* Nonblocking, two transactions maximum, original tuple+zone+checked CT ID.
 * A create failure attempts to restore only the deleted original mapping. */
int dpi_migration_step(struct dpi_migrations *, uint64_t now, dpi_migration_guard,
                       dpi_migration_done, void *);
#endif
