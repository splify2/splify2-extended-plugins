#ifndef RECHECK_PATH_H
#define RECHECK_PATH_H
#include <stdint.h>
struct dpi_path { uint32_t epoch; char interface[16]; };
/* Regular, private-owner file, <=32 bytes: decimal epoch, space, interface. */
int dpi_path_read(const char *,struct dpi_path *);
/* Volatile identity record: PID and /proc start time, atomically replaced. */
int dpi_pid_write(const char *);
#endif
