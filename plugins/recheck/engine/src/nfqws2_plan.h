#ifndef STEER_DPI_NFQWS2_PLAN_H
#define STEER_DPI_NFQWS2_PLAN_H
#include "picker.h"
#include <stdio.h>
/* Emit options, one argv element per line. Supervisor adds qnum, uid,
 * fwmark and Lua init paths. No process or firewall mutation here.
 * Exact host restriction requires nfqws2 supporting ^host semantics. */
int dpi_nfqws2_plan(FILE *out, const struct dpi_target *target, const struct dpi_recipe *recipe);
#endif
