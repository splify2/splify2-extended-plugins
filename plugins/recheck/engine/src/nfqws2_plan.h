#ifndef STEER_DPI_NFQWS2_PLAN_H
#define STEER_DPI_NFQWS2_PLAN_H
#include "picker.h"
#include <stdio.h>
/* По одному аргументу на строку. Непредставимый рецепт: -1 без вывода.
 * qnum, uid, fwmark и пути Lua задаёт вызывающая сторона.
 * Точное ограничение имени требует поддержки ^host в nfqws2. */
int dpi_nfqws2_plan(FILE *out, const struct dpi_target *target, const struct dpi_recipe *recipe);
#endif
