#include <mimalloc.h>
#include <sys/prctl.h>

#ifndef PR_SET_THP_DISABLE
#define PR_SET_THP_DISABLE 41
#endif

__attribute__((constructor(102)))
void xray_mimalloc_init(void) {
    mi_option_set_default(mi_option_allow_thp, 0);
    mi_option_set_default(mi_option_purge_delay, 100);
    mi_option_set_default(mi_option_arena_purge_mult, 2);
    if (!mi_option_is_enabled(mi_option_allow_thp)) {
        (void)prctl(PR_SET_THP_DISABLE, 1, 0, 0, 0);
    }
}

typedef __builtin_va_list va_list;
#define va_start(v, l) __builtin_va_start(v, l)
#define va_end(v) __builtin_va_end(v)

extern int vsscanf(const char *s, const char *format, va_list ap);

__attribute__((weak))
int __isoc23_sscanf(const char *s, const char *format, ...) {
    va_list ap;
    va_start(ap, format);
    int ret = vsscanf(s, format, ap);
    va_end(ap);
    return ret;
}

extern long strtol(const char *s, char **end, int base);

/* C23 also reads a 0b prefix; aws-lc only calls it with base 10, where both agree. */
__attribute__((weak))
long __isoc23_strtol(const char *s, char **end, int base) {
    return strtol(s, end, base);
}
