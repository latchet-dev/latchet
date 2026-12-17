// Use the default resolver, not the suffix router that sent the question to
// the tunnel. Each concurrent request owns its resolver state.
#include <resolv.h>
static inline int phone_resolve(const unsigned char *query, int count,
                                unsigned char *answer, int capacity) {
    struct __res_state state = {0};
    if (res_ninit(&state) != 0) return -1;
    int length = res_nsend(&state, query, count, answer, capacity);
    res_ndestroy(&state);
    return length;
}
