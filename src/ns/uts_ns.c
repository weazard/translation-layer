/*
 * Klee - Userspace bwrap translation layer
 * UTS namespace implementation
 */
#include "ns/uts_ns.h"
#include "util/log.h"

#include <stdlib.h>
#include <string.h>

void klee_uts_set_hostname(KleeSandbox *sb, const char *hostname)
{
    if (!sb || !hostname)
        return;
    free(sb->hostname);
    sb->hostname = strdup(hostname);
    KLEE_DEBUG("uts: hostname set to '%s'", hostname);
}

const char *klee_uts_get_hostname(const KleeSandbox *sb)
{
    return sb ? sb->hostname : NULL;
}
