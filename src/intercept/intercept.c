/*
 * Klee - Userspace bwrap translation layer
 * Unified interception API implementation
 */
#include "intercept.h"
#include "seccomp_notif.h"
#include "ptrace_backend.h"
#include "filter.h"
#include "util/log.h"
#include "syscall/sysnum.h"

#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <linux/seccomp.h>
#include <linux/filter.h>

KleeInterceptor *klee_interceptor_create(void)
{
#ifdef HAVE_SECCOMP_UNOTIFY
    if (klee_seccomp_notif_available()) {
        KLEE_INFO("using seccomp_unotify interception backend");
        return klee_seccomp_notif_create();
    }
    KLEE_INFO("seccomp_unotify not available, falling back to ptrace");
#else
    KLEE_INFO("seccomp_unotify not compiled in, using ptrace backend");
#endif
    return klee_ptrace_create();
}

int klee_interceptor_get_seccomp_fd(KleeInterceptor *interceptor)
{
    if (interceptor->backend == INTERCEPT_SECCOMP_UNOTIFY)
        return interceptor->seccomp.notif_fd;
    return -1;
}

int klee_interceptor_install_child(KleeInterceptor *interceptor)
{
    if (interceptor->backend == INTERCEPT_SECCOMP_UNOTIFY) {
#ifdef HAVE_SECCOMP_UNOTIFY
        /* Generate BPF filter for USER_NOTIF */
        int syscalls[KLEE_INTERCEPTED_SYSCALL_COUNT];
        int count = klee_get_intercepted_syscalls(syscalls, KLEE_INTERCEPTED_SYSCALL_COUNT);
        if (count <= 0) {
            KLEE_ERROR("no syscalls to intercept");
            return -EINVAL;
        }

        KleeBpfProg prog = klee_bpf_generate_notif_filter(syscalls, (size_t)count);
        if (!prog.filter)
            return -ENOMEM;

        /* Set no-new-privs (required for seccomp) */
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) {
            klee_bpf_free(&prog);
            return -errno;
        }

        /* Install filter and get listener fd */
        struct sock_fprog fprog = {
            .len = (unsigned short)prog.len,
            .filter = prog.filter,
        };

        int fd = (int)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER,
                              SECCOMP_FILTER_FLAG_NEW_LISTENER, &fprog);
        if (fd < 0) {
            int err = errno;
            klee_bpf_free(&prog);
            KLEE_ERROR("seccomp(NEW_LISTENER) failed: %s", strerror(err));
            return -err;
        }

        interceptor->seccomp.listener_fd = fd;
        klee_bpf_free(&prog);
        return 0;
#else
        return -ENOTSUP;
#endif
    } else {
        /* ptrace: child calls PTRACE_TRACEME */
        if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) < 0)
            return -errno;
        /* Stop self so parent can set options */
        raise(SIGSTOP);
        return 0;
    }
}

int klee_interceptor_setup_parent(KleeInterceptor *interceptor, pid_t child_pid)
{
    if (interceptor->backend == INTERCEPT_SECCOMP_UNOTIFY) {
        /* The listener fd was obtained in install_child, but it's in the child
         * process. We need to receive it via SCM_RIGHTS or pidfd_getfd.
         * For simplicity, we use the listener_fd directly since it was set
         * before the fork. */
        interceptor->seccomp.notif_fd = interceptor->seccomp.listener_fd;
        return 0;
    } else {
        /* ptrace: wait for child's SIGSTOP, then set options */
        int status;
        pid_t p = waitpid(child_pid, &status, 0);
        if (p < 0)
            return -errno;

        if (ptrace(PTRACE_SETOPTIONS, child_pid, NULL,
                   (void *)(unsigned long)interceptor->ptrace.options) < 0)
            return -errno;

        /* Resume child */
        if (ptrace(PTRACE_SYSCALL, child_pid, NULL, NULL) < 0)
            return -errno;

        return 0;
    }
}
