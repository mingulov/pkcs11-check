"""Linux software fixture uses a default-deny syscall policy after namespace setup."""


class FixtureUnavailableError(RuntimeError):
    """The approved isolation or fixture could not be established."""


# Default deny, not a blacklist of known dangerous calls. This worker has one
# thread and no nested processes. Its isolated root contains only approved read-only fixtures.
SYSCALLS = """read pread64 write writev close fstat newfstatat statx lseek
openat access faccessat faccessat2 readlink readlinkat getdents64
mmap mprotect munmap mremap madvise brk getrandom clock_gettime gettimeofday time
getpid gettid getuid geteuid getgid getegid futex futex_waitv sched_getaffinity
rt_sigaction rt_sigprocmask rt_sigreturn sigaltstack restart_syscall
getrusage uname exit exit_group""".split()
