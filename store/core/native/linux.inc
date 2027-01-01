# Linux numbers kos-core uses. x86-64 system calls: arch/x86/entry/syscalls/syscall_64.tbl.
# These are kernel ABI and never change.

.equ SYS_read, 0
.equ SYS_write, 1
.equ SYS_open, 2
.equ SYS_close, 3
.equ SYS_fstat, 5
.equ SYS_poll, 7
.equ SYS_mmap, 9
.equ SYS_munmap, 11
.equ SYS_rt_sigaction, 13
.equ SYS_ioctl, 16
.equ SYS_pread64, 17
.equ SYS_nanosleep, 35
.equ SYS_sendto, 44
.equ SYS_recvfrom, 45
.equ SYS_recvmsg, 47
.equ SYS_getsockopt, 55
.equ SYS_fork, 57
.equ SYS_execve, 59
.equ SYS_exit, 60
.equ SYS_restart_syscall, 219
.equ SYS_exit_group, 231
.equ SYS_clock_gettime, 228
.equ SYS_openat, 257
.equ SYS_newfstatat, 262
.equ SYS_unlinkat, 263
.equ SYS_renameat, 264
.equ SYS_accept4, 288
.equ SYS_getrandom, 318
.equ SYS_fcntl, 72
.equ SYS_flock, 73
.equ SYS_fsync, 74
.equ SYS_readlink, 89
.equ SYS_fchown, 93
.equ SYS_umask, 95
.equ SYS_getuid, 102
.equ SYS_geteuid, 107
.equ SYS_setgroups, 116
.equ SYS_setresuid, 117
.equ SYS_setresgid, 119
.equ SYS_getsid, 124
.equ SYS_mlock, 149
.equ SYS_prctl, 157
.equ SYS_setrlimit, 160
.equ SYS_unshare, 272
.equ SYS_landlock_create_ruleset, 444
.equ SYS_landlock_add_rule, 445
.equ SYS_landlock_restrict_self, 446

.equ ENOENT, 2
.equ EINTR, 4
.equ EAGAIN, 11
.equ EINVAL, 22
.equ E2BIG, 7

.equ POLLIN, 1
.equ SIGHUP, 1
.equ SIGINT, 2
.equ SIGQUIT, 3
.equ SIGPIPE, 13
.equ SOL_SOCKET, 1
.equ SCM_RIGHTS, 1
.equ SO_PEERCRED, 17
.equ MSG_CTRUNC, 8
.equ MSG_TRUNC, 0x20
.equ MSG_DONTWAIT, 0x40
.equ MSG_NOSIGNAL, 0x4000

.equ O_WRONLY, 1
.equ O_RDWR, 2
.equ O_CREAT, 0x40
.equ O_EXCL, 0x80
.equ O_APPEND, 0x400
.equ O_NONBLOCK, 0x800
.equ O_DIRECTORY, 0x10000
.equ O_NOFOLLOW, 0x20000
.equ O_CLOEXEC, 0x80000
.equ AT_SYMLINK_NOFOLLOW, 0x100
.equ LOCK_EX, 2
.equ LOCK_NB, 4
.equ CLOCK_MONOTONIC, 1
.equ CLOCK_BOOTTIME, 7
.equ O_PATH_CLOEXEC, 0x200000 | 0x80000
.equ F_SETFD, 2
.equ FD_CLOEXEC, 1
.equ F_GET_SEALS, 1034
.equ ALL_SEALS, 0xF                     # SEAL | SHRINK | GROW | WRITE

.equ TCGETS, 0x5401
.equ TCSETS, 0x5402
.equ TCSETSF, 0x5404
.equ TCFLSH, 0x540B
.equ TIOCGWINSZ, 0x5413

.equ PROT_READ, 1
.equ PROT_WRITE, 2
.equ MAP_PRIVATE, 2
.equ MAP_ANONYMOUS, 0x20

.equ PR_SET_DUMPABLE, 4
.equ PR_SET_SECCOMP, 22
.equ PR_SET_NO_NEW_PRIVS, 38
.equ PR_KOS_CONFINE, 0x4B4F5302         # kernel/patches/0001-kos-lsm.patch
.equ KOS_APP_MAX, 0x3FFFFFFF
.equ SECCOMP_MODE_STRICT, 1
.equ SECCOMP_MODE_FILTER, 2

.equ CLONE_NEWUTS, 0x04000000
.equ CLONE_NEWIPC, 0x08000000
.equ CLONE_NEWUSER, 0x10000000
.equ CLONE_NEWNET, 0x40000000

.equ RLIMIT_FSIZE, 1
.equ RLIMIT_CORE, 4
.equ RLIMIT_NOFILE, 7
.equ RLIMIT_AS, 9

.equ NOBODY, 65534

.equ ST_MODE, 24                        # offset of st_mode in struct stat
.equ ST_INO, 8
.equ ST_NLINK, 16
.equ ST_UID, 28
.equ ST_GID, 32
.equ ST_SIZE, 48
.equ S_IFMT, 0xF000
.equ S_IFREG, 0x8000
.equ S_IFDIR, 0x4000

# Landlock rights (include/uapi/linux/landlock.h)
.equ FS_EXECUTE, 1 << 0
.equ FS_WRITE_FILE, 1 << 1
.equ FS_READ_FILE, 1 << 2
.equ FS_READ_DIR, 1 << 3
.equ FS_REMOVE_DIR, 1 << 4
.equ FS_REMOVE_FILE, 1 << 5
.equ FS_MAKE_DIR, 1 << 7
.equ FS_MAKE_REG, 1 << 8
.equ FS_ABI1, (1 << 13) - 1
.equ FS_REFER, 1 << 13                  # ABI 2
.equ FS_TRUNCATE, 1 << 14               # ABI 3
.equ FS_IOCTL_DEV, 1 << 15              # ABI 5
.equ FS_FILE_ONLY, FS_EXECUTE | FS_WRITE_FILE | FS_READ_FILE | FS_TRUNCATE | FS_IOCTL_DEV
.equ NET_BIND_CONNECT_TCP, 3            # ABI 4
.equ SCOPE_ABSTRACT_UNIX_SIGNAL, 3      # ABI 6
.equ LANDLOCK_CREATE_RULESET_VERSION, 1
.equ LANDLOCK_RULE_PATH_BENEATH, 1
