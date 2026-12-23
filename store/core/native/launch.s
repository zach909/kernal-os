# kos-core launch: put this process in the app sandbox, then become the app.
#
#   kos-core launch SPECFD ARGV0 [ARG...]        (the environment is passed on as it is)
#
# Python (kos/corelaunch.py) says WHAT may be read or written, as plain facts in a spec. This program
# decides everything else: the order, the rights each kind of path gets, the system calls that are
# refused, and that nothing starts if one step fails. The spec cannot ask for a weaker sandbox: it has
# no "skip" bit, and a bit or a kind this program does not know refuses the launch.
#
# The spec, little endian, no padding:
#    0  8 bytes   "KOSLNCH1"
#    8  u32       length of the whole spec; must be exactly what was read
#   12  u32       flags: bit 0 = the owner allowed the network. Any other bit: refused.
#   16  u32       the KOS kernel's id for this app, 0 = not on the KOS kernel
#   20  u32       status descriptor. It gets two u32, step and errno: 0, 0 when the sandbox is complete
#                 and the app is about to start; anything else is a failure. The kernel closes it when
#                 the app starts, so the app never has it.
#   24  u64 x 3   limits: open files, address space, largest file
#   48  u32       descriptor of the app's sealed image, or 0xffffffff for none (a trusted interpreter
#                 that runs a typed line has no image)
#   52  u32       number of path rules
#   56  32 bytes  SHA-256 the image must have (ignored when there is none)
#   88  u32 n, n bytes, NUL                  the program to start
#       then for each rule: u32 kind, u32 n, n bytes, NUL
#
# rbx = spec, r12 = one past its end, r13 = argv for the app, r14 = envp, for the whole launch.

.equ SPEC_MAX, 262144
.equ SPEC_FIXED, 88
.equ RULES_MAX, 1024
.equ PATH_LEN_MAX, 4095
.equ FLAG_NETWORK, 1

# What was being done when it failed. kos/corelaunch.py STEPS has the words; tests check they agree.
.equ STEP_SPEC, 1
.equ STEP_IMAGE_SEALS, 2
.equ STEP_IMAGE_HASH, 3
.equ STEP_LANDLOCK_MISSING, 4
.equ STEP_CONFINE, 5
.equ STEP_DROP_ROOT, 6
.equ STEP_NO_NEW_PRIVS, 7
.equ STEP_UNSHARE, 8
.equ STEP_LIMITS, 9
.equ STEP_LANDLOCK, 10
.equ STEP_SECCOMP, 11
.equ STEP_EXEC, 12

.section .rodata
spec_magic:
    .ascii  "KOSLNCH1"
# Rights by kind of path. The kind is the index; kind 0 does not exist.
.balign 8
rights_by_kind:
    .quad 0
    .quad FS_EXECUTE | FS_READ_FILE | FS_READ_DIR                                   # 1 read tree
    .quad FS_READ_FILE                                                              # 2 read file
    .quad FS_READ_FILE | FS_WRITE_FILE | FS_TRUNCATE                                # 3 write file
    .quad FS_READ_FILE | FS_WRITE_FILE | FS_TRUNCATE | FS_READ_DIR | FS_MAKE_REG | FS_MAKE_DIR      # 4 cache
    .quad FS_READ_FILE | FS_WRITE_FILE | FS_TRUNCATE | FS_READ_DIR | FS_MAKE_REG | FS_MAKE_DIR | FS_EXECUTE | FS_REMOVE_FILE | FS_REMOVE_DIR    # 5 compiler scratch
.equ KIND_MAX, 5

# seccomp, classic BPF: struct sock_filter { u16 code; u8 jt; u8 jf; u32 k }. The same program as
# kos/sandbox.py seccomp_program(); a test reads this table out of the binary and compares.
#   wrong architecture -> kill;  x32 numbers or a number on the list -> EPERM;  anything else -> allow
.macro BPF code jt jf k
    .short  \code
    .byte   \jt, \jf
    .long   \k
.endm
.equ DENY_COUNT, 15
.equ DENY_AT, 5 + DENY_COUNT + 1
.balign 8
.globl seccomp_filter
seccomp_filter:
    BPF     0x20, 0, 0, 4                           # load arch
    BPF     0x15, 1, 0, 0xC000003E                  # x86-64?
    BPF     0x06, 0, 0, 0x80000000                  # no: kill the process
    BPF     0x20, 0, 0, 0                           # load the system call number
    BPF     0x35, (DENY_AT - 5), 0, 0x40000000      # x32 range
    .set    deny_i, 0
    #       ptrace add_key request_key keyctl unshare perf_event_open setns process_vm_readv
    #       process_vm_writev kcmp bpf userfaultfd io_uring_setup io_uring_enter io_uring_register
    .irp    nr, 101, 248, 249, 250, 272, 298, 308, 310, 311, 312, 321, 323, 425, 426, 427
    BPF     0x15, (DENY_AT - (5 + deny_i + 1)), 0, \nr
    .set    deny_i, deny_i + 1
    .endr
    BPF     0x06, 0, 0, 0x7FFF0000                  # allow
    BPF     0x06, 0, 0, 0x00050001                  # EPERM
.globl seccomp_filter_end
seccomp_filter_end:
.if deny_i - DENY_COUNT
.error "DENY_COUNT does not match the list"
.endif

.section .bss
.balign 16
spec_buf:   .skip SPEC_MAX + 1
.balign 16
digest:     .skip 32
stat_buf:   .skip 144
scratch:    .skip 64                                # rlimit, ruleset attr, rule attr, sock_fprog

.section .data
status_fd:  .long -1

.text

# If the last system call failed, report this step and stop.
.macro CHECK step
    test    rax, rax
    jns     77f
    mov     edi, \step
    jmp     launch_failed
77:
.endm

cmd_launch:                                         # edi = argc, rsi = argv, rdx = envp
    cmp     edi, 4
    jb      usage
    lea     r13, [rsi + 24]
    mov     r14, rdx
    mov     rdi, qword ptr [rsi + 16]
    call    parse_fd
    test    eax, eax
    js      usage
    mov     r15d, eax

    # ---- read the spec, all of it, and no more than fits ----
    lea     rbx, [rip + spec_buf]
    xor     ebp, ebp
.Lspec_read:
    mov     edi, r15d
    lea     rsi, [rbx + rbp]
    mov     edx, SPEC_MAX + 1
    sub     edx, ebp
    jz      .Lspec_bad                              # longer than any spec may be
    mov     eax, SYS_read
    syscall
    cmp     rax, -EINTR
    je      .Lspec_read
    test    rax, rax
    js      .Lspec_bad
    jz      .Lspec_whole
    add     rbp, rax
    jmp     .Lspec_read
.Lspec_whole:
    mov     edi, r15d
    mov     eax, SYS_close
    syscall
    lea     r12, [rbx + rbp]

    # ---- check every byte of it before doing anything ----
    cmp     rbp, SPEC_FIXED
    jb      .Lspec_bad
    mov     rax, qword ptr [rbx]
    cmp     rax, qword ptr [rip + spec_magic]
    jne     .Lspec_bad
    mov     eax, dword ptr [rbx + 8]
    cmp     rax, rbp
    jne     .Lspec_bad
    mov     edi, dword ptr [rbx + 20]
    cmp     edi, 3                                  # never one of the app's 0, 1, 2; never negative
    jl      .Lspec_bad
    mov     esi, F_SETFD
    mov     edx, FD_CLOEXEC                         # the app must not inherit it
    mov     eax, SYS_fcntl
    syscall
    test    rax, rax
    js      .Lspec_bad
    mov     eax, dword ptr [rbx + 20]
    mov     dword ptr [rip + status_fd], eax        # from here on failures are reported there
    test    dword ptr [rbx + 12], ~FLAG_NETWORK
    jnz     .Lspec_bad
    cmp     dword ptr [rbx + 16], KOS_APP_MAX
    ja      .Lspec_bad
    cmp     dword ptr [rbx + 52], RULES_MAX
    ja      .Lspec_bad
    lea     rsi, [rbx + SPEC_FIXED]
    call    take_string                             # the program
    test    rax, rax
    jz      .Lspec_bad
    mov     ebp, dword ptr [rbx + 52]
.Lspec_rule:
    test    ebp, ebp
    jz      .Lspec_rules_done
    mov     rax, r12
    sub     rax, rsi
    cmp     rax, 4
    jb      .Lspec_bad
    mov     eax, dword ptr [rsi]
    dec     eax
    cmp     eax, KIND_MAX                           # 0 wraps to a huge number: refused too
    jae     .Lspec_bad
    add     rsi, 4
    call    take_string
    test    rax, rax
    jz      .Lspec_bad
    cmp     byte ptr [rax], '/'                     # rules are absolute paths
    jne     .Lspec_bad
    dec     ebp
    jmp     .Lspec_rule
.Lspec_rules_done:
    cmp     rsi, r12                                # nothing may follow the last rule
    je      .Lspec_ok
.Lspec_bad:
    mov     edi, STEP_SPEC
    mov     rax, -EINVAL
    jmp     launch_failed
.Lspec_ok:

    # ---- the image that is about to run is the image that was approved ----
    mov     ebp, dword ptr [rbx + 48]
    cmp     ebp, -1
    je      .Limage_done
    mov     edi, ebp
    mov     esi, F_GET_SEALS
    xor     edx, edx
    mov     eax, SYS_fcntl
    syscall
    CHECK   STEP_IMAGE_SEALS
    and     eax, ALL_SEALS
    cmp     eax, ALL_SEALS
    je      1f
    mov     edi, STEP_IMAGE_SEALS
    mov     rax, -EINVAL
    jmp     launch_failed
1:  mov     edi, ebp
    lea     rsi, [rip + digest]
    call    sha256_fd
    CHECK   STEP_IMAGE_HASH
    movdqu  xmm0, xmmword ptr [rip + digest]
    movdqu  xmm1, xmmword ptr [rbx + 56]
    movdqu  xmm2, xmmword ptr [rip + digest + 16]
    movdqu  xmm3, xmmword ptr [rbx + 72]
    pcmpeqb xmm0, xmm1
    pcmpeqb xmm2, xmm3
    pand    xmm0, xmm2
    pmovmskb eax, xmm0
    cmp     eax, 0xFFFF
    je      .Limage_done
    mov     edi, STEP_IMAGE_HASH
    mov     rax, -EINVAL
    jmp     launch_failed
.Limage_done:

    # ---- which Landlock does this kernel have? none: no launch ----
    xor     edi, edi
    xor     esi, esi
    mov     edx, LANDLOCK_CREATE_RULESET_VERSION
    mov     eax, SYS_landlock_create_ruleset
    syscall
    CHECK   STEP_LANDLOCK_MISSING
    test    eax, eax
    jnz     1f
    mov     edi, STEP_LANDLOCK_MISSING
    mov     rax, -EINVAL
    jmp     launch_failed
1:  mov     r15d, eax                               # r15 = Landlock ABI, until the ruleset is made

    # ---- the KOS kernel first: nothing below can undo it ----
    mov     esi, dword ptr [rbx + 16]
    test    esi, esi
    jz      1f
    mov     edi, PR_KOS_CONFINE
    call    prctl0
    CHECK   STEP_CONFINE
1:
    # ---- never root ----
    mov     eax, SYS_geteuid
    syscall
    test    eax, eax
    jnz     1f
    xor     edi, edi
    xor     esi, esi
    mov     eax, SYS_setgroups
    syscall
    CHECK   STEP_DROP_ROOT
    mov     edi, NOBODY
    mov     esi, NOBODY
    mov     edx, NOBODY
    mov     eax, SYS_setresgid
    syscall
    CHECK   STEP_DROP_ROOT
    mov     edi, NOBODY
    mov     esi, NOBODY
    mov     edx, NOBODY
    mov     eax, SYS_setresuid
    syscall
    CHECK   STEP_DROP_ROOT
1:
    mov     edi, PR_SET_NO_NEW_PRIVS
    mov     esi, 1
    call    prctl0
    CHECK   STEP_NO_NEW_PRIVS

    # ---- own user, IPC and host name; no network unless the owner allowed it ----
    mov     edi, CLONE_NEWUSER | CLONE_NEWIPC | CLONE_NEWUTS
    test    dword ptr [rbx + 12], FLAG_NETWORK
    jnz     1f
    or      edi, CLONE_NEWNET
1:  mov     eax, SYS_unshare
    syscall
    CHECK   STEP_UNSHARE

    mov     edi, 077
    mov     eax, SYS_umask
    syscall

    # ---- limits ----
    mov     edi, RLIMIT_CORE
    xor     esi, esi
    call    limit
    mov     edi, RLIMIT_NOFILE
    mov     rsi, qword ptr [rbx + 24]
    call    limit
    mov     edi, RLIMIT_AS
    mov     rsi, qword ptr [rbx + 32]
    call    limit
    mov     edi, RLIMIT_FSIZE
    mov     rsi, qword ptr [rbx + 40]
    call    limit

    # ---- Landlock: everything this kernel can refuse is refused, then the rules open paths ----
    mov     eax, FS_ABI1                            # rbp = the rights this kernel handles
    cmp     r15d, 2
    jb      1f
    or      eax, FS_REFER
1:  cmp     r15d, 3
    jb      1f
    or      eax, FS_TRUNCATE
1:  cmp     r15d, 5
    jb      1f
    or      eax, FS_IOCTL_DEV
1:  mov     ebp, eax
    lea     rdi, [rip + scratch]
    mov     qword ptr [rdi], rbp
    mov     qword ptr [rdi + 8], 0
    mov     qword ptr [rdi + 16], 0
    mov     esi, 8                                  # size of the attribute this ABI knows
    cmp     r15d, 4
    jb      2f
    mov     esi, 16
    test    dword ptr [rbx + 12], FLAG_NETWORK
    jnz     1f
    mov     qword ptr [rdi + 8], NET_BIND_CONNECT_TCP
1:  cmp     r15d, 6
    jb      2f
    mov     esi, 24
    mov     qword ptr [rdi + 16], SCOPE_ABSTRACT_UNIX_SIGNAL
2:  xor     edx, edx
    mov     eax, SYS_landlock_create_ruleset
    syscall
    CHECK   STEP_LANDLOCK
    mov     r15d, eax                               # r15 = the ruleset, from here on

    # The strings were checked above, so this walk cannot leave the spec.
    mov     eax, dword ptr [rbx + SPEC_FIXED]
    lea     r12, [rbx + rax + SPEC_FIXED + 5]       # r12 = next rule
.Lrule:
    dec     dword ptr [rbx + 52]
    js      .Lrules_done
    lea     rdi, [r12 + 8]
    mov     esi, O_PATH_CLOEXEC
    xor     edx, edx
    mov     eax, SYS_open
    syscall
    test    rax, rax
    js      .Lrule_next                             # a path that is not there just stays closed
    mov     dword ptr [rip + scratch + 8], eax      # struct landlock_path_beneath_attr.parent_fd
    mov     edi, eax
    lea     rsi, [rip + stat_buf]
    mov     eax, SYS_fstat
    syscall
    CHECK   STEP_LANDLOCK
    mov     eax, dword ptr [r12]                    # kind, 1..KIND_MAX
    lea     rcx, [rip + rights_by_kind]
    mov     rcx, qword ptr [rcx + rax*8]
    and     rcx, rbp
    mov     eax, dword ptr [rip + stat_buf + ST_MODE]
    and     eax, S_IFMT
    cmp     eax, S_IFDIR
    je      1f
    and     rcx, FS_FILE_ONLY
1:  mov     qword ptr [rip + scratch], rcx          # .allowed_access
    mov     edi, r15d
    mov     esi, LANDLOCK_RULE_PATH_BENEATH
    lea     rdx, [rip + scratch]
    xor     r10d, r10d
    mov     eax, SYS_landlock_add_rule
    syscall
    CHECK   STEP_LANDLOCK
    mov     edi, dword ptr [rip + scratch + 8]
    mov     eax, SYS_close
    syscall
.Lrule_next:
    mov     eax, dword ptr [r12 + 4]
    lea     r12, [r12 + rax + 9]
    jmp     .Lrule
.Lrules_done:
    mov     edi, r15d
    xor     esi, esi
    mov     eax, SYS_landlock_restrict_self
    syscall
    CHECK   STEP_LANDLOCK
    mov     edi, r15d
    mov     eax, SYS_close
    syscall

    # ---- seccomp last: it refuses calls the steps above needed ----
    lea     rdx, [rip + scratch]                    # struct sock_fprog
    mov     qword ptr [rdx], (seccomp_filter_end - seccomp_filter) / 8
    lea     rax, [rip + seccomp_filter]
    mov     qword ptr [rdx + 8], rax
    mov     edi, PR_SET_SECCOMP
    mov     esi, SECCOMP_MODE_FILTER
    xor     r10d, r10d
    xor     r8d, r8d
    mov     eax, SYS_prctl
    syscall
    CHECK   STEP_SECCOMP

    # Everything holds: say so (step 0), then become the app. Silence is never read as success.
    lea     rsi, [rip + scratch]
    mov     qword ptr [rsi], 0
    mov     edi, dword ptr [rip + status_fd]
    mov     edx, 8
    mov     eax, SYS_write
    syscall
    CHECK   STEP_EXEC
    lea     rdi, [rbx + SPEC_FIXED + 4]
    mov     rsi, r13
    mov     rdx, r14
    mov     eax, SYS_execve
    syscall
    mov     edi, STEP_EXEC                          # execve only comes back when it failed

# edi = step, rax = -errno. Report and end. Never returns, so no path continues half confined.
launch_failed:
    neg     eax
    lea     rsi, [rip + scratch]
    mov     dword ptr [rsi], edi
    mov     dword ptr [rsi + 4], eax
    mov     edi, dword ptr [rip + status_fd]
    test    edi, edi
    js      refuse
    mov     edx, 8
    mov     eax, SYS_write
    syscall
    jmp     exit_refused

# prctl(edi, rsi, 0, 0, 0)
prctl0:
    xor     edx, edx
    xor     r10d, r10d
    xor     r8d, r8d
    mov     eax, SYS_prctl
    syscall
    ret

# setrlimit(edi, soft = hard = rsi), or the launch fails
limit:
    lea     rax, [rip + scratch]
    mov     qword ptr [rax], rsi
    mov     qword ptr [rax + 8], rsi
    mov     rsi, rax
    mov     eax, SYS_setrlimit
    syscall
    CHECK   STEP_LIMITS
    ret

# At rsi: u32 n, n bytes, NUL. r12 = end of the spec. 1 <= n <= PATH_LEN_MAX and no NUL inside.
# Returns rax = the string and rsi = what follows it, or rax = 0.
take_string:
    mov     rax, r12
    sub     rax, rsi
    cmp     rax, 4
    jb      .Lno_string
    sub     rax, 4                                  # bytes left after the length
    mov     ecx, dword ptr [rsi]
    lea     edx, [rcx - 1]
    cmp     edx, PATH_LEN_MAX
    jae     .Lno_string                             # 0 wraps to a huge number: refused too
    cmp     rax, rcx                                # needs n + 1 bytes
    jbe     .Lno_string
    lea     rax, [rsi + 4]
    lea     rsi, [rax + rcx]
    cmp     byte ptr [rsi], 0
    jne     .Lno_string
    mov     rdx, rax
1:  cmp     byte ptr [rdx], 0
    je      2f
    inc     rdx
    jmp     1b
2:  cmp     rdx, rsi                                # the first NUL must be the last byte
    jne     .Lno_string
    inc     rsi
    ret
.Lno_string:
    xor     eax, eax
    ret
