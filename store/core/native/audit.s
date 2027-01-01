# kos-core audit DIR: add one decision to the authorization log, DIR/audit.log.
#
# The request comes on stdin. All of it is read and checked before the log is touched. Little endian:
#
#   at 0 "KOSAUDIT"   8 u32 whole length   12 u32 flags (1 = there is a key)   16 key (32, or zeros)
#   48 three texts: action, target, outcome. Each is a u32 count and that many 32-bit code points.
#
# Status 0 = it is in the log, 126 = it is not. admin.s writes its own lines through audit_write too.
#
# Each line is JSON and holds to the one before it (kos/auth.py AuditLog, which also checks the log):
#   {"t":SECONDS,"action":"A","target":"T","outcome":"O","p":"P","h":"H","m":"M"}
#   P = the H of the line before, or 64 zeros
#   H = SHA-256 of P, a new line and {"action":"A","outcome":"O","t":SECONDS,"target":"T"}
#   M = HMAC(key, H), only when there is a key: the line was written while the password was known
# A text is written as Python's json.dumps writes it, so that both give the same H. So nothing in a text can end it.

.equ AUD_NAME_MAX, 240                  # characters of an action or an outcome
.equ AUD_TARGET_MAX, 16384
.equ AUD_ESCAPED, 12                    # bytes the longest character takes
.equ AUD_FIXED, 48
.equ AUD_TAIL, 4096
.equ AUD_WAIT_MS, 5000                  # for another program that is writing
.equ AUD_ROOM, 2 * AUD_NAME_MAX * AUD_ESCAPED + AUD_TARGET_MAX * AUD_ESCAPED + 384

# What may still be asked of the kernel by audit, throttle and admin after this: files and sockets by name, but nothing
# is started, nothing connected, no other process touched, no memory made executable.
.equ ADMIN_CALLS, 27
.section .rodata
.balign 8
admin_filter:
    BPF     0x20, 0, 0, 4                           # load arch
    BPF     0x15, 0, ADMIN_CALLS + 1, 0xC000003E    # x86-64?
    BPF     0x20, 0, 0, 0                           # load the system call number
    .set    admin_i, 0
    .irp    nr, SYS_read, SYS_write, SYS_open, SYS_close, SYS_fstat, SYS_poll, SYS_pread64, SYS_nanosleep, SYS_sendto, SYS_recvfrom, SYS_getsockopt, SYS_flock, SYS_fsync, SYS_readlink, SYS_fchown, SYS_getuid, SYS_geteuid, SYS_getsid, SYS_restart_syscall, SYS_clock_gettime, SYS_exit_group, SYS_openat, SYS_newfstatat, SYS_unlinkat, SYS_renameat, SYS_accept4, SYS_getrandom
    BPF     0x15, (ADMIN_CALLS - admin_i), 0, \nr
    .set    admin_i, admin_i + 1
    .endr
    BPF     0x06, 0, 0, 0x80000000                  # kill the process
    BPF     0x06, 0, 0, 0x7FFF0000                  # allow
admin_filter_end:
.if admin_i - ADMIN_CALLS
.error "ADMIN_CALLS does not match the list"
.endif

word_audit:     .asciz "audit"
aud_name:       .asciz "audit.log"
magic_audit:    .ascii "KOSAUDIT"
TEXT aud_f1     "\n{\"action\":\""                  # what is hashed
TEXT aud_f2     "\",\"outcome\":\""
TEXT aud_f3     "\",\"t\":"
TEXT aud_f4     ",\"target\":\""
TEXT aud_f5     "\"}"
TEXT aud_l1     "{\"t\":"                           # the line
TEXT aud_l2     ",\"action\":\""
TEXT aud_l3     "\",\"target\":\""
TEXT aud_l4     "\",\"outcome\":\""
TEXT aud_l5     "\",\"p\":\""
TEXT aud_l6     "\",\"h\":\""
TEXT aud_l7     "\",\"m\":\""
TEXT aud_l8     "\"}\n"

.section .bss
.balign 16
aud_key:        .skip 8                             # where the key is, or 0
aud_dir:        .skip 8                             # the folder's name
aud_action:     .skip 8                             # each text as it is written: where, and how long
aud_action_n:   .skip 8
aud_target:     .skip 8
aud_target_n:   .skip 8
aud_outcome:    .skip 8
aud_outcome_n:  .skip 8
aud_until:      .skip 8
aud_times:      .skip 16                            # struct timespec
adm_prog:       .skip 16                            # struct sock_fprog
aud_stat:       .skip 144                           # struct stat, of the file
aud_stat_dir:   .skip 144                           # and of the folder, or of what has the name now
aud_stamp:      .skip 32
aud_stamp_n:    .skip 8
aud_tail:       .skip AUD_TAIL
aud_action_text: .skip AUD_NAME_MAX * AUD_ESCAPED
aud_outcome_text: .skip AUD_NAME_MAX * AUD_ESCAPED
aud_target_text: .skip AUD_TARGET_MAX * AUD_ESCAPED
.balign 16
aud_digest:     .skip 32
aud_mac:        .skip 32
aud_facts:      .skip AUD_ROOM + MSG_TAIL
aud_line:       .skip AUD_ROOM
.balign 16
                .skip MSG_HEAD
aud_hash:       .skip 64 + MSG_TAIL

# Append a fixed text at rdi
.macro CAT name
    lea     rsi, [rip + \name]
    mov     ecx, \name\()_len
    rep movsb
.endm
# Append the text that \name and \name_n hold
.macro CATV name
    mov     rsi, qword ptr [rip + \name]
    mov     rcx, qword ptr [rip + \name\()_n]
    rep movsb
.endm

.text
cmd_audit:                                          # rdi = the folder
    mov     qword ptr [rip + aud_dir], rdi
    call    begin_check
    cmp     rbp, AUD_FIXED
    jb      check_refused
    mov     rax, qword ptr [rbx]
    cmp     rax, qword ptr [rip + magic_audit]
    jne     check_refused
    mov     eax, dword ptr [rbx + 12]
    cmp     eax, 1
    ja      check_refused
    jb      1f
    lea     rcx, [rbx + 16]
    mov     qword ptr [rip + aud_key], rcx
1:  lea     r15, [rbx + AUD_FIXED]
    add     rbp, rbx                                # rbp = the end of the request
    call    take_audit_name
    jc      check_refused
    lea     rdi, [rip + aud_action_text]
    mov     qword ptr [rip + aud_action], rdi
    call    escape
    jc      check_refused
    mov     qword ptr [rip + aud_action_n], rax
    call    take_audit_target
    jc      check_refused
    call    take_audit_name
    jc      check_refused
    lea     rdi, [rip + aud_outcome_text]
    mov     qword ptr [rip + aud_outcome], rdi
    call    escape
    jc      check_refused
    mov     qword ptr [rip + aud_outcome_n], rax
    cmp     r15, rbp
    jne     check_refused
    call    admin_confine
    call    audit_write
    test    rax, rax
    js      check_refused
    jmp     check_yes

# Enter admin_filter. A Ctrl-C of the terminal does not keep a line, or a wrong password, from being written.
admin_confine:
    mov     edi, SIGINT
    call    ignore_signal
    mov     edi, SIGQUIT
    call    ignore_signal
    mov     edi, PR_SET_NO_NEW_PRIVS
    mov     esi, 1
    call    prctl0
    test    rax, rax
    js      refuse
    lea     rdx, [rip + adm_prog]
    mov     qword ptr [rdx], ADMIN_CALLS + 5
    lea     rax, [rip + admin_filter]
    mov     qword ptr [rdx + 8], rax
    mov     edi, PR_SET_SECCOMP
    mov     esi, SECCOMP_MODE_FILTER
    xor     r10d, r10d
    xor     r8d, r8d
    mov     eax, SYS_prctl
    syscall
    test    rax, rax
    js      refuse
    ret

# ---- the texts -----------------------------------------------------------------------------------

# The next text at r15, where the request ends at rbp: rsi = its characters, ecx = how many, r15 = what follows.
# CF set if it does not fit, or is longer than edx.
take_audit_name:
    mov     edx, AUD_NAME_MAX
take_text:
    mov     rax, rbp
    sub     rax, r15
    cmp     rax, 4
    jb      1f
    mov     ecx, dword ptr [r15]
    cmp     ecx, edx
    ja      1f
    sub     rax, 4
    shr     rax, 2
    cmp     rax, rcx
    jb      1f
    lea     rsi, [r15 + 4]
    lea     r15, [rsi + rcx*4]
    clc
    ret
1:  stc
    ret

# The next text is the target of the line. CF as above. rsi and ecx are left as take_text gives them.
take_audit_target:
    mov     edx, AUD_TARGET_MAX
    call    take_text
    jc      1f
    push    rsi
    push    rcx
    lea     rdi, [rip + aud_target_text]
    mov     qword ptr [rip + aud_target], rdi
    call    escape
    mov     qword ptr [rip + aud_target_n], rax
    pop     rcx
    pop     rsi
1:  ret

# The ecx characters at rsi as the inside of a JSON string at rdi; rax = its length. CF set if one is no character.
escape:
    push    rdi
    jmp     8f
1:  mov     eax, dword ptr [rsi]
    add     rsi, 4
    dec     ecx
    cmp     eax, '"'
    je      3f
    cmp     eax, '\\'
    je      3f
    lea     edx, [rax - ' ']
    cmp     edx, '~' - ' '
    ja      2f
    mov     byte ptr [rdi], al
    inc     rdi
    jmp     8f
2:  mov     edx, 'b'
    cmp     eax, 8
    je      4f
    mov     edx, 't'
    cmp     eax, 9
    je      4f
    mov     edx, 'n'
    cmp     eax, 10
    je      4f
    mov     edx, 'f'
    cmp     eax, 12
    je      4f
    mov     edx, 'r'
    cmp     eax, 13
    je      4f
    cmp     eax, 0x10000
    jb      5f
    cmp     eax, 0x10FFFF
    ja      9f
    sub     eax, 0x10000                            # two halves
    push    rax
    shr     eax, 10
    add     eax, 0xD800
    call    put_half
    pop     rax
    and     eax, 0x3FF
    add     eax, 0xDC00
5:  call    put_half
    jmp     8f
3:  mov     edx, eax
4:  mov     byte ptr [rdi], '\\'
    mov     byte ptr [rdi + 1], dl
    add     rdi, 2
8:  test    ecx, ecx
    jnz     1b
    pop     rdx
    mov     rax, rdi
    sub     rax, rdx
    clc
    ret
9:  pop     rdx
    stc
    ret

put_half:                                              # \u and eax in four digits
    mov     word ptr [rdi], '\\' | 'u' << 8
    lea     r8, [rip + hexdigits]
    .irp    i, 5, 4, 3, 2
    mov     edx, eax
    and     edx, 15
    mov     dl, byte ptr [r8 + rdx]
    mov     byte ptr [rdi + \i], dl
    shr     eax, 4
    .endr
    add     rdi, 6
    ret

# rax in digits at rdi, which then is what follows them.
put_digits:
    mov     r8d, 10
    xor     ecx, ecx
1:  xor     edx, edx
    div     r8
    add     edx, '0'
    push    rdx
    inc     ecx
    test    rax, rax
    jnz     1b
2:  pop     rdx
    mov     byte ptr [rdi], dl
    inc     rdi
    dec     ecx
    jnz     2b
    ret

# ---- time ----------------------------------------------------------------------------------------

now_ms:                                             # of clock edi, in rax
    lea     rsi, [rip + aud_times]
    mov     eax, SYS_clock_gettime
    syscall
    mov     rax, qword ptr [rip + aud_times + 8]
    xor     edx, edx
    mov     ecx, 1000000
    div     rcx
    imul    rcx, qword ptr [rip + aud_times], 1000
    add     rax, rcx
    ret

# rax milliseconds as seconds at rdi, as Python writes the number: 12.0, 12.05, 12.345
put_seconds:
    xor     edx, edx
    mov     ecx, 1000
    div     rcx
    push    rdx
    call    put_digits
    pop     rax
    mov     byte ptr [rdi], '.'
    add     rdi, 4
    mov     r8d, 10
    .irp    i, 1, 2, 3
    xor     edx, edx
    div     r8d
    add     edx, '0'
    mov     byte ptr [rdi - \i], dl
    .endr
    cmp     byte ptr [rdi - 1], '0'
    jne     1f
    dec     rdi
    cmp     byte ptr [rdi - 1], '0'
    jne     1f
    dec     rdi
1:  ret

# ---- files in KOS's state ------------------------------------------------------------------------

# Open the folder named at aud_dir: rax = it, or -errno
open_folder:
    mov     rdi, qword ptr [rip + aud_dir]
    mov     esi, O_DIRECTORY | O_CLOEXEC
    xor     edx, edx
    mov     eax, SYS_open
    syscall
    ret

close_fd:                                           # edi
    mov     eax, SYS_close
    syscall
    ret

# Is the open file edi, in folder esi, a plain file with one name? If root made it, give it to the user the folder
# belongs to, as kos/paths.py hand_over does. Its struct stat is in aud_stat. rax = 0, or less.
hand_over:
    push    rbx
    push    rbp
    mov     ebx, edi
    mov     ebp, esi
    lea     rsi, [rip + aud_stat]
    mov     eax, SYS_fstat
    syscall
    test    rax, rax
    js      9f
    mov     eax, dword ptr [rip + aud_stat + ST_MODE]
    and     eax, S_IFMT
    cmp     eax, S_IFREG
    jne     8f
    cmp     qword ptr [rip + aud_stat + ST_NLINK], 1
    ja      8f
    mov     eax, SYS_geteuid
    syscall
    test    eax, eax
    jnz     7f
    mov     edi, ebp
    lea     rsi, [rip + aud_stat_dir]
    mov     eax, SYS_fstat
    syscall
    test    rax, rax
    js      9f
    mov     esi, dword ptr [rip + aud_stat_dir + ST_UID]
    test    esi, esi
    jz      7f
    cmp     esi, NOBODY
    je      7f
    cmp     dword ptr [rip + aud_stat + ST_UID], 0
    jne     7f
    cmp     qword ptr [rip + aud_stat + ST_NLINK], 1
    jne     7f
    mov     edi, ebx
    mov     edx, dword ptr [rip + aud_stat_dir + ST_GID]
    mov     eax, SYS_fchown
    syscall
    jmp     9f
7:  xor     eax, eax
    jmp     9f
8:  mov     rax, -1
9:  pop     rbp
    pop     rbx
    ret

# rdx bytes at rsi to the file edi: rax = 0, or less
write_all:
    test    rdx, rdx
    jz      2f
1:  mov     eax, SYS_write
    syscall
    cmp     rax, -EINTR
    je      1b
    test    rax, rax
    js      3f
    add     rsi, rax
    sub     rdx, rax
    jnz     1b
2:  xor     eax, eax
3:  ret

# ---- the log -------------------------------------------------------------------------------------

# The log, open and locked, and surely the file that has the name now (`kos optimize` puts a new one there).
# rax = it, or less. No link is followed: root writes here too, and the folder can be the owner's.
audit_open:
    push    rbx
    push    r12
    push    r13
    mov     edi, CLOCK_MONOTONIC
    call    now_ms
    add     rax, AUD_WAIT_MS
    mov     qword ptr [rip + aud_until], rax
.Laud_again:
    call    open_folder
    test    rax, rax
    js      .Laud_out
    mov     r13d, eax                               # r13 = the folder
    mov     edi, eax
    lea     rsi, [rip + aud_name]
    mov     edx, O_RDWR | O_APPEND | O_CREAT | O_CLOEXEC | O_NOFOLLOW
    mov     r10d, 0600
    mov     eax, SYS_openat
    syscall
    mov     rbx, rax                                # rbx = the answer
    test    rax, rax
    js      .Laud_folder
    mov     r12d, eax                               # r12 = the log
    mov     edi, eax
    mov     esi, r13d
    call    hand_over
    mov     rbx, rax
    test    rax, rax
    js      .Laud_close
.Laud_lock:
    mov     edi, r12d
    mov     esi, LOCK_EX | LOCK_NB
    mov     eax, SYS_flock
    syscall
    mov     rbx, rax
    test    rax, rax
    jz      .Laud_locked
    cmp     rax, -EINTR
    je      .Laud_lock
    cmp     rax, -EAGAIN
    jne     .Laud_close
    call    .Laud_late
    jc      .Laud_close
    mov     qword ptr [rip + aud_times], 0
    mov     qword ptr [rip + aud_times + 8], 5000000
    lea     rdi, [rip + aud_times]
    xor     esi, esi
    mov     eax, SYS_nanosleep
    syscall
    jmp     .Laud_lock
.Laud_locked:
    mov     edi, r13d
    lea     rsi, [rip + aud_name]
    lea     rdx, [rip + aud_stat_dir]
    mov     r10d, AT_SYMLINK_NOFOLLOW
    mov     eax, SYS_newfstatat
    syscall
    test    rax, rax
    js      1f
    mov     rax, qword ptr [rip + aud_stat_dir]
    cmp     rax, qword ptr [rip + aud_stat]
    jne     1f
    mov     rax, qword ptr [rip + aud_stat_dir + ST_INO]
    cmp     rax, qword ptr [rip + aud_stat + ST_INO]
    jne     1f
    mov     ebx, r12d
    jmp     .Laud_folder
1:  mov     edi, r12d                               # another file by now
    call    close_fd
    mov     edi, r13d
    call    close_fd
    call    .Laud_late
    jnc     .Laud_again
    mov     rbx, -EAGAIN
    jmp     .Laud_ret
.Laud_close:
    mov     edi, r12d
    call    close_fd
.Laud_folder:
    mov     edi, r13d
    call    close_fd
.Laud_ret:
    mov     rax, rbx
.Laud_out:
    pop     r13
    pop     r12
    pop     rbx
    ret

.Laud_late:                                         # CF set when it has taken too long
    mov     edi, CLOCK_MONOTONIC
    call    now_ms
    cmp     qword ptr [rip + aud_until], rax
    ret

# The H of the last line of the log edi, to rsi. 64 zeros if there is none, also after a damaged line: the check of the
# log says so then, and writing what happened must not fail because of it.
audit_head:
    push    rbx
    push    rbp
    push    r12
    mov     ebx, edi
    mov     r12, rsi
    mov     rdi, rsi
    mov     ecx, 64
    mov     al, '0'
    rep stosb
    mov     edi, ebx
    lea     rsi, [rip + aud_stat]
    mov     eax, SYS_fstat
    syscall
    test    rax, rax
    js      9f
    mov     r10, qword ptr [rip + aud_stat + ST_SIZE]
    sub     r10, AUD_TAIL
    jns     1f
    xor     r10d, r10d
1:  mov     edi, ebx
    lea     rsi, [rip + aud_tail]
    mov     edx, AUD_TAIL
    mov     eax, SYS_pread64
    syscall
    test    rax, rax
    jle     9f
    lea     rbx, [rip + aud_tail]                   # rbx = where it starts, rbp = the end
    lea     rbp, [rbx + rax]
2:  cmp     byte ptr [rbp - 1], '\n'
    jne     3f
    dec     rbp
    cmp     rbp, rbx
    ja      2b
    jmp     9f
3:  lea     rax, [rbp - 2 - 64 - aud_l6_len + 1]    # ..."h":"H"}   without the quote that ends the text before
    cmp     rax, rbx
    jb      9f
    cmp     word ptr [rbp - 2], '"' | '}' << 8
    jne     9f
    lea     rsi, [rip + aud_l7 + 1]
    call    .Laud_key
    jne     4f
    sub     rax, 64 + aud_l6_len                    # there is an M: H is just before it
    cmp     rax, rbx
    jb      9f
    cmp     byte ptr [rax + 64 + aud_l6_len - 1], '"'
    jne     9f
4:  lea     rsi, [rip + aud_l6 + 1]
    call    .Laud_key
    jne     9f
    lea     rsi, [rax + aud_l6_len - 1]
    xor     ecx, ecx
5:  movzx   eax, byte ptr [rsi + rcx]               # lower-case digits only
    lea     edx, [rax - '0']
    cmp     edx, 9
    jbe     6f
    lea     edx, [rax - 'a']
    cmp     edx, 5
    ja      9f
6:  inc     ecx
    cmp     ecx, 64
    jb      5b
    mov     rdi, r12
    rep movsb
9:  pop     r12
    pop     rbp
    pop     rbx
    ret

.Laud_key:                                          # ZF set when what is at rax is the six bytes at rsi. Keeps rax.
    mov     edx, dword ptr [rsi]
    cmp     edx, dword ptr [rax]
    jne     1f
    mov     dx, word ptr [rsi + 4]
    cmp     dx, word ptr [rax + 4]
1:  ret

# Write the line aud_action, aud_target and aud_outcome hold, with the key at aud_key if there is one.
# rax = 0, or less: then it is not in the log.
audit_write:
    push    rbx
    push    rbp
    push    r12
    call    audit_open
    test    rax, rax
    js      9f
    mov     r12d, eax                               # r12 = the log
    mov     edi, eax
    lea     rsi, [rip + aud_facts]
    call    audit_head
    xor     edi, edi                                # CLOCK_REALTIME
    call    now_ms
    lea     rdi, [rip + aud_stamp]
    push    rdi
    call    put_seconds
    pop     rax
    sub     rdi, rax
    mov     qword ptr [rip + aud_stamp_n], rdi

    lea     rdi, [rip + aud_facts + 64]             # the line before, and what this one says
    CAT     aud_f1
    CATV    aud_action
    CAT     aud_f2
    CATV    aud_outcome
    CAT     aud_f3
    call    .Laud_stamp
    CAT     aud_f4
    CATV    aud_target
    CAT     aud_f5
    mov     rsi, rdi
    lea     rdi, [rip + aud_facts]
    sub     rsi, rdi
    lea     rdx, [rip + aud_digest]
    call    sha256_mem

    lea     rdi, [rip + aud_line]
    CAT     aud_l1
    call    .Laud_stamp
    CAT     aud_l2
    CATV    aud_action
    CAT     aud_l3
    CATV    aud_target
    CAT     aud_l4
    CATV    aud_outcome
    CAT     aud_l5
    lea     rsi, [rip + aud_facts]
    mov     ecx, 64
    rep movsb
    CAT     aud_l6
    lea     rsi, [rip + aud_digest]
    call    to_hex
    mov     rbx, rdi                                # rbx = H in the line
    lea     rbp, [rdi + 64]                         # rbp = where the line goes on
    cmp     qword ptr [rip + aud_key], 0
    je      1f
    mov     rsi, rbx
    lea     rdi, [rip + aud_hash]
    mov     ecx, 64
    rep movsb
    mov     rdi, qword ptr [rip + aud_key]
    mov     esi, 32
    lea     rdx, [rip + aud_hash]
    mov     ecx, 64
    lea     r8, [rip + aud_mac]
    call    hmac_sha256
    mov     rdi, rbp
    CAT     aud_l7
    lea     rsi, [rip + aud_mac]
    call    to_hex
    lea     rbp, [rdi + 64]
    lea     rdi, [rip + aud_hash - MSG_HEAD]        # the key went through it
    mov     ecx, MSG_HEAD + 64 + MSG_TAIL
    xor     eax, eax
    rep stosb
1:  mov     rdi, rbp
    CAT     aud_l8
    mov     rdx, rdi
    lea     rsi, [rip + aud_line]
    sub     rdx, rsi
    mov     edi, r12d
    call    write_all
    push    rax
    mov     edi, r12d                               # and the lock with it
    call    close_fd
    pop     rax
9:  pop     r12
    pop     rbp
    pop     rbx
    ret

.Laud_stamp:
    lea     rsi, [rip + aud_stamp]
    mov     rcx, qword ptr [rip + aud_stamp_n]
    rep movsb
    ret
