# kos-core keys: holds a typed password and the master key it gives, so that nothing else has to.
#
# The socket on descriptor 0 (SOCK_SEQPACKET) is the first client. Each request is one packet and gets
# one packet back. A client can have the password read from a terminal or handed over, the master key
# made and checked from it, and derived keys given out. No request returns a password or a master key.
# Every client has a master key of its own; it is wiped when the client closes, and the program ends with
# the last one. kos/corekeys.py is the other side. Little endian:
#
#   request:  0 u32 what   4 u32 whole length   then, by what:
#     1 put          8 u32 slot (0 or 1)   12 the password
#     2 read         8 u32 slot; the terminal's descriptor comes with it. Echo is the caller's business.
#     3 same         are the passwords in slots 0 and 1 the same?
#     4 derive       the master key from slot 0: 12 u32 flags (1 = mix in the chip secret, 2 = check the
#                    verifier)   16 u64 N   24 u32 r   28 u32 p   32 u32 salt length   36 u32 zero
#                    40 chip secret (32)   72 verifier (32)   104 wrapped master (32)   136 salt
#     5 admin open   the same layout, flags 0: slot 0 is the administrator's password, which unwraps the master
#     6 admin wrap   the same layout, flags 0: wrap this client's master under slot 0. Back: verifier, wrapped
#     7 subkey       8 the label. Back: HMAC(master, "kos:v1:" | label)
#     8 share        a new client, on the socket that comes with it, with a copy of this master; with 32 more
#                    bytes at 8, a chip secret, the copy is mixed with it
#     9 cancel       stops a read that is waiting. The read answers first, then this.
#   answer:   0 u32 status (0 yes, 1 no or cancelled, 2 no room, 3 the terminal failed, 4 the answer to
#             a cancel)   4 u32 value (read: the password's length, or the error number)   8 what was asked for
#
# Anything else, and a derivation that cannot be made, ends the program: every key is gone, and no answer is
# never a yes. A yes to 4, 5 or 6 wipes the passwords; a no keeps them, to try the administrator's slot.

.equ CLIENTS, 64
.equ CLIENT_FD, 0
.equ CLIENT_HAS, 4
.equ CLIENT_MASTER, 16
.equ CLIENT_SIZE, 48
.equ DERIVE_FIXED, 136
.equ PASSWORD_ROOM, PASSWORD_MAX + MSG_TAIL
.equ ANSWER_MAX, 8 + 64
.equ ST_YES, 0
.equ ST_NO, 1
.equ ST_FULL, 2
.equ ST_TERMINAL, 3
.equ ST_STOPPED, 4

.section .rodata
label_subkey:       .ascii "kos:v1:"                # kos/auth.py subkey
.equ label_subkey_len, . - label_subkey
label_wrap:         .ascii "kos:v1:admin-wrap"      # kos/adminslot.py
.equ label_wrap_len, . - label_wrap
label_admin:        .ascii "kos:v1:admin-verifier"
.equ label_admin_len, . - label_admin

# After this filter: read, write to a socket, wait, and private memory for scrypt. Nothing can be opened,
# started or connected. restart_syscall is poll, going on after Ctrl-Z and fg.
.equ KEYS_CALLS, 8
.equ KEYS_KILL, 3 + KEYS_CALLS + 5
.balign 8
.globl keys_filter
keys_filter:
    BPF     0x20, 0, 0, 4                           # load arch
    BPF     0x15, 0, (KEYS_KILL - 2), 0xC000003E    # x86-64?
    BPF     0x20, 0, 0, 0                           # load the system call number
    .set    keys_i, 0
    .irp    nr, SYS_read, SYS_close, SYS_poll, SYS_munmap, SYS_sendto, SYS_recvmsg, SYS_restart_syscall, SYS_exit_group
    BPF     0x15, (KEYS_KILL + 1 - (3 + keys_i + 1)), 0, \nr
    .set    keys_i, keys_i + 1
    .endr
    BPF     0x15, 0, 4, SYS_mmap
    BPF     0x20, 0, 0, 32                          # its protection
    BPF     0x15, 0, 2, (PROT_READ | PROT_WRITE)
    BPF     0x20, 0, 0, 40                          # its flags
    BPF     0x15, 1, 0, (MAP_PRIVATE | MAP_ANONYMOUS)
    BPF     0x06, 0, 0, 0x80000000                  # kill the process
    BPF     0x06, 0, 0, 0x7FFF0000                  # allow
.globl keys_filter_end
keys_filter_end:
.if keys_i - KEYS_CALLS
.error "KEYS_CALLS does not match the list"
.endif
.if (keys_filter_end - keys_filter) / 8 - (KEYS_KILL + 2)
.error "KEYS_KILL is not where the kill is"
.endif

.section .bss
.balign 4096
keyblock:
clients:        .skip CLIENT_SIZE * CLIENTS
key_answer:     .skip ANSWER_MAX
.balign 16
password_len:   .skip 8                             # of slots 0 and 1; -1 = nothing there
.balign 4096
passwords:      .skip 2 * PASSWORD_ROOM
.balign 4096
keyblock_end:
key_polls:      .skip 8 * CLIENTS
key_msg:        .skip 56                            # struct msghdr
key_iov:        .skip 16
key_control:    .skip 24                            # room for two descriptors, so a second one is noticed
key_prog:       .skip 32

.text
cmd_keys:
    mov     edi, PR_SET_DUMPABLE
    xor     esi, esi
    call    prctl0
    test    rax, rax
    js      refuse
    # Best effort, as in begin_check. The small part with the master keys first.
    lea     rdi, [rip + keyblock]
    mov     esi, offset passwords - keyblock
    mov     eax, SYS_mlock
    syscall
    lea     rdi, [rip + passwords]
    mov     esi, offset keyblock_end - passwords
    mov     eax, SYS_mlock
    syscall
    lea     rdi, [rip + secrets]
    mov     esi, offset secrets_end - secrets
    mov     eax, SYS_mlock
    syscall
    # Ctrl-C and Ctrl-\ are for the program that asks: it cancels the read, or closes.
    mov     edi, SIGINT
    call    ignore_signal
    mov     edi, SIGQUIT
    call    ignore_signal
    lea     rdi, [rip + clients]
    mov     ecx, CLIENTS
1:  mov     dword ptr [rdi + CLIENT_FD], -1
    add     rdi, CLIENT_SIZE
    dec     ecx
    jnz     1b
    mov     dword ptr [rip + clients + CLIENT_FD], 0
    mov     qword ptr [rip + password_len], -1
    mov     edi, PR_SET_NO_NEW_PRIVS
    mov     esi, 1
    call    prctl0
    test    rax, rax
    js      refuse
    lea     rdx, [rip + key_prog]
    mov     qword ptr [rdx], (keys_filter_end - keys_filter) / 8
    lea     rax, [rip + keys_filter]
    mov     qword ptr [rdx + 8], rax
    mov     edi, PR_SET_SECCOMP
    mov     esi, SECCOMP_MODE_FILTER
    xor     r10d, r10d
    xor     r8d, r8d
    mov     eax, SYS_prctl
    syscall
    test    rax, rax
    js      refuse

keys_loop:
    lea     rdi, [rip + clients]
    lea     rsi, [rip + key_polls]
    mov     ecx, CLIENTS
    xor     edx, edx
1:  mov     eax, dword ptr [rdi + CLIENT_FD]
    mov     dword ptr [rsi], eax                    # poll passes over -1
    mov     dword ptr [rsi + 4], POLLIN
    not     eax
    shr     eax, 31
    add     edx, eax
    add     rdi, CLIENT_SIZE
    add     rsi, 8
    dec     ecx
    jnz     1b
    xor     ebp, ebp
    test    edx, edx
    jz      keys_end                                # nobody left
    lea     rdi, [rip + key_polls]
    mov     esi, CLIENTS
    mov     edx, -1
    mov     eax, SYS_poll
    syscall
    cmp     rax, -EINTR
    je      keys_loop
    test    rax, rax
    js      keys_die
    xor     r14d, r14d                              # r14 = the client's number
2:  lea     rax, [rip + key_polls]
    cmp     word ptr [rax + r14*8 + 6], 0
    je      3f
    mov     eax, r14d
    imul    eax, eax, CLIENT_SIZE
    lea     r12, [rip + clients]
    add     r12, rax                                # r12 = the client
    call    serve_client
3:  inc     r14d
    cmp     r14d, CLIENTS
    jb      2b
    jmp     keys_loop

keys_die:
    mov     ebp, 126
keys_end:                                           # ebp = exit status
    lea     rdi, [rip + keyblock]
    mov     ecx, offset keyblock_end - keyblock
    xor     eax, eax
    rep stosb
    call    wipe_secrets
    mov     edi, ebp
    mov     eax, SYS_exit_group
    syscall
    ud2

# edi = signal
ignore_signal:
    lea     rsi, [rip + key_prog]                   # struct sigaction: SIG_IGN, no flags, no mask
    mov     qword ptr [rsi], 1
    xor     edx, edx
    mov     r10d, 8
    mov     eax, SYS_rt_sigaction
    syscall
    ret

# One request of client r12. Keeps r12 and r14.
serve_client:
    lea     rbx, [rip + request]                    # rbx = the request
    lea     rsi, [rip + key_msg]
    lea     rax, [rip + key_iov]
    mov     qword ptr [rax], rbx
    mov     qword ptr [rax + 8], REQUEST_MAX
    mov     qword ptr [rsi + 16], rax
    mov     qword ptr [rsi + 24], 1
    lea     rax, [rip + key_control]
    mov     qword ptr [rsi + 32], rax
    mov     qword ptr [rsi + 40], 24
    mov     edi, dword ptr [r12 + CLIENT_FD]
    xor     edx, edx
    mov     eax, SYS_recvmsg
    syscall
    cmp     rax, -EINTR
    je      .Lserved
    test    rax, rax
    js      keys_die
    jz      drop_client
    mov     rbp, rax                                # rbp = its length
    test    dword ptr [rip + key_msg + 48], MSG_TRUNC | MSG_CTRUNC
    jnz     keys_die
    mov     r13d, -1                                # r13 = the descriptor that came with it, or -1
    cmp     qword ptr [rip + key_msg + 40], 0
    je      1f
    lea     rax, [rip + key_control]
    cmp     qword ptr [rax], 20                     # exactly one descriptor
    jne     keys_die
    cmp     dword ptr [rax + 8], SOL_SOCKET
    jne     keys_die
    cmp     dword ptr [rax + 12], SCM_RIGHTS
    jne     keys_die
    mov     r13d, dword ptr [rax + 16]
1:  cmp     rbp, 8
    jb      keys_die
    mov     eax, dword ptr [rbx + 4]
    cmp     rax, rbp
    jne     keys_die
    mov     eax, dword ptr [rbx]
    cmp     eax, 2
    je      key_read
    cmp     eax, 8
    je      key_share
    cmp     r13d, -1                                # no other request comes with a descriptor
    jne     keys_die
    cmp     eax, 1
    je      key_put
    cmp     eax, 3
    je      key_same
    cmp     eax, 4
    je      key_derive
    cmp     eax, 5
    je      key_admin_open
    cmp     eax, 6
    je      key_admin_wrap
    cmp     eax, 7
    je      key_subkey
    cmp     eax, 9
    jne     keys_die
    cmp     rbp, 8
    jne     keys_die
    mov     eax, ST_STOPPED
    jmp     answer_bare
answer_yes:
    xor     eax, eax
answer_bare:                                        # eax = status
    xor     edx, edx
answer_value:                                       # eax = status, edx = value
    mov     ecx, 8
answer_client:                                      # and ecx = length, with the rest in place at key_answer + 8
    lea     rsi, [rip + key_answer]
    mov     dword ptr [rsi], eax
    mov     dword ptr [rsi + 4], edx
    mov     edx, ecx
    mov     edi, dword ptr [r12 + CLIENT_FD]
    mov     r10d, MSG_NOSIGNAL | MSG_DONTWAIT
    xor     r8d, r8d
    xor     r9d, r9d
    mov     eax, SYS_sendto
    syscall
    mov     r15, rax
    lea     rdi, [rip + key_answer]
    mov     ecx, ANSWER_MAX
    xor     eax, eax
    rep stosb
    mov     rdi, rbx                                # the request may have held a password or a chip secret
    mov     rcx, rbp
    rep stosb
    test    r15, r15
    js      drop_client
.Lserved:
    ret

drop_client:
    mov     edi, dword ptr [r12 + CLIENT_FD]
    mov     eax, SYS_close
    syscall
    mov     rdi, r12
    mov     ecx, CLIENT_SIZE
    xor     eax, eax
    rep stosb
    mov     dword ptr [r12 + CLIENT_FD], -1
    ret

# ---- the password --------------------------------------------------------------------------------

# The slot named at offset 8: r8 = its room, now empty, r9 = where its length goes.
empty_slot:
    mov     eax, dword ptr [rbx + 8]
    cmp     eax, 1
    ja      keys_die
    lea     r9, [rip + password_len]
    lea     r9, [r9 + rax*4]
    mov     dword ptr [r9], -1
    imul    eax, eax, PASSWORD_ROOM
    lea     r8, [rip + passwords]
    add     r8, rax
    mov     rdi, r8
    mov     ecx, PASSWORD_ROOM
    xor     eax, eax
    rep stosb
    ret

key_put:
    cmp     rbp, 12
    jb      keys_die
    cmp     rbp, 12 + PASSWORD_MAX
    ja      keys_die
    call    empty_slot
    lea     rsi, [rbx + 12]
    mov     rdi, r8
    lea     rcx, [rbp - 12]
    mov     dword ptr [r9], ecx
    rep movsb
    jmp     answer_yes

# One line from the terminal in r13, a byte at a time, as kos/prompt.py reads it. Ctrl-D or the end of the
# terminal ends the line too; with nothing typed that is a cancel. Anything from the client stops it.
key_read:
    cmp     rbp, 12
    jne     keys_die
    cmp     r13d, -1
    je      keys_die
    call    empty_slot
    mov     r15, r8                                 # r15 = where the next byte goes
    lea     rdx, [r8 + PASSWORD_MAX]
    push    r8
    push    r9
    push    rdx                                     # [rsp] = end of the room, then the length's place, the start
.Lread_byte:
    lea     rdi, [rip + key_iov]                    # two struct pollfd
    mov     dword ptr [rdi], r13d
    mov     dword ptr [rdi + 4], POLLIN
    mov     eax, dword ptr [r12 + CLIENT_FD]
    mov     dword ptr [rdi + 8], eax
    mov     dword ptr [rdi + 12], POLLIN
    mov     esi, 2
    mov     edx, -1
    mov     eax, SYS_poll
    syscall
    cmp     rax, -EINTR
    je      .Lread_byte
    test    rax, rax
    js      keys_die
    cmp     word ptr [rip + key_iov + 14], 0
    jne     .Lread_cancelled
    mov     edi, r13d
    mov     rsi, r15
    mov     edx, 1
    mov     eax, SYS_read
    syscall
    cmp     rax, -EINTR
    je      .Lread_byte
    test    rax, rax
    js      .Lread_failed
    jz      .Lread_end
    mov     al, byte ptr [r15]
    cmp     al, 4
    je      .Lread_end
    cmp     al, '\n'
    je      .Lread_line
    cmp     al, '\r'
    je      .Lread_line
    cmp     r15, qword ptr [rsp]                    # the byte after the last one still had room
    jae     .Lread_too_long
    inc     r15
    jmp     .Lread_byte
.Lread_end:
    cmp     r15, qword ptr [rsp + 16]
    je      .Lread_cancelled
.Lread_line:
    mov     byte ptr [r15], 0
    mov     rdx, r15
    sub     rdx, qword ptr [rsp + 16]
    mov     rax, qword ptr [rsp + 8]
    mov     dword ptr [rax], edx
    mov     r15d, ST_YES
    jmp     .Lread_done
.Lread_too_long:
    mov     eax, -E2BIG
.Lread_failed:
    mov     edx, eax
    neg     edx
    mov     r15d, ST_TERMINAL
    jmp     .Lread_forget
.Lread_cancelled:
    xor     edx, edx
    mov     r15d, ST_NO
.Lread_forget:
    mov     rdi, qword ptr [rsp + 16]
    mov     ecx, PASSWORD_ROOM
    xor     eax, eax
    rep stosb
.Lread_done:                                        # r15 = status, edx = value
    add     rsp, 24
    push    rdx
    mov     edi, r13d
    mov     eax, SYS_close
    syscall
    pop     rdx
    mov     eax, r15d
    jmp     answer_value

key_same:
    cmp     rbp, 8
    jne     keys_die
    mov     ecx, dword ptr [rip + password_len]
    mov     edx, dword ptr [rip + password_len + 4]
    test    ecx, ecx
    js      keys_die
    test    edx, edx
    js      keys_die
    mov     eax, ST_NO
    cmp     ecx, edx
    jne     answer_bare
    lea     rsi, [rip + passwords]
    xor     r8d, r8d
1:  jrcxz   2f                                      # every byte, whatever the first ones say
    mov     dl, byte ptr [rsi + rcx - 1]
    xor     dl, byte ptr [rsi + rcx + PASSWORD_ROOM - 1]
    or      r8b, dl
    dec     ecx
    jmp     1b
2:  xor     eax, eax
    test    r8b, r8b
    setnz   al
    jmp     answer_bare

forget_passwords:
    mov     qword ptr [rip + password_len], -1
    lea     rdi, [rip + passwords]
    mov     ecx, 2 * PASSWORD_ROOM
    xor     eax, eax
    rep stosb
    ret

# ---- the master key ------------------------------------------------------------------------------

# HMAC(key at rdi, the ecx bytes at rsi) to r8
hmac_label:
    push    rdi
    push    rcx
    lea     rdi, [rip + message]
    rep movsb
    pop     rcx
    pop     rdi
    mov     esi, 32
    lea     rdx, [rip + message]
    jmp     hmac_sha256

# master = what slot 0 gives with the settings in the request
derive_slot:
    cmp     rbp, DERIVE_FIXED
    jb      keys_die
    cmp     dword ptr [rbx + 8], 0
    jne     keys_die
    cmp     dword ptr [rbx + 36], 0
    jne     keys_die
    cmp     dword ptr [rip + password_len], 0
    jl      keys_die
    mov     ecx, dword ptr [rbx + 32]
    cmp     ecx, SALT_MAX
    ja      keys_die
    lea     rax, [rcx + DERIVE_FIXED]
    cmp     rax, rbp
    jne     keys_die
    mov     dword ptr [rip + salt_len], ecx
    call    scrypt_settings
    jne     keys_die
    lea     rsi, [rbx + DERIVE_FIXED]
    lea     rdi, [rip + salt_msg]
    mov     ecx, dword ptr [rip + salt_len]
    rep movsb
    lea     rdi, [rip + passwords]
    mov     esi, dword ptr [rip + password_len]
    lea     rdx, [rip + master]
    call    scrypt
    test    rax, rax
    js      keys_die
    ret

# N, r and p at rbx + 16, 24 and 28. ZF set, and they are in place for scrypt, when they are in range.
scrypt_settings:
    # N: a power of two, 2 or more, small enough that the first 32 bits of a block pick the entry.
    mov     rax, qword ptr [rbx + 16]
    cmp     rax, 2
    jb      1f
    lea     rcx, [rax - 1]
    test    rax, rcx
    jnz     1f
    mov     ecx, dword ptr [rbx + 24]
    dec     ecx
    cmp     ecx, 64                                 # r = 1..64
    jae     1f
    inc     ecx
    mov     edx, dword ptr [rbx + 28]
    dec     edx
    cmp     edx, 16                                 # p = 1..16
    jae     1f
    inc     edx
    mov     r8, rax
    shr     r8, 32
    jnz     1f
    mov     r8, rax
    imul    r8, rcx
    shl     r8, 7
    movabs  r9, SCRYPT_MEMORY_MAX
    cmp     r8, r9
    ja      1f
    mov     qword ptr [rip + scrypt_n], rax
    mov     dword ptr [rip + scrypt_r], ecx
    mov     dword ptr [rip + scrypt_p], edx
    xor     eax, eax
    ret
1:  or      eax, 1
    ret

# HMAC(chip secret at rdi, label | master at rsi) to r8: kos/chip.py mix
mix_chip:
    push    rdi
    push    r8
    lea     rdi, [rip + message + label_chip_len]
    mov     ecx, 32
    rep movsb
    lea     rdi, [rip + message]
    lea     rsi, [rip + label_chip]
    mov     ecx, label_chip_len
    rep movsb
    pop     r8
    pop     rdi
    mov     esi, 32
    lea     rdx, [rip + message]
    mov     ecx, label_chip_len + 32
    jmp     hmac_sha256

key_derive:
    call    derive_slot
    test    dword ptr [rbx + 12], ~(FLAG_CHIP | FLAG_VERIFY)
    jnz     keys_die
    test    dword ptr [rbx + 12], FLAG_CHIP
    jz      1f
    lea     rdi, [rbx + 40]
    lea     rsi, [rip + master]
    lea     r8, [rip + master]
    call    mix_chip
1:  test    dword ptr [rbx + 12], FLAG_VERIFY
    jz      2f
    lea     rdi, [rip + master]
    lea     rsi, [rip + label_verifier]
    mov     ecx, label_verifier_len
    lea     r8, [rip + answer]
    call    hmac_label
    lea     rdi, [rip + answer]
    lea     rsi, [rbx + 72]
    call    same32
    jne     key_wrong
2:  movdqa  xmm0, xmmword ptr [rip + master]
    movdqa  xmm1, xmmword ptr [rip + master + 16]
key_take:                                           # the client's master = xmm0, xmm1
    movdqu  xmmword ptr [r12 + CLIENT_MASTER], xmm0
    movdqu  xmmword ptr [r12 + CLIENT_MASTER + 16], xmm1
    mov     dword ptr [r12 + CLIENT_HAS], 1
    call    forget_passwords
    call    forget_working
    jmp     answer_yes
key_wrong:
    call    forget_working
    mov     eax, ST_NO
    jmp     answer_bare

# What the last derivation left between the requests: the key, HMACs, and the registers they went through.
forget_working:
    lea     rdi, [rip + secrets]
    mov     ecx, offset request - secrets
    xor     eax, eax
    rep stosb
    lea     rdi, [rip + message - MSG_HEAD]
    mov     ecx, offset secrets_end - message + MSG_HEAD
    rep stosb
    pxor    xmm0, xmm0
    pxor    xmm1, xmm1
    ret

# The keys of an administrator's slot (kos/adminslot.py): answer = its verifier, master = what it wraps with.
admin_slot:
    cmp     dword ptr [rbx + 12], 0
    jne     keys_die
    call    derive_slot
    lea     rdi, [rip + master]
    lea     rsi, [rip + label_admin]
    mov     ecx, label_admin_len
    lea     r8, [rip + answer]
    call    hmac_label
    lea     rdi, [rip + master]
    lea     rsi, [rip + label_wrap]
    mov     ecx, label_wrap_len
    lea     r8, [rip + master]
    jmp     hmac_label

key_admin_open:
    call    admin_slot
    lea     rdi, [rip + answer]
    lea     rsi, [rbx + 72]
    call    same32
    jne     key_wrong
    movdqu  xmm0, xmmword ptr [rbx + 104]
    movdqu  xmm1, xmmword ptr [rbx + 120]
    pxor    xmm0, xmmword ptr [rip + master]
    pxor    xmm1, xmmword ptr [rip + master + 16]
    jmp     key_take

key_admin_wrap:
    cmp     dword ptr [r12 + CLIENT_HAS], 1
    jne     keys_die
    call    admin_slot
    lea     rdi, [rip + key_answer + 8]
    movdqa  xmm0, xmmword ptr [rip + answer]
    movdqa  xmm1, xmmword ptr [rip + answer + 16]
    movdqu  xmmword ptr [rdi], xmm0
    movdqu  xmmword ptr [rdi + 16], xmm1
    movdqu  xmm0, xmmword ptr [r12 + CLIENT_MASTER]
    movdqu  xmm1, xmmword ptr [r12 + CLIENT_MASTER + 16]
    pxor    xmm0, xmmword ptr [rip + master]
    pxor    xmm1, xmmword ptr [rip + master + 16]
    movdqu  xmmword ptr [rdi + 32], xmm0
    movdqu  xmmword ptr [rdi + 48], xmm1
    call    forget_passwords
    call    forget_working
    xor     eax, eax
    xor     edx, edx
    mov     ecx, 8 + 64
    jmp     answer_client

key_subkey:
    cmp     dword ptr [r12 + CLIENT_HAS], 1
    jne     keys_die
    cmp     rbp, 8 + LABEL_MAX
    ja      keys_die
    lea     rdi, [rip + message]
    lea     rsi, [rip + label_subkey]
    mov     ecx, label_subkey_len
    rep movsb
    lea     rsi, [rbx + 8]
    lea     rcx, [rbp - 8]
    rep movsb
    lea     rdi, [r12 + CLIENT_MASTER]
    mov     esi, 32
    lea     rdx, [rip + message]
    lea     rcx, [rbp - 8 + label_subkey_len]
    lea     r8, [rip + key_answer + 8]
    call    hmac_sha256
    call    forget_working
    xor     eax, eax
    xor     edx, edx
    mov     ecx, 8 + 32
    jmp     answer_client

key_share:
    cmp     r13d, -1
    je      keys_die
    cmp     dword ptr [r12 + CLIENT_HAS], 1
    jne     keys_die
    cmp     rbp, 8
    je      1f
    cmp     rbp, 40
    jne     keys_die
1:  lea     r15, [rip + clients]                    # r15 = a free place
    mov     ecx, CLIENTS
2:  cmp     dword ptr [r15 + CLIENT_FD], 0
    jl      3f
    add     r15, CLIENT_SIZE
    dec     ecx
    jnz     2b
    mov     edi, r13d
    mov     eax, SYS_close
    syscall
    mov     eax, ST_FULL
    jmp     answer_bare
3:  movdqu  xmm0, xmmword ptr [r12 + CLIENT_MASTER]
    movdqu  xmm1, xmmword ptr [r12 + CLIENT_MASTER + 16]
    movdqu  xmmword ptr [r15 + CLIENT_MASTER], xmm0
    movdqu  xmmword ptr [r15 + CLIENT_MASTER + 16], xmm1
    cmp     rbp, 40
    jne     4f
    lea     rdi, [rbx + 8]
    lea     rsi, [r12 + CLIENT_MASTER]
    lea     r8, [r15 + CLIENT_MASTER]
    call    mix_chip
4:  mov     dword ptr [r15 + CLIENT_HAS], 1
    mov     dword ptr [r15 + CLIENT_FD], r13d
    call    forget_working
    jmp     answer_yes
