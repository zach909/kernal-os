# kos-core admin LISTEN KEYS READY SID SECONDS IDLE VIA DIR [LIFE APP]: an admin session (kos/elevate.py).
#
# One of these runs for each terminal with `kos admin on`, and one for each app run as administrator. It has the only
# hold on the master key of that session: KEYS, a socket to kos-core keys, where the key itself is. It decides what is
# covered, writes the line in the log, and gives out derived keys. Nothing else can say yes here.
#
#   LISTEN   the socket commands connect to (SOCK_SEQPACKET)     READY  gets "1" once it answers
#   SID      the terminal session it is for                      SECONDS, IDLE   how long it lasts, and unused
#   VIA      1 if the administrator's own password opened it     DIR    the folder of the log
#   LIFE     a process it ends with                              APP    the only app it answers for
#
#   request:  0 u32 what   4 u32 whole length   then, by what:
#     1 status   2 grant: 8 u32 the owner said yes (0 or 1), then three texts as in audit.s: action, target, app
#     3 key: 8 the label   4 follow: 8 u32 the process the app lives in   5 end
#   answer:   0 u32 status (0 yes, 1 no)   4 u32 value   then, for a yes:
#     status: 8 id (8)   16 the verifier (32)   48 u32 seconds left   52 u32 idle seconds left   56 the app
#     grant:  the value is VIA
#     key:    8 the key (32)
#   For a no the value says why: 1 malformed, 2 not this terminal session, 3 it is over, 4 one grant for each
#   connection, 5 not this app, 6 not covered (ask for the password), 7 the log could not be written
#
# Only a process of this user, in this terminal session and this user namespace, may use it. Ending it needs only this
# user, or root: giving power up is free. It ends by itself after SECONDS, after IDLE without a grant, and with its
# terminal session or the app. A command that has a grant may finish its work then, FINISH at most.
#
# It goes on in a child, so that nobody has to wait for it.

.equ ADM_CLIENTS, 32
.equ ADM_FD, 0
.equ ADM_GRANTED, 4
.equ ADM_CLIENT, 8
.equ ADM_FINISH, 600
.equ ADM_POLL_MS, 2000                  # how often it looks whether its terminal session is still there
.equ ADM_APP_MAX, 32
.equ ADM_LINK, 64
.equ ADM_STAT, 1024
.equ ADM_SECONDS_MAX, 8 * 3600

.equ WHY_MALFORMED, 1
.equ WHY_NOT_HERE, 2
.equ WHY_OVER, 3
.equ WHY_ONE, 4
.equ WHY_NOT_APP, 5
.equ WHY_NOT_COVERED, 6
.equ WHY_NO_LOG, 7

.equ FREE, 0
.equ ASKED, 1
.equ NEEDS_PASSWORD, 2

.include "actions.s"
word_admin:     .asciz "admin"
adm_proc:       .ascii "/proc/"
adm_stat_name:  .asciz "/stat"
adm_ns_name:    .asciz "/ns/user"
adm_self:       .asciz "/proc/self/ns/user"
adm_one:        .ascii "1"
TEXT adm_audit  "audit-chain"                       # kos/auth.py AUDIT_KEY_LABEL
TEXT adm_verifier "verifier"
TEXT adm_session "granted-session"
TEXT adm_yes    "granted-yes"
TEXT adm_ended  "ended"
TEXT adm_a_session "admin.session"
TEXT adm_a_app  "app.admin"                         # kos/layers.py RUN_ADMIN
TEXT adm_w1     "time limit"
TEXT adm_w2     "not used"
TEXT adm_w3     "the terminal session ended"
TEXT adm_w4     "the app ended"
TEXT adm_w5     "ended by the owner"

.section .bss
.balign 16
adm_log_key:    .skip 32
adm_answer:     .skip 8 + 8 + 32 + 8 + ADM_APP_MAX
adm_from_keys:  .skip 48
adm_to_keys:    .skip 8 + LABEL_MAX
.balign 8
adm_clients:    .skip ADM_CLIENT * ADM_CLIENTS
adm_polls:      .skip 8 * (ADM_CLIENTS + 1)
adm_until:      .skip 8                             # on the clock that also runs while the computer sleeps
adm_last:       .skip 8
adm_leader:     .skip 8                             # when the terminal session's first process started, or -1
adm_life_start: .skip 8
adm_idle:       .skip 8
adm_id:         .skip 8
adm_app:        .skip 8                             # its name, or 0
adm_app_n:      .skip 8
adm_listen:     .skip 4
adm_keys:       .skip 4
adm_ready:      .skip 4
adm_sid:        .skip 4
adm_life:       .skip 4
adm_via:        .skip 4
adm_followed:   .skip 4
adm_over:       .skip 4                             # no more grants
adm_gone:       .skip 4                             # nor keys: it ends after this answer
adm_uid:        .skip 4
adm_peer:       .skip 12                            # struct ucred: pid, uid, gid
adm_peer_len:   .skip 4
adm_ns:         .skip ADM_LINK
adm_ns_n:       .skip 8
adm_ns_peer:    .skip ADM_LINK
adm_path:       .skip 48
adm_stat:       .skip ADM_STAT

.macro ADM_NUMBER at to
    mov     rdi, qword ptr [rbx + 8 * \at]
    call    parse_number
    mov     ecx, 0x7FFFFFFF
    cmp     rax, rcx
    ja      usage
    mov     dword ptr [rip + \to], eax
.endm
# What goes in the log as \name
.macro ADM_SAY name what
    lea     rax, [rip + \what]
    mov     qword ptr [rip + \name], rax
    mov     qword ptr [rip + \name\()_n], \what\()_len
.endm

.text
cmd_admin:                                          # rdi = argv, esi = how many
    mov     rbx, rdi
    mov     r12d, esi
    ADM_NUMBER 2 adm_listen
    ADM_NUMBER 3 adm_keys
    ADM_NUMBER 4 adm_ready
    ADM_NUMBER 5 adm_sid
    ADM_NUMBER 6 adm_until
    ADM_NUMBER 7 adm_idle
    ADM_NUMBER 8 adm_via
    cmp     eax, 1
    ja      usage
    cmp     dword ptr [rip + adm_sid], 0
    je      usage
    mov     eax, dword ptr [rip + adm_until]
    dec     eax
    cmp     eax, ADM_SECONDS_MAX
    jae     usage
    cmp     dword ptr [rip + adm_idle], 0
    je      usage
    mov     rax, qword ptr [rbx + 72]
    mov     qword ptr [rip + aud_dir], rax
    cmp     r12d, 10
    je      2f
    ADM_NUMBER 10 adm_life
    test    eax, eax
    jz      usage
    mov     rdi, qword ptr [rbx + 88]
    mov     qword ptr [rip + adm_app], rdi
    xor     ecx, ecx
1:  mov     al, byte ptr [rdi + rcx]
    test    al, al
    jz      1f
    inc     ecx
    sub     al, '!'                                 # printable, and nothing the log would have to escape
    cmp     al, '~' - '!'
    ja      usage
    cmp     al, '"' - '!'
    je      usage
    cmp     al, '\\' - '!'
    je      usage
    cmp     ecx, ADM_APP_MAX
    ja      usage
    jmp     1b
1:  test    ecx, ecx
    jz      usage
    mov     qword ptr [rip + adm_app_n], rcx
2:  mov     edi, PR_SET_DUMPABLE
    xor     esi, esi
    call    prctl0
    test    rax, rax
    js      refuse
    .irp    signal, SIGINT, SIGHUP, SIGQUIT, SIGPIPE
    mov     edi, \signal
    call    ignore_signal
    test    rax, rax
    js      refuse
    .endr
    mov     eax, SYS_fork
    syscall
    test    rax, rax
    js      refuse
    jz      1f
    xor     edi, edi
    mov     eax, SYS_exit_group
    syscall
    ud2
1:  lea     rdi, [rip + secrets]                    # best effort, as in check.s. A child does not get its parent's locks
    mov     esi, offset secrets_end - secrets
    mov     eax, SYS_mlock
    syscall
    lea     rdi, [rip + adm_log_key]
    mov     esi, 32
    mov     eax, SYS_mlock
    syscall
    lea     rdi, [rip + adm_answer]
    mov     esi, 88
    mov     eax, SYS_mlock
    syscall
    lea     rdi, [rip + adm_from_keys]
    mov     esi, 48
    mov     eax, SYS_mlock
    syscall
    call    admin_confine
    lea     rdi, [rip + adm_clients]
    mov     ecx, ADM_CLIENTS
1:  mov     dword ptr [rdi + ADM_FD], -1
    add     rdi, ADM_CLIENT
    dec     ecx
    jnz     1b
    mov     eax, SYS_getuid
    syscall
    mov     dword ptr [rip + adm_uid], eax
    lea     rdi, [rip + adm_id]
    mov     esi, 8
    xor     edx, edx
    mov     eax, SYS_getrandom
    syscall
    cmp     rax, 8
    jne     refuse
    lea     rdi, [rip + adm_self]
    lea     rsi, [rip + adm_ns]
    mov     edx, ADM_LINK
    mov     eax, SYS_readlink
    syscall
    test    rax, rax
    jle     refuse
    cmp     eax, ADM_LINK
    jae     refuse
    mov     qword ptr [rip + adm_ns_n], rax
    mov     edi, dword ptr [rip + adm_sid]
    call    started
    mov     qword ptr [rip + adm_leader], rax
    mov     edi, dword ptr [rip + adm_life]
    call    started
    mov     qword ptr [rip + adm_life_start], rax
    call    now_s
    mov     qword ptr [rip + adm_last], rax
    add     qword ptr [rip + adm_until], rax
    mov     edi, dword ptr [rip + adm_ready]
    lea     rsi, [rip + adm_one]
    mov     edx, 1
    call    write_all
    test    rax, rax
    js      adm_exit
    mov     edi, dword ptr [rip + adm_ready]
    call    close_fd

adm_loop:
    call    check_end
    cmp     dword ptr [rip + adm_gone], 0
    jne     adm_exit
    lea     rdi, [rip + adm_polls]
    mov     eax, dword ptr [rip + adm_listen]
    mov     dword ptr [rdi], eax
    mov     dword ptr [rdi + 4], POLLIN
    lea     rsi, [rip + adm_clients]
    mov     ecx, ADM_CLIENTS
1:  add     rdi, 8
    mov     eax, dword ptr [rsi + ADM_FD]
    mov     dword ptr [rdi], eax                    # poll passes over -1
    mov     dword ptr [rdi + 4], POLLIN
    add     rsi, ADM_CLIENT
    dec     ecx
    jnz     1b
    lea     rdi, [rip + adm_polls]
    mov     esi, ADM_CLIENTS + 1
    mov     edx, ADM_POLL_MS
    mov     eax, SYS_poll
    syscall
    cmp     rax, -EINTR
    je      adm_loop
    test    rax, rax
    js      adm_exit
    xor     r14d, r14d                              # those that were there, before a new one takes a free place
2:  lea     rax, [rip + adm_polls]
    cmp     word ptr [rax + r14*8 + 8 + 6], 0
    je      3f
    lea     r12, [rip + adm_clients]
    lea     r12, [r12 + r14*ADM_CLIENT]             # r12 = the client
    call    adm_serve
    cmp     dword ptr [rip + adm_gone], 0
    jne     adm_exit
3:  inc     r14d
    cmp     r14d, ADM_CLIENTS
    jb      2b
    cmp     word ptr [rip + adm_polls + 6], 0
    je      adm_loop
    mov     edi, dword ptr [rip + adm_listen]
    xor     esi, esi
    xor     edx, edx
    mov     r10d, O_CLOEXEC
    mov     eax, SYS_accept4
    syscall
    test    rax, rax
    js      adm_loop
    lea     rsi, [rip + adm_clients]
    mov     ecx, ADM_CLIENTS
4:  cmp     dword ptr [rsi + ADM_FD], -1
    je      5f
    add     rsi, ADM_CLIENT
    dec     ecx
    jnz     4b
    mov     edi, eax                                # no room
    call    close_fd
    jmp     adm_loop
5:  mov     dword ptr [rsi + ADM_FD], eax
    mov     dword ptr [rsi + ADM_GRANTED], 0
    jmp     adm_loop

adm_exit:
    call    adm_wipe
    xor     edi, edi                                # the hold on the master key goes with it
    mov     eax, SYS_exit_group
    syscall
    ud2

# What a request and its answer left here
adm_wipe:
    call    wipe_secrets
    mov     qword ptr [rip + aud_key], 0
    lea     rdi, [rip + adm_log_key]
    mov     ecx, 32
    rep stosb
    lea     rdi, [rip + adm_answer]
    mov     ecx, 8 + 8 + 32 + 8 + ADM_APP_MAX
    rep stosb
    lea     rdi, [rip + adm_from_keys]
    mov     ecx, 48
    rep stosb
    ret

# ---- who is it, and is it over -------------------------------------------------------------------

now_s:
    mov     edi, CLOCK_BOOTTIME
    call    now_ms
    xor     edx, edx
    mov     ecx, 1000
    div     rcx
    ret

# /proc/EDI and the name at rsi, in adm_path. rdi = it.
proc_path:
    push    rsi
    mov     eax, edi
    lea     rdi, [rip + adm_path]
    lea     rsi, [rip + adm_proc]
    mov     ecx, 6
    rep movsb
    call    put_digits
    pop     rsi
1:  lodsb
    stosb
    test    al, al
    jnz     1b
    lea     rdi, [rip + adm_path]
    ret

# When the process edi started, so that another one with its number is not taken for it. -1 if it is gone, or a zombie.
started:
    push    rbx
    push    rbp
    test    edi, edi
    jle     9f
    lea     rsi, [rip + adm_stat_name]
    call    proc_path
    mov     esi, O_CLOEXEC
    xor     edx, edx
    mov     eax, SYS_open
    syscall
    test    rax, rax
    js      9f
    mov     ebx, eax
    mov     edi, eax
    lea     rsi, [rip + adm_stat]
    mov     edx, ADM_STAT - 1
    xor     eax, eax
    syscall
    mov     rbp, rax
    mov     edi, ebx
    call    close_fd
    test    rbp, rbp
    jle     9f
    lea     rsi, [rip + adm_stat]
    lea     rdi, [rsi + rbp]                        # rdi = the end
    mov     byte ptr [rdi], 0
    mov     rax, rdi                                # the name is in brackets and can have any character in it
1:  cmp     rax, rsi
    je      9f
    dec     rax
    cmp     byte ptr [rax], ')'
    jne     1b
    lea     rsi, [rax + 2]
    cmp     rsi, rdi
    jae     9f
    cmp     byte ptr [rsi], 'Z'
    je      9f
    cmp     byte ptr [rsi], 'X'
    je      9f
    mov     ecx, 19                                 # the twentieth after the name
2:  cmp     rsi, rdi
    jae     9f
    lodsb
    cmp     al, ' '
    jne     2b
    dec     ecx
    jnz     2b
    call    take_long
    jmp     10f
9:  mov     rax, -1
10: pop     rbp
    pop     rbx
    ret

# The digits at rsi as rax, or -1 if there are none. A zero byte or a space ends them.
take_long:
    xor     eax, eax
    xor     ecx, ecx
1:  movzx   edx, byte ptr [rsi + rcx]
    sub     edx, '0'
    cmp     edx, 9
    ja      2f
    imul    rax, rax, 10
    add     rax, rdx
    inc     ecx
    cmp     ecx, 19
    jb      1b
2:  test    ecx, ecx
    jnz     3f
    mov     rax, -1
3:  ret

# Who is client r12? al = 1: may use the session, ah = 1: may end it.
adm_who:
    push    rbx
    mov     dword ptr [rip + adm_peer_len], 12
    mov     edi, dword ptr [r12 + ADM_FD]
    mov     esi, SOL_SOCKET
    mov     edx, SO_PEERCRED
    lea     r10, [rip + adm_peer]
    lea     r8, [rip + adm_peer_len]
    mov     eax, SYS_getsockopt
    syscall
    test    rax, rax
    js      .Lwho_no
    mov     edi, dword ptr [rip + adm_peer]
    test    edi, edi
    jle     .Lwho_no                                # 0: in another pid namespace
    mov     ebx, dword ptr [rip + adm_peer + 4]
    cmp     ebx, dword ptr [rip + adm_uid]
    je      1f
    test    ebx, ebx
    jnz     .Lwho_no
1:  mov     eax, SYS_getsid
    syscall
    test    rax, rax
    js      .Lwho_no
    cmp     eax, dword ptr [rip + adm_sid]
    jne     .Lwho_end
    mov     edi, dword ptr [rip + adm_peer]
    lea     rsi, [rip + adm_ns_name]
    call    proc_path
    lea     rsi, [rip + adm_ns_peer]
    mov     edx, ADM_LINK
    mov     eax, SYS_readlink
    syscall
    test    rax, rax
    js      .Lwho_no
    cmp     rax, qword ptr [rip + adm_ns_n]
    jne     .Lwho_end
    mov     ecx, eax
    lea     rsi, [rip + adm_ns_peer]
    lea     rdi, [rip + adm_ns]
    repe cmpsb
    jne     .Lwho_end
    cmp     ebx, dword ptr [rip + adm_uid]
    jne     .Lwho_end
    mov     eax, 0x101
    jmp     .Lwho_out
.Lwho_end:
    mov     eax, 0x100
    jmp     .Lwho_out
.Lwho_no:
    xor     eax, eax
.Lwho_out:
    pop     rbx
    ret

# Is it over? It looks in this order: time, use, the terminal session, the app.
check_end:
    push    rbx
    call    now_s
    mov     rbx, rax
    cmp     dword ptr [rip + adm_over], 0
    jne     8f
    cmp     rbx, qword ptr [rip + adm_until]
    jb      1f
    ADM_SAY aud_target adm_w1
    xor     edi, edi
    jmp     7f
1:  mov     rax, rbx
    sub     rax, qword ptr [rip + adm_last]
    cmp     rax, qword ptr [rip + adm_idle]
    jb      1f
    ADM_SAY aud_target adm_w2
    xor     edi, edi
    jmp     7f
1:  mov     edi, dword ptr [rip + adm_sid]
    call    started
    cmp     rax, -1
    je      2f
    cmp     rax, qword ptr [rip + adm_leader]
    je      1f
2:  ADM_SAY aud_target adm_w3
    mov     edi, 1
    jmp     7f
1:  cmp     qword ptr [rip + adm_app], 0
    je      9f
    mov     edi, dword ptr [rip + adm_life]
    call    started
    cmp     rax, -1
    je      2f
    cmp     rax, qword ptr [rip + adm_life_start]
    je      9f
2:  ADM_SAY aud_target adm_w4
    mov     edi, 1
7:  call    adm_end
    jmp     9f
8:  mov     rax, qword ptr [rip + adm_until]
    add     rax, ADM_FINISH
    cmp     rbx, rax
    jb      9f
    mov     dword ptr [rip + adm_gone], 1
9:  pop     rbx
    ret

# No more grants, for the reason in aud_target. edi = 1: no more keys either, also for a command in the middle of its work.
adm_end:
    push    rbx
    mov     ebx, edi
    cmp     dword ptr [rip + adm_over], 0
    jne     3f
    mov     dword ptr [rip + adm_over], 1
    call    now_s
    mov     qword ptr [rip + adm_until], rax
    ADM_SAY aud_action adm_a_session
    cmp     qword ptr [rip + adm_app], 0
    je      1f
    ADM_SAY aud_action adm_a_app
    lea     rdi, [rip + aud_target_text]            # the app, then why
    mov     rsi, qword ptr [rip + adm_app]
    mov     rcx, qword ptr [rip + adm_app_n]
    rep movsb
    mov     word ptr [rdi], ':' | ' ' << 8
    add     rdi, 2
    CATV    aud_target
    lea     rax, [rip + aud_target_text]
    mov     qword ptr [rip + aud_target], rax
    sub     rdi, rax
    mov     qword ptr [rip + aud_target_n], rdi
1:  ADM_SAY aud_outcome adm_ended
    mov     qword ptr [rip + aud_key], 0
    call    audit_write                             # it ends either way
3:  test    ebx, ebx
    jnz     4f
    call    any_granted
    jnz     5f
4:  mov     dword ptr [rip + adm_gone], 1
5:  pop     rbx
    ret

any_granted:                                        # ZF clear if a command has a grant
    lea     rsi, [rip + adm_clients]
    mov     ecx, ADM_CLIENTS
    xor     eax, eax
1:  or      eax, dword ptr [rsi + ADM_GRANTED]
    add     rsi, ADM_CLIENT
    dec     ecx
    jnz     1b
    test    eax, eax
    ret

# ---- the keys ------------------------------------------------------------------------------------

# The derived key for the ecx bytes at rsi, to r8. CF set if there is none: then the master key is gone, and so is this.
derived_key:
    push    rbx
    mov     rbx, r8
    lea     rdi, [rip + adm_to_keys]
    mov     dword ptr [rdi], 7
    lea     edx, [rcx + 8]
    mov     dword ptr [rdi + 4], edx
    add     rdi, 8
    rep movsb
    mov     edi, dword ptr [rip + adm_keys]
    lea     rsi, [rip + adm_to_keys]
    mov     r10d, MSG_NOSIGNAL
    xor     r8d, r8d
    xor     r9d, r9d
    mov     eax, SYS_sendto
    syscall
    test    rax, rax
    js      8f
1:  mov     edi, dword ptr [rip + adm_keys]
    lea     rsi, [rip + adm_from_keys]
    mov     edx, 48
    xor     r10d, r10d
    xor     r8d, r8d
    xor     r9d, r9d
    mov     eax, SYS_recvfrom
    syscall
    cmp     rax, -EINTR
    je      1b
    cmp     rax, 8 + 32
    jne     8f
    cmp     dword ptr [rip + adm_from_keys], 0
    jne     8f
    lea     rsi, [rip + adm_from_keys + 8]
    mov     rdi, rbx
    mov     ecx, 32
    rep movsb
    pop     rbx
    clc
    ret
8:  mov     dword ptr [rip + adm_gone], 1
    pop     rbx
    stc
    ret

# ---- answering -----------------------------------------------------------------------------------

# One request of client r12. Keeps r12 and r14.
adm_serve:
    lea     rbx, [rip + request]                    # rbx = the request
    mov     edi, dword ptr [r12 + ADM_FD]
    mov     rsi, rbx
    mov     edx, REQUEST_MAX
    mov     r10d, MSG_TRUNC | MSG_DONTWAIT          # its whole length, also if it is longer
    xor     r8d, r8d
    xor     r9d, r9d
    mov     eax, SYS_recvfrom
    syscall
    cmp     rax, -EINTR
    je      .Ladm_served
    cmp     rax, -EAGAIN
    je      .Ladm_served
    test    rax, rax
    jle     adm_drop
    mov     rbp, rax                                # rbp = its length
    cmp     rbp, 8
    jb      .Ladm_malformed
    cmp     rbp, REQUEST_MAX
    ja      .Ladm_malformed
    mov     eax, dword ptr [rbx + 4]
    cmp     rax, rbp
    jne     .Ladm_malformed
    mov     r13d, dword ptr [rbx]                   # r13 = what
    lea     eax, [r13 - 1]
    cmp     eax, 5
    jae     .Ladm_malformed
    call    adm_who
    cmp     r13d, 5
    jne     1f
    test    ah, ah
    jz      1f
    ADM_SAY aud_target adm_w5
    mov     edi, 1
    call    adm_end
    jmp     .Ladm_yes
1:  test    al, al
    mov     eax, WHY_NOT_HERE
    jz      .Ladm_no
    cmp     r13d, 3
    jne     1f
    cmp     dword ptr [r12 + ADM_GRANTED], 0
    jne     .Ladm_key
1:  call    check_end
    cmp     dword ptr [rip + adm_over], 0
    mov     eax, WHY_OVER
    jne     .Ladm_no
    cmp     r13d, 1
    je      .Ladm_status
    cmp     r13d, 2
    je      .Ladm_grant
    cmp     r13d, 4
    je      .Ladm_follow
.Ladm_malformed:
    mov     eax, WHY_MALFORMED
.Ladm_no:                                           # eax = why
    lea     rsi, [rip + adm_answer]
    mov     dword ptr [rsi], 1
    mov     dword ptr [rsi + 4], eax
    mov     edx, 8
    jmp     .Ladm_send
.Ladm_yes:
    mov     edx, 8
.Ladm_send:                                         # edx = length, with the rest in place
    lea     rsi, [rip + adm_answer]
    mov     edi, dword ptr [r12 + ADM_FD]
    mov     r10d, MSG_NOSIGNAL | MSG_DONTWAIT
    xor     r8d, r8d
    xor     r9d, r9d
    mov     eax, SYS_sendto
    syscall
    push    rax
    call    adm_wipe
    pop     rax
    test    rax, rax
    js      adm_drop
.Ladm_served:
    ret

adm_drop:
    mov     edi, dword ptr [r12 + ADM_FD]
    call    close_fd
    mov     dword ptr [r12 + ADM_FD], -1
    mov     dword ptr [r12 + ADM_GRANTED], 0
    cmp     dword ptr [rip + adm_over], 0
    je      1f
    call    any_granted
    jnz     1f
    mov     dword ptr [rip + adm_gone], 1           # the last one finished its work
1:  ret

.Ladm_status:
    cmp     rbp, 8
    jne     .Ladm_malformed
    mov     rax, qword ptr [rip + adm_id]
    mov     qword ptr [rip + adm_answer + 8], rax
    lea     rsi, [rip + adm_verifier]
    mov     ecx, adm_verifier_len
    lea     r8, [rip + adm_answer + 16]
    call    derived_key
    mov     eax, WHY_OVER
    jc      .Ladm_no
    call    now_s
    mov     rcx, qword ptr [rip + adm_until]
    sub     rcx, rax
    mov     dword ptr [rip + adm_answer + 48], ecx
    sub     rax, qword ptr [rip + adm_last]
    mov     rcx, qword ptr [rip + adm_idle]
    sub     rcx, rax
    mov     dword ptr [rip + adm_answer + 52], ecx
    lea     rdi, [rip + adm_answer + 56]
    mov     rsi, qword ptr [rip + adm_app]
    mov     rcx, qword ptr [rip + adm_app_n]
    rep movsb
    mov     edx, dword ptr [rip + adm_app_n]
    add     edx, 56
    jmp     .Ladm_send

.Ladm_key:
    lea     rcx, [rbp - 8]
    test    ecx, ecx
    jz      .Ladm_malformed
    cmp     ecx, LABEL_MAX
    ja      .Ladm_malformed
    lea     rsi, [rbx + 8]
    lea     r8, [rip + adm_answer + 8]
    call    derived_key
    mov     eax, WHY_OVER
    jc      .Ladm_no
    mov     edx, 8 + 32
    jmp     .Ladm_send

# The process that started the app says, once, which process the app lives in.
.Ladm_follow:
    cmp     rbp, 12
    jne     .Ladm_malformed
    cmp     qword ptr [rip + adm_app], 0
    je      .Ladm_malformed
    cmp     dword ptr [rip + adm_followed], 0
    jne     .Ladm_malformed
    mov     eax, dword ptr [rip + adm_peer]
    cmp     eax, dword ptr [rip + adm_life]
    jne     .Ladm_malformed
    mov     edi, dword ptr [rbx + 8]
    cmp     edi, 1
    jle     .Ladm_malformed
    call    started
    cmp     rax, -1
    je      .Ladm_malformed
    mov     qword ptr [rip + adm_life_start], rax
    mov     eax, dword ptr [rbx + 8]
    mov     dword ptr [rip + adm_life], eax
    mov     dword ptr [rip + adm_followed], 1
    jmp     .Ladm_yes

.Ladm_grant:
    cmp     rbp, 12
    jb      .Ladm_malformed
    mov     r13d, dword ptr [rbx + 8]               # r13 = the owner said yes
    cmp     r13d, 1
    ja      .Ladm_malformed
    lea     r15, [rbx + 12]
    add     rbp, rbx                                # rbp = the end of the request
    call    take_audit_name
    jc      .Ladm_malformed
    push    rcx
    push    rsi
    lea     rdi, [rip + aud_action_text]
    mov     qword ptr [rip + aud_action], rdi
    call    escape
    mov     qword ptr [rip + aud_action_n], rax
    pop     rbx                                     # rbx = the action
    pop     r8                                      # r8 = its length
    jc      .Ladm_malformed                         # escape found something that is no character
    push    r8
    call    take_audit_target
    pop     r8
    jc      .Ladm_malformed
    call    take_audit_name                         # the app that asks, or nothing
    jc      .Ladm_malformed
    cmp     r15, rbp
    jne     .Ladm_malformed
    cmp     dword ptr [r12 + ADM_GRANTED], 0
    mov     eax, WHY_ONE
    jne     .Ladm_no
    cmp     qword ptr [rip + adm_app], 0
    je      1f
    call    this_app
    mov     eax, WHY_NOT_APP
    jne     .Ladm_no
1:  mov     edx, ecx                                # an app asks?
    call    decide
    cmp     eax, FREE
    je      2f
    cmp     eax, ASKED
    jne     .Ladm_not_covered
    test    r13d, r13d
    jz      .Ladm_not_covered
    ADM_SAY aud_outcome adm_yes
    jmp     3f
2:  ADM_SAY aud_outcome adm_session
3:  lea     rsi, [rip + adm_audit]
    mov     ecx, adm_audit_len
    lea     r8, [rip + adm_log_key]
    mov     qword ptr [rip + aud_key], r8
    call    derived_key
    mov     eax, WHY_OVER
    jc      .Ladm_no
    call    audit_write                             # first the log: no log, no grant
    test    rax, rax
    mov     eax, WHY_NO_LOG
    js      .Ladm_no
    mov     dword ptr [r12 + ADM_GRANTED], 1
    call    now_s
    mov     qword ptr [rip + adm_last], rax
    mov     eax, dword ptr [rip + adm_via]
    mov     dword ptr [rip + adm_answer + 4], eax
    jmp     .Ladm_yes
.Ladm_not_covered:
    mov     eax, WHY_NOT_COVERED
    jmp     .Ladm_no

# ZF set when the ecx characters at rsi are the name of our app. Keeps ecx, rbx and r8.
this_app:
    mov     eax, ecx
    cmp     rax, qword ptr [rip + adm_app_n]
    jne     2f
    mov     rdi, qword ptr [rip + adm_app]
    xor     edx, edx
1:  movzx   eax, byte ptr [rdi + rdx]
    cmp     eax, dword ptr [rsi + rdx*4]
    jne     2f
    inc     edx
    cmp     edx, ecx
    jb      1b
    cmp     eax, eax
2:  ret

# What does the action, the r8 characters at rbx, cost? edx = 0 when the owner typed the command, else an app asks.
# eax = FREE, ASKED or NEEDS_PASSWORD, as decide in kos/elevate.py has it. What is not in the table needs the password.
decide:
    lea     rsi, [rip + actions]
1:  movzx   ecx, byte ptr [rsi + 1]
    test    ecx, ecx
    jz      .Ldecide_password
    cmp     ecx, r8d
    jne     3f
    xor     edi, edi
2:  movzx   eax, byte ptr [rsi + rdi + 2]
    cmp     eax, dword ptr [rbx + rdi*4]
    jne     3f
    inc     edi
    cmp     edi, ecx
    jb      2b
    movzx   ecx, byte ptr [rsi]                     # ecx = its flags
    test    ecx, ACT_PASSWORD
    jnz     .Ldecide_password
    test    edx, edx
    jz      5f
    cmp     qword ptr [rip + adm_app], 0
    jne     4f
    test    ecx, ACT_APP_PASSWORD
    jnz     .Ldecide_password
    jmp     5f
3:  lea     rsi, [rsi + rcx + 2]
    jmp     1b
4:  mov     eax, ecx                                # our app, run as administrator
    and     eax, ACT_APP_PASSWORD | ACT_RUN_ASKED
    cmp     eax, ACT_APP_PASSWORD
    je      .Ldecide_password
    mov     eax, ecx
    and     eax, ACT_LOOK | ACT_RUN_NOT_FREE
    cmp     eax, ACT_LOOK
    je      .Ldecide_free
5:  test    ecx, ACT_ASK
    jnz     .Ldecide_asked
    test    ecx, ACT_LOOK | ACT_CHANGE
    jz      .Ldecide_password
    test    edx, edx
    jnz     .Ldecide_asked
.Ldecide_free:
    mov     eax, FREE
    ret
.Ldecide_asked:
    mov     eax, ASKED
    ret
.Ldecide_password:
    mov     eax, NEEDS_PASSWORD
    ret
