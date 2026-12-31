# kos-core tty INFD OUTFD full|plain [FD]: takes the terminal for a session, reads its keys and mouse, and gives it back.
#
# A helper process, one per session on a terminal (kos/term.py CoreTerminal). INFD is read and has its settings
# changed, OUTFD is written on; they are often the same terminal. `full` also shows a screen of its own, without a
# cursor, and can ask for the mouse; `plain` writes nothing at all. What the bytes of a terminal mean is in input.s.
#
#   requests:  single bytes, and none has an answer.
#                'k' read the keys from now on. Until then they wait in the terminal.
#                'm' have the terminal say what the mouse does. Nothing, if plain.
#                's' from now on the keys are a password, for the pipe FD, and 'n' not any more. See secret.s.
#                'q' give the terminal back
#   answers:   u32 length, then a JSON list. The first one says how it went: ["ok", columns, rows], where a
#              terminal that does not know its size has 80 and 24, or ["error", errno]. Every later one is a list of
#              events. A terminal that is gone is one "interrupt".
#
# Whatever ends it, also a request that is not one of these and an OS side that died, gives the terminal back
# first. Status 0 says that it is as it was. Only a signal can keep it from that, and nothing on the terminal
# sends it one: it is not in the terminal's session.
#
# Before it changes anything it gives up every system call except reading, writing, waiting, ending, and setting
# the terminal.

.equ TTY_READ, 4096
.equ TTY_COLUMNS, 80
.equ TTY_ROWS, 24
.equ T_IFLAG, 0                         # struct termios of the kernel
.equ T_OFLAG, 4
.equ T_CFLAG, 8
.equ T_LFLAG, 12
.equ T_VTIME, 17 + 5
.equ T_VMIN, 17 + 6
.equ T_SIZE, 36
.equ RAW_IFLAG, 0x1DFF                  # what is cleared: every translation and Ctrl-S, Ctrl-Q
.equ RAW_OFLAG, 1                       # OPOST
.equ RAW_CFLAG, 0x130                   # PARENB, CSIZE
.equ RAW_LFLAG, 0x81FB                  # echo, lines, and the keys that send signals
.equ CS8, 0x30

.section .rodata
word_tty:       .asciz "tty"
word_full:      .asciz "full"
word_plain:     .asciz "plain"
TEXT y_ok       "\"ok\","
TEXT y_error    "\"error\","
TEXT y_enter    "\033[?1049h\033[?25l\033[2J"
TEXT y_mouse    "\033[?1000h\033[?1002h\033[?1003h\033[?1006h"      # clicks, drags, all of it; as SGR
TEXT y_leave    "\033[?1006l\033[?1003l\033[?1002l\033[?1000l\033[0m\033[?25h\033[?1049l"
HELPER_FILTER tty_filter, TCSETSF

.section .bss
.balign 8
tty_prog:       .skip 16                            # struct sock_fprog
tty_polls:      .skip 16                            # the OS side, the terminal
tty_in:         .skip 4
tty_out:        .skip 4
tty_is_plain:   .skip 4
tty_held:       .skip 4                             # it is ours, and has to be given back
tty_leave_len:  .skip 4
tty_set:        .skip 4                             # how it gets its settings: TCSETSF or TCSETS
.balign 8
tty_leave:      .skip 8                             # what is written when it is given back
tty_was:        .skip 64                            # struct termios
tty_now:        .skip 64
tty_size:       .skip 8                             # struct winsize

.text
cmd_tty:                                            # rdi = argv
    mov     rbx, rdi
    mov     rdi, qword ptr [rbx + 16]
    call    parse_fd
    test    eax, eax
    js      usage
    mov     dword ptr [rip + tty_in], eax
    mov     rdi, qword ptr [rbx + 24]
    call    parse_fd
    test    eax, eax
    js      usage
    mov     dword ptr [rip + tty_out], eax
    mov     rdi, qword ptr [rbx + 32]
    lea     rsi, [rip + word_full]
    call    same
    je      1f
    mov     rdi, qword ptr [rbx + 32]
    lea     rsi, [rip + word_plain]
    call    same
    jne     usage
    mov     dword ptr [rip + tty_is_plain], 1
1:  mov     rdi, qword ptr [rbx + 40]
    call    secret_pipe
    mov     edi, PR_SET_DUMPABLE
    xor     esi, esi
    call    prctl0
    test    rax, rax
    js      refuse
    mov     edi, SIGPIPE                            # an answer nobody reads must not end it before the terminal is back
    call    ignore_signal
    test    rax, rax
    js      refuse

    lea     r12, [rip + msg_out + 4]
    mov     byte ptr [r12], '['
    inc     r12
    lea     rbp, [rip + msg_in]                     # nothing read yet, for wipe_events
    mov     edi, dword ptr [rip + tty_in]
    mov     esi, TCGETS
    lea     rdx, [rip + tty_was]
    mov     eax, SYS_ioctl
    syscall
    test    rax, rax
    js      .Ltty_error
    mov     edi, dword ptr [rip + tty_out]
    mov     esi, TIOCGWINSZ
    lea     rdx, [rip + tty_size]
    mov     eax, SYS_ioctl
    syscall
    movzx   r13d, word ptr [rip + tty_size + 2]
    movzx   r14d, word ptr [rip + tty_size]
    test    rax, rax
    js      1f
    test    r13d, r13d
    jz      1f
    test    r14d, r14d
    jnz     2f
1:  mov     r13d, TTY_COLUMNS
    mov     r14d, TTY_ROWS
2:  lea     rsi, [rip + tty_was]
    lea     rdi, [rip + tty_now]
    mov     ecx, T_SIZE
    rep movsb
    lea     rax, [rip + tty_now]
    and     dword ptr [rax + T_IFLAG], ~RAW_IFLAG
    and     dword ptr [rax + T_OFLAG], ~RAW_OFLAG
    and     dword ptr [rax + T_CFLAG], ~RAW_CFLAG
    or      dword ptr [rax + T_CFLAG], CS8
    and     dword ptr [rax + T_LFLAG], ~RAW_LFLAG
    mov     byte ptr [rax + T_VMIN], 1
    mov     byte ptr [rax + T_VTIME], 0

    lea     rdi, [rip + tty_prog]
    lea     rsi, [rip + tty_filter]
    call    enter_filter
    mov     dword ptr [rip + tty_set], TCSETSF
    lea     rdx, [rip + tty_now]
    call    set_terminal
    test    rax, rax
    js      .Ltty_error
    lea     rax, [rip + y_leave]
    mov     qword ptr [rip + tty_leave], rax
    mov     dword ptr [rip + tty_leave_len], y_leave_len
    mov     dword ptr [rip + tty_held], 1
    lea     rsi, [rip + y_enter]
    mov     edx, y_enter_len
    call    tty_write
    test    rax, rax
    js      strict_exit
    PUT     y_ok
    mov     eax, r13d
    call    put_int
    mov     byte ptr [r12], ','
    inc     r12
    mov     eax, r14d
    call    put_int
    call    send_events
    mov     dword ptr [rip + tty_polls + 4], POLLIN # descriptor 0, the OS side
    mov     dword ptr [rip + tty_polls + 8], -1     # poll passes over -1
    mov     dword ptr [rip + tty_polls + 12], POLLIN

.Ltty_wait:
    lea     rdi, [rip + tty_polls]
    mov     esi, 2
    mov     edx, -1
    mov     eax, SYS_poll
    syscall
    cmp     rax, -EINTR
    je      .Ltty_wait
    test    rax, rax
    js      strict_exit
    cmp     word ptr [rip + tty_polls + 6], 0
    je      .Ltty_keys
    call    tty_request
    jmp     .Ltty_wait

.Ltty_keys:
    mov     edi, dword ptr [rip + tty_in]
    lea     rbx, [rip + msg_in + TERM_MAX]          # room in front for what `terminal` kept
    mov     rsi, rbx
    mov     edx, TTY_READ
    xor     eax, eax
    syscall
    cmp     rax, -EINTR
    je      .Ltty_wait
    cmp     rax, -EAGAIN
    je      .Ltty_wait
    # A request that came since the wait: the box for a password was on its way before what was just read was typed.
    push    rax
    push    rbx
3:  lea     rdi, [rip + tty_polls]                  # only the OS side
    mov     esi, 1
    xor     edx, edx
    mov     eax, SYS_poll
    syscall
    cmp     rax, 1
    jne     3f
    call    tty_request
    jmp     3b
3:  pop     rbx
    pop     rax
    lea     r12, [rip + msg_out + 4]
    mov     byte ptr [r12], '['
    inc     r12
    mov     rbp, rbx
    test    rax, rax
    jle     1f
    add     rbp, rax
    call    terminal
    lea     rax, [rip + msg_out + 5]
    cmp     r12, rax
    je      2f
    call    send_events
    jmp     .Ltty_wait
1:  mov     dword ptr [rip + tty_polls + 8], -1     # hung up
    call    put_interrupt
    call    send_events
    jmp     .Ltty_wait
2:  call    wipe_events                             # half a sequence
    jmp     .Ltty_wait

.Ltty_error:                                        # rax = -errno
    mov     rbx, rax
    neg     rbx
    PUT     y_error
    mov     rax, rbx
    call    put_int
    call    send_events
    jmp     strict_exit

# One request of the OS.
tty_request:
    lea     rbx, [rip + tty_size]                   # not needed any more
    mov     rsi, rbx
    mov     edx, 1
    call    read_exactly
    movzx   eax, byte ptr [rbx]
    cmp     eax, 'k'
    je      1f
    cmp     eax, 's'
    je      secret_start
    cmp     eax, 'n'
    je      secret_stop
    cmp     eax, 'm'
    jne     strict_exit                             # also 'q'
    lea     rsi, [rip + y_mouse]
    mov     edx, y_mouse_len
    call    tty_write
    test    rax, rax
    js      strict_exit
    ret
1:  mov     eax, dword ptr [rip + tty_in]
    mov     dword ptr [rip + tty_polls + 8], eax
    ret

# strict_exit comes here while the terminal is ours.
tty_give_back:
    mov     dword ptr [rip + tty_held], 0
    mov     rsi, qword ptr [rip + tty_leave]
    mov     edx, dword ptr [rip + tty_leave_len]
    call    tty_write
    lea     rdx, [rip + tty_was]
    call    set_terminal
    test    rax, rax
    js      strict_exit
    xor     edi, edi
    mov     eax, SYS_exit
    syscall
    ud2

# The terminal gets the settings at rdx, once it has written everything. With
# TCSETSF in tty_set what was typed before is dropped, with TCSETS it is kept.
set_terminal:
1:  mov     edi, dword ptr [rip + tty_in]
    mov     esi, dword ptr [rip + tty_set]
    mov     eax, SYS_ioctl
    syscall
    cmp     rax, -EINTR
    je      1b
    ret

# edx bytes at rsi to the terminal, or nothing if plain. rax < 0: it did not take them.
tty_write:
    xor     eax, eax
    cmp     dword ptr [rip + tty_is_plain], 0
    jne     9f
1:  mov     edi, dword ptr [rip + tty_out]
    mov     eax, SYS_write
    syscall
    cmp     rax, -EINTR
    je      1b
    test    rax, rax
    js      9f
    add     rsi, rax
    sub     edx, eax
    jnz     1b
9:  ret
