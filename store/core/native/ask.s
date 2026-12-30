# kos-core ask FD hold|hidden|yesno|fresh|line|enter|live: one question on a terminal, outside an app's screen.
#
# A helper process for one question (kos/prompt.py). It writes the question on the terminal FD, and says what was
# answered. A character of the question that a terminal could take for something else comes out as "?", as in
# terminal.s, so the name of an app or a file cannot rewrite it.
#
#   request:   u32 length, then the question as in terminal.s: u32 characters and 32-bit code points. A new line is
#              allowed. Anything after that, also the end of the pipe, calls the question off.
#   hold       Nothing typed is shown from before the question until it is called off. Something else reads the
#              answer: kos-core keys, for the passwords of KOS. Answer: u32 0, once it may be typed.
#   hidden     Nothing typed is shown. Answer: u32 1, u32 length, the line; or u32 0, u32 0 for Ctrl-D.
#   yesno      Answer: u32 1 for y or yes, else u32 0; then u32 0.
#   fresh      The same, and what was typed before the question does not count.
#   line       A line that is shown; the terminal itself does the editing. Answer: as for hidden.
#   enter      As fresh, but the answer is u32 1 for an empty line, that is only Enter.
#   live       see live.s
# If the terminal cannot be used: u32 2 and u32 errno.
#
# A line is read as in keys.s. What was typed is wiped. Whatever ends it gives the terminal back first (tty.s).
# It stays in the caller's process group, so that Ctrl-Z stops both, and one in the background of a shell is stopped
# before it takes anything. It ignores Ctrl-C itself: the caller calls it off.

.equ ASK_HOLD, 0
.equ ASK_HIDDEN, 1
.equ ASK_YESNO, 2
.equ ASK_LINE, 3
.equ ASK_ENTER, 4
.equ ASK_LIVE, 5
.equ ASK_LINE_MAX, 1 << 16
.equ L_ECHO, 0x48                       # ECHO, ECHONL

.section .rodata
word_ask:       .asciz "ask"
word_hold:      .asciz "hold"
word_hidden:    .asciz "hidden"
word_yesno:     .asciz "yesno"
word_fresh:     .asciz "fresh"
word_line:      .asciz "line"
word_enter:     .asciz "enter"
y_newline:      .ascii "\n"
HELPER_FILTER ask_filter, TCSETSF
HELPER_FILTER live_filter, TCSETS

.section .bss
.balign 8
ask_kind:       .skip 4
ask_len:        .skip 4                             # of the request
ask_line:       .skip 8 + ASK_LINE_MAX + 8          # the answer: two numbers, then the line

.macro ASK_IS word kind
    mov     dword ptr [rip + ask_kind], ASK_\kind
    mov     rdi, rbx
    lea     rsi, [rip + word_\word]
    call    same
    je      2f
.endm

.text
cmd_ask:                                            # rdi = argv
    mov     rbx, rdi
    mov     rdi, qword ptr [rbx + 16]
    call    parse_fd
    cmp     eax, 3
    jl      usage
    mov     dword ptr [rip + tty_in], eax
    mov     dword ptr [rip + tty_out], eax
    mov     dword ptr [rip + term_to], eax
    mov     rbx, qword ptr [rbx + 24]
    xor     r13d, r13d                              # is it fresh?
    mov     rdi, rbx
    lea     rsi, [rip + word_hold]
    call    same
    je      2f
    ASK_IS  hidden HIDDEN
    ASK_IS  line LINE
    ASK_IS  live LIVE
    ASK_IS  yesno YESNO
    inc     r13d
    ASK_IS  fresh YESNO
    ASK_IS  enter ENTER
    jmp     usage
2:  mov     edi, PR_SET_DUMPABLE
    xor     esi, esi
    call    prctl0
    test    rax, rax
    js      refuse
    .irp    signal, SIGINT, SIGQUIT, SIGPIPE
    mov     edi, \signal
    call    ignore_signal
    test    rax, rax
    js      refuse
    .endr
    lea     rsi, [rip + ask_len]
    mov     edx, 4
    call    read_exactly
    mov     edx, dword ptr [rip + ask_len]
    cmp     edx, TERM_REQUEST
    ja      strict_exit
    lea     r15, [rip + term_in]
    lea     rbp, [r15 + rdx]
    mov     rsi, r15
    call    read_exactly

    mov     edi, dword ptr [rip + tty_in]
    mov     esi, TCGETS
    lea     rdx, [rip + tty_was]
    mov     eax, SYS_ioctl
    syscall
    test    rax, rax
    js      .Lask_failed
    test    r13d, r13d
    jz      1f
    mov     edi, dword ptr [rip + tty_in]
    mov     esi, TCFLSH
    xor     edx, edx                                # what was typed and not read
    mov     eax, SYS_ioctl
    syscall
    test    rax, rax
    js      .Lask_failed
1:  mov     dword ptr [rip + tty_set], TCSETSF
    lea     rsi, [rip + ask_filter]
    cmp     dword ptr [rip + ask_kind], ASK_LIVE
    jne     1f
    mov     dword ptr [rip + tty_set], TCSETS       # keeps what was typed before the question
    lea     rsi, [rip + live_filter]
1:  lea     rdi, [rip + tty_prog]
    call    enter_filter
    lea     rsi, [rip + tty_was]
    lea     rdi, [rip + tty_now]
    mov     ecx, T_SIZE
    rep movsb
    cmp     dword ptr [rip + ask_kind], ASK_LIVE
    je      4f
    cmp     dword ptr [rip + ask_kind], ASK_HIDDEN
    ja      1f                                      # the terminal stays as it is
    and     dword ptr [rip + tty_now + T_LFLAG], ~L_ECHO
    lea     rax, [rip + y_newline]                  # Enter was not shown either
    mov     qword ptr [rip + tty_leave], rax
    mov     dword ptr [rip + tty_leave_len], 1
    jmp     5f
4:  and     dword ptr [rip + tty_now + T_LFLAG], ~LIVE_LFLAG
    mov     byte ptr [rip + tty_now + T_VMIN], 1
    mov     byte ptr [rip + tty_now + T_VTIME], 0
5:
    lea     rdx, [rip + tty_now]
    call    set_terminal
    test    rax, rax
    js      .Lask_failed
    mov     dword ptr [rip + tty_held], 1

1:  lea     r12, [rip + term_out + 4]               # the question
    call    next_string
    cmp     r15, rbp
    jne     strict_exit
    mov     rbx, rsi
    mov     r14, rcx
    call    put_question
    call    flush
    cmp     dword ptr [rip + ask_kind], ASK_LIVE
    je      live_line
    mov     dword ptr [rip + term_to], 1
    cmp     dword ptr [rip + ask_kind], ASK_HOLD
    jne     .Lask_line
    lea     rsi, [rip + ask_line]
    mov     edx, 4
    call    write_out
    lea     rsi, [rip + ask_line]
    mov     edx, 1
    call    read_exactly                            # it is called off, or this ends it itself
    jmp     strict_exit

.Lask_line:
    lea     rbx, [rip + ask_line + 8]               # where the next byte goes
.Lask_byte:
    lea     rdi, [rip + tty_polls]
    mov     dword ptr [rdi], 0
    mov     dword ptr [rdi + 4], POLLIN
    mov     eax, dword ptr [rip + tty_in]
    mov     dword ptr [rdi + 8], eax
    mov     dword ptr [rdi + 12], POLLIN
    mov     esi, 2
    mov     edx, -1
    mov     eax, SYS_poll
    syscall
    cmp     rax, -EINTR
    je      .Lask_byte
    test    rax, rax
    js      strict_exit
    cmp     word ptr [rip + tty_polls + 6], 0
    jne     strict_exit
    mov     edi, dword ptr [rip + tty_in]
    mov     rsi, rbx
    mov     edx, 1
    xor     eax, eax
    syscall
    cmp     rax, -EINTR
    je      .Lask_byte
    test    rax, rax
    js      .Lask_failed
    jz      .Lask_end
    movzx   eax, byte ptr [rbx]
    cmp     eax, 4                                  # Ctrl-D, where the terminal does not make it an end
    je      .Lask_end
    cmp     eax, '\n'
    je      .Lask_yes
    cmp     eax, '\r'
    je      .Lask_yes
    inc     rbx
    lea     rax, [rip + ask_line + 8 + ASK_LINE_MAX]
    cmp     rbx, rax
    jbe     .Lask_byte
    mov     eax, -E2BIG
    jmp     .Lask_failed
.Lask_end:
    lea     rax, [rip + ask_line + 8]
    cmp     rbx, rax
    je      .Lask_answer                            # nothing at all: 0, 0
.Lask_yes:
    cmp     dword ptr [rip + ask_kind], ASK_ENTER
    jne     1f
    lea     rax, [rip + ask_line + 8]
    cmp     rbx, rax
    jne     .Lask_answer
    mov     dword ptr [rip + ask_line], 1
    jmp     .Lask_answer
1:  cmp     dword ptr [rip + ask_kind], ASK_YESNO
    je      .Lask_word
    mov     dword ptr [rip + ask_line], 1
    lea     rax, [rip + ask_line + 8]
    mov     rcx, rbx
    sub     rcx, rax
    mov     dword ptr [rip + ask_line + 4], ecx

.Lask_answer:
    lea     rsi, [rip + ask_line]
    mov     edx, dword ptr [rip + ask_line + 4]
    add     edx, 8
    call    write_out
.Lask_done:
    lea     rdi, [rip + ask_line]
    mov     ecx, 8 + ASK_LINE_MAX + 8
    xor     eax, eax
    rep stosb
    cmp     dword ptr [rip + tty_held], 0
    jne     tty_give_back
    xor     edi, edi
    mov     eax, SYS_exit
    syscall
    ud2

.Lask_word:                                         # is the line, without the space around it, y or yes?
    lea     rsi, [rip + ask_line + 8]
1:  cmp     rsi, rbx
    je      .Lask_answer
    movzx   eax, byte ptr [rsi]
    call    is_space
    jne     2f
    inc     rsi
    jmp     1b
2:  movzx   eax, byte ptr [rbx - 1]
    call    is_space
    jne     3f
    dec     rbx
    jmp     2b
3:  sub     rbx, rsi
    movzx   eax, byte ptr [rsi]
    or      eax, 0x20
    cmp     eax, 'y'
    jne     .Lask_answer
    cmp     rbx, 1
    je      4f
    cmp     rbx, 3
    jne     .Lask_answer
    movzx   eax, word ptr [rsi + 1]
    or      eax, 0x2020
    cmp     eax, 'e' | 's' << 8
    jne     .Lask_answer
4:  mov     dword ptr [rip + ask_line], 1
    jmp     .Lask_answer

# The r14 characters at rbx. Keeps both.
put_question:
    push    rbx
    push    r14
1:  test    r14, r14
    jz      4f
    mov     eax, dword ptr [rbx]
    cmp     eax, '\n'
    jne     2f
    call    put_utf8
    jmp     3f
2:  call    put_shown
3:  add     rbx, 4
    dec     r14
    jmp     1b
4:  pop     r14
    pop     rbx
    ret

is_space:                                           # ZF set if eax is one, as bytes.strip has it
    cmp     eax, ' '
    je      1f
    lea     ecx, [rax - 9]
    cmp     ecx, 4
    ja      1f
    cmp     eax, eax
1:  ret

.Lask_failed:                                       # rax = -errno
    neg     eax
    mov     dword ptr [rip + ask_line], 2
    mov     dword ptr [rip + ask_line + 4], eax
    mov     dword ptr [rip + term_to], 1
    lea     rsi, [rip + ask_line]
    mov     edx, 8
    call    write_out
    jmp     .Lask_done
