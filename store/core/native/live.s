# kos-core ask FD live: a line that is said as it is typed, for the assistant that reads along (kos/quickai.py).
#
# The question is as in ask.s, and what the terminal shows of the line is only what is below. Backspace takes the last
# character away, Ctrl-U all of them; Ctrl-C drops the line and asks again; Enter ends it; Ctrl-D ends the input if the
# line is empty. Arrow and function keys are passed over, and so is every character that is not printable. What was
# typed before the question counts.
#
#   answers:   u32 3, u32 length, the line so far, each time it changed
#              u32 1, u32 length, the line, for Enter; u32 0, u32 0 for the end of the input
#              u32 2, u32 errno if the terminal cannot be used
#              A line is 32-bit code points, LIVE_MAX at the most. What is typed after that is dropped.
#   requests:  a hint, shown dimmed behind the line, until the line changes:
#                u32 length, then u32 how many times the line had changed (answers 3), u32 columns of the terminal,
#                and a string as in terminal.s
#              One about a line that changed since, or that has no room, is not shown.
#
# It does the same as LiveReader in kos/quickai.py.
# Always:  r13 = characters in the line, r14 = next byte of what was read, rbx = its end.

.equ LIVE_MAX, 4096
.equ LIVE_READ, 1024
.equ LIVE_LFLAG, 0x0B                   # ISIG, ICANON, ECHO
.equ LIVE_HINT, 8 + 4 + 4 * LIVE_MAX
.equ NOT_UTF8, 0xFFFD

.section .rodata
word_live:      .asciz "live"
TEXT l_erase    "\033[K"
TEXT l_enter    "\033[K\n"
TEXT l_dropped  "\033[K^C\n"
TEXT l_dim      "\0337\033[2m"
TEXT l_undim    "\033[0m\0338"

.section .bss
.balign 8
live_question:  .skip 8                             # its characters, in term_in
live_question_n: .skip 8
live_changes:   .skip 4                             # answers 3 so far
live_changed:   .skip 4                             # since the last one
live_escape:    .skip 4                             # 0, 1 after ESC, 2 inside a longer sequence
live_need:      .skip 4                             # bytes missing of the character
live_value:     .skip 4                             # what there is of it
live_low:       .skip 4                             # the next byte is between these
live_high:      .skip 4
live_len:       .skip 4                             # of a hint
live_head:      .skip 8
live_text:      .skip 4 * LIVE_MAX
live_hint:      .skip LIVE_HINT
live_keys:      .skip LIVE_READ

.text
live_line:                                          # rbx = the question, r14 = its characters; it is shown
    mov     qword ptr [rip + live_question], rbx
    mov     qword ptr [rip + live_question_n], r14
    xor     r13d, r13d
.Llive_wait:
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
    je      .Llive_wait
    test    rax, rax
    js      strict_exit
    cmp     word ptr [rip + tty_polls + 6], 0
    je      1f
    call    live_take_hint
    jmp     .Llive_wait
1:  lea     r14, [rip + live_keys]
    mov     edi, dword ptr [rip + tty_in]
    mov     rsi, r14
    mov     edx, LIVE_READ
    xor     eax, eax
    syscall
    cmp     rax, -EINTR
    je      .Llive_wait
    test    rax, rax
    js      .Lask_failed
    jz      live_end
    lea     rbx, [r14 + rax]
    mov     dword ptr [rip + live_changed], 0
2:  cmp     r14, rbx
    je      3f
    movzx   eax, byte ptr [r14]
    inc     r14
    call    live_byte
    jmp     2b
3:  call    flush
    cmp     dword ptr [rip + live_changed], 0
    je      .Llive_wait
    inc     dword ptr [rip + live_changes]
    mov     eax, 3
    call    live_say
    jmp     .Llive_wait

# The answer eax, with the line.
live_say:
    lea     rsi, [rip + live_head]
    mov     dword ptr [rsi], eax
    lea     eax, [r13 * 4]
    mov     dword ptr [rsi + 4], eax
    mov     dword ptr [rip + term_to], 1
    mov     edx, 8
    call    write_out
    lea     edx, [r13 * 4]
    test    edx, edx
    jz      1f
    lea     rsi, [rip + live_text]
    call    write_out
1:  mov     eax, dword ptr [rip + tty_out]
    mov     dword ptr [rip + term_to], eax
    ret

live_enter:
    PUT     l_enter
    call    flush
    mov     eax, 1
    call    live_say
    jmp     .Lask_done
live_end:
    call    flush
    xor     r13d, r13d
    xor     eax, eax
    call    live_say
    jmp     .Lask_done

# Byte eax of the terminal, as UTF-8. What is none counts as U+FFFD, as often as in Python.
live_byte:
    cmp     dword ptr [rip + live_need], 0
    je      1f
    cmp     eax, dword ptr [rip + live_low]
    jb      2f
    cmp     eax, dword ptr [rip + live_high]
    ja      2f
    mov     dword ptr [rip + live_low], 0x80
    mov     dword ptr [rip + live_high], 0xBF
    mov     ecx, dword ptr [rip + live_value]
    shl     ecx, 6
    and     eax, 0x3F
    or      eax, ecx
    mov     dword ptr [rip + live_value], eax
    dec     dword ptr [rip + live_need]
    jz      live_char
    ret
2:  mov     dword ptr [rip + live_need], 0
    push    rax
    mov     eax, NOT_UTF8
    call    live_char
    pop     rax
1:  cmp     eax, 0x80
    jb      live_char
    mov     dword ptr [rip + live_low], 0x80
    mov     dword ptr [rip + live_high], 0xBF
    cmp     eax, 0xC2
    jb      3f
    cmp     eax, 0xE0
    jb      4f
    je      5f
    cmp     eax, 0xF0
    jb      6f
    je      7f
    cmp     eax, 0xF4
    ja      3f
    jne     8f
    mov     dword ptr [rip + live_high], 0x8F
    jmp     8f
3:  mov     eax, NOT_UTF8
    jmp     live_char
4:  and     eax, 0x1F
    mov     ecx, 1
    jmp     9f
5:  mov     dword ptr [rip + live_low], 0xA0
6:  cmp     eax, 0xED                               # half a surrogate pair
    jne     1f
    mov     dword ptr [rip + live_high], 0x9F
1:  and     eax, 0x0F
    mov     ecx, 2
    jmp     9f
7:  mov     dword ptr [rip + live_low], 0x90
8:  and     eax, 0x07
    mov     ecx, 3
9:  mov     dword ptr [rip + live_value], eax
    mov     dword ptr [rip + live_need], ecx
    ret

# Character eax was typed.
live_char:
    mov     ecx, dword ptr [rip + live_escape]
    test    ecx, ecx
    jz      2f
    cmp     ecx, 1
    ja      1f
    mov     dword ptr [rip + live_escape], 2
    cmp     eax, '['
    je      9f
    cmp     eax, 'O'
    je      9f
    jmp     3f
1:  lea     ecx, [rax - '@']
    cmp     ecx, '~' - '@'
    ja      9f
3:  mov     dword ptr [rip + live_escape], 0
9:  ret
2:  cmp     eax, 0x1B
    jne     1f
    mov     dword ptr [rip + live_escape], 1
    ret
1:  cmp     eax, '\n'
    je      live_enter
    cmp     eax, '\r'
    je      live_enter
    cmp     eax, 4                                  # Ctrl-D
    jne     1f
    test    r13d, r13d
    jz      live_end
    ret
1:  cmp     eax, 3                                  # Ctrl-C
    je      live_drop
    cmp     eax, 0x7F
    je      1f
    cmp     eax, 8
    jne     2f
1:  test    r13d, r13d
    jz      9b
    dec     r13d
    lea     rcx, [rip + live_text]
    mov     eax, dword ptr [rcx + r13*4]
    call    live_width
    jmp     live_back
2:  cmp     eax, 0x15                               # Ctrl-U
    jne     1f
    test    r13d, r13d
    jz      9b
    lea     rsi, [rip + live_text]
    mov     ecx, r13d
    call    live_widths
    xor     r13d, r13d
    jmp     live_back
1:  cmp     r13d, LIVE_MAX
    jae     9b
    lea     r8, [rip + unprintable]
    mov     edx, UNPRINTABLE_COUNT
    call    in_runs
    je      9b
    lea     rcx, [rip + live_text]
    mov     dword ptr [rcx + r13*4], eax
    inc     r13d
    mov     dword ptr [rip + live_changed], 1
    call    put_utf8
    PUT     l_erase
    ret

live_back:                                          # rax columns back, and nothing shown from there on
    mov     dword ptr [rip + live_changed], 1
    mov     rcx, rax
    mov     al, 8
    call    repeat_byte
    call    room
    PUT     l_erase
    ret

live_drop:
    test    r13d, r13d
    setnz   al
    movzx   eax, al
    or      dword ptr [rip + live_changed], eax
    xor     r13d, r13d
    call    room
    PUT     l_dropped
# The question, on the terminal once it is flushed.
live_ask:
    push    rbx
    push    r14
    mov     rbx, qword ptr [rip + live_question]
    mov     r14, qword ptr [rip + live_question_n]
    call    put_question
    pop     r14
    pop     rbx
    ret

# Columns that character eax takes: 0 if it goes on top of the one before, 2 if it is wide, else 1. Changes rcx, rdx,
# r8 and r11.
live_width:
    lea     r8, [rip + zero_wide]
    mov     edx, ZERO_WIDE_COUNT
    call    in_runs
    je      1f
    lea     r8, [rip + double_wide]
    mov     edx, DOUBLE_WIDE_COUNT
    call    in_runs
    mov     eax, 1
    jne     2f
    inc     eax
2:  ret
1:  xor     eax, eax
    ret

# rax = the columns of the rcx characters at rsi. Changes rcx, rdx, rsi, rdi, r8, r9 and r11.
live_widths:
    mov     rdi, rcx
    xor     r9d, r9d
1:  test    rdi, rdi
    jz      2f
    mov     eax, dword ptr [rsi]
    call    live_width
    add     r9, rax
    add     rsi, 4
    dec     rdi
    jmp     1b
2:  mov     rax, r9
    ret

live_take_hint:
    lea     rsi, [rip + live_len]
    mov     edx, 4
    call    read_exactly
    mov     edx, dword ptr [rip + live_len]
    cmp     edx, LIVE_HINT
    ja      strict_exit
    lea     r15, [rip + live_hint]
    lea     rbp, [r15 + rdx]
    mov     rsi, r15
    call    read_exactly
    call    next_u32
    mov     r14d, eax
    call    next_u32
    mov     ebx, eax
    call    next_string
    cmp     r15, rbp
    jne     strict_exit
    cmp     r14d, dword ptr [rip + live_changes]
    jne     9f
    mov     r14, rsi
    mov     r15, rcx
    call    live_widths
    mov     r10, rax
    lea     rsi, [rip + live_text]
    mov     ecx, r13d
    call    live_widths
    add     r10, rax
    mov     rsi, qword ptr [rip + live_question]
    mov     rcx, qword ptr [rip + live_question_n]
    call    live_widths
    add     r10, rax
    cmp     r10, rbx
    jae     9f
    PUT     l_dim
    mov     rbx, r14
    mov     r14, r15
    call    put_question
    call    room
    PUT     l_undim
    call    flush
9:  ret
