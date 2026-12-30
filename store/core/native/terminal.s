# kos-core terminal COLS ROWS [FD]: what KOS writes on a terminal.
#
# A helper process, one per session that is shown on a terminal (kos/coreterm.py). It is given text and
# pixels and writes them on the terminal, descriptor FD: the text page, the plain transcript, the picture made of half
# blocks, the commands of the cmd mode, and the password box. Every escape sequence in them is one of those below. A character of an app,
# of a window title or of a file name that could be part of one comes out as "?".
#
#   request:   u32 length, u32 command, the bytes
#              With ON_TERMINAL in the command the bytes go to the terminal, and the answer is only its end.
#   answer:    pieces, each u32 length and the bytes; a piece of length 0 ends it
#   command 1  the text page. Strings: app, title, status, the app's status; then the lines; then the box.
#   command 2  the transcript. Per entry u32 who (0 the OS, 1 the app) and a string.
#   command 3  the password box alone.
#   command 4  the picture. The status as a string, the box, then COLS x 2*(ROWS-1) pixels of 0x00RRGGBB. Only
#              the rows that changed since the last picture are in the answer.
#   commands 5 to 7  the `chars` mode: see chars.s. 5 and 7 are never for the terminal.
#   command 8  a line of the `cmd` mode: u32 who (0 to the app, 1 from it), and the rest is its ASCII text.
#   a string:  u32 characters, and then 32-bit code points
#   lines:     u32 how many, then a string each. The box is lines too; 0 lines is no box.
# Anything out of range ends the process with status 126.
#
# It does the same as TerminalText in kos/termtext.py. It enters strict seccomp before it reads a request.
#
# Always:  r12 = next byte of the answer, r15 = next byte of the request, rbp = its end.

.equ TERM_REQUEST, 9 << 20
.equ ON_TERMINAL, 1 << 31
.equ TERM_CELLS, 1 << 20                # COLS * ROWS at the most
.equ TERM_PIECE, 1 << 16
.equ TERM_ROOM, 256                     # more than anything written between two looks at the room left
.equ BOX_LINES, 2000
.equ PREFIX_LEN, 5
.equ FILTER_SHOWN, 0                   # which characters come out as "?": see put_shown
.equ FILTER_PRINTABLE, 1
.equ FILTER_SAFE, 2

.section .rodata
word_terminal:  .asciz "terminal"
.include "printable.s"
TEXT t_home     "\033[H"
TEXT t_title    "\033[0;1;37;44m"
TEXT t_reset    "\033[0m"
TEXT t_erase    "\033[K"
TEXT t_status   "\033[0;7m"
TEXT t_kos      " KOS > "
TEXT t_dash     " - "
TEXT t_bar      " | "
TEXT t_os       "KOS| "
TEXT t_app      "app| "
TEXT t_edge     "\033[0;1;33;44m+"
TEXT t_side     "\033[0;44;1;33m|"
TEXT t_first    "\033[0;44;1;33m "
TEXT t_other    "\033[0;44;0;37m "
TEXT t_top      "\033[38;2;"
TEXT t_bottom   ";48;2;"
TEXT t_half     "\342\226\200"

.section .bss
.balign 16
term_cols:      .skip 8
term_rows:      .skip 8
term_head:      .skip 8
term_left:      .skip 8                 # cells left in this row
term_last:      .skip 8                 # the two colors last asked for
term_box_n:     .skip 8                 # the box: how many lines, where the first is, how wide, where
term_box_at:    .skip 8
term_box_w:     .skip 8
term_box_x:     .skip 8
term_box_y:     .skip 8
term_drawn:     .skip 4                 # term_before is what the terminal shows
term_filter:    .skip 4                 # FILTER_*
term_fd:        .skip 4                 # the terminal, or 0
term_to:        .skip 4                 # where the bytes go now: 1 is the answer
term_status_n:  .skip 4                 # characters of the status it shows, + 1; 0 is nothing yet
.balign 8
term_strings:   .skip 4 * 16            # of command 1: where, how many
term_out:       .skip 4 + TERM_PIECE + 4
.balign 16
term_status:    .skip SIDE_MAX * 4
term_before:    .skip TERM_CELLS * 8
term_in:        .skip TERM_REQUEST

.text
cmd_terminal:                                       # rdi = argv
    mov     rbx, rdi
    mov     rdi, qword ptr [rbx + 16]
    call    parse_side
    mov     r12d, eax
    mov     rdi, qword ptr [rbx + 24]
    call    parse_side
    mov     qword ptr [rip + term_cols], r12
    mov     qword ptr [rip + term_rows], rax
    imul    rax, r12
    cmp     rax, TERM_CELLS
    ja      usage
    mov     rdi, qword ptr [rbx + 32]
    test    rdi, rdi
    jz      1f
    call    parse_fd
    cmp     eax, 3
    jl      usage
    mov     dword ptr [rip + term_fd], eax
1:  mov     edi, PR_SET_DUMPABLE
    xor     esi, esi
    call    prctl0
    test    rax, rax
    js      refuse
    mov     edi, PR_SET_SECCOMP
    mov     esi, SECCOMP_MODE_STRICT
    call    prctl0
    test    rax, rax
    js      refuse

.Lterminal:
    lea     rsi, [rip + term_head]
    mov     edx, 8
    call    read_exactly
    mov     edx, dword ptr [rip + term_head]
    cmp     edx, TERM_REQUEST
    ja      strict_exit
    lea     r15, [rip + term_in]
    lea     rbp, [r15 + rdx]
    mov     rsi, r15
    call    read_exactly
    lea     r12, [rip + term_out + 4]
    mov     dword ptr [rip + term_to], 1
    mov     eax, dword ptr [rip + term_head + 4]
    btr     eax, 31                                 # ON_TERMINAL
    jnc     1f
    mov     ecx, dword ptr [rip + term_fd]
    test    ecx, ecx
    jz      strict_exit
    mov     dword ptr [rip + term_to], ecx
    cmp     eax, 5                                  # numbers for Python, not text
    je      strict_exit
    cmp     eax, 7
    je      strict_exit
1:  xor     ecx, ecx
    cmp     eax, 2
    sete    cl
    mov     dword ptr [rip + term_filter], ecx      # FILTER_PRINTABLE for the transcript
    dec     eax
    jz      1f
    dec     eax
    jz      2f
    dec     eax
    jz      3f
    dec     eax
    jz      5f
    dec     eax
    jz      6f
    dec     eax
    jz      7f
    dec     eax
    jz      8f
    dec     eax
    jnz     strict_exit
    call    term_command
    jmp     4f
8:  call    chars_dump
    jmp     4f
5:  call    term_picture
    jmp     4f
6:  call    chars_draw
    jmp     4f
7:  call    chars_screen
    jmp     4f
1:  call    term_page
    jmp     4f
2:  call    term_transcript
    jmp     4f
3:  call    take_box
    call    put_box
4:  cmp     r15, rbp
    jne     strict_exit                             # something was left over
    call    flush
    mov     dword ptr [rip + term_out], 0           # the end
    mov     dword ptr [rip + term_to], 1
    lea     rsi, [rip + term_out]
    mov     edx, 4
    call    write_out
    jmp     .Lterminal

# ---- the request ----
# The next string: rsi = its characters, rcx = how many.
next_string:
    call    next_u32
    mov     rcx, rbp
    sub     rcx, r15
    shr     rcx, 2
    cmp     rax, rcx
    ja      strict_exit
    mov     rsi, r15
    mov     rcx, rax
    lea     r15, [r15 + rax*4]
    ret

# The box: remember where it is, and work out its size and place.
take_box:
    push    rbx
    call    next_u32
    cmp     eax, BOX_LINES
    ja      strict_exit
    mov     qword ptr [rip + term_box_n], rax
    mov     qword ptr [rip + term_box_at], r15
    test    eax, eax
    jz      9f
    mov     ebx, eax
    xor     r8d, r8d                                # the longest line
1:  call    next_string
    cmp     rcx, r8
    cmova   r8, rcx
    dec     ebx
    jnz     1b
    add     r8, 4                                   # wide enough for it, but inside the screen
    mov     rax, qword ptr [rip + term_cols]
    lea     rcx, [rax - 2]
    cmp     r8, rcx
    cmovg   r8, rcx
    mov     ecx, 4
    cmp     r8, rcx
    cmovl   r8, rcx
    mov     qword ptr [rip + term_box_w], r8
    mov     ecx, 1
    sub     rax, r8
    sar     rax, 1
    inc     rax
    cmp     rax, rcx
    cmovl   rax, rcx
    mov     qword ptr [rip + term_box_x], rax
    mov     rax, qword ptr [rip + term_rows]
    sub     rax, qword ptr [rip + term_box_n]
    sub     rax, 2
    sar     rax, 1
    inc     rax
    cmp     rax, rcx
    cmovl   rax, rcx
    mov     qword ptr [rip + term_box_y], rax
9:  pop     rbx
    ret

# ---- the answer ----
write_out:                                          # edx bytes at rsi
1:  mov     edi, dword ptr [rip + term_to]
    mov     eax, SYS_write
    syscall
    cmp     rax, -EINTR
    je      1b
    test    rax, rax
    jle     strict_exit
    add     rsi, rax
    sub     rdx, rax
    jnz     1b
    ret

# Send what there is as one piece. Keeps everything but rax, rcx, rdx, rsi, rdi and r11.
flush:
    lea     rsi, [rip + term_out]
    mov     rdx, r12
    sub     rdx, rsi
    lea     eax, [rdx - 4]
    test    eax, eax
    jz      1f
    mov     dword ptr [rsi], eax
    cmp     dword ptr [rip + term_to], 1
    je      2f
    add     rsi, 4                                  # a terminal gets no lengths
    sub     rdx, 4
2:  call    write_out
    lea     r12, [rip + term_out + 4]
1:  ret

# Make sure there are TERM_ROOM bytes. Keeps every register but r11 and r12.
room:
    lea     r11, [rip + term_out + 4 + TERM_PIECE - TERM_ROOM]
    cmp     r12, r11
    ja      1f
    ret
1:  push    rax
    push    rcx
    push    rdx
    push    rsi
    push    rdi
    call    flush
    pop     rdi
    pop     rsi
    pop     rdx
    pop     rcx
    pop     rax
    ret

# Character eax as UTF-8. Changes rax, rdx and r11.
put_utf8:
    call    room
    cmp     eax, 0x80
    jae     1f
    mov     byte ptr [r12], al
    inc     r12
    ret
1:  mov     edx, eax
    and     edx, 0x3F
    or      edx, 0x80
    cmp     eax, 0x800
    jae     2f
    shr     eax, 6
    or      eax, 0xC0
    mov     byte ptr [r12], al
    mov     byte ptr [r12 + 1], dl
    add     r12, 2
    ret
2:  cmp     eax, 0x10000
    jae     3f
    mov     byte ptr [r12 + 2], dl
    mov     edx, eax
    shr     edx, 6
    and     edx, 0x3F
    or      edx, 0x80
    mov     byte ptr [r12 + 1], dl
    shr     eax, 12
    or      eax, 0xE0
    mov     byte ptr [r12], al
    add     r12, 3
    ret
3:  mov     byte ptr [r12 + 3], dl
    mov     edx, eax
    shr     edx, 6
    and     edx, 0x3F
    or      edx, 0x80
    mov     byte ptr [r12 + 2], dl
    mov     edx, eax
    shr     edx, 12
    and     edx, 0x3F
    or      edx, 0x80
    mov     byte ptr [r12 + 1], dl
    shr     eax, 18
    or      eax, 0xF0
    mov     byte ptr [r12], al
    add     r12, 4
    ret

# Character eax, or "?" if a terminal could take it for something else: controls, the marks that turn text
# around, and half a surrogate pair. The transcript shows printable characters only (`plain` in
# kos/termtext.py), the bars of the chars mode one safe character a cell (safe_char in chars.s); everything else
# follows `shown` in kos/termtext.py. Changes rax, rcx, rdx, r8 and r11.
put_shown:
    lea     ecx, [rax - 0x20]
    cmp     ecx, 0x7E - 0x20
    jbe     put_utf8
    cmp     eax, 0x10FFFF
    ja      strict_exit
    cmp     dword ptr [rip + term_filter], FILTER_PRINTABLE
    je      put_printable
    ja      put_safe
    cmp     eax, 0xA0
    jb      1f
    lea     ecx, [rax - 0x2028]                     # 2028 to 202E
    cmp     ecx, 0x202E - 0x2028
    jbe     1f
    lea     ecx, [rax - 0x2066]                     # 2066 to 2069
    cmp     ecx, 0x2069 - 0x2066
    jbe     1f
    lea     ecx, [rax - 0xD800]
    cmp     ecx, 0xDFFF - 0xD800
    ja      put_utf8
1:  mov     eax, '?'
    jmp     put_utf8
put_safe:
    push    r9
    call    safe_char
    pop     r9
    jmp     put_utf8
put_printable:
    lea     r8, [rip + unprintable]
    mov     edx, UNPRINTABLE_COUNT
    call    in_runs
    jne     put_utf8
    mov     eax, '?'
    jmp     put_utf8

# ZF set if character eax is in one of the edx runs at r8, a table of printable.s. Changes rcx, rdx and r11.
in_runs:
    push    rdx
    xor     ecx, ecx                                # the first run that ends at or after it: in [ecx, edx]
1:  cmp     ecx, edx
    jae     3f
    lea     r11d, [rcx + rdx]
    shr     r11d, 1
    cmp     dword ptr [r8 + r11*8 + 4], eax
    jae     2f
    lea     ecx, [r11 + 1]
    jmp     1b
2:  mov     edx, r11d
    jmp     1b
3:  pop     rdx
    cmp     ecx, edx
    je      4f
    cmp     dword ptr [r8 + rcx*8], eax
    ja      5f
    cmp     eax, eax
    ret
4:  or      ecx, 1                                  # ZF clear
5:  ret

# rcx characters at rsi, as many as term_left has room for. Changes rax, rcx, rdx, rsi, r8, r9, r10 and r11.
put_cells:
    mov     r9, rsi
    mov     r10, rcx
    cmp     r10, qword ptr [rip + term_left]
    cmova   r10, qword ptr [rip + term_left]
    sub     qword ptr [rip + term_left], r10
1:  test    r10, r10
    jz      2f
    mov     eax, dword ptr [r9]
    call    put_shown
    add     r9, 4
    dec     r10
    jmp     1b
2:  ret

# The same for ecx bytes of ours at rsi.
.macro CELLS name
    lea     rsi, [rip + \name]
    mov     ecx, \name\()_len
    call    put_ours
.endm
put_ours:
    cmp     rcx, qword ptr [rip + term_left]
    cmova   rcx, qword ptr [rip + term_left]
    sub     qword ptr [rip + term_left], rcx
    call    room
    jmp     put_bytes

# Spaces to the end of the row.
pad:
    mov     al, ' '
    mov     rcx, qword ptr [rip + term_left]
    mov     qword ptr [rip + term_left], 0
# rcx times the byte al. Changes rcx and r11.
repeat_byte:
    test    rcx, rcx
    jz      1f
    call    room
    mov     byte ptr [r12], al
    inc     r12
    dec     rcx
    jmp     repeat_byte
1:  ret

# ESC [ rax ; rdx H. Row and column count from 1.
put_place_at:
    call    room
    push    rdx
    mov     word ptr [r12], 0x5B1B
    add     r12, 2
    call    put_int
    mov     byte ptr [r12], ';'
    inc     r12
    pop     rax
    call    put_int
    mov     byte ptr [r12], 'H'
    inc     r12
    ret

# ---- command 1 ----
# Reads string number `index` (0 to 3) of term_strings into rsi and rcx.
.macro STRING index
    mov     rsi, qword ptr [rip + term_strings + 16 * \index]
    mov     rcx, qword ptr [rip + term_strings + 16 * \index + 8]
.endm
term_page:
    xor     ebx, ebx
1:  call    next_string
    lea     rax, [rip + term_strings]
    mov     qword ptr [rax + rbx], rsi
    mov     qword ptr [rax + rbx + 8], rcx
    add     ebx, 16
    cmp     ebx, 4 * 16
    jb      1b

    PUT     t_home                                  # our title bar
    PUT     t_title
    mov     rax, qword ptr [rip + term_cols]
    mov     qword ptr [rip + term_left], rax
    CELLS   t_kos
    STRING  0
    call    put_cells
    cmp     qword ptr [rip + term_strings + 16 + 8], 0
    je      1f
    CELLS   t_dash
    STRING  1
    call    put_cells
1:  call    pad
    call    room
    PUT     t_reset

    call    next_u32                                # the page
    mov     r13d, eax
    mov     r14, qword ptr [rip + term_rows]
    sub     r14, 2
    cmp     r13, r14                                # never more lines than fit
    jle     1f
    test    r13d, r13d
    jnz     strict_exit
1:  mov     ebx, 2
2:  test    r14, r14
    jle     4f
    mov     rax, rbx
    mov     edx, 1
    call    put_place_at
    PUT     t_reset
    test    r13d, r13d
    jz      3f
    dec     r13d
    mov     rax, qword ptr [rip + term_cols]
    mov     qword ptr [rip + term_left], rax
    call    next_string
    call    put_cells
    call    room
3:  PUT     t_erase
    inc     rbx
    dec     r14
    jmp     2b
4:
    mov     rax, qword ptr [rip + term_rows]        # our status bar
    mov     edx, 1
    call    put_place_at
    PUT     t_status
    mov     rax, qword ptr [rip + term_cols]
    mov     qword ptr [rip + term_left], rax
    STRING  2
    call    put_cells
    cmp     qword ptr [rip + term_strings + 48 + 8], 0
    je      5f
    CELLS   t_bar
    STRING  3
    call    put_cells
5:  call    pad
    call    room
    PUT     t_reset
    call    take_box
# falls through

# ---- the password box, from take_box ----
put_box:
    push    rbx
    push    r13
    push    r14
    push    r15
    mov     r13, qword ptr [rip + term_box_n]
    test    r13, r13
    jz      9f
    mov     r15, qword ptr [rip + term_box_at]
    mov     r14, qword ptr [rip + term_box_y]
    call    put_edge
    xor     ebx, ebx
1:  inc     r14
    mov     rax, r14
    mov     rdx, qword ptr [rip + term_box_x]
    call    put_place_at
    PUT     t_side
    lea     rsi, [rip + t_first]
    lea     rax, [rip + t_other]
    test    ebx, ebx
    cmovnz  rsi, rax
    mov     ecx, t_first_len
    call    put_bytes
    mov     rax, qword ptr [rip + term_box_w]
    sub     rax, 4
    mov     qword ptr [rip + term_left], rax
    call    next_string
    call    put_cells
    call    pad
    call    room
    mov     byte ptr [r12], ' '
    inc     r12
    PUT     t_side
    inc     rbx
    cmp     rbx, r13
    jb      1b
    inc     r14
    call    put_edge
    PUT     t_reset
9:  pop     r15
    pop     r14
    pop     r13
    pop     rbx
    ret

put_edge:                                           # in row r14
    mov     rax, r14
    mov     rdx, qword ptr [rip + term_box_x]
    call    put_place_at
    PUT     t_edge
    mov     al, '-'
    mov     rcx, qword ptr [rip + term_box_w]
    sub     rcx, 2
    call    repeat_byte
    call    room
    mov     byte ptr [r12], '+'
    inc     r12
    ret

# ---- command 2 ----
# Every line says who it is from, also when a long one is cut in pieces, so an app cannot write one of ours.
term_transcript:
    cmp     r15, rbp
    je      9f
    call    next_u32
    cmp     eax, 1
    ja      strict_exit
    mov     r14d, eax
    call    next_string
    mov     rbx, rsi
    mov     r13, rcx
1:  call    room
    lea     rsi, [rip + t_os]
    lea     rax, [rip + t_app]
    test    r14d, r14d
    cmovnz  rsi, rax
    mov     ecx, PREFIX_LEN
    call    put_bytes
    mov     rax, qword ptr [rip + term_cols]
    sub     rax, PREFIX_LEN
    mov     ecx, 1
    cmp     rax, rcx
    cmovl   rax, rcx
    mov     qword ptr [rip + term_left], rax
    mov     rsi, rbx
    mov     rcx, r13
    call    put_cells
    mov     rax, r9                                 # put_cells left r9 after what it wrote
    sub     rax, rbx
    shr     rax, 2
    sub     r13, rax
    mov     rbx, r9
    call    room
    mov     word ptr [r12], 0x0A0D
    add     r12, 2
    test    r13, r13
    jnz     1b
    jmp     term_transcript
9:  ret

# ---- command 8 ----
# Only what json.dumps can give is let through, so the next line always starts with our own sign.
term_command:
    call    next_u32
    cmp     eax, 1
    ja      strict_exit
    lea     eax, [rax*2]                            # '>' or '<'
    neg     eax
    add     eax, '>'
    call    put_utf8
    mov     eax, ' '
    call    put_utf8
1:  cmp     r15, rbp
    je      3f
    movzx   eax, byte ptr [r15]
    inc     r15
    lea     ecx, [rax - 0x20]
    cmp     ecx, 0x7E - 0x20
    jbe     2f
    mov     eax, '?'
2:  call    put_utf8
    jmp     1b
3:  call    room
    mov     word ptr [r12], 0x0A0D
    add     r12, 2
    ret

# ---- command 4 ----
term_picture:
    call    next_string
    cmp     rcx, qword ptr [rip + term_cols]
    ja      strict_exit
    push    rsi
    push    rcx
    call    take_box
    mov     rcx, qword ptr [rip + term_rows]        # the pixels are all that is left
    dec     rcx
    imul    rcx, qword ptr [rip + term_cols]
    lea     rax, [r15 + rcx*8]
    cmp     rax, rbp
    jne     strict_exit

    xor     ebx, ebx                                # the row
    lea     r13, [rip + term_before]
.Lpicrow:
    lea     rax, [rbx + 1]
    cmp     rax, qword ptr [rip + term_rows]
    jae     .Lpicstatus
    cmp     dword ptr [rip + term_drawn], 0
    je      1f
    mov     rsi, r15                                # two rows of pixels, 8 bytes a cell
    mov     rdi, r13
    mov     rcx, qword ptr [rip + term_cols]
    repe cmpsq
    je      .Lpicnext
1:  mov     rsi, r15
    mov     rdi, r13
    mov     rcx, qword ptr [rip + term_cols]
    rep movsq
    lea     rax, [rbx + 1]
    mov     edx, 1
    call    put_place_at
    mov     qword ptr [rip + term_last], -1
    xor     r14d, r14d                              # the column
2:  mov     r8, qword ptr [rip + term_cols]
    lea     rcx, [r14 + r8]
    mov     eax, dword ptr [r15 + r14*4]            # upper pixel
    mov     edx, dword ptr [r15 + rcx*4]            # lower
    and     eax, 0xFFFFFF
    and     edx, 0xFFFFFF
    shl     rdx, 32
    or      rax, rdx
    call    room
    cmp     rax, qword ptr [rip + term_last]
    je      3f
    mov     qword ptr [rip + term_last], rax
    PUT     t_top
    lea     r8, [rip + term_last]
    call    put_rgb
    PUT     t_bottom
    lea     r8, [rip + term_last + 4]
    call    put_rgb
    mov     byte ptr [r12], 'm'
    inc     r12
3:  PUT     t_half
    inc     r14
    cmp     r14, qword ptr [rip + term_cols]
    jb      2b
.Lpicnext:
    mov     rax, qword ptr [rip + term_cols]
    lea     r15, [r15 + rax*8]
    lea     r13, [r13 + rax*8]
    inc     rbx
    jmp     .Lpicrow

.Lpicstatus:
    pop     r13                                     # how many characters
    pop     r14                                     # and where
    lea     eax, [r13 + 1]
    cmp     eax, dword ptr [rip + term_status_n]
    jne     1f
    mov     rsi, r14
    lea     rdi, [rip + term_status]
    mov     rcx, r13
    cmp     eax, eax                                # ZF, for no characters at all
    repe cmpsd
    je      2f
1:  mov     dword ptr [rip + term_status_n], eax
    mov     rsi, r14
    lea     rdi, [rip + term_status]
    mov     rcx, r13
    rep movsd
    mov     rax, qword ptr [rip + term_rows]
    mov     edx, 1
    call    put_place_at
    PUT     t_status
    mov     rax, qword ptr [rip + term_cols]
    mov     qword ptr [rip + term_left], rax
    mov     rsi, r14
    mov     rcx, r13
    call    put_cells
    call    pad
2:  xor     eax, eax                                # after a box, everything is drawn again: it covered some
    cmp     qword ptr [rip + term_box_n], 0
    sete    al
    mov     dword ptr [rip + term_drawn], eax
    call    put_box
    call    room
    PUT     t_reset
    ret

put_rgb:                                          # red;green;blue of the pixel at r8
    movzx   eax, byte ptr [r8 + 2]
    call    put_int
    mov     byte ptr [r12], ';'
    inc     r12
    movzx   eax, byte ptr [r8 + 1]
    call    put_int
    mov     byte ptr [r12], ';'
    inc     r12
    movzx   eax, byte ptr [r8]
    jmp     put_int
