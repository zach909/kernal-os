# The `chars` mode for kos-core terminal (terminal.s): a graphical app's drawing, made of characters.
#
#   command 5  draw. u32 is ascii, then ops as in draw.s (a text's scale is 1 or more, and may be large).
#              The answer is one piece: u32 how many ops were left out, for doing too much work.
#   command 6  the whole screen. u32 is ascii, the app's name, the status, u32 ops left out, i32 pointer column
#              and row (row 0 is our title bar; -1: none), the password box.
#   command 7  the grid, for tests: per cell u32 character, u8 brightness, u8 is reversed, u16 0.
#
# It does the same as TextDrawSurface in kos/textdraw.py, which says how a rectangle or a line becomes
# characters. Each cell holds one character that safe_char let through, never a string of the app's.

.equ CHARS_COLS, 400
.equ CHARS_ROWS, 200
.equ WORK_BUDGET, 400000                # cells one request may touch
.equ CELL_W, 6
.equ CELL_H, 12
.equ C_CHAR, 0                          # one cell
.equ C_LIGHT, 4
.equ C_REVERSE, 5

.section .rodata
.balign 4
chars_lines:                            # unicode, then ascii
.equ L_H, 0
.equ L_V, 4
.equ L_X, 8
.equ L_DOWN, 12
.equ L_UP, 16
.equ L_DOT, 20
.equ L_TL, 24
.equ L_TR, 28
.equ L_BL, 32
.equ L_BR, 36
.equ L_SHADES, 40
.equ L_SIZE, 60
    .long   0x2500, 0x2502, 0x253C, 0x2572, 0x2571, 0xB7, 0x250C, 0x2510, 0x2514, 0x2518
    .long   ' ', 0x2591, 0x2592, 0x2593, 0x2588
    .long   '-', '|', '+', '\\', '/', '.', '+', '+', '+', '+'
    .long   ' ', '.', ':', '*', '#'
TEXT t_chars    " [chars]"
TEXT t_dropped  " draw op(s) dropped"
TEXT t_reverse  "\033[7m"

.section .bss
.balign 8
chars_body:     .skip 8                 # rows of the drawing
chars_set:      .skip 8                 # which of chars_lines
chars_budget:   .skip 8
chars_px:       .skip 8
chars_py:       .skip 8
chars_c0:       .skip 8                 # a rectangle's cells
chars_c1:       .skip 8
chars_r0:       .skip 8
chars_r1:       .skip 8
chars_dropped:  .skip 4
chars_ready:    .skip 4
chars_ascii:    .skip 4
.balign 8
chars_grid:     .skip CHARS_COLS * CHARS_ROWS * 8

.text
# Before each of the three: the size must fit, and a grid that is new is blank.
chars_start:
    mov     rax, qword ptr [rip + term_rows]
    sub     rax, 2
    jle     strict_exit
    cmp     rax, CHARS_ROWS - 2
    ja      strict_exit
    mov     qword ptr [rip + chars_body], rax
    cmp     qword ptr [rip + term_cols], CHARS_COLS
    ja      strict_exit
    cmp     dword ptr [rip + chars_ready], 0
    jne     1f
    mov     dword ptr [rip + chars_ready], 1
    mov     eax, ' '
    call    chars_fill
1:  ret

# Every cell becomes rax.
chars_fill:
    mov     rcx, qword ptr [rip + term_cols]
    imul    rcx, qword ptr [rip + chars_body]
    lea     rdi, [rip + chars_grid]
    rep stosq
    ret

# The next number of the request says which characters to use.
chars_alphabet:
    call    next_u32
    cmp     eax, 1
    ja      strict_exit
    mov     dword ptr [rip + chars_ascii], eax
    imul    eax, eax, L_SIZE
    lea     rcx, [rip + chars_lines]
    add     rcx, rax
    mov     qword ptr [rip + chars_set], rcx
    ret

# rax = rax // rcx, rounded down also below 0. Changes rdx.
floor_div:
    cqo
    idiv    rcx
    test    rdx, rdx
    jns     1f
    dec     rax
1:  ret

# The cells [r8, r9] along one side whose centre is in rdi, rsi pixels long; rcx = the cell's size, r10 = how
# many cells there are. With no centre in it, the one cell around its middle. Changes rax, rdx and r11.
chars_span:
    mov     r11, rcx
    shr     r11, 1                                  # half a cell
    mov     rax, r11
    sub     rax, rdi
    call    floor_div
    neg     rax
    mov     r8, rax
    lea     rax, [rdi + rsi - 1]
    sub     rax, r11
    call    floor_div
    mov     r9, rax
    cmp     r9, r8
    jge     1f
    mov     rax, rsi
    shr     rax, 1
    add     rax, rdi
    call    floor_div
    mov     r8, rax
    mov     r9, rax
1:  xor     eax, eax
    test    r8, r8
    cmovs   r8, rax
    lea     rax, [r10 - 1]
    cmp     r9, rax
    cmovg   r9, rax
    ret

# ---- command 5 ----
# While drawing: rbx = the op, r13 = its color's brightness.
chars_draw:
    call    chars_start
    call    chars_alphabet
    mov     qword ptr [rip + chars_budget], WORK_BUDGET
    mov     dword ptr [rip + chars_dropped], 0
.Lcharsop:
    cmp     r15, rbp
    je      9f
    mov     rbx, r15
    lea     r15, [r15 + OP_SIZE]
    cmp     r15, rbp
    ja      strict_exit
    movzx   eax, byte ptr [rbx + 22]                # (299 r + 587 g + 114 b) // 1000
    imul    eax, eax, 299
    movzx   ecx, byte ptr [rbx + 21]
    imul    ecx, ecx, 587
    add     eax, ecx
    movzx   ecx, byte ptr [rbx + 20]
    imul    ecx, ecx, 114
    add     eax, ecx
    xor     edx, edx
    mov     ecx, 1000
    div     ecx
    mov     r13d, eax
    mov     eax, dword ptr [rbx]
    cmp     eax, 1
    jb      .Lchars_clear
    je      .Lchars_rect
    cmp     eax, 3
    jb      .Lchars_line
    je      .Lchars_text
    jmp     strict_exit

9:  mov     eax, dword ptr [rip + chars_dropped]
    mov     dword ptr [r12], eax
    add     r12, 4
    ret

# Take rax cells from the budget. CF set, and the op counted as left out, if there are not so many.
chars_spend:
    cmp     rax, qword ptr [rip + chars_budget]
    ja      1f
    sub     qword ptr [rip + chars_budget], rax
    clc
    ret
1:  inc     dword ptr [rip + chars_dropped]
    stc
    ret

.Lchars_clear:
    mov     rax, qword ptr [rip + term_cols]
    imul    rax, qword ptr [rip + chars_body]
    call    chars_spend
    jc      .Lcharsop
    mov     rax, r13
    shl     rax, 32
    or      rax, ' '
    call    chars_fill
    jmp     .Lcharsop

.Lchars_rect:
    movsxd  rdi, dword ptr [rbx + 4]
    movsxd  rsi, dword ptr [rbx + 12]
    test    rsi, rsi
    jle     .Lcharsop
    cmp     dword ptr [rbx + 16], 0
    jle     .Lcharsop
    mov     ecx, CELL_W
    mov     r10, qword ptr [rip + term_cols]
    call    chars_span
    mov     qword ptr [rip + chars_c0], r8
    mov     qword ptr [rip + chars_c1], r9
    movsxd  rdi, dword ptr [rbx + 8]
    movsxd  rsi, dword ptr [rbx + 16]
    mov     ecx, CELL_H
    mov     r10, qword ptr [rip + chars_body]
    call    chars_span
    mov     qword ptr [rip + chars_r0], r8
    mov     qword ptr [rip + chars_r1], r9
    xor     ecx, ecx
    sub     r9, r8
    inc     r9
    cmovs   r9, rcx
    mov     rax, qword ptr [rip + chars_c1]
    sub     rax, qword ptr [rip + chars_c0]
    inc     rax
    cmovs   rax, rcx
    imul    rax, r9
    call    chars_spend
    jc      .Lcharsop

    mov     r14, qword ptr [rip + chars_set]
    cmp     dword ptr [rbx + 16], CELL_H / 2
    jl      .Lchars_flat
    cmp     dword ptr [rbx + 12], CELL_W / 2
    jl      .Lchars_upright

    mov     rsi, qword ptr [rip + chars_r0]         # filled
1:  cmp     rsi, qword ptr [rip + chars_r1]
    jg      3f
    mov     rdi, qword ptr [rip + chars_c0]
2:  cmp     rdi, qword ptr [rip + chars_c1]
    jg      4f
    call    chars_cell
    mov     dword ptr [rcx + C_CHAR], ' '
    mov     dword ptr [rcx + C_LIGHT], r13d         # and not reversed
    inc     rdi
    jmp     2b
4:  inc     rsi
    jmp     1b
3:  mov     rax, qword ptr [rip + chars_c1]         # big enough for a box around it?
    sub     rax, qword ptr [rip + chars_c0]
    cmp     rax, 2
    jl      .Lcharsop
    mov     rax, qword ptr [rip + chars_r1]
    sub     rax, qword ptr [rip + chars_r0]
    cmp     rax, 2
    jl      .Lcharsop
    mov     rdi, qword ptr [rip + chars_c0]
5:  mov     eax, dword ptr [r14 + L_H]
    mov     rsi, qword ptr [rip + chars_r0]
    call    chars_put
    mov     rsi, qword ptr [rip + chars_r1]
    call    chars_put
    inc     rdi
    cmp     rdi, qword ptr [rip + chars_c1]
    jle     5b
    mov     rsi, qword ptr [rip + chars_r0]
6:  mov     eax, dword ptr [r14 + L_V]
    mov     rdi, qword ptr [rip + chars_c0]
    call    chars_put
    mov     rdi, qword ptr [rip + chars_c1]
    call    chars_put
    inc     rsi
    cmp     rsi, qword ptr [rip + chars_r1]
    jle     6b
    mov     rsi, qword ptr [rip + chars_r0]         # rdi is the right side
    mov     eax, dword ptr [r14 + L_TR]
    call    chars_put
    mov     rsi, qword ptr [rip + chars_r1]
    mov     eax, dword ptr [r14 + L_BR]
    call    chars_put
    mov     rdi, qword ptr [rip + chars_c0]
    mov     eax, dword ptr [r14 + L_BL]
    call    chars_put
    mov     rsi, qword ptr [rip + chars_r0]
    mov     eax, dword ptr [r14 + L_TL]
    call    chars_put
    jmp     .Lcharsop

.Lchars_flat:                                       # lower than half a cell: a rule
    call    chars_middle
    cmp     dword ptr [rbx + 12], CELL_W / 2
    jl      7f
    mov     rdi, qword ptr [rip + chars_c0]
1:  cmp     rdi, qword ptr [rip + chars_c1]
    jg      .Lcharsop
    mov     eax, dword ptr [r14 + L_H]
    call    chars_join
    inc     rdi
    jmp     1b
7:  mov     eax, dword ptr [r14 + L_DOT]            # and narrower too: a dot
    call    chars_put
    jmp     .Lcharsop

.Lchars_upright:
    call    chars_middle
    mov     rsi, qword ptr [rip + chars_r0]
1:  cmp     rsi, qword ptr [rip + chars_r1]
    jg      .Lcharsop
    mov     eax, dword ptr [r14 + L_V]
    call    chars_join
    inc     rsi
    jmp     1b

# (rdi, rsi) = the cell the middle of the rectangle at rbx is in.
chars_middle:
    movsxd  rax, dword ptr [rbx + 4]
    mov     ecx, dword ptr [rbx + 12]
    shr     ecx, 1
    add     rax, rcx
    mov     ecx, CELL_W
    call    floor_div
    mov     rdi, rax
    movsxd  rax, dword ptr [rbx + 8]
    mov     ecx, dword ptr [rbx + 16]
    shr     ecx, 1
    add     rax, rcx
    mov     ecx, CELL_H
    call    floor_div
    mov     rsi, rax
    ret

# rcx = the cell at column rdi, row rsi, which are on the grid.
chars_cell:
    mov     rcx, rsi
    imul    rcx, qword ptr [rip + term_cols]
    add     rcx, rdi
    lea     r11, [rip + chars_grid]
    lea     rcx, [r11 + rcx*8]
    ret

# Put character eax at column rdi, row rsi, if that is on the grid. What is behind it stays. Changes rcx and r11.
chars_put:
    cmp     rdi, qword ptr [rip + term_cols]        # unsigned: also below 0
    jae     1f
    cmp     rsi, qword ptr [rip + chars_body]
    jae     1f
    call    chars_cell
    mov     dword ptr [rcx + C_CHAR], eax
    mov     byte ptr [rcx + C_REVERSE], 0
1:  ret

# The same for a line, making a cross where one lies and one stands. r14 = chars_set.
chars_join:
    cmp     rdi, qword ptr [rip + term_cols]
    jae     3f
    cmp     rsi, qword ptr [rip + chars_body]
    jae     3f
    call    chars_cell
    mov     r11d, dword ptr [rcx + C_CHAR]
    cmp     eax, dword ptr [r14 + L_H]
    jne     1f
    cmp     r11d, dword ptr [r14 + L_V]
    je      2f
1:  cmp     eax, dword ptr [r14 + L_V]
    jne     chars_put
    cmp     r11d, dword ptr [r14 + L_H]
    jne     chars_put
2:  mov     eax, dword ptr [r14 + L_X]
    jmp     chars_put
3:  ret

.Lchars_line:                                       # by the steps of TextDrawSurface._line
    movsxd  rax, dword ptr [rbx + 4]
    mov     ecx, CELL_W
    call    floor_div
    mov     rdi, rax                                # where we are
    movsxd  rax, dword ptr [rbx + 12]
    call    floor_div
    mov     r8, rax                                 # where we are going
    movsxd  rax, dword ptr [rbx + 8]
    mov     ecx, CELL_H
    call    floor_div
    mov     rsi, rax
    movsxd  rax, dword ptr [rbx + 16]
    call    floor_div
    mov     r9, rax
    push    r15
    push    rbp
    mov     r10, 1                                  # a step across
    mov     rcx, r8
    sub     rcx, rdi
    jg      1f
    neg     rcx
    neg     r10
1:  mov     rbp, 1                                  # a step down
    mov     rdx, r9
    sub     rdx, rsi
    jg      1f
    neg     rdx
    neg     rbp
1:  mov     rax, rcx                                # how many cells
    cmp     rax, rdx
    cmovl   rax, rdx
    inc     rax
    call    chars_spend
    jc      9f
    mov     r14, qword ptr [rip + chars_set]
    mov     eax, dword ptr [r14 + L_H]
    test    rdx, rdx
    jz      2f
    mov     eax, dword ptr [r14 + L_V]
    test    rcx, rcx
    jz      2f
    mov     eax, dword ptr [r14 + L_DOWN]
    cmp     r10, rbp
    je      2f
    mov     eax, dword ptr [r14 + L_UP]
2:  mov     r13d, eax                               # the character
    neg     rdx
    mov     r15, rcx                                # dx
    lea     rbx, [rcx + rdx]                        # err
3:  mov     eax, r13d
    call    chars_join
    cmp     rdi, r8
    jne     4f
    cmp     rsi, r9
    je      9f
4:  lea     rax, [rbx + rbx]
    cmp     rax, rdx
    jl      5f
    add     rbx, rdx
    add     rdi, r10
5:  cmp     rax, r15
    jg      3b
    add     rbx, r15
    add     rsi, rbp
    jmp     3b
9:  pop     rbp
    pop     r15
    jmp     .Lcharsop

.Lchars_text:
    mov     r14d, dword ptr [rbx + 16]              # how many characters
    mov     rcx, rbp
    sub     rcx, r15
    shr     rcx, 2
    cmp     r14, rcx
    ja      strict_exit
    mov     r8, r15                                 # the next one
    lea     r15, [r15 + r14*4]
    cmp     dword ptr [rbx + 12], 0
    jle     strict_exit
    mov     rax, r14
    call    chars_spend
    jc      .Lcharsop
    movsxd  rax, dword ptr [rbx + 8]
    mov     ecx, CELL_H
    call    floor_div
    mov     rsi, rax
    cmp     rsi, qword ptr [rip + chars_body]
    jae     .Lcharsop
    movsxd  rax, dword ptr [rbx + 4]
    mov     ecx, CELL_W
    call    floor_div
    mov     rdi, rax
1:  test    r14, r14
    jz      .Lcharsop
    cmp     rdi, qword ptr [rip + term_cols]
    jge     .Lcharsop
    mov     eax, dword ptr [r8]
    call    safe_char
    test    rdi, rdi
    js      2f
    cmp     eax, ' '                                # draws nothing, as in the graphical font
    je      2f
    call    chars_put
    cmp     r13b, byte ptr [rcx + C_LIGHT]          # darker than what is behind it
    setb    byte ptr [rcx + C_REVERSE]
2:  mov     eax, dword ptr [rbx + 12]
    add     rdi, rax
    add     r8, 4
    dec     r14
    jmp     1b

# eax = character eax if it is safe in one cell of a terminal (one column wide, printable, not combining), a
# space for any kind of space, or "?". Changes rcx, rdx, r9 and r11.
safe_char:
    lea     ecx, [rax - 0x20]
    cmp     ecx, 0x7E - 0x20
    jbe     9f
    cmp     eax, 0x10FFFF
    ja      strict_exit
    lea     r9, [rip + other_spaces]
    xor     ecx, ecx
1:  cmp     dword ptr [r9 + rcx*4], eax
    je      7f
    inc     ecx
    cmp     ecx, OTHER_SPACE_COUNT
    jb      1b
    cmp     dword ptr [rip + chars_ascii], 0
    jne     8f
    lea     r9, [rip + unsafe]
    xor     ecx, ecx                                # as in put_printable
    mov     edx, UNSAFE_COUNT
2:  cmp     ecx, edx
    jae     4f
    lea     r11d, [rcx + rdx]
    shr     r11d, 1
    cmp     dword ptr [r9 + r11*8 + 4], eax
    jae     3f
    lea     ecx, [r11 + 1]
    jmp     2b
3:  mov     edx, r11d
    jmp     2b
4:  cmp     ecx, UNSAFE_COUNT
    je      9f
    cmp     dword ptr [r9 + rcx*8], eax
    ja      9f
8:  mov     eax, '?'
9:  ret
7:  mov     eax, ' '
    ret

# ---- command 6 ----
chars_screen:
    call    chars_start
    call    chars_alphabet
    mov     dword ptr [rip + chars_ascii], 0        # our bars may always use every safe character
    mov     dword ptr [rip + term_filter], FILTER_SAFE
    PUT     t_home
    PUT     t_title
    mov     rax, qword ptr [rip + term_cols]
    mov     qword ptr [rip + term_left], rax
    CELLS   t_kos
    call    next_string
    call    put_cells
    CELLS   t_chars
    call    pad
    call    room
    PUT     t_reset
    call    next_string                             # the status: for later
    push    rsi
    push    rcx
    call    next_u32
    mov     dword ptr [rip + chars_dropped], eax
    call    next_u32
    movsxd  rax, eax
    mov     qword ptr [rip + chars_px], rax
    call    next_u32
    movsxd  rax, eax
    mov     qword ptr [rip + chars_py], rax
    call    take_box

    lea     rbx, [rip + chars_grid]
    xor     r13d, r13d                              # the row
1:  lea     rax, [r13 + 2]
    mov     edx, 1
    call    put_place_at
    PUT     t_reset
    push    0                                       # is what is written now reversed?
    mov     r14, qword ptr [rip + term_cols]
2:  call    chars_look                              # eax = its character, edx = reversed
    cmp     rdx, qword ptr [rsp]
    je      4f
    mov     qword ptr [rsp], rdx
    push    rax
    call    room
    test    edx, edx
    jz      3f
    PUT     t_reverse
    jmp     5f
3:  PUT     t_reset
5:  pop     rax
4:  call    put_utf8
    add     rbx, 8
    dec     r14
    jnz     2b
    pop     rax
    call    room
    PUT     t_reset
    inc     r13
    cmp     r13, qword ptr [rip + chars_body]
    jb      1b

    mov     rdi, qword ptr [rip + chars_px]         # our pointer, over the drawing only
    mov     rsi, qword ptr [rip + chars_py]
    dec     rsi
    cmp     rdi, qword ptr [rip + term_cols]
    jae     6f
    cmp     rsi, qword ptr [rip + chars_body]
    jae     6f
    call    chars_cell
    mov     rbx, rcx
    lea     rax, [rsi + 2]
    lea     rdx, [rdi + 1]
    call    put_place_at
    PUT     t_reverse
    call    chars_look
    call    put_utf8
    PUT     t_reset
6:
    mov     rax, qword ptr [rip + term_rows]        # our status bar
    mov     edx, 1
    call    put_place_at
    PUT     t_status
    mov     rax, qword ptr [rip + term_cols]
    mov     qword ptr [rip + term_left], rax
    pop     rcx
    pop     rsi
    call    put_cells
    cmp     dword ptr [rip + chars_dropped], 0
    je      7f
    CELLS   t_bar
    push    r12                                     # the number: write it to the side to count its digits
    lea     r12, [rip + chars_number]
    mov     eax, dword ptr [rip + chars_dropped]
    call    put_int
    lea     rsi, [rip + chars_number]
    mov     rcx, r12
    sub     rcx, rsi
    pop     r12
    call    put_ours
    CELLS   t_dropped
7:  call    pad
    call    room
    PUT     t_reset
    mov     dword ptr [rip + term_filter], FILTER_SHOWN
    jmp     put_box
.pushsection .bss
chars_number:   .skip 24
.popsection

# The cell at rbx as it is shown: eax = the character, edx = 1 if reversed. An empty cell is a shade, and
# never reversed. Changes rcx and r8.
chars_look:
    mov     eax, dword ptr [rbx + C_CHAR]
    movzx   edx, byte ptr [rbx + C_REVERSE]
    cmp     eax, ' '
    jne     1f
    movzx   eax, byte ptr [rbx + C_LIGHT]
    lea     eax, [rax + rax*4]
    shr     eax, 8
    mov     rcx, qword ptr [rip + chars_set]
    mov     eax, dword ptr [rcx + L_SHADES + rax*4]
    xor     edx, edx
1:  ret

# ---- command 7 ----
chars_dump:
    call    chars_start
    lea     rbx, [rip + chars_grid]
    mov     r13, qword ptr [rip + term_cols]
    imul    r13, qword ptr [rip + chars_body]
1:  call    room
    mov     rax, qword ptr [rbx]
    mov     qword ptr [r12], rax
    add     r12, 8
    add     rbx, 8
    dec     r13
    jnz     1b
    ret
