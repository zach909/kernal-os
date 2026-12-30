# kos-core draw OUTFD WIDTH HEIGHT, or kos-core screen TTYFD: turns drawing commands into the pixels of the screen.
#
# A helper process, one per graphical session (kos/coredraw.py). It keeps two pictures:
#   the scene    what the app has drawn. Only this process has it.
#   the output   what goes on the screen. With `draw`: OUTFD, a memory file kos/display.py reads.
# An app's drawing can only ever land in the scene. Command 2 copies the scene to the output and then
# draws what only the OS may draw, always in this order: the bend around the pointer, the status line, and
# then the pointer or the password box, never both. So nothing an app sends can cover or outlast the
# password box, and the bend never reaches the status line. The pointer and the bend are in pointer.s.
#
# `screen` opens the real display, /dev/fb0, itself. Then nobody else has the output: it is copied to the display
# when it is finished. Only a whole, correct request gets that far, and the display is never read. TTYFD is the
# console, which is told to stop drawing its text over ours, or "-"; whoever started this gives it back. Before
# the first request it says how it went: u32 width, u32 height. Or u32 0, u32 why not, and it ends:
#   1 | errno << 8  no answer from the display    2 | bits << 8  not 32 bits a pixel    3  no picture fits on it
#   4 | errno << 8  no answer from the console
#
#   request:   u32 length, u32 command, the bytes          answer: u32
#   command 1  draw on the scene. u32 smallest, then ops. Ops that cover fewer screen pixels than
#              `smallest` are left out; the answer is how many were.
#   command 2  make the output. u32 scale, i32 pointer x, y (x = -1: none), u32 which way its arrow points
#              (0 to 31), u32 how strong the bend is (0 to 8), u32 status characters, u32 lines in the
#              password box (0: none), the status, then per line u32 characters and them.
#              The answer is 0.
#   an op:     u32 kind (0 clear, 1 rect, 2 line, 3 text), i32 a, b, c, d, u32 color (0x00RRGGBB).
#              rect and line: as in kos/protocol.py. text: x, y, scale, characters, and then the characters.
# Characters are 32-bit code points. Anything out of range ends the process with status 126.
#
# It enters strict seccomp before it reads a request: read, write and exit are all it can use.
#
# Always:  r12 = width, r13 = height, r14 = the picture drawn on, r15 = next byte of the request, rbp = its end.

.equ DRAW_MAX, 4 << 20
.equ SIDE_MAX, 16384
.equ TEXT_MAX, 4096
.equ SCALE_MAX, 64
.equ HEADINGS, 32                       # ways the pointer's arrow can point
.equ LEVELS, 8                          # strengths of the bend, besides none
.equ OP_SIZE, 24
.equ GLYPH_W, 5
.equ GLYPH_H, 7
.equ ADVANCE, 6
.equ LINE_HEIGHT, 9
.equ ST_SIZE, 48                        # offset of st_size in struct stat
.equ F_SEAL_SHRINK, 2
.equ MAP_SHARED, 1

.equ YELLOW, 0xFFCC00
.equ WHITE, 0xFFFFFF
.equ BOX, 0x1B1B2F
.equ STATUS, 0x333333
.equ FBIOGET_VSCREENINFO, 0x4600
.equ FBIOGET_FSCREENINFO, 0x4602
.equ KDSETMODE, 0x4B3A
.equ KD_GRAPHICS, 1
.equ VAR_XRES, 0                        # in struct fb_var_screeninfo, 160 bytes
.equ VAR_YRES, 4
.equ VAR_BITS, 24
.equ FIX_LINE_LENGTH, 48                # in struct fb_fix_screeninfo, 80 bytes

.section .rodata
word_draw:      .asciz "draw"
word_screen:    .asciz "screen"
dev_fb0:        .asciz "/dev/fb0"
.include "font.s"

.section .bss
.balign 16
draw_stat:      .skip 160               # also the display's answers
draw_scene:     .skip 8
draw_output:    .skip 8
draw_pixels:    .skip 8
draw_screen:    .skip 8                 # the real display, or 0
draw_stride:    .skip 8
draw_head:      .skip 8
draw_answer:    .skip 4
draw_smallest:  .skip 4
.balign 16
draw_in:        .skip DRAW_MAX

.text
cmd_draw:                                           # rdi = argv
    mov     rbx, rdi
    mov     rdi, qword ptr [rbx + 24]
    call    parse_side
    mov     r12d, eax
    mov     rdi, qword ptr [rbx + 32]
    call    parse_side
    mov     r13d, eax
    mov     rdi, qword ptr [rbx + 16]
    call    parse_fd
    test    eax, eax
    js      usage
    mov     ebp, eax
    mov     rax, r12
    imul    rax, r13
    mov     qword ptr [rip + draw_pixels], rax

    # The output must be exactly the picture, and unable to shrink under us.
    mov     edi, ebp
    mov     esi, F_GET_SEALS
    xor     edx, edx
    mov     eax, SYS_fcntl
    syscall
    test    rax, rax
    js      refuse
    test    eax, F_SEAL_SHRINK
    jz      refuse
    mov     edi, ebp
    lea     rsi, [rip + draw_stat]
    mov     eax, SYS_fstat
    syscall
    test    rax, rax
    jnz     refuse
    mov     rsi, qword ptr [rip + draw_pixels]
    shl     rsi, 2
    cmp     rsi, qword ptr [rip + draw_stat + ST_SIZE]
    jne     refuse
    mov     r10d, MAP_SHARED
    mov     r8d, ebp
    call    map_picture
    mov     qword ptr [rip + draw_output], rax
    jmp     draw_start

cmd_screen:                                         # rdi = argv
    mov     rbx, qword ptr [rdi + 16]
    lea     rdi, [rip + dev_fb0]
    mov     esi, O_RDWR | O_CLOEXEC
    mov     eax, SYS_open
    syscall
    test    rax, rax
    js      .Lno_display
    mov     ebp, eax
    mov     esi, FBIOGET_VSCREENINFO
    call    ask_display
    lea     rdx, [rip + draw_stat]
    mov     r12d, dword ptr [rdx + VAR_XRES]
    mov     r13d, dword ptr [rdx + VAR_YRES]
    mov     eax, dword ptr [rdx + VAR_BITS]
    cmp     eax, 32
    mov     ecx, 2
    jne     .Lnot_this_display
    mov     esi, FBIOGET_FSCREENINFO
    call    ask_display
    mov     r14d, dword ptr [rip + draw_stat + FIX_LINE_LENGTH]
    xor     eax, eax
    mov     ecx, 3
    lea     edx, [r12 - 1]
    cmp     edx, SIDE_MAX - 1
    ja      .Lnot_this_display
    lea     edx, [r13 - 1]
    cmp     edx, SIDE_MAX - 1
    ja      .Lnot_this_display
    lea     edx, [r12*4]
    cmp     r14d, edx
    jb      .Lnot_this_display                      # rows would run into each other
    mov     qword ptr [rip + draw_stride], r14
    mov     rsi, r14
    imul    rsi, r13
    mov     r10d, MAP_SHARED
    mov     r8d, ebp
    call    map_bytes                               # the kernel refuses more than the display has
    mov     qword ptr [rip + draw_screen], rax
    mov     rax, r12
    imul    rax, r13
    mov     qword ptr [rip + draw_pixels], rax
    mov     r10d, MAP_PRIVATE | MAP_ANONYMOUS
    mov     r8, -1
    call    map_picture
    mov     qword ptr [rip + draw_output], rax
    cmp     word ptr [rbx], '-'                     # and the end of the string
    je      draw_start
    mov     rdi, rbx
    call    parse_fd
    test    eax, eax
    js      usage
    mov     edi, eax
    mov     esi, KDSETMODE
    mov     edx, KD_GRAPHICS
    mov     eax, SYS_ioctl
    syscall
    mov     ecx, 4
    test    rax, rax
    jz      draw_start
    neg     eax
    jmp     .Lnot_this_display

ask_display:                                        # esi = what: the answer is at draw_stat
    mov     edi, ebp
    lea     rdx, [rip + draw_stat]
    mov     eax, SYS_ioctl
    syscall
    test    rax, rax
    jnz     .Lno_display
    ret
.Lno_display:
    neg     eax
    mov     ecx, 1
.Lnot_this_display:                                 # ecx = why, eax = more about it
    shl     eax, 8
    or      eax, ecx
    mov     dword ptr [rip + draw_head], 0
    mov     dword ptr [rip + draw_head + 4], eax
    call    say_display
    jmp     exit_refused

say_display:
    mov     edi, 1
    lea     rsi, [rip + draw_head]
    mov     edx, 8
    mov     eax, SYS_write
    syscall
    ret

draw_start:
    mov     r10d, MAP_PRIVATE | MAP_ANONYMOUS       # starts as zeros: black
    mov     r8, -1
    call    map_picture
    mov     qword ptr [rip + draw_scene], rax
    mov     edi, PR_SET_DUMPABLE
    xor     esi, esi
    call    prctl0
    test    rax, rax
    js      refuse
    mov     edi, PR_SET_SECCOMP
    mov     esi, SECCOMP_MODE_STRICT
    call    prctl0
    test    rax, rax
    js      refuse
    cmp     qword ptr [rip + draw_screen], 0
    je      .Lrequest
    mov     dword ptr [rip + draw_head], r12d
    mov     dword ptr [rip + draw_head + 4], r13d
    call    say_display

.Lrequest:
    lea     rsi, [rip + draw_head]
    mov     edx, 8
    call    read_exactly
    mov     edx, dword ptr [rip + draw_head]
    cmp     edx, DRAW_MAX
    ja      strict_exit
    lea     r15, [rip + draw_in]
    lea     rbp, [r15 + rdx]
    mov     rsi, r15
    call    read_exactly
    mov     dword ptr [rip + draw_answer], 0
    mov     eax, dword ptr [rip + draw_head + 4]
    cmp     eax, 1
    je      1f
    cmp     eax, 2
    jne     strict_exit
    call    make_output
    jmp     2f
1:  call    draw_ops
2:  cmp     r15, rbp
    jne     strict_exit                             # something was left over
    cmp     dword ptr [rip + draw_head + 4], 2
    jne     3f
    call    to_screen
3:
    mov     edi, 1
    lea     rsi, [rip + draw_answer]
    mov     edx, 4
    mov     eax, SYS_write
    syscall
    cmp     rax, 4
    jne     strict_exit
    jmp     .Lrequest

# A side of the picture, from the decimal string at rdi: eax = 1..SIDE_MAX.
parse_side:
    call    parse_fd
    lea     ecx, [rax - 1]
    cmp     ecx, SIDE_MAX - 1
    ja      usage
    ret

# r10 = flags, r8 = descriptor: rax = memory for one picture.
map_picture:
    mov     rsi, qword ptr [rip + draw_pixels]
    shl     rsi, 2
map_bytes:                                          # the same for rsi bytes
    xor     edi, edi
    mov     edx, PROT_READ | PROT_WRITE
    xor     r9d, r9d
    mov     eax, SYS_mmap
    syscall
    cmp     rax, -4096
    ja      refuse
    ret

# Copy the output to the real display, if there is one.
to_screen:
    mov     rdx, qword ptr [rip + draw_screen]
    test    rdx, rdx
    jz      9f
    mov     rsi, qword ptr [rip + draw_output]
    mov     eax, r13d
1:  mov     rdi, rdx
    mov     rcx, r12
    rep movsd
    add     rdx, qword ptr [rip + draw_stride]
    dec     eax
    jnz     1b
9:  ret

# eax = the next number of the request.
next_u32:
    lea     rcx, [r15 + 4]
    cmp     rcx, rbp
    ja      strict_exit
    mov     eax, dword ptr [r15]
    mov     r15, rcx
    ret

# eax = how many characters (at most TEXT_MAX), all inside the request at r15.
check_text:
    cmp     eax, TEXT_MAX
    ja      strict_exit
    lea     rcx, [r15 + rax*4]
    cmp     rcx, rbp
    ja      strict_exit
    ret

draw_ops:
    mov     r14, qword ptr [rip + draw_scene]
    call    next_u32
    mov     dword ptr [rip + draw_smallest], eax
.Ldrawop:
    cmp     r15, rbp
    je      9f
    mov     rbx, r15                                # the op
    lea     r15, [r15 + OP_SIZE]
    cmp     r15, rbp
    ja      strict_exit
    mov     ecx, 1                                  # places: -SIDE_MAX..SIDE_MAX
1:  mov     eax, dword ptr [rbx + rcx*4]
    add     eax, SIDE_MAX
    cmp     eax, SIDE_MAX * 2
    ja      strict_exit
    inc     ecx
    cmp     ecx, 5
    jb      1b
    mov     eax, dword ptr [rbx]
    cmp     eax, 1
    jb      .Lclear
    je      .Lrect
    cmp     eax, 3
    jb      .Lline
    ja      strict_exit

    mov     eax, dword ptr [rbx + 16]               # text
    call    check_text
    mov     r15, rcx
    mov     ecx, dword ptr [rbx + 12]
    lea     edx, [rcx - 1]
    cmp     edx, SCALE_MAX - 1
    ja      strict_exit
    movsxd  rdi, dword ptr [rbx + 4]
    movsxd  rsi, dword ptr [rbx + 8]
    imul    rdx, rax, ADVANCE
    imul    rdx, rcx
    imul    ecx, ecx, LINE_HEIGHT
    call    big_enough
    jb      .Ldrawop
    mov     edi, dword ptr [rbx + 4]
    mov     esi, dword ptr [rbx + 8]
    lea     rdx, [rbx + OP_SIZE]
    mov     ecx, dword ptr [rbx + 16]
    mov     r8d, dword ptr [rbx + 20]
    mov     r9d, dword ptr [rbx + 12]
    call    text
    jmp     .Ldrawop

.Lclear:
    xor     edi, edi
    xor     esi, esi
    mov     rdx, r12
    mov     rcx, r13
    call    big_enough
    jb      .Ldrawop
    mov     rdi, r14
    mov     eax, dword ptr [rbx + 20]
    mov     rcx, qword ptr [rip + draw_pixels]
    rep stosd
    jmp     .Ldrawop

.Lrect:
    movsxd  rdi, dword ptr [rbx + 4]
    movsxd  rsi, dword ptr [rbx + 8]
    movsxd  rdx, dword ptr [rbx + 12]
    movsxd  rcx, dword ptr [rbx + 16]
    mov     rax, rdx
    or      rax, rcx
    js      strict_exit                             # no negative sizes
    call    big_enough
    jb      .Ldrawop
    movsxd  rdi, dword ptr [rbx + 4]
    movsxd  rsi, dword ptr [rbx + 8]
    movsxd  rdx, dword ptr [rbx + 12]
    movsxd  rcx, dword ptr [rbx + 16]
    mov     r8d, dword ptr [rbx + 20]
    call    rect
    jmp     .Ldrawop

.Lline:
    movsxd  rdi, dword ptr [rbx + 4]
    movsxd  rsi, dword ptr [rbx + 8]
    movsxd  rdx, dword ptr [rbx + 12]
    movsxd  rcx, dword ptr [rbx + 16]
    cmp     rdi, rdx
    jle     1f
    xchg    rdi, rdx
1:  cmp     rsi, rcx
    jle     1f
    xchg    rsi, rcx
1:  sub     rdx, rdi
    inc     rdx
    sub     rcx, rsi
    inc     rcx
    call    big_enough
    jb      .Ldrawop
    call    line
    jmp     .Ldrawop
9:  ret

# Does the box at (rdi, rsi), rdx wide and rcx high, cover at least `smallest` pixels of the screen?
# CF set if not, and then it is counted as left out.
big_enough:
    call    clip
    mov     rax, 0
    jge     1f
    mov     rax, r10
    imul    rax, r11
1:  mov     ecx, dword ptr [rip + draw_smallest]
    cmp     rax, rcx
    jae     2f
    inc     dword ptr [rip + draw_answer]
    stc
2:  ret

# The box at (rdi, rsi), rdx wide and rcx high, cut to the picture: (rdi, rsi), r11 wide, r10 high.
# Signed "less" if anything is left, "greater or equal" if nothing is.
clip:
    add     rdx, rdi
    add     rcx, rsi
    xor     eax, eax
    test    rdi, rdi
    cmovs   rdi, rax
    test    rsi, rsi
    cmovs   rsi, rax
    cmp     rdx, r12
    cmovg   rdx, r12
    cmp     rcx, r13
    cmovg   rcx, r13
    mov     r11, rdx
    sub     r11, rdi
    mov     r10, rcx
    sub     r10, rsi
    cmp     rdi, rdx
    jge     1f
    cmp     rsi, rcx
1:  ret

# Fill the box at (rdi, rsi), rdx wide and rcx high, with color r8d. Keeps rbx, r8, r12-r15, rbp.
rect:
    call    clip
    jge     9f
    imul    rsi, r12
    add     rsi, rdi
    lea     r9, [r14 + rsi*4]
    mov     eax, r8d
1:  mov     rdi, r9
    mov     rcx, r11
    cmp     rcx, 16
    jae     3f
2:  mov     dword ptr [rdi], eax                    # `rep` is slow to start, and letters are tiny boxes
    add     rdi, 4
    dec     rcx
    jnz     2b
    jmp     4f
3:  rep stosd
4:  lea     r9, [r9 + r12*4]
    dec     r10
    jnz     1b
9:  ret

# The line op at rbx, by the same steps as Framebuffer.line in kos/display.py.
line:
    push    rbp
    movsxd  rdi, dword ptr [rbx + 4]                # x, y: where we are
    movsxd  rsi, dword ptr [rbx + 8]
    movsxd  r8, dword ptr [rbx + 12]                # where we are going
    movsxd  r9, dword ptr [rbx + 16]
    mov     r10, 1                                  # steps
    mov     r11, 1
    mov     rcx, r8                                 # dx = |x1 - x0|
    sub     rcx, rdi
    jg      1f
    neg     rcx
    neg     r10
1:  mov     rdx, rsi                                # dy = -|y1 - y0|
    sub     rdx, r9
    jl      1f
    neg     rdx
    neg     r11
1:  lea     rbp, [rcx + rdx]                        # err
2:  cmp     rdi, r12                                # unsigned: also below 0
    jae     3f
    cmp     rsi, r13
    jae     3f
    mov     rax, rsi
    imul    rax, r12
    add     rax, rdi
    push    rcx
    mov     ecx, dword ptr [rbx + 20]
    mov     dword ptr [r14 + rax*4], ecx
    pop     rcx
3:  cmp     rdi, r8
    jne     4f
    cmp     rsi, r9
    je      9f
4:  lea     rax, [rbp + rbp]
    cmp     rax, rdx
    jl      5f
    add     rbp, rdx
    add     rdi, r10
5:  cmp     rax, rcx
    jg      2b
    add     rbp, rcx
    add     rsi, r11
    jmp     2b
9:  pop     rbp
    ret

# ecx characters at rdx, from (edi, esi), color r8d, scale r9d. Keeps rbx, r12-r15, rbp.
.equ TX, 0
.equ TY, 8
.equ TNEXT, 16
.equ TLEFT, 24
.equ TSCALE, 32
.equ TGLYPH, 40
.equ TROW, 48
.equ TCOL, 56
text:
    sub     rsp, 72
    movsxd  rdi, edi
    movsxd  rsi, esi
    mov     ecx, ecx
    mov     r9d, r9d
    mov     qword ptr [rsp + TX], rdi
    mov     qword ptr [rsp + TY], rsi
    mov     qword ptr [rsp + TNEXT], rdx
    mov     qword ptr [rsp + TLEFT], rcx
    mov     qword ptr [rsp + TSCALE], r9
1:  cmp     qword ptr [rsp + TLEFT], 0
    je      9f
    cmp     qword ptr [rsp + TX], r12
    jge     9f                                      # past the right edge
    mov     rdx, qword ptr [rsp + TNEXT]
    mov     eax, dword ptr [rdx]
    call    glyph
    mov     qword ptr [rsp + TGLYPH], rax
    mov     qword ptr [rsp + TROW], 0
2:  mov     qword ptr [rsp + TCOL], 0
3:  mov     rcx, qword ptr [rsp + TCOL]
    mov     edx, 0x10
    shr     edx, cl
    mov     rax, qword ptr [rsp + TROW]
    lea     r9, [rsp + TGLYPH]
    test    byte ptr [r9 + rax], dl
    jz      4f
    mov     rdx, qword ptr [rsp + TSCALE]
    mov     rdi, rcx
    imul    rdi, rdx
    add     rdi, qword ptr [rsp + TX]
    mov     rsi, rax
    imul    rsi, rdx
    add     rsi, qword ptr [rsp + TY]
    mov     rcx, rdx
    call    rect
4:  inc     qword ptr [rsp + TCOL]
    cmp     qword ptr [rsp + TCOL], GLYPH_W
    jb      3b
    inc     qword ptr [rsp + TROW]
    cmp     qword ptr [rsp + TROW], GLYPH_H
    jb      2b
    imul    rax, qword ptr [rsp + TSCALE], ADVANCE
    add     qword ptr [rsp + TX], rax
    add     qword ptr [rsp + TNEXT], 4
    dec     qword ptr [rsp + TLEFT]
    jmp     1b
9:  add     rsp, 72
    ret

# The seven rows of character eax, one a byte, in rax. Changes rcx, rdx, rsi and r9.
glyph:
    lea     ecx, [rax - 0x20]
    cmp     ecx, 0x7E - 0x20
    ja      1f
    lea     rdx, [rip + font_rows]
    mov     rax, qword ptr [rdx + rcx*8]
    ret
1:  lea     r9, [rip + font_codes]
    xor     ecx, ecx                                # it is in font_codes[ecx .. edx), if anywhere
    mov     edx, FONT_MORE
2:  cmp     ecx, edx
    jae     4f
    lea     esi, [rcx + rdx]
    shr     esi, 1
    cmp     dword ptr [r9 + rsi*4], eax
    je      5f
    ja      3f
    lea     ecx, [rsi + 1]
    jmp     2b
3:  mov     edx, esi
    jmp     2b
4:  mov     rax, qword ptr [rip + font_unknown]
    ret
5:  lea     rcx, [rip + font_more]
    mov     rax, qword ptr [rcx + rsi*8]
    ret

# Command 2. On the stack: the scale, how many status characters and lines, the box.
.equ OSCALE, 0
.equ OSTATUS, 8
.equ OLINES, 16
.equ OLINE, 24
.equ OBOX_X, 32
.equ OBOX_Y, 40
make_output:
    sub     rsp, 56
    call    next_u32
    lea     ecx, [rax - 1]
    cmp     ecx, SCALE_MAX - 1
    ja      strict_exit
    mov     qword ptr [rsp + OSCALE], rax
    mov     qword ptr [rip + ptr_scale], rax
    call    next_u32
    movsxd  rax, eax
    mov     qword ptr [rip + ptr_x], rax
    mov     rbx, rax
    call    next_u32
    mov     qword ptr [rip + ptr_y], rax
    cmp     rbx, -1
    je      1f                                      # none
    cmp     rbx, r12                                # unsigned: also below 0
    jae     strict_exit
    cmp     rax, r13
    jae     strict_exit
1:  call    next_u32
    cmp     eax, HEADINGS
    jae     strict_exit
    mov     qword ptr [rip + ptr_heading], rax
    call    next_u32
    cmp     eax, LEVELS
    ja      strict_exit
    mov     qword ptr [rip + ptr_level], rax
    call    next_u32
    mov     qword ptr [rsp + OSTATUS], rax
    call    next_u32
    mov     qword ptr [rsp + OLINES], rax

    mov     r14, qword ptr [rip + draw_output]
    mov     rdi, r14
    mov     rsi, qword ptr [rip + draw_scene]
    mov     rcx, qword ptr [rip + draw_pixels]
    rep movsd

    cmp     qword ptr [rsp + OLINES], 0             # the bend, above where the status line goes
    jne     2f
    cmp     qword ptr [rip + ptr_x], 0
    jl      2f
    cmp     qword ptr [rip + ptr_level], 0
    je      2f
    mov     rax, r13
    cmp     qword ptr [rsp + OSTATUS], 0
    je      1f
    imul    rcx, qword ptr [rsp + OSCALE], LINE_HEIGHT
    add     rcx, 2
    sub     rax, rcx                                # below 1 there is nothing above it, and no bend
1:  mov     qword ptr [rip + lens_limit], rax
    call    lens
2:
    mov     rax, qword ptr [rsp + OSTATUS]          # the status line
    test    eax, eax
    jz      1f
    call    check_text
    push    rcx
    imul    rcx, qword ptr [rsp + 8 + OSCALE], LINE_HEIGHT
    add     rcx, 2
    mov     rsi, r13
    sub     rsi, rcx
    xor     edi, edi
    mov     rdx, r12
    mov     r8d, STATUS
    push    rsi
    call    rect
    pop     rsi
    inc     esi
    mov     edi, 2
    mov     rdx, r15
    mov     rcx, qword ptr [rsp + 8 + OSTATUS]
    mov     r8d, WHITE
    mov     r9, qword ptr [rsp + 8 + OSCALE]
    call    text
    pop     r15
1:
    cmp     qword ptr [rsp + OLINES], 0
    jne     password_box
    cmp     qword ptr [rip + ptr_x], 0
    jl      9f
    call    mark
9:  add     rsp, 56
    ret

# The password box: drawn last, over everything. Still on make_output's stack.
password_box:
    push    r15                                     # first look at every line, for the longest
    xor     ebx, ebx
    mov     r10, qword ptr [rsp + 8 + OLINES]
1:  call    next_u32
    call    check_text
    mov     r15, rcx
    cmp     rax, rbx
    cmova   rbx, rax
    dec     r10
    jnz     1b
    pop     r15

    mov     r9, qword ptr [rsp + OSCALE]
    imul    rbx, rbx, ADVANCE                       # width: the longest line and 8 on each side
    add     rbx, 16
    imul    rbx, r9
    lea     rax, [r12 - 4]
    cmp     rbx, rax
    cmovg   rbx, rax
    imul    rcx, qword ptr [rsp + OLINES], LINE_HEIGHT
    add     rcx, 12
    imul    rcx, r9
    lea     rax, [r13 - 4]
    cmp     rcx, rax
    cmovg   rcx, rax
    mov     rdi, r12
    sub     rdi, rbx
    sar     rdi, 1
    mov     rsi, r13
    sub     rsi, rcx
    sar     rsi, 1
    mov     qword ptr [rsp + OBOX_X], rdi
    mov     qword ptr [rsp + OBOX_Y], rsi
    mov     rdx, rbx
    push    rcx
    sub     rdi, 2
    sub     rsi, 2
    add     rdx, 4
    add     rcx, 4
    mov     r8d, YELLOW
    call    rect
    pop     rcx
    mov     rdi, qword ptr [rsp + OBOX_X]
    mov     rsi, qword ptr [rsp + OBOX_Y]
    mov     rdx, rbx
    mov     r8d, BOX
    call    rect

    mov     qword ptr [rsp + OLINE], 0
2:  call    next_u32
    mov     r9, qword ptr [rsp + OSCALE]
    mov     r10, qword ptr [rsp + OLINE]
    lea     rdi, [r9*8]
    add     rdi, qword ptr [rsp + OBOX_X]
    imul    rsi, r10, LINE_HEIGHT
    add     rsi, 6
    imul    rsi, r9
    add     rsi, qword ptr [rsp + OBOX_Y]
    mov     r8d, WHITE
    lea     r11, [r10 + 1]
    test    r10, r10                                # the first and the last line are yellow
    jz      3f
    cmp     r11, qword ptr [rsp + OLINES]
    jne     4f
3:  mov     r8d, YELLOW
4:  mov     ecx, eax
    mov     rdx, r15
    lea     r15, [r15 + rax*4]
    call    text
    inc     qword ptr [rsp + OLINE]
    mov     rax, qword ptr [rsp + OLINE]
    cmp     rax, qword ptr [rsp + OLINES]
    jb      2b
    add     rsp, 56
    ret
