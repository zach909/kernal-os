# The mouse pointer and the bend around it, for the picture `kos-core draw` makes (draw.s).
#
# The same pixels as kos/pointer.py: a plus in a diamond in a circle, an arrow, and a lens. A change to one
# is a change to both; tests/test_coredraw.py compares them. What the mouse did (which way the arrow points,
# how strong the bend is) is worked out in Python and comes with the request.
#
# Whole numbers only. Tables are kept between pictures and made again when what they depend on changes.

.equ LENS_RADIUS, 40                    # times the scale
.equ LENS_MAX, 160
.equ BEND_NUM, 3                        # each level pulls the middle in by another 3/32
.equ BEND_DEN, 32
.equ SMALL_SCREEN, 120
.equ BODY_SIDE, (9 + 1) * SCALE_MAX + 2             # a quarter of the mark, at the largest scale
.equ ARROW_SIDE, 2 * (4 + 3) * SCALE_MAX + 1

.section .rodata
.balign 4
shape_normal:   .long 3, 6, 9, 11, 17, 4
shape_small:    .long 1, 4, 6, 8, 12, 3
.equ S_ARM, 0
.equ S_DIAMOND, 4
.equ S_CIRCLE, 8
.equ S_BASE, 12
.equ S_TIP, 16
.equ S_HALF, 20
ptr_cos:                                # cos of each heading times 1024; its sin is 8 further back
    .short  1024, 1004, 946, 851, 724, 569, 392, 200, 0, -200, -392, -569, -724, -851, -946, -1004
    .short  -1024, -1004, -946, -851, -724, -569, -392, -200, 0, 200, 392, 569, 724, 851, 946, 1004

.section .bss
.balign 8
ptr_x:          .skip 8
ptr_y:          .skip 8
ptr_heading:    .skip 8
ptr_level:      .skip 8
ptr_scale:      .skip 8
ptr_shape:      .skip 8
ptr_half:       .skip 8                 # half a scale-1 pixel, in 1/8 screen pixels
ptr_lean:       .skip 8
ptr_ring_in:    .skip 8
ptr_ring_out:   .skip 8
ptr_vx:         .skip 8
ptr_vy:         .skip 8
ptr_base:       .skip 8
ptr_tip:        .skip 8
ptr_slack:      .skip 8
ptr_cx:         .skip 8                 # the middle of the arrow, from the hot spot
ptr_cy:         .skip 8
lens_radius:    .skip 8
lens_limit:     .skip 8                 # the first row the bend may not touch
body_for:       .skip 8                 # the scale body_cover is for; 0 is none
arrow_for:      .skip 8                 # the same with the heading: scale * 32 + heading
lens_for:       .skip 8                 # radius * 16 + level
body_cover:     .skip BODY_SIDE * BODY_SIDE
arrow_cover:    .skip ARROW_SIDE * ARROW_SIDE
.balign 2
lens_from:      .skip (LENS_MAX + 1) * (LENS_MAX + 1) * 2       # for (|dx|, |dy|): the |dx|, |dy| to look at

.text
# --- the lens ---------------------------------------------------------------------------------------------
# Bend the output around the pointer. Rows from lens_limit down are neither changed nor looked at. It looks
# at the scene, which is still the same as the output at that moment.
lens:
    push    rbx
    push    rbp
    push    r15
    mov     rax, r12                                # the radius
    cmp     rax, r13
    cmovg   rax, r13
    add     rax, rax
    xor     edx, edx
    mov     ecx, 5
    div     rcx
    imul    rcx, qword ptr [rip + ptr_scale], LENS_RADIUS
    cmp     rax, rcx
    cmova   rax, rcx
    mov     ecx, LENS_MAX
    cmp     rax, rcx
    cmova   rax, rcx
    mov     ecx, 1
    test    rax, rax
    cmovz   rax, rcx
    mov     r15, rax
    mov     qword ptr [rip + lens_radius], rax
    shl     rax, 4
    or      rax, qword ptr [rip + ptr_level]
    cmp     rax, qword ptr [rip + lens_for]
    je      1f
    mov     qword ptr [rip + lens_for], rax
    call    lens_table
1:
    mov     r9, qword ptr [rip + ptr_x]
    mov     r10, qword ptr [rip + ptr_y]
    mov     rbp, qword ptr [rip + draw_scene]
    mov     rbx, qword ptr [rip + lens_limit]
    xor     eax, eax
    mov     rsi, r10                                # the row
    sub     rsi, r15
    cmovs   rsi, rax
.Llensrow:
    cmp     rsi, rbx
    jge     9f
    lea     rax, [r10 + r15]
    cmp     rsi, rax
    jg      9f
    mov     r11, rsi
    sub     r11, r10
    jns     1f
    neg     r11
1:  imul    r11, r11, (LENS_MAX + 1) * 2
    lea     rax, [rip + lens_from]
    add     r11, rax
    mov     r8, rsi
    imul    r8, r12
    lea     r8, [r14 + r8*4]
    xor     eax, eax
    mov     rdi, r9                                 # the column
    sub     rdi, r15
    cmovs   rdi, rax
2:  cmp     rdi, r12
    jge     5f
    mov     rax, rdi
    sub     rax, r9
    cmp     rax, r15
    jg      5f
    mov     rcx, rax
    neg     rcx
    cmovs   rcx, rax                                # |dx|
    movzx   edx, byte ptr [r11 + rcx*2]
    movzx   ecx, byte ptr [r11 + rcx*2 + 1]
    test    rax, rax
    jns     3f
    neg     rdx
3:  cmp     rsi, r10
    jge     4f
    neg     rcx
4:  add     rdx, r9                                 # past the edge, the edge pixel is repeated
    add     rcx, r10
    xor     eax, eax
    test    rdx, rdx
    cmovs   rdx, rax
    test    rcx, rcx
    cmovs   rcx, rax
    lea     rax, [r12 - 1]
    cmp     rdx, rax
    cmovg   rdx, rax
    lea     rax, [rbx - 1]
    cmp     rcx, rax
    cmovg   rcx, rax
    imul    rcx, r12
    add     rcx, rdx
    mov     eax, dword ptr [rbp + rcx*4]
    mov     dword ptr [r8 + rdi*4], eax
    inc     rdi
    jmp     2b
5:  inc     rsi
    jmp     .Llensrow
9:  pop     r15
    pop     rbp
    pop     rbx
    ret

# Fill lens_from for radius r15 and ptr_level: `bend` in kos/pointer.py for each (|dx|, |dy|).
lens_table:
    mov     r8, r15
    imul    r8, r8                                  # radius squared
    mov     r9, r8
    imul    r9, r9
    imul    r9, r9, BEND_DEN                        # "whole"
    lea     rbx, [rip + lens_from]
    xor     esi, esi                                # dy
1:  xor     edi, edi                                # dx
2:  mov     rax, rdi
    imul    rax, rax
    mov     rcx, rsi
    imul    rcx, rcx
    add     rcx, rax
    mov     r10, rdi
    mov     r11, rsi
    sub     rcx, r8
    jge     3f                                      # at the rim or past it: itself
    imul    rcx, rcx
    imul    rcx, rcx, BEND_NUM
    imul    rcx, qword ptr [rip + ptr_level]
    neg     rcx
    add     rcx, r9                                 # "part"
    imul    r10, rcx
    lea     rax, [r9 + r10*2]
    xor     edx, edx
    lea     rbp, [r9 + r9]
    div     rbp
    mov     r10, rax
    imul    r11, rcx
    lea     rax, [r9 + r11*2]
    xor     edx, edx
    div     rbp
    mov     r11, rax
3:  mov     byte ptr [rbx + rdi*2], r10b
    mov     byte ptr [rbx + rdi*2 + 1], r11b
    inc     rdi
    cmp     rdi, r15
    jle     2b
    add     rbx, (LENS_MAX + 1) * 2
    inc     rsi
    cmp     rsi, r15
    jle     1b
    ret

# --- the mark ---------------------------------------------------------------------------------------------
# Draw it on the output at (ptr_x, ptr_y).
mark:
    push    rbx
    push    rbp
    push    r15
    call    mark_numbers
    mov     rax, qword ptr [rip + ptr_scale]
    cmp     rax, qword ptr [rip + body_for]
    je      1f
    mov     qword ptr [rip + body_for], rax
    call    body_table
1:  mov     rax, qword ptr [rip + ptr_scale]
    shl     rax, 5
    or      rax, qword ptr [rip + ptr_heading]
    cmp     rax, qword ptr [rip + arrow_for]
    je      1f
    mov     qword ptr [rip + arrow_for], rax
    call    arrow_table
1:
    call    body_reach                              # the body: a quarter, and its three mirror images
    lea     r15, [rip + body_cover]
    xor     ebp, ebp                                # dy
2:  xor     ebx, ebx                                # dx
3:  movzx   ecx, byte ptr [r15 + rbx]
    test    ecx, ecx
    jz      5f
    mov     rdi, rbx
    mov     rsi, rbp
    call    ink
    test    rbx, rbx                                # the shared axes only once
    jz      4f
    mov     rdi, rbx
    neg     rdi
    mov     rsi, rbp
    call    ink
4:  test    rbp, rbp
    jz      5f
    mov     rdi, rbx
    mov     rsi, rbp
    neg     rsi
    call    ink
    test    rbx, rbx
    jz      5f
    mov     rdi, rbx
    neg     rdi
    mov     rsi, rbp
    neg     rsi
    call    ink
5:  inc     rbx
    cmp     rbx, r11
    jle     3b
    add     r15, BODY_SIDE
    inc     rbp
    cmp     rbp, r11
    jle     2b

    call    arrow_reach
    lea     r15, [rip + arrow_cover]
    mov     rbp, r11
    neg     rbp
6:  mov     rbx, r11
    neg     rbx
7:  lea     rax, [rbx + r11]
    movzx   ecx, byte ptr [r15 + rax]
    test    ecx, ecx
    jz      8f
    mov     rdi, rbx
    add     rdi, qword ptr [rip + ptr_cx]
    mov     rsi, rbp
    add     rsi, qword ptr [rip + ptr_cy]
    call    ink
8:  inc     rbx
    cmp     rbx, r11
    jle     7b
    add     r15, ARROW_SIDE
    inc     rbp
    cmp     rbp, r11
    jle     6b
    pop     r15
    pop     rbp
    pop     rbx
    ret

# One pixel of it, at (rdi, rsi) from the hot spot, ecx sixteenths covered: white where the picture is dark,
# black where it is light. Changes rax, rdx, rdi, rsi, r8, r9 and r10; keeps ecx.
ink:
    add     rdi, qword ptr [rip + ptr_x]
    add     rsi, qword ptr [rip + ptr_y]
    cmp     rdi, r12                                # unsigned: also below 0
    jae     9f
    cmp     rsi, r13
    jae     9f
    imul    rsi, r12
    add     rsi, rdi
    lea     rsi, [r14 + rsi*4]
    movzx   eax, byte ptr [rsi]                     # how bright it looks, not the mean
    imul    eax, eax, 29
    movzx   edx, byte ptr [rsi + 1]
    imul    edx, edx, 150
    add     eax, edx
    movzx   edx, byte ptr [rsi + 2]
    imul    edx, edx, 77
    add     eax, edx
    xor     r8d, r8d
    cmp     eax, 128 * 256
    jae     1f
    mov     r8d, 255
1:  imul    r8d, ecx                                # the ink's part
    mov     r9d, 16                                 # the picture's part
    sub     r9d, ecx
    xor     edx, edx
2:  movzx   eax, byte ptr [rsi + rdx]
    imul    eax, r9d
    add     eax, r8d
    shr     eax, 4
    mov     byte ptr [rsi + rdx], al
    inc     edx
    cmp     edx, 3
    jb      2b
9:  ret

# The numbers both tables need, for ptr_scale and ptr_heading.
mark_numbers:
    lea     rbx, [rip + shape_normal]
    cmp     r12, SMALL_SCREEN
    jb      1f
    cmp     r13, SMALL_SCREEN
    jae     2f
1:  lea     rbx, [rip + shape_small]
2:  mov     qword ptr [rip + ptr_shape], rbx
    mov     rcx, qword ptr [rip + ptr_scale]
    lea     r8, [rcx*4]
    mov     qword ptr [rip + ptr_half], r8
    mov     r9, r8                                  # a slanted line of the same thickness is wider along
    mov     r10, r8                                 # the axes: 7/5 is close to the root of 2
    shl     r10, 10
    cmp     rcx, 1
    je      3f
    imul    rax, r8, 7
    xor     edx, edx
    mov     r9d, 5
    div     r9
    mov     r9, rax
    xor     r10d, r10d
3:  mov     qword ptr [rip + ptr_lean], r9
    mov     qword ptr [rip + ptr_slack], r10
    mov     eax, dword ptr [rbx + S_CIRCLE]
    lea     rdx, [rax*2 - 1]
    imul    rdx, r8
    imul    rdx, rdx
    mov     qword ptr [rip + ptr_ring_in], rdx
    lea     rdx, [rax*2 + 1]
    imul    rdx, r8
    imul    rdx, rdx
    mov     qword ptr [rip + ptr_ring_out], rdx
    mov     eax, dword ptr [rbx + S_BASE]
    mov     edx, dword ptr [rbx + S_TIP]
    lea     rdi, [rax + rdx]                        # the middle of the arrow
    imul    rdi, rcx
    shr     rdi, 1
    shl     r8, 11
    imul    rax, r8
    imul    rdx, r8
    mov     qword ptr [rip + ptr_base], rax
    mov     qword ptr [rip + ptr_tip], rdx
    lea     rsi, [rip + ptr_cos]
    mov     rax, qword ptr [rip + ptr_heading]
    movsx   rcx, word ptr [rsi + rax*2]
    sub     eax, 8
    and     eax, HEADINGS - 1
    movsx   rdx, word ptr [rsi + rax*2]
    mov     qword ptr [rip + ptr_vx], rcx
    mov     qword ptr [rip + ptr_vy], rdx
    imul    rcx, rdi
    sar     rcx, 10
    imul    rdx, rdi
    sar     rdx, 10
    mov     qword ptr [rip + ptr_cx], rcx
    mov     qword ptr [rip + ptr_cy], rdx
    ret

# r11 = how far each table reaches. Change rax only.
body_reach:
    mov     rax, qword ptr [rip + ptr_shape]
    mov     r11d, dword ptr [rax + S_CIRCLE]
    inc     r11
    imul    r11, qword ptr [rip + ptr_scale]
    inc     r11
    ret
arrow_reach:
    mov     rax, qword ptr [rip + ptr_shape]
    mov     r11d, dword ptr [rax + S_HALF]
    add     r11, 3
    imul    r11, qword ptr [rip + ptr_scale]
    ret

body_table:
    call    body_reach
    lea     r15, [rip + body_cover]
    xor     ebp, ebp
1:  xor     ebx, ebx
2:  mov     rdi, rbx
    mov     rsi, rbp
    lea     r10, [rip + in_body]
    call    cover
    mov     byte ptr [r15 + rbx], al
    inc     rbx
    cmp     rbx, r11
    jle     2b
    add     r15, BODY_SIDE
    inc     rbp
    cmp     rbp, r11
    jle     1b
    ret

arrow_table:
    call    arrow_reach
    lea     r15, [rip + arrow_cover]
    mov     rbp, r11
    neg     rbp
1:  mov     rbx, r11
    neg     rbx
2:  mov     rdi, rbx
    add     rdi, qword ptr [rip + ptr_cx]
    mov     rsi, rbp
    add     rsi, qword ptr [rip + ptr_cy]
    lea     r10, [rip + in_arrow]
    call    cover
    lea     rcx, [rbx + r11]
    mov     byte ptr [r15 + rcx], al
    inc     rbx
    cmp     rbx, r11
    jle     2b
    add     r15, ARROW_SIDE
    inc     rbp
    cmp     rbp, r11
    jle     1b
    ret

# al = how many sixteenths of the pixel (rdi, rsi) from the hot spot are inside the shape r10 tests. At
# scale 1 a pixel is in or out; above that 16 points in it are looked at. Keeps rbx, rbp and r10 to r15.
cover:
    shl     rdi, 3
    shl     rsi, 3
    cmp     qword ptr [rip + ptr_scale], 1
    jne     1f
    call    r10                                     # CF set: inside
    sbb     eax, eax
    and     eax, 16
    ret
1:  push    rbx
    push    rbp
    push    0
    sub     rdi, 3
    sub     rsi, 3
    mov     ebp, 4
2:  mov     ebx, 4
3:  call    r10
    adc     qword ptr [rsp], 0
    add     rdi, 2
    dec     ebx
    jnz     3b
    sub     rdi, 8
    add     rsi, 2
    dec     ebp
    jnz     2b
    pop     rax
    pop     rbp
    pop     rbx
    ret

# Is the point (rdi, rsi), in 1/8 pixels from the hot spot, in the plus, the diamond or the circle? CF set
# if so. Like in_arrow, it changes rax, rcx, rdx, r8 and r9 only.
in_body:
    mov     rax, rdi
    neg     rax
    cmovs   rax, rdi
    mov     rcx, rsi
    neg     rcx
    cmovs   rcx, rsi
    mov     r8, qword ptr [rip + ptr_shape]
    mov     r9, qword ptr [rip + ptr_half]
    mov     edx, dword ptr [r8 + S_ARM]
    lea     rdx, [rdx*2 + 1]
    imul    rdx, r9
    cmp     rax, r9
    jge     1f
    cmp     rcx, rdx
    jl      8f
1:  cmp     rcx, r9
    jge     2f
    cmp     rax, rdx
    jl      8f
2:  mov     edx, dword ptr [r8 + S_DIAMOND]
    add     rdx, rdx
    imul    rdx, r9
    lea     r8, [rax + rcx]
    sub     r8, rdx
    mov     rdx, qword ptr [rip + ptr_lean]
    cmp     r8, rdx
    jge     3f
    neg     rdx
    cmp     r8, rdx
    jge     8f
3:  imul    rax, rax
    imul    rcx, rcx
    add     rax, rcx
    cmp     rax, qword ptr [rip + ptr_ring_in]
    jl      9f
    cmp     rax, qword ptr [rip + ptr_ring_out]
    jge     9f
8:  stc
    ret
9:  clc
    ret

# The same for the arrow.
in_arrow:
    mov     rcx, qword ptr [rip + ptr_vx]
    mov     rdx, qword ptr [rip + ptr_vy]
    mov     rax, rdi                                # along
    imul    rax, rcx
    mov     r8, rsi
    imul    r8, rdx
    add     rax, r8
    mov     r9, rax
    add     r9, qword ptr [rip + ptr_slack]
    cmp     r9, qword ptr [rip + ptr_base]
    jl      9b
    sub     rax, qword ptr [rip + ptr_tip]
    jg      9b
    imul    rcx, rsi                                # across
    imul    rdx, rdi
    sub     rcx, rdx
    mov     rdx, rcx
    neg     rdx
    cmovs   rdx, rcx
    mov     r8, qword ptr [rip + ptr_shape]
    mov     ecx, dword ptr [r8 + S_TIP]
    sub     ecx, dword ptr [r8 + S_BASE]
    imul    rdx, rcx
    neg     rax
    mov     ecx, dword ptr [r8 + S_HALF]
    imul    rax, rcx
    add     rax, qword ptr [rip + ptr_slack]
    cmp     rdx, rax
    jg      9b
    stc
    ret
