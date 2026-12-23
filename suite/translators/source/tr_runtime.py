"""The helper routines of a translated program, as x86-64 assembly. Made by suite/translators/build.py from
suite/translators/runtime.c, which says what each one does: change that, not this."""

MADE_FROM = 'd67ec113a8a0a89a97c081422f27586114990575e1f045ece531ae17ae09a3aa'

# name: (section, the pieces it needs, the text)
PARTS = {
    'rt_frame': ('.bss', (), r"""    .balign 8
rt_frame:
    .zero 8
"""),
    'rt_message': ('.bss', (), r"""    .balign 8
rt_message:
    .zero 8
"""),
    'rt_limit': ('.bss', (), r"""    .balign 8
rt_limit:
    .zero 8
"""),
    'rt_out_buf_': ('.bss', (), r"""    .balign 32
rt_out_buf_:
    .zero 8192
"""),
    'rt_out_n_': ('.bss', (), r"""    .balign 8
rt_out_n_:
    .zero 8
"""),
    'rt_small_at_': ('.bss', (), r"""    .balign 8
rt_small_at_:
    .zero 8
"""),
    'rt_small_end_': ('.bss', (), r"""    .balign 8
rt_small_end_:
    .zero 8
"""),
    'rt_text_at_': ('.bss', (), r"""    .balign 8
rt_text_at_:
    .zero 8
"""),
    'rt_text_end_': ('.bss', (), r"""    .balign 8
rt_text_end_:
    .zero 8
"""),
    'rt_growing_': ('.bss', (), r"""    .balign 32
rt_growing_:
    .zero 64
"""),
    'rt_turn_': ('.bss', (), r"""    .balign 8
rt_turn_:
    .zero 8
"""),
    'rt_flush': ('.text', ('rt_out_buf_', 'rt_out_n_'), r"""rt_flush:
    push r12
    mov r12d, 1
    push rbp
    lea rbp, rt_out_buf_[rip]
    push rbx
    xor ebx, ebx
.Lrt_2:
    mov rdx, QWORD PTR rt_out_n_[rip]
    cmp rdx, rbx
    jle .Lrt_5
    sub rdx, rbx
    lea rsi, [rbx+rbp]
    xor r10d, r10d
    xor r8d, r8d
    xor r9d, r9d
    mov rax, r12
    mov rdi, r12
    syscall
    test rax, rax
    jg .Lrt_3
.Lrt_5:
    xor eax, eax
    pop rbx
    pop rbp
    mov QWORD PTR rt_out_n_[rip], rax
    pop r12
    ret
.Lrt_3:
    add rbx, rax
    jmp .Lrt_2
"""),
    'rt_exit': ('.text', ('rt_flush',), r"""rt_exit:
    push rbp
    mov ebp, 231
    push rbx
    mov rbx, rdi
    call rt_flush
.Lrt_10:
    xor edx, edx
    xor r10d, r10d
    xor r8d, r8d
    xor r9d, r9d
    mov rax, rbp
    mov rdi, rbx
    mov rsi, rdx
    syscall
    jmp .Lrt_10
"""),
    'rt_put_': ('.text', ('rt_out_buf_', 'rt_out_n_', 'rt_flush'), r"""rt_put_:
    push r13
    lea r13, rt_out_buf_[rip]
    push r12
    mov r12, rdi
    push rbp
    mov rbp, rsi
    push rbx
    xor ebx, ebx
.Lrt_13:
    cmp rbx, rbp
    jge .Lrt_17
    cmp QWORD PTR rt_out_n_[rip], 8192
    jne .Lrt_14
    call rt_flush
.Lrt_14:
    mov rax, QWORD PTR rt_out_n_[rip]
    lea rdx, 1[rax]
    mov QWORD PTR rt_out_n_[rip], rdx
    mov dl, BYTE PTR [r12+rbx]
    inc rbx
    mov BYTE PTR 0[r13+rax], dl
    jmp .Lrt_13
.Lrt_17:
    pop rbx
    pop rbp
    pop r12
    pop r13
    ret
"""),
    '.Lrt_C0': ('.rodata', (), r""".Lrt_C0:
    .string "Error: "
"""),
    '.Lrt_C1': ('.rodata', (), r""".Lrt_C1:
    .string "\n"
"""),
    'rt_raise': ('.text', ('rt_frame', 'rt_message', 'rt_flush', '.Lrt_C0', '.Lrt_C1', 'rt_exit'), r"""rt_raise:
    mov rax, QWORD PTR rt_frame[rip]
    mov QWORD PTR rt_message[rip], rdi
    test rax, rax
    jne .Lrt_19
    push rbp
    mov ebp, 1
    push rbx
    mov rbx, rdi
    call rt_flush
    xor r10d, r10d
    xor r8d, r8d
    xor r9d, r9d
    mov edi, 2
    mov rax, rbp
    mov edx, 7
    lea rsi, .Lrt_C0[rip]
    syscall
    test rbx, rbx
    je .Lrt_20
    mov rdx, QWORD PTR [rbx]
    mov rsi, QWORD PTR 8[rbx]
    mov rax, rbp
    syscall
.Lrt_20:
    mov eax, 1
    xor r10d, r10d
    xor r8d, r8d
    xor r9d, r9d
    lea rsi, .Lrt_C1[rip]
    mov edi, 2
    mov rdx, rax
    syscall
    mov edi, 1
    call rt_exit
.Lrt_19:
    mov rdx, QWORD PTR [rax]
    mov QWORD PTR rt_frame[rip], rdx
    mov rsp, [rax + 8]
    mov rbp, [rax + 16]
    jmp [rax + 24]
"""),
    'rt_deep': ('.text', ('rt_why_39_', 'rt_raise'), r"""rt_deep:
    lea rdi, rt_why_39_[rip]
    call rt_raise
"""),
    'rt_overflow': ('.text', ('rt_why_38_', 'rt_raise'), r"""rt_overflow:
    lea rdi, rt_why_38_[rip]
    call rt_raise
"""),
    'rt_nostep': ('.text', ('rt_why_37_', 'rt_raise'), r"""rt_nostep:
    lea rdi, rt_why_37_[rip]
    call rt_raise
"""),
    'rt_nothing': ('.text', ('rt_why_36_', 'rt_raise'), r"""rt_nothing:
    lea rdi, rt_why_36_[rip]
    call rt_raise
"""),
    'rt_start': ('.text', ('rt_limit',), r"""rt_start:
    lea rsi, __ehdr_start[rip]
    xor edx, edx
    xor eax, eax
    test rdi, rdi
    je .Lrt_33
.Lrt_32:
    mov rcx, QWORD PTR [rdi]
    test rcx, rcx
    je .Lrt_33
    cmp rcx, 7
    jne .Lrt_34
    mov rax, QWORD PTR 8[rdi]
    jmp .Lrt_35
.Lrt_34:
    cmp rcx, 8
    jne .Lrt_35
    mov rdx, QWORD PTR 8[rdi]
.Lrt_35:
    add rdi, 16
    jmp .Lrt_32
.Lrt_33:
    add rax, rsi
    xor ecx, ecx
.Lrt_37:
    cmp rcx, rdx
    jnb .Lrt_43
    cmp DWORD PTR 8[rax], 8
    jne .Lrt_38
    mov r8, QWORD PTR 16[rax]
    mov rdi, QWORD PTR [rax]
    add r8, rsi
    mov QWORD PTR [rdi+rsi], r8
.Lrt_38:
    add rcx, 24
    add rax, 24
    jmp .Lrt_37
.Lrt_43:
    lea rsi, -16[rsp]
    xor r10d, r10d
    xor r8d, r8d
    xor r9d, r9d
    mov eax, 97
    mov edi, 3
    xor edx, edx
    syscall
    test rax, rax
    jne .Lrt_40
    cmp QWORD PTR -16[rsp], 67108864
    jbe .Lrt_41
.Lrt_40:
    mov QWORD PTR -16[rsp], 8388608
.Lrt_41:
    lea rax, 131056[rsp]
    sub rax, QWORD PTR -16[rsp]
    mov QWORD PTR rt_limit[rip], rax
    ret
"""),
    'rt_more_': ('.text', ('rt_why_35_', 'rt_frame', 'rt_raise'), r"""rt_more_:
    mov rsi, rdi
    mov r10d, 34
    or r8, -1
    xor r9d, r9d
    mov eax, 9
    xor edi, edi
    mov edx, 3
    syscall
    cmp rax, -4095
    jb .Lrt_45
    xor eax, eax
    lea rdi, rt_why_35_[rip]
    mov QWORD PTR rt_frame[rip], rax
    call rt_raise
.Lrt_45:
    ret
"""),
    'rt_alloc': ('.text', ('rt_small_end_', 'rt_small_at_', 'rt_more_'), r"""rt_alloc:
    push rbp
    mov rax, QWORD PTR rt_small_end_[rip]
    push rbx
    lea rbx, 7[rdi]
    sub rax, QWORD PTR rt_small_at_[rip]
    and rbx, -8
    cmp rax, rbx
    jge .Lrt_47
    mov ebp, 1048576
    cmp rbx, 1048576
    jle .Lrt_48
    lea rbp, 4095[rbx]
    and rbp, -4096
.Lrt_48:
    mov rdi, rbp
    call rt_more_
    mov QWORD PTR rt_small_at_[rip], rax
    add rax, rbp
    mov QWORD PTR rt_small_end_[rip], rax
.Lrt_47:
    mov rax, QWORD PTR rt_small_at_[rip]
    add rbx, rax
    mov QWORD PTR rt_small_at_[rip], rbx
    pop rbx
    pop rbp
    ret
"""),
    'rt_letters_': ('.text', ('rt_text_end_', 'rt_text_at_', 'rt_more_'), r"""rt_letters_:
    mov rax, QWORD PTR rt_text_end_[rip]
    sub rax, QWORD PTR rt_text_at_[rip]
    push rbp
    push rbx
    mov rbx, rdi
    cmp rax, rdi
    jge .Lrt_52
    mov ebp, 1048576
    cmp rdi, 524288
    jle .Lrt_53
    lea rbp, [rdi+rdi]
    add rbp, 4095
    and rbp, -4096
.Lrt_53:
    mov rdi, rbp
    call rt_more_
    mov QWORD PTR rt_text_at_[rip], rax
    add rax, rbp
    mov QWORD PTR rt_text_end_[rip], rax
.Lrt_52:
    mov rax, QWORD PTR rt_text_at_[rip]
    add rbx, rax
    mov QWORD PTR rt_text_at_[rip], rbx
    pop rbx
    pop rbp
    ret
"""),
    'rt_copy_': ('.text', (), r"""rt_copy_:
    mov rcx, rdx
    rep movsb
    ret
"""),
    'rt_text_': ('.text', ('rt_alloc',), r"""rt_text_:
    push rbp
    mov rbp, rsi
    push rbx
    mov rbx, rdi
    mov edi, 16
    call rt_alloc
    mov QWORD PTR [rax], rbp
    mov QWORD PTR 8[rax], rbx
    pop rbx
    pop rbp
    ret
"""),
    'rt_fresh_': ('.text', ('rt_letters_', 'rt_text_'), r"""rt_fresh_:
    push rbp
    mov rbp, rsi
    push rbx
    mov rbx, rdi
    mov rdi, rsi
    call rt_letters_
    mov rsi, rbx
    mov rcx, rbp
    mov rdi, rax
    rep movsb
    mov rsi, rbp
    mov rdi, rax
    call rt_text_
    pop rbx
    pop rbp
    ret
"""),
    'rt_join2': ('.text', ('rt_nothing', 'rt_growing_', 'rt_letters_', 'rt_turn_', 'rt_text_'), r"""rt_join2:
    push r14
    push r13
    push r12
    push rbp
    push rbx
    test rdi, rdi
    je .Lrt_68
    mov rbp, rsi
    test rsi, rsi
    jne .Lrt_62
.Lrt_68:
    call rt_nothing
.Lrt_62:
    mov rcx, QWORD PTR [rsi]
    mov rbx, rdi
    test rcx, rcx
    je .Lrt_64
    mov rdi, QWORD PTR [rdi]
    test rdi, rdi
    jne .Lrt_65
    mov rdi, QWORD PTR 8[rsi]
    mov rsi, rcx
    jmp .Lrt_74
.Lrt_65:
    lea rdx, rt_growing_[rip]
    lea r13, [rcx+rdi]
    xor eax, eax
    add rdi, QWORD PTR 8[rbx]
    mov r14, rdx
.Lrt_67:
    cmp rdi, QWORD PTR [rdx]
    jne .Lrt_66
    mov rsi, QWORD PTR 8[rdx]
    sub rsi, rdi
    cmp rcx, rsi
    jg .Lrt_66
    mov rsi, QWORD PTR 8[rbp]
    rep movsb
    sal rax, 4
    mov rdx, QWORD PTR 0[rbp]
    mov rdi, QWORD PTR 8[rbx]
    mov rsi, r13
    add QWORD PTR [r14+rax], rdx
    jmp .Lrt_74
.Lrt_66:
    inc rax
    add rdx, 16
    cmp rax, 4
    jne .Lrt_67
    lea r12, 8[r13]
    add r12, r12
    mov rdi, r12
    call rt_letters_
    mov rsi, QWORD PTR 8[rbx]
    mov rcx, QWORD PTR [rbx]
    mov rdx, rax
    mov rdi, rax
    rep movsb
    mov rdi, QWORD PTR [rbx]
    mov rsi, QWORD PTR 8[rbp]
    mov rcx, QWORD PTR 0[rbp]
    add rdi, rax
    rep movsb
    mov rax, QWORD PTR rt_turn_[rip]
    add r12, rdx
    mov rsi, r13
    mov rdi, rdx
    inc rax
    and eax, 3
    mov QWORD PTR rt_turn_[rip], rax
    sal rax, 4
    add r14, rax
    lea rax, [rdx+r13]
    mov QWORD PTR [r14], rax
    mov QWORD PTR 8[r14], r12
.Lrt_74:
    call rt_text_
    mov rbx, rax
.Lrt_64:
    mov rax, rbx
    pop rbx
    pop rbp
    pop r12
    pop r13
    pop r14
    ret
"""),
    'rt_text_order': ('.text', (), r"""rt_text_order:
    test rdi, rdi
    je .Lrt_76
    test rsi, rsi
    je .Lrt_76
    mov rax, QWORD PTR [rdi]
    mov r9, QWORD PTR [rsi]
    xor edx, edx
    jmp .Lrt_77
.Lrt_76:
    xor eax, eax
    test rdi, rdi
    setne al
    cmp rsi, 1
    adc eax, -1
    cdqe
    ret
.Lrt_79:
    inc rdx
.Lrt_77:
    cmp rdx, rax
    jge .Lrt_80
    cmp rdx, r9
    jge .Lrt_80
    mov rcx, QWORD PTR 8[rdi]
    mov r8, QWORD PTR 8[rsi]
    movzx ecx, BYTE PTR [rcx+rdx]
    movzx r8d, BYTE PTR [r8+rdx]
    cmp cl, r8b
    je .Lrt_79
    sub ecx, r8d
    movsx rax, ecx
    ret
.Lrt_80:
    sub rax, r9
    ret
"""),
    'rt_text_same': ('.text', ('rt_text_order',), r"""rt_text_same:
    mov eax, 1
    cmp rdi, rsi
    je .Lrt_83
    xor eax, eax
    test rdi, rdi
    je .Lrt_83
    test rsi, rsi
    je .Lrt_83
    mov rdx, QWORD PTR [rsi]
    cmp QWORD PTR [rdi], rdx
    jne .Lrt_83
    call rt_text_order
    test rax, rax
    sete al
    movzx eax, al
    ret
.Lrt_83:
    ret
"""),
    'rt_letter_': ('.text', ('rt_all_34_', 'rt_one_33_'), r"""rt_letter_:
    movzx eax, dil
    lea rdx, rt_all_34_[rip]
    lea rcx, rt_one_33_[rip]
    mov BYTE PTR [rdx+rax], dil
    sal rax, 4
    movzx edi, dil
    add rax, rcx
    add rdx, rdi
    mov QWORD PTR [rax], 1
    mov QWORD PTR 8[rax], rdx
    ret
"""),
    '.Lrt_C2': ('.rodata', (), r""".Lrt_C2:
    .string "] with length "
"""),
    '.Lrt_C3': ('.rodata', (), r""".Lrt_C3:
    .string " out of bounds for length "
"""),
    '.Lrt_C4': ('.rodata', (), r""".Lrt_C4:
    .string "runtime error: index out of range ["
"""),
    '.Lrt_C5': ('.rodata', (), r""".Lrt_C5:
    .string "Index "
"""),
    '.Lrt_C6': ('.rodata', (), r""".Lrt_C6:
    .string "i"
"""),
    '.Lrt_C7': ('.rodata', (), r""".Lrt_C7:
    .string ""
"""),
    'rt_outside_': ('.text', ('.Lrt_C2', '.Lrt_C6', '.Lrt_C3', 'rt_show', 'rt_join2', '.Lrt_C5', '.Lrt_C7', '.Lrt_C4', 'rt_wrong_', 'rt_why_32_', 'rt_why_30_', 'rt_why_31_', 'rt_raise'), r"""rt_outside_:
    push rbp
    mov rbp, rsp
    push r14
    push r13
    mov r13, rsi
    push r12
    push rbx
    and rsp, -16
    sub rsp, 16
    mov rbx, QWORD PTR rt_style[rip]
    cmp rbx, 2
    je .Lrt_105
    cmp rbx, 5
    jne .Lrt_95
.Lrt_105:
    cmp rbx, 5
    mov edx, 14
    mov eax, 26
    cmove rax, rdx
    lea rdx, .Lrt_C2[rip]
    lea r14, .Lrt_C6[rip]
    mov rsi, r14
    mov QWORD PTR [rsp], rax
    lea rax, .Lrt_C3[rip]
    cmove rax, rdx
    mov QWORD PTR 8[rsp], rax
    call rt_show
    mov rsi, rsp
    mov rdi, rax
    call rt_join2
    mov rsi, r14
    mov rdi, r13
    mov r12, rax
    call rt_show
    mov rdi, r12
    mov rsi, rax
    call rt_join2
    cmp rbx, 5
    lea rdi, .Lrt_C5[rip]
    lea rdx, .Lrt_C7[rip]
    mov rsi, rax
    lea rax, .Lrt_C4[rip]
    cmove rdi, rax
    call rt_wrong_
.Lrt_95:
    lea rdi, rt_why_32_[rip]
    cmp rbx, 4
    je .Lrt_107
    lea rdi, rt_why_30_[rip]
    test rbx, rbx
    jne .Lrt_107
    lea rdi, rt_why_31_[rip]
.Lrt_107:
    call rt_raise
"""),
    'rt_place_': ('.text', ('rt_outside_',), r"""rt_place_:
    mov rax, rdi
    test rdi, rdi
    jns .Lrt_115
    cmp QWORD PTR rt_style[rip], 0
    jne .Lrt_109
    lea rax, [rdi+rsi]
.Lrt_109:
    test rax, rax
    js .Lrt_114
.Lrt_115:
    cmp rax, rsi
    jl .Lrt_108
.Lrt_114:
    push rbp
    mov rbp, rsp
    and rsp, -16
    call rt_outside_
.Lrt_108:
    ret
"""),
    'rt_letter': ('.text', ('rt_nothing', 'rt_text_', 'rt_why_29_', 'rt_raise', 'rt_place_', 'rt_letter_'), r"""rt_letter:
    push rbp
    mov rax, rdi
    mov rbp, rsp
    push rbx
    and rsp, -16
    test rdi, rdi
    jne .Lrt_119
    call rt_nothing
.Lrt_119:
    mov rcx, QWORD PTR rt_style[rip]
    mov rdi, rsi
    cmp rcx, 1
    jne .Lrt_120
    test rsi, rsi
    js .Lrt_121
    cmp QWORD PTR [rax], rsi
    jg .Lrt_122
.Lrt_121:
    mov rdi, QWORD PTR 8[rax]
    xor esi, esi
    call rt_text_
    jmp .Lrt_118
.Lrt_120:
    mov rdx, QWORD PTR [rax]
    test rcx, rcx
    jne .Lrt_122
    cmp rsi, rdx
    jge .Lrt_124
    neg rdx
    cmp rdx, rsi
    jle .Lrt_122
.Lrt_124:
    lea rdi, rt_why_29_[rip]
    call rt_raise
.Lrt_122:
    mov rsi, QWORD PTR [rax]
    mov rbx, QWORD PTR 8[rax]
    call rt_place_
    movzx edi, BYTE PTR [rbx+rax]
    call rt_letter_
.Lrt_118:
    mov rbx, QWORD PTR -8[rbp]
    leave
    ret
"""),
    'rt_next': ('.text', ('rt_letter_', 'rt_text_'), r"""rt_next:
    mov rax, QWORD PTR [rsi]
    mov rcx, QWORD PTR 8[rdi]
    mov rdx, rsi
    mov esi, 1
    add rcx, rax
    mov r8b, BYTE PTR [rcx]
    cmp r8b, -65
    jbe .Lrt_127
    mov esi, 2
    cmp r8b, -33
    jbe .Lrt_127
    cmp r8b, -16
    sbb rsi, rsi
    add rsi, 4
.Lrt_127:
    mov rdi, QWORD PTR [rdi]
    sub rdi, rax
    cmp rdi, rsi
    jge .Lrt_128
    mov esi, 1
.Lrt_128:
    add rax, rsi
    mov QWORD PTR [rdx], rax
    cmp rsi, 1
    jne .Lrt_129
    movzx edi, BYTE PTR [rcx]
    call rt_letter_
    ret
.Lrt_129:
    mov rdi, rcx
    call rt_text_
    ret
"""),
    'rt_ord': ('.text', ('rt_nothing', 'rt_why_28_', 'rt_raise'), r"""rt_ord:
    test rdi, rdi
    jne .Lrt_136
    call rt_nothing
.Lrt_136:
    mov rdx, QWORD PTR [rdi]
    test rdx, rdx
    jne .Lrt_137
    lea rdi, rt_why_28_[rip]
    call rt_raise
.Lrt_137:
    mov rcx, QWORD PTR 8[rdi]
    movzx eax, BYTE PTR [rcx]
    cmp rdx, 1
    jle .Lrt_135
    test al, al
    jns .Lrt_135
    cmp al, -33
    ja .Lrt_141
    sal eax, 6
    mov dl, BYTE PTR 1[rcx]
    and eax, 1984
    jmp .Lrt_149
.Lrt_141:
    cmp al, -17
    ja .Lrt_142
    cmp rdx, 2
    je .Lrt_135
    movzx edx, BYTE PTR 1[rcx]
    sal eax, 12
    and eax, 61440
    sal edx, 6
    and edx, 4032
    or eax, edx
    mov dl, BYTE PTR 2[rcx]
.Lrt_149:
    and edx, 63
    jmp .Lrt_148
.Lrt_142:
    cmp rdx, 3
    jle .Lrt_135
    movzx edx, BYTE PTR 1[rcx]
    sal eax, 18
    and eax, 1835008
    sal edx, 12
    and edx, 258048
    or eax, edx
    mov dl, BYTE PTR 3[rcx]
    and edx, 63
    or eax, edx
    movzx edx, BYTE PTR 2[rcx]
    sal edx, 6
    and edx, 4032
.Lrt_148:
    or eax, edx
    cdqe
.Lrt_135:
    ret
"""),
    'rt_chr': ('.text', ('rt_why_27_', 'rt_raise', 'rt_letter_', 'rt_fresh_'), r"""rt_chr:
    sub rsp, 16
    cmp rdi, 1114111
    jbe .Lrt_151
    lea rdi, rt_why_27_[rip]
    call rt_raise
.Lrt_151:
    cmp rdi, 127
    jg .Lrt_152
    call rt_letter_
    jmp .Lrt_150
.Lrt_152:
    mov ecx, edi
    mov rax, rdi
    lea r8, 12[rsp]
    and ecx, 63
    sar rax, 6
    or ecx, -128
    cmp rdi, 2047
    jg .Lrt_154
    or eax, -64
    mov BYTE PTR 13[rsp], cl
    mov esi, 2
    mov BYTE PTR 12[rsp], al
    jmp .Lrt_157
.Lrt_154:
    mov rdx, rdi
    and eax, 63
    sar rdx, 12
    or eax, -128
    cmp rdi, 65535
    jg .Lrt_155
    or edx, -32
    mov BYTE PTR 13[rsp], al
    mov esi, 3
    mov BYTE PTR 12[rsp], dl
    mov BYTE PTR 14[rsp], cl
    jmp .Lrt_157
.Lrt_155:
    sar rdi, 18
    and edx, 63
    mov BYTE PTR 14[rsp], al
    mov esi, 4
    or edi, -16
    or edx, -128
    mov BYTE PTR 15[rsp], cl
    mov BYTE PTR 12[rsp], dil
    mov BYTE PTR 13[rsp], dl
.Lrt_157:
    mov rdi, r8
    call rt_fresh_
.Lrt_150:
    add rsp, 16
    ret
"""),
    'rt_ends_': ('.text', ('rt_why_26_', 'rt_raise'), r"""rt_ends_:
    mov rax, QWORD PTR rt_style[rip]
    cmp rax, 1
    ja .Lrt_159
    mov rax, QWORD PTR [rdi]
    test rax, rax
    jns .Lrt_160
    add rax, rdx
    mov ecx, 0
    cmovs rax, rcx
    mov QWORD PTR [rdi], rax
.Lrt_160:
    mov rax, QWORD PTR [rsi]
    test rax, rax
    jns .Lrt_161
    add rdx, rax
    jmp .Lrt_172
.Lrt_161:
    cmp rdx, rax
    jge .Lrt_162
.Lrt_172:
    mov QWORD PTR [rsi], rdx
.Lrt_162:
    mov rax, QWORD PTR [rsi]
    cmp QWORD PTR [rdi], rax
    jle .Lrt_158
    test rax, rax
    jns .Lrt_164
    xor eax, eax
    mov QWORD PTR [rsi], rax
    xor eax, eax
.Lrt_164:
    mov QWORD PTR [rdi], rax
    ret
.Lrt_159:
    cmp rax, 3
    jne .Lrt_166
    cmp QWORD PTR [rsi], rdx
    jle .Lrt_166
    mov QWORD PTR [rsi], rdx
.Lrt_166:
    mov rcx, QWORD PTR [rdi]
    test rcx, rcx
    js .Lrt_167
    mov rax, QWORD PTR [rsi]
    cmp rax, rdx
    jg .Lrt_167
    cmp rcx, rax
    jle .Lrt_158
.Lrt_167:
    lea rdi, rt_why_26_[rip]
    call rt_raise
.Lrt_158:
    ret
"""),
    'rt_text_part': ('.text', ('rt_nothing', 'rt_ends_', 'rt_text_'), r"""rt_text_part:
    push rbx
    sub rsp, 16
    mov QWORD PTR 8[rsp], rsi
    mov QWORD PTR [rsp], rdx
    test rdi, rdi
    jne .Lrt_174
    call rt_nothing
.Lrt_174:
    movabs rax, 9223372036854775807
    mov rdx, QWORD PTR [rdi]
    mov rbx, rdi
    cmp QWORD PTR [rsp], rax
    jne .Lrt_175
    mov QWORD PTR [rsp], rdx
.Lrt_175:
    mov rsi, rsp
    lea rdi, 8[rsp]
    call rt_ends_
    mov rdi, QWORD PTR 8[rsp]
    mov rsi, QWORD PTR [rsp]
    sub rsi, rdi
    add rdi, QWORD PTR 8[rbx]
    call rt_text_
    add rsp, 16
    pop rbx
    ret
"""),
    'rt_spot_': ('.text', ('rt_nothing',), r"""rt_spot_:
    mov rax, rdx
    test rdi, rdi
    je .Lrt_178
    test rsi, rsi
    je .Lrt_178
    mov rcx, QWORD PTR [rsi]
    mov r8, QWORD PTR [rdi]
    jmp .Lrt_179
.Lrt_178:
    call rt_nothing
.Lrt_182:
    inc rax
.Lrt_179:
    lea rdx, [rcx+rax]
    cmp r8, rdx
    jl .Lrt_186
    xor edx, edx
.Lrt_184:
    cmp rdx, rcx
    jl .Lrt_180
    jne .Lrt_182
    ret
.Lrt_180:
    mov r10, QWORD PTR 8[rdi]
    mov r9, QWORD PTR 8[rsi]
    add r10, rdx
    mov r11b, BYTE PTR [r9+rdx]
    cmp BYTE PTR [r10+rax], r11b
    jne .Lrt_182
    inc rdx
    jmp .Lrt_184
.Lrt_186:
    or rax, -1
    ret
"""),
    'rt_find': ('.text', ('rt_spot_',), r"""rt_find:
    xor edx, edx
    call rt_spot_
    ret
"""),
    'rt_text_has': ('.text', ('rt_spot_',), r"""rt_text_has:
    xor edx, edx
    call rt_spot_
    not rax
    shr rax, 63
    ret
"""),
    'rt_starts': ('.text', ('rt_nothing', 'rt_text_same'), r"""rt_starts:
    sub rsp, 16
    test rdi, rdi
    je .Lrt_194
    test rsi, rsi
    jne .Lrt_190
.Lrt_194:
    call rt_nothing
.Lrt_190:
    mov rax, QWORD PTR 8[rdi]
    mov rdx, QWORD PTR [rsi]
    mov QWORD PTR 8[rsp], rax
    xor eax, eax
    mov QWORD PTR [rsp], rdx
    cmp rdx, QWORD PTR [rdi]
    jg .Lrt_192
    mov rdi, rsp
    call rt_text_same
    test rax, rax
    setne al
    movzx eax, al
.Lrt_192:
    add rsp, 16
    ret
"""),
    'rt_ends': ('.text', ('rt_nothing', 'rt_text_same'), r"""rt_ends:
    sub rsp, 16
    test rdi, rdi
    je .Lrt_201
    test rsi, rsi
    jne .Lrt_197
.Lrt_201:
    call rt_nothing
.Lrt_197:
    mov rcx, QWORD PTR [rdi]
    mov rdx, QWORD PTR [rsi]
    mov rax, rcx
    mov QWORD PTR [rsp], rdx
    sub rax, rdx
    add rax, QWORD PTR 8[rdi]
    mov QWORD PTR 8[rsp], rax
    xor eax, eax
    cmp rdx, rcx
    jg .Lrt_199
    mov rdi, rsp
    call rt_text_same
    test rax, rax
    setne al
    movzx eax, al
.Lrt_199:
    add rsp, 16
    ret
"""),
    'rt_text_count': ('.text', ('rt_spot_',), r"""rt_text_count:
    push r12
    push rbp
    mov rbp, rdi
    push rbx
    mov rbx, rsi
    test rsi, rsi
    je .Lrt_204
    cmp QWORD PTR [rsi], 0
    jne .Lrt_204
    mov r12, QWORD PTR [rdi]
    inc r12
    jmp .Lrt_203
.Lrt_204:
    xor edx, edx
    mov rsi, rbx
    mov rdi, rbp
    xor r12d, r12d
    call rt_spot_
.Lrt_206:
    test rax, rax
    js .Lrt_203
    add rax, QWORD PTR [rbx]
    mov rsi, rbx
    mov rdi, rbp
    inc r12
    mov rdx, rax
    call rt_spot_
    jmp .Lrt_206
.Lrt_203:
    mov rax, r12
    pop rbx
    pop rbp
    pop r12
    ret
"""),
    'rt_change_': ('.text', ('rt_nothing', 'rt_fresh_'), r"""rt_change_:
    push rbp
    push rbx
    test rdi, rdi
    jne .Lrt_213
    call rt_nothing
.Lrt_213:
    mov rax, QWORD PTR 8[rdi]
    mov ebx, esi
    mov rsi, QWORD PTR [rdi]
    mov rbp, rdx
    mov rdi, rax
    call rt_fresh_
    movzx esi, bl
    xor ecx, ecx
    add esi, 25
.Lrt_214:
    cmp QWORD PTR [rax], rcx
    jle .Lrt_218
    mov rdi, QWORD PTR 8[rax]
    add rdi, rcx
    mov dl, BYTE PTR [rdi]
    cmp dl, bl
    jb .Lrt_215
    movzx r8d, dl
    cmp esi, r8d
    jl .Lrt_215
    add edx, ebp
    mov BYTE PTR [rdi], dl
.Lrt_215:
    inc rcx
    jmp .Lrt_214
.Lrt_218:
    pop rbx
    pop rbp
    ret
"""),
    'rt_upper': ('.text', ('rt_change_',), r"""rt_upper:
    mov rdx, -32
    mov esi, 97
    call rt_change_
    ret
"""),
    'rt_lower': ('.text', ('rt_change_',), r"""rt_lower:
    mov edx, 32
    mov esi, 65
    call rt_change_
    ret
"""),
    'rt_blank_': ('.text', (), r"""rt_blank_:
    lea eax, -9[rdi]
    cmp al, 4
    setbe al
    cmp dil, 32
    sete dl
    or eax, edx
    movzx eax, al
    ret
"""),
    'rt_strip': ('.text', ('rt_nothing', 'rt_blank_', 'rt_text_'), r"""rt_strip:
    test rdi, rdi
    jne .Lrt_223
    call rt_nothing
.Lrt_223:
    mov rsi, QWORD PTR [rdi]
    mov r9, QWORD PTR 8[rdi]
    xor ecx, ecx
.Lrt_224:
    lea r8, [r9+rcx]
    cmp rcx, rsi
    jge .Lrt_225
    movzx edi, BYTE PTR [r8]
    call rt_blank_
    test rax, rax
    je .Lrt_227
    inc rcx
    jmp .Lrt_224
.Lrt_229:
    movzx edi, BYTE PTR -1[r9+rsi]
    call rt_blank_
    test rax, rax
    je .Lrt_225
    dec rsi
.Lrt_227:
    cmp rcx, rsi
    jl .Lrt_229
.Lrt_225:
    sub rsi, rcx
    mov rdi, r8
    call rt_text_
    ret
"""),
    'rt_repeat': ('.text', ('rt_nothing', 'rt_why_25_', 'rt_raise', 'rt_letters_', 'rt_text_'), r"""rt_repeat:
    push rbp
    push rbx
    test rdi, rdi
    jne .Lrt_231
    call rt_nothing
.Lrt_231:
    xor eax, eax
    test rsi, rsi
    mov rbp, rdi
    mov rdi, QWORD PTR [rdi]
    cmovns rax, rsi
    mov rbx, rax
    test rdi, rdi
    je .Lrt_232
    mov eax, 1
    sal rax, 40
    cqo
    idiv rdi
    cmp rbx, rax
    jle .Lrt_232
    lea rdi, rt_why_25_[rip]
    call rt_raise
.Lrt_232:
    imul rdi, rbx
    call rt_letters_
    xor edx, edx
.Lrt_233:
    mov rcx, QWORD PTR 0[rbp]
    cmp rbx, rdx
    je .Lrt_239
    mov rdi, rdx
    mov rsi, QWORD PTR 8[rbp]
    imul rdi, rcx
    add rdi, rax
    rep movsb
    inc rdx
    jmp .Lrt_233
.Lrt_239:
    imul rbx, rcx
    mov rdi, rax
    mov rsi, rbx
    call rt_text_
    pop rbx
    pop rbp
    ret
"""),
    'rt_text_back': ('.text', ('rt_nothing', 'rt_fresh_'), r"""rt_text_back:
    push rbx
    test rdi, rdi
    jne .Lrt_241
    call rt_nothing
.Lrt_241:
    mov rbx, rdi
    mov rdi, QWORD PTR 8[rdi]
    mov rsi, QWORD PTR [rbx]
    call rt_fresh_
    xor ecx, ecx
.Lrt_242:
    mov rdx, QWORD PTR [rbx]
    cmp rdx, rcx
    jle .Lrt_245
    mov rsi, QWORD PTR 8[rbx]
    dec rdx
    sub rdx, rcx
    mov sil, BYTE PTR [rsi+rdx]
    mov rdx, QWORD PTR 8[rax]
    mov BYTE PTR [rdx+rcx], sil
    inc rcx
    jmp .Lrt_242
.Lrt_245:
    pop rbx
    ret
"""),
    'rt_replace': ('.text', ('rt_nothing', 'rt_text_', 'rt_why_24_', 'rt_raise', 'rt_spot_', 'rt_join2'), r"""rt_replace:
    push r15
    push r14
    push r13
    push r12
    push rbp
    push rbx
    sub rsp, 24
    test rdx, rdx
    jne .Lrt_247
    call rt_nothing
.Lrt_247:
    mov r13, rdi
    mov r12, rsi
    xor edi, edi
    xor esi, esi
    mov r14, rdx
    call rt_text_
    mov rbx, rax
    test r12, r12
    je .Lrt_252
    cmp QWORD PTR [r12], 0
    je .Lrt_249
.Lrt_252:
    lea rax, 8[rsp]
    xor ebp, ebp
    mov QWORD PTR [rsp], rax
    jmp .Lrt_250
.Lrt_249:
    lea rdi, rt_why_24_[rip]
    call rt_raise
.Lrt_250:
    mov rdx, rbp
    mov rsi, r12
    mov rdi, r13
    call rt_spot_
    test rax, rax
    mov r15, rax
    mov rax, QWORD PTR 8[r13]
    js .Lrt_254
    mov rsi, QWORD PTR [rsp]
    mov rcx, r15
    add rax, rbp
    mov rdi, rbx
    sub rcx, rbp
    mov QWORD PTR 16[rsp], rax
    mov QWORD PTR 8[rsp], rcx
    call rt_join2
    mov rsi, r14
    mov rdi, rax
    call rt_join2
    add r15, QWORD PTR [r12]
    mov rbx, rax
    mov rbp, r15
    jmp .Lrt_250
.Lrt_254:
    mov rdx, QWORD PTR 0[r13]
    mov rsi, QWORD PTR [rsp]
    add rax, rbp
    mov rdi, rbx
    mov QWORD PTR 16[rsp], rax
    sub rdx, rbp
    mov QWORD PTR 8[rsp], rdx
    call rt_join2
    add rsp, 24
    pop rbx
    pop rbp
    pop r12
    pop r13
    pop r14
    pop r15
    ret
"""),
    'rt_digits': ('.text', ('rt_nothing',), r"""rt_digits:
    test rdi, rdi
    je .Lrt_256
    mov rcx, QWORD PTR [rdi]
    xor eax, eax
    jmp .Lrt_257
.Lrt_256:
    call rt_nothing
.Lrt_259:
    mov rdx, QWORD PTR 8[rdi]
    mov dl, BYTE PTR [rdx+rax]
    sub edx, 48
    cmp dl, 9
    ja .Lrt_260
    inc rax
.Lrt_257:
    cmp rcx, rax
    jg .Lrt_259
    xor eax, eax
    test rcx, rcx
    setg al
    ret
.Lrt_260:
    xor eax, eax
    ret
"""),
    'rt_alphas': ('.text', ('rt_nothing',), r"""rt_alphas:
    test rdi, rdi
    je .Lrt_262
    mov rcx, QWORD PTR [rdi]
    xor edx, edx
    jmp .Lrt_263
.Lrt_262:
    call rt_nothing
.Lrt_265:
    mov rax, QWORD PTR 8[rdi]
    mov al, BYTE PTR [rax+rdx]
    or eax, 32
    sub eax, 97
    cmp al, 25
    ja .Lrt_266
    inc rdx
.Lrt_263:
    cmp rcx, rdx
    jg .Lrt_265
    xor eax, eax
    test rcx, rcx
    setg al
    ret
.Lrt_266:
    xor eax, eax
    ret
"""),
    'rt_zero_': ('.text', ('rt_why_23_', 'rt_why_22_', 'rt_raise', 'rt_why_21_', 'rt_why_20_'), r"""rt_zero_:
    mov rax, QWORD PTR rt_style[rip]
    lea rdi, rt_why_23_[rip]
    cmp rax, 2
    je .Lrt_271
    cmp rax, 4
    jne .Lrt_269
    lea rdi, rt_why_22_[rip]
.Lrt_271:
    call rt_raise
.Lrt_269:
    lea rdi, rt_why_21_[rip]
    cmp rax, 5
    je .Lrt_271
    lea rdi, rt_why_20_[rip]
    jmp .Lrt_271
"""),
    'rt_wrong_': ('.text', ('rt_text_', 'rt_cat_', 'rt_join2', 'rt_raise'), r"""rt_wrong_:
    push rbp
    mov rbp, rsp
    push r13
    mov r13, rdi
    xor edi, edi
    push r12
    mov r12, rsi
    xor esi, esi
    push rbx
    mov rbx, rdx
    and rsp, -16
    call rt_text_
    mov rsi, r13
    mov rdi, rax
    call rt_cat_
    mov rsi, r12
    mov rdi, rax
    call rt_join2
    mov rsi, rbx
    mov rdi, rax
    call rt_cat_
    mov rdi, rax
    call rt_raise
"""),
    'rt_floordiv': ('.text', ('rt_zero_',), r"""rt_floordiv:
    test rsi, rsi
    jne .Lrt_275
    call rt_zero_
.Lrt_275:
    mov rax, rdi
    cmp rsi, -1
    jne .Lrt_276
    neg rax
    ret
.Lrt_276:
    cqo
    idiv rsi
    test rdx, rdx
    je .Lrt_274
    xor edx, edx
    xor rsi, rdi
    sets dl
    sub rax, rdx
.Lrt_274:
    ret
"""),
    'rt_floormod': ('.text', ('rt_zero_',), r"""rt_floormod:
    mov rax, rdi
    test rsi, rsi
    jne .Lrt_282
    call rt_zero_
.Lrt_282:
    xor edx, edx
    cmp rsi, -1
    je .Lrt_281
    cqo
    idiv rsi
    test rdx, rdx
    je .Lrt_281
    mov rax, rsi
    xor rax, rdx
    jns .Lrt_281
    add rdx, rsi
.Lrt_281:
    mov rax, rdx
    ret
"""),
    'rt_quo': ('.text', ('rt_zero_',), r"""rt_quo:
    mov rax, rdi
    test rsi, rsi
    jne .Lrt_289
    call rt_zero_
.Lrt_289:
    cmp rsi, -1
    jne .Lrt_290
    neg rax
    ret
.Lrt_290:
    cqo
    idiv rsi
    ret
"""),
    'rt_rem': ('.text', ('rt_zero_',), r"""rt_rem:
    mov rax, rdi
    test rsi, rsi
    jne .Lrt_293
    call rt_zero_
.Lrt_293:
    xor edx, edx
    cmp rsi, -1
    je .Lrt_292
    cqo
    idiv rsi
.Lrt_292:
    mov rax, rdx
    ret
"""),
    'rt_power': ('.text', ('rt_why_19_', 'rt_raise', 'rt_overflow'), r"""rt_power:
    mov eax, 1
    test rsi, rsi
    jns .Lrt_297
    lea rdi, rt_why_19_[rip]
    call rt_raise
.Lrt_305:
    test esi, 1
    jne .Lrt_318
.Lrt_298:
    sar rsi
    je .Lrt_317
    imul rdi, rdi
    jo .Lrt_304
.Lrt_297:
    test rsi, rsi
    jne .Lrt_305
    ret
.Lrt_318:
    imul rax, rdi
    jno .Lrt_298
.Lrt_304:
    call rt_overflow
.Lrt_317:
    ret
"""),
    'rt_left': ('.text', ('rt_why_18_', 'rt_raise', 'rt_overflow'), r"""rt_left:
    mov rax, QWORD PTR rt_style[rip]
    mov rcx, rsi
    cmp rax, 1
    jne .Lrt_320
    sal edi, cl
    movsx rax, edi
    ret
.Lrt_320:
    lea rdx, -2[rax]
    cmp rdx, 2
    jbe .Lrt_328
    test rsi, rsi
    jns .Lrt_323
    lea rdi, rt_why_18_[rip]
    call rt_raise
.Lrt_323:
    cmp rax, 5
    jne .Lrt_324
    xor eax, eax
    cmp rsi, 63
    jg .Lrt_319
.Lrt_328:
    mov rax, rdi
    sal rax, cl
    ret
.Lrt_324:
    test rdi, rdi
    je .Lrt_327
    cmp rsi, 62
    jg .Lrt_325
    mov rax, rdi
    sal rax, cl
    mov rdx, rax
    sar rdx, cl
    cmp rdx, rdi
    je .Lrt_319
.Lrt_325:
    call rt_overflow
.Lrt_327:
    xor eax, eax
.Lrt_319:
    ret
"""),
    'rt_right': ('.text', ('rt_why_17_', 'rt_raise'), r"""rt_right:
    cmp QWORD PTR rt_style[rip], 1
    mov rax, rdi
    jne .Lrt_330
    mov ecx, esi
    sar eax, cl
    cdqe
    ret
.Lrt_330:
    mov ecx, 63
    cmp rsi, rcx
    cmovle rcx, rsi
    sar rax, cl
    test rsi, rsi
    jns .Lrt_329
    lea rdi, rt_why_17_[rip]
    call rt_raise
.Lrt_329:
    ret
"""),
    'rt_divide': ('.text', ('rt_zero_',), r"""rt_divide:
    cmp QWORD PTR rt_style[rip], 0
    movq xmm2, rdi
    movq xmm0, rsi
    jne .Lrt_334
    xorps xmm1, xmm1
    ucomisd xmm0, xmm1
    jp .Lrt_334
    jne .Lrt_334
    call rt_zero_
.Lrt_334:
    movaps xmm3, xmm2
    divsd xmm3, xmm0
    movq rax, xmm3
    ret
"""),
    'rt_down_': ('.text', ('.Lrt_C10', '.Lrt_C11', '.Lrt_C12', '.Lrt_C9'), r"""rt_down_:
    movsd xmm1, QWORD PTR .Lrt_C10[rip]
    comisd xmm1, xmm0
    jbe .Lrt_353
    comisd xmm0, QWORD PTR .Lrt_C11[rip]
    jbe .Lrt_353
    cvttsd2si rax, xmm0
    cvtsi2sd xmm1, rax
    comisd xmm1, xmm0
    jbe .Lrt_354
    subsd xmm1, QWORD PTR .Lrt_C12[rip]
    jmp .Lrt_337
.Lrt_354:
    xorps xmm2, xmm2
    ucomisd xmm1, xmm2
    jp .Lrt_337
    jne .Lrt_337
    comisd xmm2, xmm0
    jbe .Lrt_337
    movsd xmm1, QWORD PTR .Lrt_C9[rip]
    jmp .Lrt_337
.Lrt_353:
    movaps xmm1, xmm0
.Lrt_337:
    movaps xmm0, xmm1
    ret
"""),
    'rt_floor': ('.text', ('rt_down_',), r"""rt_floor:
    movq xmm0, rdi
    call rt_down_
    movq rax, xmm0
    ret
"""),
    'rt_ceil': ('.text', ('.Lrt_C13', 'rt_down_'), r"""rt_ceil:
    push rbp
    movq xmm3, QWORD PTR .Lrt_C13[rip]
    movq xmm0, rdi
    xorps xmm0, xmm3
    mov rbp, rsp
    push r10
    call rt_down_
    pop r10
    pop rbp
    xorps xmm0, xmm3
    movq rax, xmm0
    ret
"""),
    'rt_fmod': ('.text', ('rt_zero_',), r"""rt_fmod:
    push rbp
    mov rbp, rsp
    and rsp, -16
    sub rsp, 16
    cmp QWORD PTR rt_style[rip], 0
    mov QWORD PTR 8[rsp], rdi
    fld QWORD PTR 8[rsp]
    mov QWORD PTR 8[rsp], rsi
    fld QWORD PTR 8[rsp]
    jne .Lrt_367
    xorps xmm0, xmm0
    movq xmm1, rsi
    mov dl, 0
    ucomisd xmm1, xmm0
    setnp al
    cmovne eax, edx
    test al, al
    je .Lrt_368
    fstp st(0)
    fstp st(0)
    call rt_zero_
.Lrt_367:
    fxch st(1)
    jmp .Lrt_359
.Lrt_368:
    fxch st(1)
.Lrt_359:
    1: fprem
    fnstsw ax
    test ah, 4
    jnz 1b
    fstp st(1)
    fstp QWORD PTR 8[rsp]
    mov rax, QWORD PTR 8[rsp]
    leave
    ret
"""),
    'rt_floormod_f': ('.text', ('rt_fmod',), r"""rt_floormod_f:
    push rbp
    mov rbp, rsp
    push rbx
    mov rbx, rsi
    and rsp, -16
    call rt_fmod
    xorps xmm1, xmm1
    movq xmm0, rax
    ucomisd xmm0, xmm1
    jp .Lrt_372
    je .Lrt_370
.Lrt_372:
    xorps xmm2, xmm2
    movq xmm1, rbx
    comisd xmm2, xmm0
    seta dl
    comisd xmm2, xmm1
    seta al
    cmp dl, al
    je .Lrt_370
    addsd xmm0, xmm1
.Lrt_370:
    mov rbx, QWORD PTR -8[rbp]
    movq rax, xmm0
    leave
    ret
"""),
    'rt_cut': ('.text', ('rt_ceil', 'rt_down_'), r"""rt_cut:
    movq xmm0, rdi
    xorps xmm1, xmm1
    comisd xmm1, xmm0
    jbe .Lrt_379
    call rt_ceil
    ret
.Lrt_379:
    call rt_down_
    movq rax, xmm0
    ret
"""),
    'rt_whole': ('.text', ('.Lrt_C15', '.Lrt_C16', 'rt_why_16_', 'rt_raise'), r"""rt_whole:
    movsd xmm1, QWORD PTR .Lrt_C15[rip]
    movq xmm0, rdi
    comisd xmm1, xmm0
    jbe .Lrt_381
    comisd xmm0, QWORD PTR .Lrt_C16[rip]
    jnb .Lrt_383
.Lrt_381:
    lea rdi, rt_why_16_[rip]
    call rt_raise
.Lrt_383:
    cvttsd2si rax, xmm0
    ret
"""),
    'rt_round': ('.text', ('.Lrt_C17', 'rt_down_', '.Lrt_C12', 'rt_whole'), r"""rt_round:
    movsd xmm4, QWORD PTR .Lrt_C17[rip]
    movq xmm0, rdi
    movq xmm3, rdi
    addsd xmm0, xmm4
    call rt_down_
    movaps xmm1, xmm0
    subsd xmm1, xmm3
    ucomisd xmm1, xmm4
    jp .Lrt_386
    jne .Lrt_386
    cvttsd2si rax, xmm0
    test al, 1
    je .Lrt_386
    subsd xmm0, QWORD PTR .Lrt_C12[rip]
.Lrt_386:
    movq rdi, xmm0
    call rt_whole
    ret
"""),
    'rt_round_up': ('.text', ('.Lrt_C13', 'rt_down_', '.Lrt_C17', 'rt_round', '.Lrt_C12', 'rt_whole'), r"""rt_round_up:
    push rbp
    mov rdx, QWORD PTR rt_style[rip]
    xorps xmm1, xmm1
    movq xmm0, QWORD PTR .Lrt_C13[rip]
    lea rax, -3[rdx]
    mov rbp, rsp
    and rax, -3
    push r10
    push rbx
    mov ebx, 1
.Lrt_395:
    movq xmm3, rdi
    test rax, rax
    jne .Lrt_393
    comisd xmm1, xmm3
    jbe .Lrt_393
    xorps xmm3, xmm0
    neg rbx
    movq rdi, xmm3
    jmp .Lrt_395
.Lrt_393:
    movaps xmm0, xmm3
    mov cl, 0
    call rt_down_
    movsd xmm1, QWORD PTR .Lrt_C17[rip]
    subsd xmm3, xmm0
    ucomisd xmm3, QWORD PTR .Lrt_C17[rip]
    setnp al
    cmovne eax, ecx
    test al, al
    je .Lrt_396
    cmp rdx, 4
    jne .Lrt_396
    call rt_round
    jmp .Lrt_397
.Lrt_396:
    comisd xmm3, xmm1
    jb .Lrt_398
    addsd xmm0, QWORD PTR .Lrt_C12[rip]
.Lrt_398:
    movq rdi, xmm0
    call rt_whole
.Lrt_397:
    imul rax, rbx
    pop rbx
    pop r10
    pop rbp
    ret
"""),
    'rt_sqrt': ('.text', ('rt_why_15_', 'rt_raise'), r"""rt_sqrt:
    movq xmm0, rdi
    xorps xmm2, xmm2
    comisd xmm2, xmm0
    jbe .Lrt_410
    cmp QWORD PTR rt_style[rip], 0
    jne .Lrt_410
    lea rdi, rt_why_15_[rip]
    call rt_raise
.Lrt_410:
    sqrtsd xmm0, xmm0
    movq rax, xmm0
    ret
"""),
    'rt_pow': ('.text', ('rt_down_', '.Lrt_C19', '.Lrt_C20', '.Lrt_C13', '.Lrt_C12', 'rt_why_14_', 'rt_raise', '.Lrt_C21', '.Lrt_C22'), r"""rt_pow:
    lea r10, 8[rsp]
    and rsp, -16
    movq xmm0, rsi
    push QWORD PTR -8[r10]
    movq xmm4, rsi
    movq xmm3, rdi
    push rbp
    mov rbp, rsp
    push r10
    sub rsp, 24
    call rt_down_
    ucomisd xmm0, xmm4
    jp .Lrt_414
    jne .Lrt_414
    movsd xmm0, QWORD PTR .Lrt_C19[rip]
    comisd xmm0, xmm4
    jbe .Lrt_454
    comisd xmm4, QWORD PTR .Lrt_C20[rip]
    jbe .Lrt_455
    xorps xmm0, xmm0
    mov QWORD PTR -24[rbp], rdi
    fld QWORD PTR -24[rbp]
    comisd xmm0, xmm4
    jbe .Lrt_456
    movq xmm0, rsi
    xorps xmm0, XMMWORD PTR .Lrt_C13[rip]
    cvttsd2si rax, xmm0
.Lrt_423:
    fld1
    fld st(0)
    jmp .Lrt_422
.Lrt_456:
    cvttsd2si rax, xmm4
    jmp .Lrt_423
.Lrt_425:
    test al, 1
    je .Lrt_462
    fxch st(1)
    fmul st, st(2)
    fxch st(1)
    fxch st(2)
    jmp .Lrt_424
.Lrt_462:
    fxch st(2)
.Lrt_424:
    fmul st, st(0)
    fxch st(2)
    sar rax
.Lrt_422:
    test rax, rax
    jne .Lrt_425
    fstp st(2)
    fxch st(1)
    xorps xmm0, xmm0
    comisd xmm0, xmm4
    jbe .Lrt_463
    fdivrp st(1), st
    jmp .Lrt_426
.Lrt_463:
    fstp st(0)
.Lrt_426:
    fstp QWORD PTR -24[rbp]
    jmp .Lrt_460
.Lrt_414:
    xorps xmm0, xmm0
    ucomisd xmm3, xmm0
    jp .Lrt_429
    jne .Lrt_429
    comisd xmm4, xmm0
    ja .Lrt_431
.Lrt_437:
    movsd xmm0, QWORD PTR .Lrt_C12[rip]
    xorps xmm1, xmm1
    divsd xmm0, xmm1
    jmp .Lrt_431
.Lrt_454:
    xorps xmm0, xmm0
    ucomisd xmm3, xmm0
    jp .Lrt_429
    jne .Lrt_429
    xorps xmm0, xmm0
.Lrt_431:
    movq rax, xmm0
    jmp .Lrt_413
.Lrt_455:
    xorps xmm0, xmm0
    ucomisd xmm3, xmm0
    jnp .Lrt_461
.Lrt_429:
    xorps xmm1, xmm1
    comisd xmm1, xmm3
    jbe .Lrt_457
    cmp QWORD PTR rt_style[rip], 0
    jne .Lrt_434
    lea rdi, rt_why_14_[rip]
    call rt_raise
.Lrt_434:
    divsd xmm1, xmm1
    movq rax, xmm1
    jmp .Lrt_413
.Lrt_457:
    movsd QWORD PTR -24[rbp], xmm3
    fld QWORD PTR -24[rbp]
    movsd QWORD PTR -24[rbp], xmm4
    fld QWORD PTR -24[rbp]
    fxch st(1)
    fyl2x
    fld DWORD PTR .Lrt_C21[rip]
    fxch st(1)
    fcomi st, st(1)
    fstp st(1)
    jbe .Lrt_458
    fstp st(0)
    movsd xmm0, QWORD PTR .Lrt_C12[rip]
    divsd xmm0, xmm1
    movq rax, xmm0
    jmp .Lrt_413
.Lrt_458:
    fld DWORD PTR .Lrt_C22[rip]
    xor eax, eax
    fcomip st, st(1)
    ja .Lrt_464
    fld st(0)
    frndint
    fsub st(1), st
    fxch
    f2xm1
    fld1
    faddp
    fscale
    fstp st(1)
    fstp QWORD PTR -24[rbp]
.Lrt_460:
    mov rax, QWORD PTR -24[rbp]
    jmp .Lrt_413
.Lrt_461:
    jne .Lrt_429
    jmp .Lrt_437
.Lrt_464:
    fstp st(0)
.Lrt_413:
    add rsp, 24
    pop r10
    pop rbp
    lea rsp, -8[r10]
    ret
"""),
    'rt_times_': ('.text', (), r"""rt_times_:
    mov rcx, rdi
    movsx rdi, DWORD PTR 520[rdi]
    xor r8d, r8d
    xor eax, eax
    mov esi, esi
    mov r9d, 1000000000
.Lrt_466:
    cmp edi, r8d
    jle .Lrt_472
    mov edx, DWORD PTR [rcx+r8*4]
    imul rdx, rsi
    add rax, rdx
    xor edx, edx
    div r9
    mov DWORD PTR [rcx+r8*4], edx
    inc r8
    jmp .Lrt_466
.Lrt_472:
    test rax, rax
    je .Lrt_465
    lea edx, 1[rdi]
    mov DWORD PTR 520[rcx], edx
    mov DWORD PTR [rcx+rdi*4], eax
.Lrt_465:
    ret
"""),
    'rt_exact_': ('.text', ('rt_times_',), r"""rt_exact_:
    push r12
    movq rax, xmm0
    mov r11, rsi
    mov r10d, 1
    movabs rcx, 4503599627370495
    push rbp
    mov rdx, rax
    push rbx
    shr rdx, 52
    and rax, rcx
    mov rbx, rdi
    sub rsp, 528
    and edx, 2047
    je .Lrt_474
    mov r10d, edx
    bts rax, 52
.Lrt_474:
    xor edx, edx
    sub r10d, 1075
    xor ecx, ecx
    mov esi, 1000000000
    mov DWORD PTR 520[rsp], edx
    xor edx, edx
.Lrt_475:
    test rax, rax
    je .Lrt_499
    xor edx, edx
    div rsi
    mov DWORD PTR [rsp+rcx*4], edx
    inc rcx
    mov dl, 1
    jmp .Lrt_475
.Lrt_499:
    test dl, dl
    je .Lrt_477
    mov DWORD PTR 520[rsp], ecx
.Lrt_477:
    test r10d, r10d
    jle .Lrt_488
    mov r12d, 1
.Lrt_479:
    mov ebp, 29
    mov esi, r12d
    mov rdi, rsp
    cmp r10d, ebp
    cmovle ebp, r10d
    mov ecx, ebp
    sub r10d, ebp
    sal esi, cl
    call rt_times_
    test r10d, r10d
    jg .Lrt_479
    xor r10d, r10d
    jmp .Lrt_480
.Lrt_488:
    mov ebp, r10d
    mov r12, rsp
.Lrt_478:
    test ebp, ebp
    je .Lrt_500
    mov esi, 5
    mov rdi, r12
    inc ebp
    call rt_times_
    jmp .Lrt_478
.Lrt_500:
    neg r10d
.Lrt_480:
    mov eax, DWORD PTR 520[rsp]
    xor r8d, r8d
    mov r9d, 10
    lea ecx, -1[rax]
    movsx rcx, ecx
.Lrt_482:
    test ecx, ecx
    js .Lrt_486
    mov ebp, DWORD PTR [rsp+rcx*4]
    mov edi, 9
    mov esi, 100000000
.Lrt_485:
    mov eax, ebp
    xor edx, edx
    div esi
    xor edx, edx
    div r9d
    add edx, 48
    test r8d, r8d
    jne .Lrt_490
    cmp dl, 48
    je .Lrt_489
.Lrt_490:
    movsx rax, r8d
    inc r8d
    mov BYTE PTR [rbx+rax], dl
    jmp .Lrt_483
.Lrt_489:
    xor r8d, r8d
.Lrt_483:
    mov eax, esi
    xor edx, edx
    div r9d
    mov esi, eax
    dec edi
    jne .Lrt_485
    dec rcx
    jmp .Lrt_482
.Lrt_486:
    mov eax, r8d
    sub eax, r10d
    mov DWORD PTR [r11], eax
    add rsp, 528
    mov eax, r8d
    pop rbx
    pop rbp
    pop r12
    ret
"""),
    'rt_cut_': ('.text', (), r"""rt_cut_:
    mov eax, edx
    test edx, edx
    js .Lrt_512
    cmp edx, esi
    jge .Lrt_513
    movsx rdx, edx
    cmp BYTE PTR [rdi+rdx], 53
    jne .Lrt_503
    lea r8d, 1[rax]
    xor r9d, r9d
    movsx r8, r8d
.Lrt_504:
    cmp esi, r8d
    jle .Lrt_514
    test r9d, r9d
    jne .Lrt_509
    xor r9d, r9d
    cmp BYTE PTR [rdi+r8], 48
    setne r9b
    inc r8
    jmp .Lrt_504
.Lrt_514:
    test r9d, r9d
    jne .Lrt_509
    test eax, eax
    je .Lrt_518
    test BYTE PTR -1[rdi+rdx], 1
    je .Lrt_518
.Lrt_509:
    mov eax, edx
    test edx, edx
    je .Lrt_511
    dec rdx
    cmp BYTE PTR [rdi+rdx], 57
    je .Lrt_509
    movsx rdx, eax
    inc BYTE PTR -1[rdi+rdx]
    ret
.Lrt_511:
    mov BYTE PTR [rdi], 49
    mov eax, 1
    inc DWORD PTR [rcx]
    ret
.Lrt_512:
    xor eax, eax
    ret
.Lrt_513:
    mov eax, esi
    ret
.Lrt_503:
    ja .Lrt_509
.Lrt_518:
    ret
"""),
    'rt_parse_': ('.text', ('.Lrt_C24', '.Lrt_C23'), r"""rt_parse_:
    push rbp
    mov r8, rsi
    mov r11, rdx
    mov rbp, rsp
    push r15
    push r14
    push r13
    push r12
    push rbx
    and rsp, -16
    test rsi, rsi
    jle .Lrt_550
    mov al, BYTE PTR [rdi]
    lea edx, -43[rax]
    and dl, -3
    jne .Lrt_550
    xor r10d, r10d
    cmp al, 45
    mov eax, 1
    sete r10b
    jmp .Lrt_527
.Lrt_550:
    xor r10d, r10d
    xor eax, eax
.Lrt_527:
    mov r14d, 2
    xor ecx, ecx
    xor esi, esi
    xor r9d, r9d
    xor edx, edx
    xor r13d, r13d
.Lrt_528:
    mov r12d, ecx
    movsx rbx, ecx
    xor r12d, 1
    movsx r12, r12d
.Lrt_533:
    cmp rax, r8
    jge .Lrt_531
    movzx ecx, BYTE PTR [rdi+rax]
    lea r15d, -48[rcx]
    cmp r15b, 9
    ja .Lrt_569
    cmp r13, 18
    jg .Lrt_529
    imul rsi, rsi, 10
    lea rsi, -48[rsi+rcx]
    cmp rsi, 1
    sbb r13, -1
    sub rdx, rbx
    jmp .Lrt_530
.Lrt_529:
    add rdx, r12
.Lrt_530:
    inc rax
    mov r9d, 1
    jmp .Lrt_533
.Lrt_569:
    dec r14d
    je .Lrt_531
    cmp cl, 46
    jne .Lrt_531
    inc rax
    mov r14d, 1
    mov ecx, 1
    jmp .Lrt_528
.Lrt_531:
    xor ecx, ecx
    test r9, r9
    cmovne rcx, rax
    mov QWORD PTR [r11], rcx
    je .Lrt_535
    lea rcx, 1[rax]
    cmp rcx, r8
    jge .Lrt_535
    mov bl, BYTE PTR [rdi+rax]
    or ebx, 32
    cmp bl, 101
    jne .Lrt_535
    mov bl, BYTE PTR [rdi+rcx]
    lea r12d, -43[rbx]
    and r12b, -3
    jne .Lrt_536
    lea rcx, 2[rax]
    cmp bl, 45
    mov rax, -1
    cmove r9, rax
    cmp r8, rcx
    jle .Lrt_535
.Lrt_536:
    mov al, BYTE PTR [rdi+rcx]
    sub eax, 48
    cmp al, 9
    ja .Lrt_535
    xor eax, eax
.Lrt_538:
    cmp rcx, r8
    jge .Lrt_540
    movzx ebx, BYTE PTR [rdi+rcx]
    lea r12d, -48[rbx]
    cmp r12b, 9
    ja .Lrt_540
    cmp rax, 9998
    jg .Lrt_539
    imul rax, rax, 10
    lea rax, -48[rax+rbx]
.Lrt_539:
    inc rcx
    jmp .Lrt_538
.Lrt_540:
    imul rax, r9
    mov QWORD PTR [r11], rcx
    add rdx, rax
.Lrt_535:
    mov QWORD PTR -8[rsp], rsi
    fild QWORD PTR -8[rsp]
    test rsi, rsi
    jns .Lrt_542
    fadd DWORD PTR .Lrt_C24[rip]
.Lrt_542:
    fld1
    mov rax, rdx
    fld DWORD PTR .Lrt_C23[rip]
    neg rax
    cmovs rax, rdx
.Lrt_543:
    test rax, rax
    je .Lrt_570
    test al, 1
    je .Lrt_544
    fmul st(1), st
.Lrt_544:
    fmul st, st(0)
    sar rax
    jmp .Lrt_543
.Lrt_570:
    fstp st(0)
    test rsi, rsi
    je .Lrt_571
    test rdx, rdx
    jns .Lrt_547
    fdivp st(1), st
    jmp .Lrt_546
.Lrt_547:
    fmulp st(1), st
    jmp .Lrt_546
.Lrt_571:
    fstp st(0)
.Lrt_546:
    test r10d, r10d
    je .Lrt_548
    fchs
.Lrt_548:
    fstp QWORD PTR -8[rsp]
    movsd xmm0, QWORD PTR -8[rsp]
    lea rsp, -40[rbp]
    pop rbx
    pop r12
    pop r13
    pop r14
    pop r15
    pop rbp
    ret
"""),
    'rt_add_': ('.text', (), r"""rt_add_:
    movsx rax, DWORD PTR 400[rdi]
    cmp eax, 399
    jg .Lrt_572
    lea edx, 1[rax]
    mov DWORD PTR 400[rdi], edx
    mov BYTE PTR [rdi+rax], sil
.Lrt_572:
    ret
"""),
    'rt_adds_': ('.text', ('rt_add_',), r"""rt_adds_:
    mov rcx, rsi
.Lrt_575:
    movzx esi, BYTE PTR [rcx]
    test sil, sil
    je .Lrt_577
    inc rcx
    call rt_add_
    jmp .Lrt_575
.Lrt_577:
    ret
"""),
    'rt_whole_': ('.text', ('rt_add_',), r"""rt_whole_:
    mov r8, rdi
    mov rdi, rsi
    sub rsp, 32
    mov r9d, 1
    neg rdi
    lea r10, 11[rsp]
    mov r11d, 10
    cmovs rdi, rsi
.Lrt_580:
    mov rax, rdi
    xor edx, edx
    mov rcx, r9
    div r11
    add edx, 48
    mov BYTE PTR [r10+r9], dl
    mov rdx, rdi
    lea r9, 1[r9]
    mov rdi, rax
    cmp rdx, 9
    ja .Lrt_580
    test rsi, rsi
    jns .Lrt_581
    mov esi, 45
    mov rdi, r8
    call rt_add_
.Lrt_581:
    movsx rcx, ecx
.Lrt_582:
    movzx esi, BYTE PTR [r10+rcx]
    mov rdi, r8
    dec rcx
    call rt_add_
    test ecx, ecx
    jne .Lrt_582
    add rsp, 32
    ret
"""),
    'rt_plain_': ('.text', ('rt_add_',), r"""rt_plain_:
    mov r9, rsi
    mov r10d, edx
    test ecx, ecx
    jg .Lrt_587
    mov esi, 48
    call rt_add_
.Lrt_587:
    xor r11d, r11d
.Lrt_588:
    cmp ecx, r11d
    jle .Lrt_606
    mov esi, 48
    cmp r10d, r11d
    jle .Lrt_589
    movzx esi, BYTE PTR [r9+r11]
.Lrt_589:
    call rt_add_
    inc r11
    jmp .Lrt_588
.Lrt_606:
    test r8d, r8d
    jns .Lrt_591
    xor r8d, r8d
    cmp ecx, r10d
    jge .Lrt_592
    mov r8d, r10d
    sub r8d, ecx
    jmp .Lrt_593
.Lrt_591:
    je .Lrt_592
.Lrt_593:
    mov esi, 46
    call rt_add_
.Lrt_592:
    movsx rax, ecx
    add r8d, ecx
    add r9, rax
.Lrt_594:
    cmp ecx, r8d
    je .Lrt_607
    cmp r10d, ecx
    jle .Lrt_599
    test ecx, ecx
    js .Lrt_599
    movzx esi, BYTE PTR [r9]
    jmp .Lrt_595
.Lrt_599:
    mov esi, 48
.Lrt_595:
    call rt_add_
    inc r9
    inc ecx
    jmp .Lrt_594
.Lrt_607:
    ret
"""),
    'rt_shortest_': ('.text', ('rt_exact_', 'rt_cut_', 'rt_add_', 'rt_whole_', 'rt_parse_'), r"""rt_shortest_:
    lea r10, 8[rsp]
    and rsp, -16
    movaps xmm1, xmm0
    push QWORD PTR -8[r10]
    push rbp
    mov rbp, rsp
    push r15
    push r14
    lea r15, -1648[rbp]
    lea r14, -848[rbp]
    push r13
    push r12
    xor r12d, r12d
    push r10
    push rbx
    sub rsp, 2064
    mov QWORD PTR -2104[rbp], rdi
    mov rdi, r15
    mov QWORD PTR -2112[rbp], rsi
    lea rsi, -2072[rbp]
    call rt_exact_
    cmp QWORD PTR rt_style[rip], 2
    sete r12b
    mov r13d, eax
    inc r12d
.Lrt_625:
    mov eax, DWORD PTR -2072[rbp]
    mov DWORD PTR -2068[rbp], eax
    xor eax, eax
.Lrt_610:
    cmp r13d, eax
    jle .Lrt_628
    cmp eax, 799
    jg .Lrt_628
    mov dl, BYTE PTR [r15+rax]
    mov BYTE PTR [r14+rax], dl
    inc rax
    jmp .Lrt_610
.Lrt_628:
    cmp r12d, r13d
    mov edx, r13d
    lea rcx, -2068[rbp]
    mov rdi, r14
    cmovle edx, r12d
    mov esi, r13d
    call rt_cut_
    lea rdi, -2052[rbp]
    mov ecx, 101
    mov DWORD PTR -2092[rbp], eax
    xor eax, eax
    rep stosd
    lea rax, -2052[rbp]
    mov QWORD PTR -2088[rbp], rax
.Lrt_613:
    cmp DWORD PTR -2092[rbp], ecx
    jle .Lrt_635
    movzx esi, BYTE PTR [r14+rcx]
    mov rdi, QWORD PTR -2088[rbp]
    inc rcx
    call rt_add_
    jmp .Lrt_613
.Lrt_635:
    mov rdi, QWORD PTR -2088[rbp]
    mov esi, 101
    call rt_add_
    mov ebx, DWORD PTR -2068[rbp]
    mov eax, DWORD PTR -2092[rbp]
    mov rdi, QWORD PTR -2088[rbp]
    mov esi, ebx
    sub esi, eax
    movsx rsi, esi
    call rt_whole_
    cmp r12d, 16
    jg .Lrt_618
    cmp r12d, r13d
    jl .Lrt_615
.Lrt_618:
    movsx rax, DWORD PTR -2092[rbp]
    jmp .Lrt_617
.Lrt_615:
    movsx rsi, DWORD PTR -1652[rbp]
    mov rdi, QWORD PTR -2088[rbp]
    lea rdx, -2064[rbp]
    call rt_parse_
    ucomisd xmm0, xmm1
    jp .Lrt_620
    jne .Lrt_620
    jmp .Lrt_618
.Lrt_636:
    cmp BYTE PTR -1[r14+rax], 48
    lea rdx, -1[rax]
    jne .Lrt_621
    mov rax, rdx
.Lrt_617:
    test eax, eax
    jne .Lrt_636
.Lrt_621:
    xor edx, edx
.Lrt_622:
    cmp eax, edx
    jle .Lrt_637
    mov sil, BYTE PTR [r14+rdx]
    mov rcx, QWORD PTR -2104[rbp]
    mov BYTE PTR [rcx+rdx], sil
    inc rdx
    jmp .Lrt_622
.Lrt_620:
    inc r12d
    jmp .Lrt_625
.Lrt_637:
    test eax, eax
    mov edx, 1
    mov rcx, QWORD PTR -2112[rbp]
    cmove ebx, edx
    mov DWORD PTR [rcx], ebx
    add rsp, 2064
    pop rbx
    pop r10
    pop r12
    pop r13
    pop r14
    pop r15
    pop rbp
    lea rsp, -8[r10]
    ret
"""),
    '.Lrt_C25': ('.rodata', (), r""".Lrt_C25:
    .string "nan"
"""),
    '.Lrt_C26': ('.rodata', (), r""".Lrt_C26:
    .string "NaN"
"""),
    '.Lrt_C27': ('.rodata', (), r""".Lrt_C27:
    .string "Infinity"
"""),
    '.Lrt_C28': ('.rodata', (), r""".Lrt_C28:
    .string "inf"
"""),
    '.Lrt_C29': ('.rodata', (), r""".Lrt_C29:
    .string "+Inf"
"""),
    'rt_real_': ('.text', ('.Lrt_C26', '.Lrt_C25', 'rt_add_', '.Lrt_C13', '.Lrt_C30', '.Lrt_C27', '.Lrt_C29', '.Lrt_C28', 'rt_adds_', 'rt_exact_', 'rt_cut_', 'rt_shortest_', 'rt_LOW_13_', 'rt_HIGH_12_', 'rt_whole_', 'rt_plain_'), r"""rt_real_:
    lea r10, 8[rsp]
    and rsp, -16
    push QWORD PTR -8[r10]
    push rbp
    mov rbp, rsp
    push r14
    push r13
    push r12
    mov r12, rdi
    push r10
    push rbx
    sub rsp, 824
    ucomisd xmm0, xmm0
    mov rbx, QWORD PTR rt_style[rip]
    jnp .Lrt_715
    test rbx, rbx
    je .Lrt_678
    lea rsi, .Lrt_C26[rip]
    cmp rbx, 3
    jne .Lrt_651
.Lrt_678:
    lea rsi, .Lrt_C25[rip]
    jmp .Lrt_651
.Lrt_715:
    movq rax, xmm0
    test rax, rax
    jns .Lrt_644
    cmp rbx, 1
    jne .Lrt_679
    xorps xmm1, xmm1
    mov dl, 1
    ucomisd xmm0, xmm1
    setp al
    cmovne eax, edx
    test al, al
    je .Lrt_645
.Lrt_679:
    mov esi, 45
    mov rdi, r12
    call rt_add_
.Lrt_644:
    xorps xmm1, xmm1
    comisd xmm1, xmm0
    jbe .Lrt_647
    xorps xmm0, XMMWORD PTR .Lrt_C13[rip]
.Lrt_647:
    comisd xmm0, QWORD PTR .Lrt_C30[rip]
    jbe .Lrt_716
    test rbx, rbx
    je .Lrt_672
    cmp rbx, 3
    je .Lrt_672
    cmp rbx, 5
    lea rsi, .Lrt_C27[rip]
    lea rax, .Lrt_C29[rip]
    cmove rsi, rax
    jmp .Lrt_651
.Lrt_672:
    lea rsi, .Lrt_C28[rip]
.Lrt_651:
    mov rdi, r12
    call rt_adds_
    jmp .Lrt_638
.Lrt_716:
    cmp rbx, 3
    jne .Lrt_645
    lea r14, -852[rbp]
    lea r13, -848[rbp]
    mov rsi, r14
    mov rdi, r13
    call rt_exact_
    mov rcx, r14
    mov edx, 6
    mov rdi, r13
    mov esi, eax
    call rt_cut_
    cdqe
.Lrt_653:
    mov r9d, eax
    test eax, eax
    je .Lrt_655
    dec rax
    cmp BYTE PTR 0[r13+rax], 48
    je .Lrt_653
    mov ecx, DWORD PTR -852[rbp]
    jmp .Lrt_656
.Lrt_655:
    mov DWORD PTR -852[rbp], 1
    mov ecx, 1
    jmp .Lrt_657
.Lrt_645:
    lea rsi, -852[rbp]
    lea rdi, -848[rbp]
    call rt_shortest_
    mov ecx, DWORD PTR -852[rbp]
    mov r9d, eax
    test eax, eax
    je .Lrt_657
.Lrt_656:
    lea rax, rt_LOW_13_[rip]
    movsx eax, BYTE PTR [rax+rbx]
    cmp eax, ecx
    jge .Lrt_658
    lea rax, rt_HIGH_12_[rip]
    movsx eax, BYTE PTR [rax+rbx]
    cmp eax, ecx
    jge .Lrt_657
.Lrt_658:
    movzx esi, BYTE PTR -848[rbp]
    cmp rbx, 2
    mov rdi, r12
    lea r8d, -1[rcx]
    sete r11b
    call rt_add_
    cmp r9d, 1
    jg .Lrt_682
    test r11b, r11b
    je .Lrt_659
.Lrt_682:
    mov esi, 46
    mov rdi, r12
    call rt_add_
.Lrt_659:
    xor r10d, r10d
    lea r13, -848[rbp]
.Lrt_661:
    inc r10
    cmp r9d, r10d
    jle .Lrt_718
    movzx esi, BYTE PTR [r10+r13]
    mov rdi, r12
    call rt_add_
    jmp .Lrt_661
.Lrt_718:
    dec r9d
    jne .Lrt_663
    test r11b, r11b
    je .Lrt_663
    mov esi, 48
    mov rdi, r12
    call rt_add_
    jmp .Lrt_664
.Lrt_663:
    lea rax, -2[rbx]
    mov esi, 101
    test rax, -3
    jne .Lrt_665
.Lrt_664:
    mov esi, 69
.Lrt_665:
    mov rdi, r12
    call rt_add_
    test r8d, r8d
    jns .Lrt_666
    mov esi, 45
    mov r8d, 1
    call rt_add_
    sub r8d, ecx
    jmp .Lrt_667
.Lrt_666:
    cmp rbx, 2
    je .Lrt_668
    mov esi, 43
    call rt_add_
.Lrt_667:
    dec rbx
    cmp rbx, 1
    jbe .Lrt_668
    cmp r8d, 9
    jg .Lrt_668
    mov esi, 48
    mov rdi, r12
    call rt_add_
.Lrt_668:
    movsx rsi, r8d
    mov rdi, r12
    call rt_whole_
    jmp .Lrt_638
.Lrt_657:
    or r8d, -1
    test rbx, -3
    jne .Lrt_670
    xor r8d, r8d
    cmp ecx, r9d
    setge r8b
    lea r8d, -1[r8+r8]
.Lrt_670:
    lea rsi, -848[rbp]
    mov edx, r9d
    mov rdi, r12
    call rt_plain_
.Lrt_638:
    add rsp, 824
    pop rbx
    pop r10
    pop r12
    pop r13
    pop r14
    pop rbp
    lea rsp, -8[r10]
    ret
"""),
    'rt_fixed': ('.text', ('rt_real_', '.Lrt_C13', 'rt_shortest_', 'rt_exact_', 'rt_cut_', 'rt_add_', 'rt_plain_', 'rt_fresh_'), r"""rt_fixed:
    lea r10, 8[rsp]
    and rsp, -16
    xor eax, eax
    mov ecx, 101
    push QWORD PTR -8[r10]
    push rbp
    mov rbp, rsp
    push r15
    push r14
    push r13
    mov r13, rdi
    lea rdi, -1252[rbp]
    push r12
    movq xmm0, r13
    push r10
    push rbx
    sub rsp, 1232
    ucomisd xmm0, xmm0
    rep stosd
    lea rax, -1252[rbp]
    mov QWORD PTR -1272[rbp], rax
    jp .Lrt_720
    movq xmm2, r13
    xorps xmm1, xmm1
    subsd xmm2, xmm0
    ucomisd xmm2, xmm1
    jp .Lrt_720
    je .Lrt_721
.Lrt_720:
    mov rdi, QWORD PTR -1272[rbp]
    call rt_real_
    jmp .Lrt_747
.Lrt_721:
    mov r14, QWORD PTR rt_style[rip]
    mov r12, rsi
    lea r15, -1256[rbp]
    lea rbx, -848[rbp]
    cmp r14, 2
    jne .Lrt_724
    comisd xmm1, xmm0
    jbe .Lrt_725
    xorps xmm0, XMMWORD PTR .Lrt_C13[rip]
.Lrt_725:
    mov rsi, r15
    mov rdi, rbx
    call rt_shortest_
    jmp .Lrt_746
.Lrt_724:
    mov rsi, r15
    mov rdi, rbx
    call rt_exact_
.Lrt_746:
    mov edx, DWORD PTR -1256[rbp]
    mov esi, eax
    lea rax, -1[r14]
    add edx, r12d
    cmp rax, 1
    ja .Lrt_728
    test edx, edx
    js .Lrt_731
    cmp esi, edx
    jle .Lrt_729
    movsx rax, edx
    cmp BYTE PTR -848[rbp+rax], 53
    jne .Lrt_729
    mov BYTE PTR -848[rbp+rax], 54
    jmp .Lrt_729
.Lrt_728:
    test edx, edx
    jns .Lrt_729
.Lrt_731:
    xor eax, eax
    xor r9d, r9d
    mov DWORD PTR -1256[rbp], eax
    jmp .Lrt_730
.Lrt_729:
    mov rcx, r15
    mov rdi, rbx
    call rt_cut_
    mov r9d, eax
    test eax, eax
    je .Lrt_731
.Lrt_730:
    test r13, r13
    jns .Lrt_732
    dec r14
    jne .Lrt_735
    test r9d, r9d
    je .Lrt_732
.Lrt_735:
    mov rdi, QWORD PTR -1272[rbp]
    mov esi, 45
    call rt_add_
.Lrt_732:
    mov ecx, DWORD PTR -1256[rbp]
    mov r8d, r12d
    mov edx, r9d
    mov rsi, rbx
    mov rdi, QWORD PTR -1272[rbp]
    call rt_plain_
.Lrt_747:
    movsx rsi, DWORD PTR -852[rbp]
    mov rdi, QWORD PTR -1272[rbp]
    call rt_fresh_
    add rsp, 1232
    pop rbx
    pop r10
    pop r12
    pop r13
    pop r14
    pop r15
    pop rbp
    lea rsp, -8[r10]
    ret
"""),
    '.Lrt_C31': ('.rodata', (), r""".Lrt_C31:
    .string "invalid literal for int() with base 10: "
"""),
    '.Lrt_C32': ('.rodata', (), r""".Lrt_C32:
    .string "\""
"""),
    '.Lrt_C33': ('.rodata', (), r""".Lrt_C33:
    .string "For input string: \""
"""),
    '.Lrt_C34': ('.rodata', (), r""".Lrt_C34:
    .string "' was not in a correct format."
"""),
    '.Lrt_C35': ('.rodata', (), r""".Lrt_C35:
    .string "The input string '"
"""),
    '.Lrt_C36': ('.rodata', (), r""".Lrt_C36:
    .string "not a whole number: "
"""),
    'rt_read_whole': ('.text', ('rt_nothing', 'rt_blank_', 'rt_overflow', '.Lrt_C7', 'rt_quoted_', '.Lrt_C31', '.Lrt_C32', '.Lrt_C33', 'rt_wrong_', '.Lrt_C36', '.Lrt_C34', '.Lrt_C35'), r"""rt_read_whole:
    push rbp
    mov rbp, rsp
    and rsp, -16
    test rdi, rdi
    jne .Lrt_749
    call rt_nothing
.Lrt_749:
    mov r9, QWORD PTR rt_style[rip]
    mov r8, QWORD PTR [rdi]
    mov rsi, rdi
    xor ecx, ecx
    cmp r9, 2
    je .Lrt_791
.Lrt_750:
    cmp rcx, r8
    jge .Lrt_778
    mov rax, QWORD PTR 8[rsi]
    movzx edi, BYTE PTR [rax+rcx]
    call rt_blank_
    test rax, rax
    je .Lrt_753
    inc rcx
    jmp .Lrt_750
.Lrt_792:
    mov rax, QWORD PTR 8[rsi]
    movzx edi, BYTE PTR -1[rax+r8]
    call rt_blank_
    test rax, rax
    je .Lrt_758
    dec r8
.Lrt_753:
    cmp rcx, r8
    jl .Lrt_792
    jmp .Lrt_778
.Lrt_791:
    xor r10d, r10d
    test r8, r8
    jle .Lrt_756
.Lrt_758:
    mov rax, QWORD PTR 8[rsi]
    xor r10d, r10d
    mov al, BYTE PTR [rax+rcx]
    lea edx, -43[rax]
    and dl, -3
    jne .Lrt_756
    xor r10d, r10d
    inc rcx
    cmp al, 45
    sete r10b
    jmp .Lrt_756
.Lrt_778:
    xor r10d, r10d
.Lrt_756:
    mov rdi, rcx
    xor eax, eax
.Lrt_759:
    cmp rdi, r8
    jge .Lrt_793
    mov rdx, QWORD PTR 8[rsi]
    movzx edx, BYTE PTR [rdx+rdi]
    lea r11d, -48[rdx]
    cmp r11b, 9
    ja .Lrt_794
    imul rax, rax, 10
    jo .Lrt_762
    sub edx, 48
    movsx rdx, edx
    sub rax, rdx
    jno .Lrt_765
.Lrt_762:
    call rt_overflow
.Lrt_765:
    inc rdi
    jmp .Lrt_759
.Lrt_794:
    cmp rcx, rdi
    je .Lrt_768
    mov rdx, r9
    and rdx, -3
    dec rdx
    je .Lrt_772
.Lrt_768:
    test r9, r9
    lea rdx, .Lrt_C7[rip]
    jne .Lrt_773
    mov rdi, rsi
    call rt_quoted_
    lea rdx, .Lrt_C7[rip]
    lea rdi, .Lrt_C31[rip]
    mov rsi, rax
    jmp .Lrt_790
.Lrt_773:
    cmp r9, 2
    jne .Lrt_774
    lea rdx, .Lrt_C32[rip]
    lea rdi, .Lrt_C33[rip]
.Lrt_790:
    call rt_wrong_
.Lrt_774:
    lea rdi, .Lrt_C36[rip]
    cmp r9, 4
    jne .Lrt_790
    lea rdx, .Lrt_C34[rip]
    lea rdi, .Lrt_C35[rip]
    jmp .Lrt_790
.Lrt_793:
    cmp rcx, rdi
    je .Lrt_768
.Lrt_772:
    test r10, r10
    jne .Lrt_748
    neg rax
.Lrt_748:
    leave
    ret
"""),
    '.Lrt_C37': ('.rodata', (), r""".Lrt_C37:
    .string "could not convert string to float: "
"""),
    '.Lrt_C38': ('.rodata', (), r""".Lrt_C38:
    .string "not a number: "
"""),
    'rt_read_real': ('.text', ('rt_nothing', 'rt_strip', 'rt_parse_', '.Lrt_C7', 'rt_quoted_', '.Lrt_C37', '.Lrt_C32', '.Lrt_C33', 'rt_wrong_', '.Lrt_C38', '.Lrt_C34', '.Lrt_C35'), r"""rt_read_real:
    push rbp
    mov rbp, rsp
    push r12
    push rbx
    and rsp, -16
    sub rsp, 16
    test rdi, rdi
    jne .Lrt_796
    call rt_nothing
.Lrt_796:
    mov rbx, rdi
    call rt_strip
    lea rdx, 8[rsp]
    mov r12, QWORD PTR [rax]
    mov rdi, QWORD PTR 8[rax]
    mov rsi, r12
    call rt_parse_
    mov rdx, QWORD PTR 8[rsp]
    movq rax, xmm0
    test rdx, rdx
    je .Lrt_797
    cmp r12, rdx
    jle .Lrt_798
    mov rdx, QWORD PTR rt_style[rip]
    and rdx, -3
    dec rdx
    je .Lrt_798
.Lrt_797:
    mov rax, QWORD PTR rt_style[rip]
    lea rdx, .Lrt_C7[rip]
    test rax, rax
    jne .Lrt_799
    mov rdi, rbx
    call rt_quoted_
    lea rdx, .Lrt_C7[rip]
    lea rdi, .Lrt_C37[rip]
    mov rsi, rax
    jmp .Lrt_809
.Lrt_799:
    cmp rax, 2
    jne .Lrt_800
    lea rdx, .Lrt_C32[rip]
    mov rsi, rbx
    lea rdi, .Lrt_C33[rip]
.Lrt_809:
    call rt_wrong_
.Lrt_800:
    mov rsi, rbx
    lea rdi, .Lrt_C38[rip]
    cmp rax, 4
    jne .Lrt_809
    lea rdx, .Lrt_C34[rip]
    lea rdi, .Lrt_C35[rip]
    jmp .Lrt_809
.Lrt_798:
    lea rsp, -16[rbp]
    pop rbx
    pop r12
    pop rbp
    ret
"""),
    'rt_list': ('.text', ('rt_alloc',), r"""rt_list:
    push rbp
    push rbx
    mov rbx, rdi
    mov edi, 24
    call rt_alloc
    xor edx, edx
    mov QWORD PTR [rax], rdx
    mov rbp, rax
    mov QWORD PTR 8[rax], rbx
    xor eax, eax
    test rbx, rbx
    je .Lrt_811
    lea rdi, 0[0+rbx*8]
    call rt_alloc
.Lrt_811:
    mov QWORD PTR 16[rbp], rax
    mov rax, rbp
    pop rbx
    pop rbp
    ret
"""),
    'rt_push': ('.text', ('rt_nothing', 'rt_alloc'), r"""rt_push:
    push r12
    push rbp
    push rbx
    test rdi, rdi
    jne .Lrt_817
    call rt_nothing
.Lrt_817:
    mov rax, QWORD PTR 8[rdi]
    mov rbx, rdi
    mov r12, rsi
    cmp QWORD PTR [rdi], rax
    jl .Lrt_818
    test rax, rax
    lea rbp, [rax+rax]
    mov eax, 4
    cmove rbp, rax
    lea rdi, 0[0+rbp*8]
    call rt_alloc
    mov rdx, QWORD PTR [rbx]
    mov rsi, QWORD PTR 16[rbx]
    mov rdi, rax
    lea rcx, 0[0+rdx*8]
    rep movsb
    mov QWORD PTR 16[rbx], rax
    mov QWORD PTR 8[rbx], rbp
.Lrt_818:
    mov rax, QWORD PTR [rbx]
    mov rdx, QWORD PTR 16[rbx]
    lea rcx, 1[rax]
    mov QWORD PTR [rbx], rcx
    mov QWORD PTR [rdx+rax*8], r12
    pop rbx
    pop rbp
    pop r12
    ret
"""),
    'rt_fill': ('.text', ('rt_why_11_', 'rt_raise', 'rt_list'), r"""rt_fill:
    push rbp
    mov rbp, rdi
    push rbx
    test rsi, rsi
    js .Lrt_826
    mov eax, 1
    mov rbx, rsi
    sal rax, 36
    cmp rsi, rax
    jle .Lrt_823
    lea rdi, rt_why_11_[rip]
    call rt_raise
.Lrt_826:
    xor ebx, ebx
.Lrt_823:
    mov rdi, rbx
    call rt_list
.Lrt_824:
    mov rdx, QWORD PTR [rax]
    cmp rdx, rbx
    jge .Lrt_828
    mov rcx, QWORD PTR 16[rax]
    mov QWORD PTR [rcx+rdx*8], rbp
    inc QWORD PTR [rax]
    jmp .Lrt_824
.Lrt_828:
    pop rbx
    pop rbp
    ret
"""),
    'rt_length': ('.text', ('rt_nothing',), r"""rt_length:
    test rdi, rdi
    jne .Lrt_830
    call rt_nothing
.Lrt_830:
    mov rax, QWORD PTR [rdi]
    ret
"""),
    'rt_item': ('.text', ('rt_nothing', 'rt_place_'), r"""rt_item:
    push rbp
    mov rax, rdi
    mov rbp, rsp
    push rbx
    and rsp, -16
    test rdi, rdi
    jne .Lrt_832
    call rt_nothing
.Lrt_832:
    mov rdi, rsi
    mov rsi, QWORD PTR [rax]
    mov rbx, QWORD PTR 16[rax]
    call rt_place_
    mov rax, QWORD PTR [rbx+rax*8]
    mov rbx, QWORD PTR -8[rbp]
    leave
    ret
"""),
    'rt_set_item': ('.text', ('rt_nothing', 'rt_push', 'rt_place_'), r"""rt_set_item:
    push rbp
    mov rbp, rsp
    push r12
    push rbx
    and rsp, -16
    test rdi, rdi
    jne .Lrt_835
    call rt_nothing
.Lrt_835:
    cmp QWORD PTR rt_style[rip], 1
    mov rax, rsi
    mov rbx, rdx
    mov rsi, QWORD PTR [rdi]
    jne .Lrt_836
    cmp rax, rsi
    jne .Lrt_836
    mov rsi, rdx
    call rt_push
    jmp .Lrt_834
.Lrt_836:
    mov r12, QWORD PTR 16[rdi]
    mov rdi, rax
    call rt_place_
    mov QWORD PTR [r12+rax*8], rbx
.Lrt_834:
    lea rsp, -16[rbp]
    pop rbx
    pop r12
    pop rbp
    ret
"""),
    'rt_take': ('.text', ('rt_nothing', 'rt_why_10_', 'rt_why_9_', 'rt_raise', 'rt_place_'), r"""rt_take:
    push rbp
    mov rbp, rsp
    push r12
    push rbx
    mov rbx, rdi
    and rsp, -16
    test rdi, rdi
    jne .Lrt_840
    call rt_nothing
.Lrt_840:
    mov r12, QWORD PTR [rdi]
    test r12, r12
    jne .Lrt_841
    cmp QWORD PTR rt_style[rip], 0
    lea rdi, rt_why_10_[rip]
    je .Lrt_846
    lea rdi, rt_why_9_[rip]
.Lrt_846:
    call rt_raise
.Lrt_841:
    mov rdi, rsi
    mov rsi, r12
    dec r12
    call rt_place_
    mov rdx, QWORD PTR 16[rbx]
    mov rcx, QWORD PTR [rdx+rax*8]
    mov QWORD PTR [rbx], r12
.Lrt_843:
    cmp QWORD PTR [rbx], rax
    jle .Lrt_847
    mov rsi, QWORD PTR 8[rdx+rax*8]
    mov QWORD PTR [rdx+rax*8], rsi
    inc rax
    jmp .Lrt_843
.Lrt_847:
    lea rsp, -16[rbp]
    mov rax, rcx
    pop rbx
    pop r12
    pop rbp
    ret
"""),
    'rt_take_last': ('.text', ('rt_nothing', 'rt_take'), r"""rt_take_last:
    push rbp
    mov rbp, rsp
    and rsp, -16
    test rdi, rdi
    jne .Lrt_849
    call rt_nothing
.Lrt_849:
    mov rax, QWORD PTR [rdi]
    lea rsi, -1[rax]
    call rt_take
    leave
    ret
"""),
    'rt_insert': ('.text', ('rt_nothing', 'rt_why_8_', 'rt_raise', 'rt_push'), r"""rt_insert:
    push r13
    push r12
    push rbp
    push rbx
    test rdi, rdi
    jne .Lrt_852
    call rt_nothing
.Lrt_852:
    mov rbp, QWORD PTR [rdi]
    mov r12, rdi
    mov rbx, rsi
    mov r13, rdx
    test rsi, rsi
    jns .Lrt_853
    cmp QWORD PTR rt_style[rip], 0
    jne .Lrt_854
    add rbx, rbp
    mov eax, 0
    cmovs rbx, rax
    cmp rbx, rbp
    cmovg rbx, rbp
    jmp .Lrt_855
.Lrt_854:
    cmp rbp, rsi
    jge .Lrt_862
.Lrt_861:
    cmp QWORD PTR rt_style[rip], 1
    cmovbe rbx, rbp
.Lrt_855:
    test rbx, rbx
    js .Lrt_862
    cmp rbx, rbp
    jle .Lrt_857
.Lrt_862:
    lea rdi, rt_why_8_[rip]
    call rt_raise
.Lrt_853:
    cmp rbp, rsi
    jl .Lrt_861
.Lrt_857:
    mov rsi, r13
    mov rdi, r12
    call rt_push
    mov rax, QWORD PTR 16[r12]
.Lrt_859:
    cmp rbp, rbx
    jle .Lrt_869
    mov rdx, QWORD PTR -8[rax+rbp*8]
    mov QWORD PTR [rax+rbp*8], rdx
    dec rbp
    jmp .Lrt_859
.Lrt_869:
    mov QWORD PTR [rax+rbx*8], r13
    pop rbx
    pop rbp
    pop r12
    pop r13
    ret
"""),
    'rt_extend': ('.text', ('rt_nothing', 'rt_push'), r"""rt_extend:
    push r13
    push r12
    push rbp
    push rbx
    test rdi, rdi
    je .Lrt_875
    mov rbx, rsi
    test rsi, rsi
    jne .Lrt_871
.Lrt_875:
    call rt_nothing
.Lrt_871:
    mov r13, QWORD PTR [rsi]
    mov r12, rdi
    xor ebp, ebp
.Lrt_873:
    cmp rbp, r13
    jge .Lrt_877
    mov rax, QWORD PTR 16[rbx]
    mov rdi, r12
    mov rsi, QWORD PTR [rax+rbp*8]
    inc rbp
    call rt_push
    jmp .Lrt_873
.Lrt_877:
    pop rbx
    pop rbp
    pop r12
    pop r13
    ret
"""),
    'rt_list_part': ('.text', ('rt_nothing', 'rt_ends_', 'rt_list'), r"""rt_list_part:
    push r12
    push rbp
    push rbx
    sub rsp, 16
    mov QWORD PTR 8[rsp], rsi
    mov QWORD PTR [rsp], rdx
    test rdi, rdi
    jne .Lrt_879
    call rt_nothing
.Lrt_879:
    movabs rax, 9223372036854775807
    mov rdx, QWORD PTR [rdi]
    mov rbp, rdi
    cmp QWORD PTR [rsp], rax
    jne .Lrt_880
    mov QWORD PTR [rsp], rdx
.Lrt_880:
    mov rsi, rsp
    lea rdi, 8[rsp]
    call rt_ends_
    mov r12, QWORD PTR 8[rsp]
    mov rbx, QWORD PTR [rsp]
    sub rbx, r12
    mov rdi, rbx
    call rt_list
    mov rdx, QWORD PTR 16[rbp]
    lea rcx, 0[0+rbx*8]
    mov rdi, QWORD PTR 16[rax]
    lea rsi, [rdx+r12*8]
    rep movsb
    mov rdx, QWORD PTR [rsp]
    sub rdx, QWORD PTR 8[rsp]
    mov QWORD PTR [rax], rdx
    add rsp, 16
    pop rbx
    pop rbp
    pop r12
    ret
"""),
    'rt_list_copy': ('.text', ('rt_list_part',), r"""rt_list_copy:
    movabs rdx, 9223372036854775807
    xor esi, esi
    call rt_list_part
    ret
"""),
    'rt_list_add': ('.text', ('rt_list_copy', 'rt_extend'), r"""rt_list_add:
    push rax
    mov QWORD PTR [rsp], rsi
    call rt_list_copy
    mov rsi, QWORD PTR [rsp]
    mov rdi, rax
    mov QWORD PTR [rsp], rax
    call rt_extend
    mov rax, QWORD PTR [rsp]
    pop rdx
    ret
"""),
    'rt_list_turn': ('.text', ('rt_nothing',), r"""rt_list_turn:
    test rdi, rdi
    jne .Lrt_886
    call rt_nothing
.Lrt_886:
    mov rax, QWORD PTR [rdi]
    xor edx, edx
    dec rax
.Lrt_887:
    cmp rdx, rax
    jge .Lrt_889
    mov rcx, QWORD PTR 16[rdi]
    lea rsi, [rcx+rdx*8]
    lea rcx, [rcx+rax*8]
    inc rdx
    dec rax
    mov r8, QWORD PTR [rsi]
    mov r9, QWORD PTR [rcx]
    mov QWORD PTR [rsi], r9
    mov QWORD PTR [rcx], r8
    jmp .Lrt_887
.Lrt_889:
    ret
"""),
    'rt_list_clear': ('.text', ('rt_nothing',), r"""rt_list_clear:
    test rdi, rdi
    jne .Lrt_891
    call rt_nothing
.Lrt_891:
    xor eax, eax
    mov QWORD PTR [rdi], rax
    ret
"""),
    'rt_index': ('.text', ('rt_nothing', 'rt_same_'), r"""rt_index:
    push rbp
    mov rbp, rsp
    push r15
    push r14
    push r13
    push r12
    push rbx
    and rsp, -16
    test rdi, rdi
    je .Lrt_893
    mov r15, QWORD PTR [rdi]
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    xor ebx, ebx
    jmp .Lrt_894
.Lrt_893:
    call rt_nothing
.Lrt_896:
    mov rax, QWORD PTR 16[r12]
    mov rdx, r14
    mov rsi, r13
    mov rdi, QWORD PTR [rax+rbx*8]
    call rt_same_
    test rax, rax
    jne .Lrt_892
    inc rbx
.Lrt_894:
    cmp rbx, r15
    jl .Lrt_896
    or rbx, -1
.Lrt_892:
    lea rsp, -40[rbp]
    mov rax, rbx
    pop rbx
    pop r12
    pop r13
    pop r14
    pop r15
    pop rbp
    ret
"""),
    'rt_index_must': ('.text', ('rt_index', 'rt_why_7_', 'rt_raise'), r"""rt_index_must:
    push rbp
    mov rbp, rsp
    and rsp, -16
    call rt_index
    test rax, rax
    jns .Lrt_898
    cmp QWORD PTR rt_style[rip], 0
    jne .Lrt_898
    lea rdi, rt_why_7_[rip]
    call rt_raise
.Lrt_898:
    leave
    ret
"""),
    'rt_list_has': ('.text', ('rt_index',), r"""rt_list_has:
    push rbp
    mov rbp, rsp
    and rsp, -16
    call rt_index
    leave
    not rax
    shr rax, 63
    ret
"""),
    'rt_list_count': ('.text', ('rt_nothing', 'rt_same_'), r"""rt_list_count:
    push rbp
    mov rbp, rsp
    push r15
    push r14
    push r13
    push r12
    push rbx
    and rsp, -16
    sub rsp, 16
    mov QWORD PTR 8[rsp], rsi
    test rdi, rdi
    je .Lrt_904
    mov r15, QWORD PTR [rdi]
    mov rbx, rdi
    mov r14, rdx
    xor r12d, r12d
    xor r13d, r13d
    jmp .Lrt_905
.Lrt_904:
    call rt_nothing
.Lrt_905:
    cmp r15, r12
    jle .Lrt_908
    mov rax, QWORD PTR 16[rbx]
    mov rsi, QWORD PTR 8[rsp]
    mov rdx, r14
    mov rdi, QWORD PTR [rax+r12*8]
    inc r12
    call rt_same_
    add r13, rax
    jmp .Lrt_905
.Lrt_908:
    lea rsp, -40[rbp]
    mov rax, r13
    pop rbx
    pop r12
    pop r13
    pop r14
    pop r15
    pop rbp
    ret
"""),
    'rt_remove': ('.text', ('rt_index_must', 'rt_take'), r"""rt_remove:
    push rbp
    mov rbp, rsp
    and rsp, -16
    sub rsp, 16
    mov QWORD PTR 8[rsp], rdi
    call rt_index_must
    test rax, rax
    js .Lrt_909
    mov rdi, QWORD PTR 8[rsp]
    mov rsi, rax
    call rt_take
.Lrt_909:
    leave
    ret
"""),
    'rt_best': ('.text', ('rt_nothing', 'rt_why_6_', 'rt_raise', 'rt_order'), r"""rt_best:
    push rbp
    mov rbp, rsp
    push r15
    push r14
    push r13
    push r12
    push rbx
    and rsp, -16
    sub rsp, 16
    mov QWORD PTR 8[rsp], rsi
    test rdi, rdi
    jne .Lrt_913
    call rt_nothing
.Lrt_913:
    mov r14, QWORD PTR [rdi]
    test r14, r14
    jne .Lrt_914
    lea rdi, rt_why_6_[rip]
    call rt_raise
.Lrt_914:
    mov r8, QWORD PTR 16[rdi]
    mov r15, rdx
    mov r12d, 1
    mov rbx, QWORD PTR [r8]
.Lrt_915:
    cmp r14, r12
    jle .Lrt_919
    mov r13, QWORD PTR [r8+r12*8]
    mov rdx, QWORD PTR 8[rsp]
    mov rsi, rbx
    mov QWORD PTR [rsp], r8
    mov rdi, r13
    call rt_order
    mov r8, QWORD PTR [rsp]
    imul rax, r15
    test rax, rax
    cmovle r13, rbx
    inc r12
    mov rbx, r13
    jmp .Lrt_915
.Lrt_919:
    lea rsp, -40[rbp]
    mov rax, rbx
    pop rbx
    pop r12
    pop r13
    pop r14
    pop r15
    pop rbp
    ret
"""),
    'rt_sum': ('.text', ('rt_nothing', 'rt_overflow'), r"""rt_sum:
    test rdi, rdi
    je .Lrt_921
    mov rsi, QWORD PTR [rdi]
    xor edx, edx
    xor eax, eax
    movabs r8, -9223372036854775808
    jmp .Lrt_922
.Lrt_921:
    call rt_nothing
.Lrt_925:
    inc rdx
.Lrt_922:
    cmp rsi, rdx
    jle .Lrt_927
    mov rcx, QWORD PTR 16[rdi]
    add rax, QWORD PTR [rcx+rdx*8]
    lea r9, [rax+r8]
    cmp r9, QWORD PTR [rcx+rdx*8]
    jnb .Lrt_925
    call rt_overflow
.Lrt_927:
    ret
"""),
    'rt_sum_real': ('.text', ('.Lrt_C13', 'rt_nothing'), r"""rt_sum_real:
    test rdi, rdi
    je .Lrt_929
    xorps xmm2, xmm2
    mov rdx, QWORD PTR [rdi]
    mov rcx, QWORD PTR rt_style[rip]
    xor eax, eax
    movq xmm8, QWORD PTR .Lrt_C13[rip]
    movaps xmm0, xmm2
    movaps xmm5, xmm2
    movaps xmm9, xmm8
    jmp .Lrt_930
.Lrt_929:
    push rbp
    mov rbp, rsp
    call rt_nothing
.Lrt_939:
    mov rsi, QWORD PTR 16[rdi]
    movaps xmm7, xmm0
    movsd xmm1, QWORD PTR [rsi+rax*8]
    addsd xmm7, xmm1
    test rcx, rcx
    je .Lrt_954
.Lrt_931:
    inc rax
    movaps xmm0, xmm7
.Lrt_930:
    cmp rdx, rax
    jg .Lrt_939
    jmp .Lrt_955
.Lrt_954:
    movaps xmm3, xmm0
    movaps xmm4, xmm0
    movaps xmm6, xmm1
    cmpltsd xmm3, xmm5
    cmpltsd xmm6, xmm5
    xorps xmm4, xmm9
    andps xmm4, xmm3
    andnps xmm3, xmm0
    orps xmm4, xmm3
    movaps xmm3, xmm1
    xorps xmm3, xmm8
    andps xmm3, xmm6
    andnps xmm6, xmm1
    orps xmm3, xmm6
    comisd xmm4, xmm3
    jb .Lrt_950
    subsd xmm0, xmm7
    jmp .Lrt_953
.Lrt_950:
    subsd xmm1, xmm7
.Lrt_953:
    addsd xmm1, xmm0
    addsd xmm2, xmm1
    jmp .Lrt_931
.Lrt_955:
    ucomisd xmm2, xmm2
    jp .Lrt_940
    movaps xmm3, xmm2
    xorps xmm1, xmm1
    subsd xmm3, xmm2
    ucomisd xmm3, xmm1
    jp .Lrt_940
    jne .Lrt_940
    addsd xmm0, xmm2
.Lrt_940:
    movq rax, xmm0
    ret
"""),
    'rt_sort': ('.text', ('rt_nothing', 'rt_list_copy', 'rt_alloc', 'rt_order'), r"""rt_sort:
    push rbp
    mov rbp, rsp
    push r15
    push r14
    push r13
    push r12
    push rbx
    and rsp, -16
    sub rsp, 96
    mov QWORD PTR 64[rsp], rdx
    mov QWORD PTR 56[rsp], rcx
    test rdi, rdi
    jne .Lrt_957
    call rt_nothing
.Lrt_957:
    mov r12, rdi
    mov rax, rsi
    cmp rdi, rsi
    jne .Lrt_958
    call rt_list_copy
.Lrt_958:
    mov r14, QWORD PTR [r12]
    mov r8, QWORD PTR 16[rax]
    mov r15d, 1
    mov r11, QWORD PTR 16[r12]
    lea rbx, 0[0+r14*8]
    mov QWORD PTR 72[rsp], r8
    mov rdi, rbx
    mov QWORD PTR 88[rsp], r11
    call rt_alloc
    mov rdi, rbx
    mov QWORD PTR 80[rsp], rax
    call rt_alloc
    mov r11, QWORD PTR 88[rsp]
    mov r8, QWORD PTR 72[rsp]
    mov r9, rax
.Lrt_959:
    cmp r15, r14
    jge .Lrt_968
    lea rax, [r15+r15]
    xor ebx, ebx
    mov QWORD PTR 48[rsp], rax
.Lrt_969:
    cmp rbx, r14
    jge .Lrt_978
    lea rcx, [rbx+r15]
    mov rax, QWORD PTR 48[rsp]
    mov r10, rbx
    cmp rcx, r14
    cmovg rcx, r14
    add rax, rbx
    cmp rax, r14
    mov QWORD PTR 88[rsp], rax
    cmovg rax, r14
    mov r13, rcx
    mov QWORD PTR 72[rsp], rax
.Lrt_960:
    mov rax, QWORD PTR 72[rsp]
    cmp r10, rax
    jge .Lrt_979
    cmp rbx, rcx
    jge .Lrt_963
    mov rax, QWORD PTR 72[rsp]
    cmp r13, rax
    jge .Lrt_961
    mov rsi, QWORD PTR [r8+rbx*8]
    mov rdi, QWORD PTR [r8+r13*8]
    mov QWORD PTR 8[rsp], rcx
    mov rdx, QWORD PTR 64[rsp]
    mov QWORD PTR 16[rsp], r10
    mov QWORD PTR 24[rsp], r9
    mov QWORD PTR 32[rsp], r11
    mov QWORD PTR 40[rsp], r8
    call rt_order
    cmp QWORD PTR 56[rsp], 0
    mov r8, QWORD PTR 40[rsp]
    mov r11, QWORD PTR 32[rsp]
    mov r9, QWORD PTR 24[rsp]
    mov r10, QWORD PTR 16[rsp]
    mov rcx, QWORD PTR 8[rsp]
    je .Lrt_962
    test rax, rax
    jg .Lrt_963
    jmp .Lrt_964
.Lrt_962:
    test rax, rax
    jns .Lrt_964
.Lrt_963:
    lea rax, 1[r13]
    jmp .Lrt_965
.Lrt_961:
    cmp rbx, rcx
    jge .Lrt_963
.Lrt_964:
    mov rax, r13
    mov r13, rbx
    inc rbx
.Lrt_965:
    mov rdx, QWORD PTR [r8+r13*8]
    mov rsi, QWORD PTR 80[rsp]
    mov QWORD PTR [rsi+r10*8], rdx
    mov rdx, QWORD PTR [r11+r13*8]
    mov r13, rax
    mov QWORD PTR [r9+r10*8], rdx
    inc r10
    jmp .Lrt_960
.Lrt_979:
    mov rbx, QWORD PTR 88[rsp]
    jmp .Lrt_969
.Lrt_978:
    mov rax, r8
    add r15, r15
    mov r8, QWORD PTR 80[rsp]
    xchg r9, r11
    mov QWORD PTR 80[rsp], rax
    jmp .Lrt_959
.Lrt_968:
    mov QWORD PTR 16[r12], r11
    mov QWORD PTR 8[r12], r14
    lea rsp, -40[rbp]
    pop rbx
    pop r12
    pop r13
    pop r14
    pop r15
    pop rbp
    ret
"""),
    'rt_split': ('.text', ('rt_nothing', 'rt_why_5_', 'rt_raise', 'rt_list', 'rt_spot_', 'rt_text_', 'rt_push'), r"""rt_split:
    push r14
    push r13
    push r12
    push rbp
    push rbx
    test rdi, rdi
    je .Lrt_989
    mov r13, rsi
    test rsi, rsi
    jne .Lrt_981
.Lrt_989:
    call rt_nothing
.Lrt_981:
    cmp QWORD PTR [rsi], 0
    jne .Lrt_983
    lea rdi, rt_why_5_[rip]
    call rt_raise
.Lrt_983:
    mov r12, rdi
    mov edi, 4
    xor ebp, ebp
    call rt_list
    mov rbx, rax
.Lrt_984:
    mov rdi, r12
    mov rdx, rbp
    mov rsi, r13
    call rt_spot_
    mov rdi, QWORD PTR 8[r12]
    test rax, rax
    mov r14, rax
    js .Lrt_992
    mov rsi, r14
    add rdi, rbp
    sub rsi, rbp
    call rt_text_
    mov rdi, rbx
    mov rsi, rax
    call rt_push
    add r14, QWORD PTR 0[r13]
    mov rbp, r14
    jmp .Lrt_984
.Lrt_992:
    mov rsi, QWORD PTR [r12]
    add rdi, rbp
    sub rsi, rbp
    call rt_text_
    mov rdi, rbx
    mov rsi, rax
    call rt_push
    cmp QWORD PTR rt_style[rip], 2
    jne .Lrt_980
.Lrt_986:
    mov rax, QWORD PTR [rbx]
    cmp rax, 1
    jle .Lrt_980
    mov rdx, QWORD PTR 16[rbx]
    mov rdx, QWORD PTR -8[rdx+rax*8]
    cmp QWORD PTR [rdx], 0
    jne .Lrt_980
    dec rax
    mov QWORD PTR [rbx], rax
    jmp .Lrt_986
.Lrt_980:
    mov rax, rbx
    pop rbx
    pop rbp
    pop r12
    pop r13
    pop r14
    ret
"""),
    'rt_words': ('.text', ('rt_nothing', 'rt_list', 'rt_blank_', 'rt_text_', 'rt_push'), r"""rt_words:
    push r12
    push rbp
    push rbx
    test rdi, rdi
    jne .Lrt_994
    call rt_nothing
.Lrt_994:
    mov rbp, rdi
    mov edi, 4
    xor ebx, ebx
    call rt_list
    mov r12, rax
.Lrt_995:
    mov rsi, QWORD PTR 0[rbp]
    cmp rsi, rbx
    jle .Lrt_1008
.Lrt_1004:
    mov rcx, QWORD PTR 8[rbp]
    movzx edi, BYTE PTR [rcx+rbx]
    call rt_blank_
    test rax, rax
    je .Lrt_1009
    inc rbx
    cmp rsi, rbx
    jne .Lrt_1004
    mov r8, rsi
    jmp .Lrt_998
.Lrt_1009:
    mov r8, rbx
    jmp .Lrt_998
.Lrt_999:
    movzx edi, BYTE PTR [rcx+rbx]
    call rt_blank_
    test rax, rax
    jne .Lrt_1003
    inc rbx
.Lrt_998:
    cmp rsi, rbx
    jg .Lrt_999
.Lrt_1003:
    cmp r8, rbx
    jge .Lrt_995
    mov rsi, rbx
    lea rdi, [rcx+r8]
    sub rsi, r8
    call rt_text_
    mov rdi, r12
    mov rsi, rax
    call rt_push
    jmp .Lrt_995
.Lrt_1008:
    mov rax, r12
    pop rbx
    pop rbp
    pop r12
    ret
"""),
    'rt_join': ('.text', ('rt_nothing', 'rt_letters_', 'rt_text_'), r"""rt_join:
    push r12
    push rbp
    push rbx
    test rdi, rdi
    je .Lrt_1011
    mov rbx, rsi
    test rsi, rsi
    je .Lrt_1011
    mov rsi, QWORD PTR [rsi]
    mov rbp, rdi
    xor eax, eax
    xor r12d, r12d
    jmp .Lrt_1012
.Lrt_1028:
    mov rdx, QWORD PTR [rdx]
    xor ecx, ecx
    test rax, rax
    je .Lrt_1013
    mov rcx, QWORD PTR 0[rbp]
.Lrt_1013:
    add rdx, rcx
    inc rax
    add r12, rdx
.Lrt_1012:
    cmp rax, rsi
    jge .Lrt_1027
    mov rdx, QWORD PTR 16[rbx]
    mov rdx, QWORD PTR [rdx+rax*8]
    test rdx, rdx
    jne .Lrt_1028
.Lrt_1011:
    call rt_nothing
.Lrt_1027:
    mov rdi, r12
    call rt_letters_
    xor edx, edx
    mov r8, rax
.Lrt_1015:
    cmp rdx, QWORD PTR [rbx]
    jge .Lrt_1029
    mov rcx, QWORD PTR 16[rbx]
    mov r9, QWORD PTR [rcx+rdx*8]
    test rdx, rdx
    je .Lrt_1016
    mov rdi, rax
    mov rsi, QWORD PTR 8[rbp]
    mov rcx, QWORD PTR 0[rbp]
    rep movsb
    add rax, QWORD PTR 0[rbp]
.Lrt_1016:
    mov rsi, QWORD PTR 8[r9]
    mov rcx, QWORD PTR [r9]
    mov rdi, rax
    rep movsb
    add rax, QWORD PTR [r9]
    inc rdx
    jmp .Lrt_1015
.Lrt_1029:
    mov rsi, r12
    mov rdi, r8
    call rt_text_
    pop rbx
    pop rbp
    pop r12
    ret
"""),
    'rt_hash_': ('.text', (), r"""rt_hash_:
    cmp sil, 115
    jne .Lrt_1031
    test rdi, rdi
    je .Lrt_1031
    movabs rdx, -3750763034362895579
    mov rcx, QWORD PTR [rdi]
    xor eax, eax
    movabs rsi, 1099511628211
.Lrt_1032:
    cmp rax, rcx
    jge .Lrt_1044
    mov r8, QWORD PTR 8[rdi]
    movzx r8d, BYTE PTR [r8+rax]
    inc rax
    xor rdx, r8
    imul rdx, rsi
    jmp .Lrt_1032
.Lrt_1044:
    mov rax, rdx
    shr rax, 29
    xor rax, rdx
    ret
.Lrt_1031:
    cmp sil, 102
    jne .Lrt_1035
    movq xmm1, rdi
    xorps xmm0, xmm0
    ucomisd xmm1, xmm0
    jp .Lrt_1035
    mov eax, 0
    cmove rdi, rax
.Lrt_1035:
    movabs rax, -7046029254386353131
    imul rdi, rax
    mov rax, rdi
    shr rax, 32
    xor rax, rdi
    ret
"""),
    'rt_map': ('.text', ('rt_alloc',), r"""rt_map:
    mov edi, 64
    call rt_alloc
    xor edx, edx
    mov QWORD PTR 56[rax], rdx
    mov QWORD PTR 16[rax], rdx
    mov QWORD PTR 8[rax], rdx
    mov QWORD PTR [rax], rdx
    ret
"""),
    'rt_seek_': ('.text', ('rt_nothing', 'rt_hash_', 'rt_same_'), r"""rt_seek_:
    push rbp
    mov rbp, rsp
    push r15
    push r14
    push r13
    push r12
    push rbx
    and rsp, -16
    sub rsp, 16
    mov QWORD PTR 8[rsp], rsi
    test rdi, rdi
    jne .Lrt_1047
    call rt_nothing
.Lrt_1047:
    mov r15, QWORD PTR 56[rdi]
    mov r12, rdi
    or rax, -1
    test r15, r15
    je .Lrt_1046
    movzx esi, BYTE PTR [rdx]
    mov rdi, QWORD PTR 8[rsp]
    mov r14, rdx
    dec r15
    call rt_hash_
    mov r8, QWORD PTR 48[r12]
    mov r13, rax
.Lrt_1050:
    mov rax, r15
    and rax, r13
    mov ebx, DWORD PTR [r8+rax*4]
    test ebx, ebx
    je .Lrt_1052
    mov rdx, QWORD PTR 40[r12]
    movsx rax, ebx
    cmp BYTE PTR -1[rdx+rax], 0
    je .Lrt_1049
    mov rdx, QWORD PTR 24[r12]
    mov rsi, QWORD PTR 8[rsp]
    mov QWORD PTR [rsp], r8
    mov rdi, QWORD PTR -8[rdx+rax*8]
    mov rdx, r14
    call rt_same_
    mov r8, QWORD PTR [rsp]
    test rax, rax
    je .Lrt_1049
    lea eax, -1[rbx]
    cdqe
    jmp .Lrt_1046
.Lrt_1049:
    inc r13
    jmp .Lrt_1050
.Lrt_1052:
    or rax, -1
.Lrt_1046:
    lea rsp, -40[rbp]
    pop rbx
    pop r12
    pop r13
    pop r14
    pop r15
    pop rbp
    ret
"""),
    'rt_grow_': ('.text', ('rt_alloc', 'rt_hash_'), r"""rt_grow_:
    push r15
    mov r15d, 16
    push r14
    push r13
    push r12
    push rbp
    push rbx
    mov rbx, rdi
    sub rsp, 32
    mov rax, QWORD PTR [rdi]
    mov QWORD PTR [rsp], rsi
    lea rbp, [rax+rax]
    cmp rax, 3
    mov eax, 8
    cmovle rbp, rax
    lea rax, 0[rbp+rbp]
.Lrt_1059:
    cmp rax, r15
    jle .Lrt_1070
    add r15, r15
    jmp .Lrt_1059
.Lrt_1070:
    lea r12, 0[0+rbp*8]
    mov rdi, r12
    call rt_alloc
    mov rdi, r12
    mov r14, rax
    call rt_alloc
    mov rdi, rbp
    mov r13, rax
    call rt_alloc
    lea rdi, 0[0+r15*4]
    mov r12, rax
    call rt_alloc
    mov r10, rax
    xor eax, eax
.Lrt_1061:
    xor edx, edx
    mov DWORD PTR [r10+rax*4], edx
    inc rax
    cmp r15, rax
    jg .Lrt_1061
    lea rax, -1[r15]
    xor r11d, r11d
    xor r9d, r9d
    mov QWORD PTR 8[rsp], rax
.Lrt_1062:
    cmp QWORD PTR 8[rbx], r11
    jle .Lrt_1071
    mov rax, QWORD PTR 40[rbx]
    cmp BYTE PTR [rax+r11], 0
    je .Lrt_1063
    mov rax, QWORD PTR 24[rbx]
    lea r8, 0[0+r11*8]
    mov QWORD PTR 24[rsp], r8
    mov rdi, QWORD PTR [rax+r11*8]
    mov rax, QWORD PTR [rsp]
    movzx esi, BYTE PTR [rax]
    mov QWORD PTR 16[rsp], rdi
    call rt_hash_
    mov rdi, QWORD PTR 16[rsp]
    mov r8, QWORD PTR 24[rsp]
.Lrt_1064:
    mov rsi, QWORD PTR 8[rsp]
    and rsi, rax
    lea rsi, [r10+rsi*4]
    cmp DWORD PTR [rsi], 0
    je .Lrt_1072
    inc rax
    jmp .Lrt_1064
.Lrt_1072:
    mov QWORD PTR [r14+r9*8], rdi
    mov rdi, QWORD PTR 32[rbx]
    mov rax, r9
    mov rdi, QWORD PTR [rdi+r8]
    mov QWORD PTR 0[r13+r9*8], rdi
    inc r9
    mov BYTE PTR [r12+rax], 1
    mov DWORD PTR [rsi], r9d
.Lrt_1063:
    inc r11
    jmp .Lrt_1062
.Lrt_1071:
    mov QWORD PTR 24[rbx], r14
    mov QWORD PTR 32[rbx], r13
    mov QWORD PTR 40[rbx], r12
    mov QWORD PTR 48[rbx], r10
    mov QWORD PTR 16[rbx], rbp
    mov QWORD PTR 56[rbx], r15
    mov QWORD PTR 8[rbx], r9
    add rsp, 32
    pop rbx
    pop rbp
    pop r12
    pop r13
    pop r14
    pop r15
    ret
"""),
    'rt_put': ('.text', ('rt_seek_', 'rt_grow_', 'rt_hash_'), r"""rt_put:
    push rbp
    mov rbp, rsp
    push r14
    mov r14, rdx
    mov rdx, rcx
    push r13
    mov r13, rcx
    push r12
    mov r12, rsi
    push rbx
    mov rbx, rdi
    and rsp, -16
    call rt_seek_
    test rax, rax
    js .Lrt_1074
    mov rdx, QWORD PTR 32[rbx]
    mov QWORD PTR [rdx+rax*8], r14
    jmp .Lrt_1073
.Lrt_1074:
    mov rax, QWORD PTR 16[rbx]
    cmp QWORD PTR 8[rbx], rax
    jne .Lrt_1076
    mov rsi, r13
    mov rdi, rbx
    call rt_grow_
.Lrt_1076:
    movzx esi, BYTE PTR 0[r13]
    mov rdi, r12
    call rt_hash_
    mov rdi, QWORD PTR 56[rbx]
    mov rcx, QWORD PTR 48[rbx]
    lea rdx, -1[rdi]
.Lrt_1077:
    mov rsi, rax
    and rsi, rdx
    cmp DWORD PTR [rcx+rsi*4], 0
    je .Lrt_1080
    inc rax
    jmp .Lrt_1077
.Lrt_1080:
    mov rcx, QWORD PTR 8[rbx]
    mov rdx, QWORD PTR 24[rbx]
    mov QWORD PTR [rdx+rcx*8], r12
    mov rdx, QWORD PTR 32[rbx]
    mov rcx, QWORD PTR 8[rbx]
    mov QWORD PTR [rdx+rcx*8], r14
    mov rdx, QWORD PTR 8[rbx]
    mov rcx, QWORD PTR 40[rbx]
    lea rsi, 1[rdx]
    mov QWORD PTR 8[rbx], rsi
    mov BYTE PTR [rcx+rdx], 1
    mov rdi, QWORD PTR 56[rbx]
    mov rcx, QWORD PTR 8[rbx]
    lea rdx, -1[rdi]
    and rax, rdx
    mov rdx, QWORD PTR 48[rbx]
    mov DWORD PTR [rdx+rax*4], ecx
    inc QWORD PTR [rbx]
.Lrt_1073:
    lea rsp, -32[rbp]
    pop rbx
    pop r12
    pop r13
    pop r14
    pop rbp
    ret
"""),
    'rt_map_has': ('.text', ('rt_seek_',), r"""rt_map_has:
    push rbp
    mov rbp, rsp
    and rsp, -16
    call rt_seek_
    leave
    not rax
    shr rax, 63
    ret
"""),
    'rt_at_or': ('.text', ('rt_seek_',), r"""rt_at_or:
    push rbp
    mov rbp, rsp
    push r12
    mov r12, rdi
    push rbx
    mov rbx, rcx
    and rsp, -16
    call rt_seek_
    test rax, rax
    js .Lrt_1084
    mov rdx, QWORD PTR 32[r12]
    mov rbx, QWORD PTR [rdx+rax*8]
.Lrt_1084:
    lea rsp, -16[rbp]
    mov rax, rbx
    pop rbx
    pop r12
    pop rbp
    ret
"""),
    '.Lrt_C39': ('.rodata', (), r""".Lrt_C39:
    .string "' was not present in the dictionary."
"""),
    '.Lrt_C40': ('.rodata', (), r""".Lrt_C40:
    .string "The given key '"
"""),
    '.Lrt_C41': ('.rodata', (), r""".Lrt_C41:
    .string "there is no key "
"""),
    'rt_nokey_': ('.text', ('.Lrt_C7', 'rt_show', 'rt_quoted_', '.Lrt_C41', '.Lrt_C39', '.Lrt_C40', 'rt_wrong_'), r"""rt_nokey_:
    push rbp
    mov rbp, rsp
    push r12
    lea r12, .Lrt_C7[rip]
    push rbx
    mov rbx, rsi
    and rsp, -16
    call rt_show
    mov rsi, rax
    mov rax, QWORD PTR rt_style[rip]
    test rax, rax
    jne .Lrt_1087
    cmp BYTE PTR [rbx], 115
    jne .Lrt_1088
    mov rdi, rsi
    call rt_quoted_
    mov rsi, rax
.Lrt_1088:
    mov rdx, r12
    mov rdi, r12
    jmp .Lrt_1091
.Lrt_1087:
    mov rdx, r12
    lea rdi, .Lrt_C41[rip]
    cmp rax, 4
    jne .Lrt_1091
    lea rdx, .Lrt_C39[rip]
    lea rdi, .Lrt_C40[rip]
.Lrt_1091:
    call rt_wrong_
"""),
    'rt_at': ('.text', ('rt_seek_', 'rt_nokey_'), r"""rt_at:
    push rbp
    mov rbp, rsp
    push r13
    mov r13, rdx
    push r12
    mov r12, rsi
    push rbx
    mov rbx, rdi
    and rsp, -16
    call rt_seek_
    test rax, rax
    jns .Lrt_1093
    mov rsi, r13
    mov rdi, r12
    call rt_nokey_
.Lrt_1093:
    mov rdx, QWORD PTR 32[rbx]
    mov rax, QWORD PTR [rdx+rax*8]
    lea rsp, -24[rbp]
    pop rbx
    pop r12
    pop r13
    pop rbp
    ret
"""),
    'rt_drop': ('.text', ('rt_seek_',), r"""rt_drop:
    push rbp
    mov rbp, rsp
    push rbx
    mov rbx, rdi
    and rsp, -16
    call rt_seek_
    test rax, rax
    js .Lrt_1095
    mov rdx, QWORD PTR 40[rbx]
    mov BYTE PTR [rdx+rax], 0
    dec QWORD PTR [rbx]
.Lrt_1095:
    mov rbx, QWORD PTR -8[rbp]
    leave
    ret
"""),
    'rt_drop_must': ('.text', ('rt_seek_', 'rt_nokey_', 'rt_drop'), r"""rt_drop_must:
    push rbp
    mov rbp, rsp
    push rbx
    mov rbx, rsi
    and rsp, -16
    sub rsp, 16
    mov QWORD PTR [rsp], rdx
    mov QWORD PTR 8[rsp], rdi
    call rt_seek_
    mov rdi, QWORD PTR 8[rsp]
    mov rdx, QWORD PTR [rsp]
    test rax, rax
    jns .Lrt_1099
    mov rsi, rdx
    mov rdi, rbx
    call rt_nokey_
.Lrt_1099:
    mov rsi, rbx
    call rt_drop
    mov rbx, QWORD PTR -8[rbp]
    leave
    ret
"""),
    'rt_map_clear': ('.text', ('rt_nothing',), r"""rt_map_clear:
    test rdi, rdi
    jne .Lrt_1102
    call rt_nothing
.Lrt_1102:
    xor eax, eax
    mov QWORD PTR 56[rdi], rax
    mov QWORD PTR 16[rdi], rax
    mov QWORD PTR 8[rdi], rax
    mov QWORD PTR [rdi], rax
    ret
"""),
    'rt_live_': ('.text', ('rt_list',), r"""rt_live_:
    push rbp
    mov rbp, rsi
    push rbx
    mov rbx, rdi
    mov rdi, QWORD PTR [rdi]
    call rt_list
    xor edx, edx
.Lrt_1104:
    cmp QWORD PTR 8[rbx], rdx
    jle .Lrt_1108
    mov rcx, QWORD PTR 40[rbx]
    cmp BYTE PTR [rcx+rdx], 0
    je .Lrt_1105
    mov rcx, QWORD PTR [rax]
    mov rsi, QWORD PTR 16[rax]
    lea rdi, 1[rcx]
    mov QWORD PTR [rax], rdi
    mov rdi, QWORD PTR 0[rbp+rdx*8]
    mov QWORD PTR [rsi+rcx*8], rdi
.Lrt_1105:
    inc rdx
    jmp .Lrt_1104
.Lrt_1108:
    pop rbx
    pop rbp
    ret
"""),
    'rt_keys': ('.text', ('rt_nothing', 'rt_live_', 'rt_sort'), r"""rt_keys:
    push rbp
    mov rbp, rsp
    push r12
    and rsp, -16
    sub rsp, 16
    test rdi, rdi
    jne .Lrt_1110
    call rt_nothing
.Lrt_1110:
    mov r12, rsi
    mov rsi, QWORD PTR 24[rdi]
    call rt_live_
    cmp QWORD PTR rt_style[rip], 3
    jne .Lrt_1109
    mov rsi, rax
    mov rdi, rax
    xor ecx, ecx
    mov rdx, r12
    mov QWORD PTR 8[rsp], rax
    call rt_sort
    mov rax, QWORD PTR 8[rsp]
.Lrt_1109:
    mov r12, QWORD PTR -8[rbp]
    leave
    ret
"""),
    'rt_values': ('.text', ('rt_nothing', 'rt_live_', 'rt_sort'), r"""rt_values:
    push rbp
    mov rbp, rsp
    push r13
    push r12
    and rsp, -16
    sub rsp, 16
    test rdi, rdi
    jne .Lrt_1114
    call rt_nothing
.Lrt_1114:
    mov r13, rsi
    mov rsi, QWORD PTR 32[rdi]
    mov QWORD PTR 8[rsp], rdi
    call rt_live_
    cmp QWORD PTR rt_style[rip], 3
    mov rdi, QWORD PTR 8[rsp]
    mov r12, rax
    jne .Lrt_1113
    mov rsi, QWORD PTR 24[rdi]
    call rt_live_
    xor ecx, ecx
    mov rdx, r13
    mov rdi, r12
    mov rsi, rax
    call rt_sort
.Lrt_1113:
    lea rsp, -16[rbp]
    mov rax, r12
    pop r12
    pop r13
    pop rbp
    ret
"""),
    'rt_map_copy': ('.text', ('rt_nothing', 'rt_map', 'rt_put'), r"""rt_map_copy:
    push rbp
    mov rbp, rsp
    push r14
    push r12
    push rbx
    and rsp, -16
    sub rsp, 16
    test rdi, rdi
    jne .Lrt_1118
    call rt_nothing
.Lrt_1118:
    mov rbx, rdi
    mov r14, rsi
    xor r12d, r12d
    call rt_map
.Lrt_1119:
    cmp QWORD PTR 8[rbx], r12
    jle .Lrt_1123
    mov rdx, QWORD PTR 40[rbx]
    cmp BYTE PTR [rdx+r12], 0
    je .Lrt_1120
    mov rcx, QWORD PTR 24[rbx]
    mov rdx, QWORD PTR 32[rbx]
    mov rdi, rax
    mov QWORD PTR 8[rsp], rax
    mov rsi, QWORD PTR [rcx+r12*8]
    mov rdx, QWORD PTR [rdx+r12*8]
    mov rcx, r14
    call rt_put
    mov rax, QWORD PTR 8[rsp]
.Lrt_1120:
    inc r12
    jmp .Lrt_1119
.Lrt_1123:
    lea rsp, -24[rbp]
    pop rbx
    pop r12
    pop r14
    pop rbp
    ret
"""),
    'rt_set_of': ('.text', ('rt_nothing', 'rt_map', 'rt_put'), r"""rt_set_of:
    push rbp
    mov rbp, rsp
    push r14
    push r13
    push rbx
    and rsp, -16
    sub rsp, 16
    test rdi, rdi
    jne .Lrt_1125
    call rt_nothing
.Lrt_1125:
    mov rbx, rdi
    mov r14, rsi
    xor r13d, r13d
    call rt_map
.Lrt_1126:
    cmp QWORD PTR [rbx], r13
    jle .Lrt_1129
    mov rdx, QWORD PTR 16[rbx]
    mov rdi, rax
    mov rcx, r14
    mov QWORD PTR 8[rsp], rax
    mov rsi, QWORD PTR [rdx+r13*8]
    xor edx, edx
    inc r13
    call rt_put
    mov rax, QWORD PTR 8[rsp]
    jmp .Lrt_1126
.Lrt_1129:
    lea rsp, -24[rbp]
    pop rbx
    pop r13
    pop r14
    pop rbp
    ret
"""),
    'rt_after_': ('.text', (), r"""rt_after_:
    mov rax, rdi
.Lrt_1136:
    mov dl, BYTE PTR [rax]
    inc rax
    cmp dl, 76
    je .Lrt_1136
    cmp dl, 83
    je .Lrt_1136
    cmp dl, 68
    je .Lrt_1141
    ret
.Lrt_1141:
    push rbp
    mov rbp, rsp
    and rsp, -16
.Lrt_1139:
    mov rdi, rax
    call rt_after_
.Lrt_1134:
    mov dl, BYTE PTR [rax]
    inc rax
    cmp dl, 76
    je .Lrt_1134
    cmp dl, 83
    je .Lrt_1134
    cmp dl, 68
    je .Lrt_1139
    leave
    ret
"""),
    'rt_order': ('.text', ('rt_text_order',), r"""rt_order:
    push rbp
    mov rbp, rsp
    push r15
    push r14
    push r13
    push r12
    mov r12, rdi
    push rbx
    mov rbx, rsi
    and rsp, -16
    sub rsp, 16
    mov al, BYTE PTR [rdx]
    cmp al, 115
    jne .Lrt_1143
    call rt_text_order
    jmp .Lrt_1142
.Lrt_1143:
    cmp al, 102
    jne .Lrt_1145
    movq xmm0, rdi
    movq xmm1, rsi
    xor eax, eax
    comisd xmm0, xmm1
    seta al
    comisd xmm1, xmm0
    seta dl
    jmp .Lrt_1157
.Lrt_1145:
    cmp al, 76
    jne .Lrt_1146
    test rdi, rdi
    je .Lrt_1146
    test rsi, rsi
    je .Lrt_1146
    lea rax, 1[rdx]
    mov r13, QWORD PTR [rdi]
    mov r15, QWORD PTR [rsi]
    xor r14d, r14d
    mov QWORD PTR 8[rsp], rax
.Lrt_1147:
    cmp r13, r14
    jle .Lrt_1148
    cmp r14, r15
    jge .Lrt_1148
    mov rax, QWORD PTR 16[rbx]
    mov rdx, QWORD PTR 8[rsp]
    mov rsi, QWORD PTR [rax+r14*8]
    mov rax, QWORD PTR 16[r12]
    mov rdi, QWORD PTR [rax+r14*8]
    call rt_order
    test rax, rax
    jne .Lrt_1142
    inc r14
    jmp .Lrt_1147
.Lrt_1148:
    mov rax, r13
    sub rax, r15
    jmp .Lrt_1142
.Lrt_1146:
    xor eax, eax
    cmp r12, rbx
    setg al
    setl dl
.Lrt_1157:
    movzx edx, dl
    sub eax, edx
    cdqe
.Lrt_1142:
    lea rsp, -40[rbp]
    pop rbx
    pop r12
    pop r13
    pop r14
    pop r15
    pop rbp
    ret
"""),
    'rt_same_': ('.text', ('rt_text_same', 'rt_seek_', 'rt_after_'), r"""rt_same_:
    push rbp
    mov rbp, rsp
    push r15
    push r14
    mov r14, rsi
    push r13
    push r12
    push rbx
    mov rbx, rdi
    and rsp, -16
    sub rsp, 16
    mov r8b, BYTE PTR [rdx]
    cmp r8b, 115
    jne .Lrt_1159
    call rt_text_same
    jmp .Lrt_1158
.Lrt_1159:
    cmp r8b, 102
    jne .Lrt_1161
    movq xmm0, rsi
    movq xmm1, rdi
    xor eax, eax
    mov edx, 0
    ucomisd xmm0, xmm1
    setnp al
    cmovne rax, rdx
    jmp .Lrt_1158
.Lrt_1161:
    cmp rdi, rsi
    mov r12, rdx
    sete al
    test rdi, rdi
    sete dl
    or dl, al
    jne .Lrt_1162
    test rsi, rsi
    je .Lrt_1162
    mov edx, r8d
    and edx, -9
    cmp dl, 68
    je .Lrt_1163
    cmp r8b, 83
    je .Lrt_1163
.Lrt_1162:
    movzx eax, al
    jmp .Lrt_1158
.Lrt_1163:
    mov r15, QWORD PTR [rbx]
    xor eax, eax
    cmp r15, QWORD PTR [r14]
    jne .Lrt_1158
    cmp r8b, 76
    je .Lrt_1170
    mov rax, QWORD PTR 8[rbx]
    xor r13d, r13d
    inc r12
    mov QWORD PTR 8[rsp], rax
    jmp .Lrt_1165
.Lrt_1170:
    xor r13d, r13d
    inc r12
.Lrt_1164:
    cmp r15, r13
    jle .Lrt_1185
    mov rax, QWORD PTR 16[r14]
    mov rdx, r12
    mov rsi, QWORD PTR [rax+r13*8]
    mov rax, QWORD PTR 16[rbx]
    mov rdi, QWORD PTR [rax+r13*8]
    call rt_same_
    test rax, rax
    je .Lrt_1158
    inc r13
    jmp .Lrt_1164
.Lrt_1168:
    mov rax, QWORD PTR 40[rbx]
    cmp BYTE PTR [rax+r13], 0
    jne .Lrt_1186
.Lrt_1167:
    inc r13
.Lrt_1165:
    cmp QWORD PTR 8[rsp], r13
    jg .Lrt_1168
    jmp .Lrt_1185
.Lrt_1186:
    mov rax, QWORD PTR 24[rbx]
    mov rdx, r12
    mov rdi, r14
    mov BYTE PTR 7[rsp], r8b
    lea r15, 0[0+r13*8]
    mov rsi, QWORD PTR [rax+r13*8]
    call rt_seek_
    mov rsi, rax
    test rax, rax
    js .Lrt_1171
    mov r8b, BYTE PTR 7[rsp]
    cmp r8b, 68
    jne .Lrt_1167
    mov rdi, r12
    call rt_after_
    mov rdx, rax
    mov rax, QWORD PTR 32[r14]
    mov rsi, QWORD PTR [rax+rsi*8]
    mov rax, QWORD PTR 32[rbx]
    mov rdi, QWORD PTR [rax+r15]
    call rt_same_
    mov r8b, BYTE PTR 7[rsp]
    test rax, rax
    jne .Lrt_1167
    jmp .Lrt_1158
.Lrt_1185:
    mov eax, 1
    jmp .Lrt_1158
.Lrt_1171:
    xor eax, eax
.Lrt_1158:
    lea rsp, -40[rbp]
    pop rbx
    pop r12
    pop r13
    pop r14
    pop r15
    pop rbp
    ret
"""),
    'rt_same': ('.text', ('rt_same_',), r"""rt_same:
    push rbp
    mov rbp, rsp
    and rsp, -16
    call rt_same_
    leave
    ret
"""),
    'rt_cat_': ('.text', ('rt_join2',), r"""rt_cat_:
    sub rsp, 16
    xor eax, eax
.Lrt_1190:
    cmp BYTE PTR [rsi+rax], 0
    je .Lrt_1193
    inc rax
    jmp .Lrt_1190
.Lrt_1193:
    mov QWORD PTR 8[rsp], rsi
    mov rsi, rsp
    mov QWORD PTR [rsp], rax
    call rt_join2
    add rsp, 16
    ret
"""),
    '.Lrt_C42': ('.rodata', (), r""".Lrt_C42:
    .string "\\"
"""),
    '.Lrt_C43': ('.rodata', (), r""".Lrt_C43:
    .string "\\n"
"""),
    '.Lrt_C44': ('.rodata', (), r""".Lrt_C44:
    .string "\\t"
"""),
    '.Lrt_C45': ('.rodata', (), r""".Lrt_C45:
    .string "\\r"
"""),
    'rt_quoted_': ('.text', ('.Lrt_C42', 'rt_letter_', 'rt_text_', 'rt_join2', 'rt_cat_', '.Lrt_C43', '.Lrt_C44', '.Lrt_C45'), r"""rt_quoted_:
    push r15
    xor edx, edx
    xor eax, eax
    xor ecx, ecx
    push r14
    push r13
    push r12
    push rbp
    push rbx
    mov rbx, rdi
    mov rdi, QWORD PTR [rdi]
.Lrt_1195:
    cmp rdi, rdx
    jle .Lrt_1211
    mov rsi, QWORD PTR 8[rbx]
    xor r8d, r8d
    mov sil, BYTE PTR [rsi+rdx]
    cmp sil, 39
    sete r8b
    or rcx, r8
    cmp sil, 34
    sete sil
    inc rdx
    movzx esi, sil
    or rax, rsi
    jmp .Lrt_1195
.Lrt_1211:
    xor rax, 1
    lea r14, .Lrt_C42[rip]
    and rax, rcx
    cmp rax, 1
    sbb ebp, ebp
    xor esi, esi
    and ebp, 5
    add ebp, 34
    movzx r13d, bpl
    mov edi, r13d
    call rt_letter_
    xor edi, edi
    mov r12, rax
    call rt_text_
    mov rsi, r12
    xor r12d, r12d
    mov rdi, rax
    call rt_join2
    mov r8, rax
.Lrt_1198:
    cmp QWORD PTR [rbx], r12
    jle .Lrt_1212
    mov rax, QWORD PTR 8[rbx]
    mov r15b, BYTE PTR [rax+r12]
    cmp bpl, r15b
    je .Lrt_1207
    cmp r15b, 92
    jne .Lrt_1199
.Lrt_1207:
    mov rdi, r8
    mov rsi, r14
    call rt_cat_
    mov r8, rax
    jmp .Lrt_1201
.Lrt_1199:
    lea rsi, .Lrt_C43[rip]
    cmp r15b, 10
    je .Lrt_1210
    lea rsi, .Lrt_C44[rip]
    cmp r15b, 9
    je .Lrt_1210
    cmp r15b, 13
    jne .Lrt_1201
    lea rsi, .Lrt_C45[rip]
.Lrt_1210:
    mov rdi, r8
    call rt_cat_
    jmp .Lrt_1209
.Lrt_1201:
    movzx edi, r15b
    call rt_letter_
    mov rdi, r8
    mov rsi, rax
    call rt_join2
.Lrt_1209:
    mov r8, rax
    inc r12
    jmp .Lrt_1198
.Lrt_1212:
    mov edi, r13d
    call rt_letter_
    mov rdi, r8
    mov rsi, rax
    call rt_join2
    pop rbx
    pop rbp
    pop r12
    pop r13
    pop r14
    pop r15
    ret
"""),
    '.Lrt_C46': ('.rodata', (), r""".Lrt_C46:
    .string "1"
"""),
    '.Lrt_C47': ('.rodata', (), r""".Lrt_C47:
    .string "0"
"""),
    '.Lrt_C48': ('.rodata', (), r""".Lrt_C48:
    .string "False"
"""),
    '.Lrt_C49': ('.rodata', (), r""".Lrt_C49:
    .string "false"
"""),
    '.Lrt_C50': ('.rodata', (), r""".Lrt_C50:
    .string "true"
"""),
    '.Lrt_C51': ('.rodata', (), r""".Lrt_C51:
    .string "True"
"""),
    '.Lrt_C52': ('.rodata', (), r""".Lrt_C52:
    .string "<nil>"
"""),
    '.Lrt_C53': ('.rodata', (), r""".Lrt_C53:
    .string "None"
"""),
    '.Lrt_C54': ('.rodata', (), r""".Lrt_C54:
    .string "null"
"""),
    '.Lrt_C55': ('.rodata', (), r""".Lrt_C55:
    .string ", "
"""),
    '.Lrt_C56': ('.rodata', (), r""".Lrt_C56:
    .string "[ "
"""),
    '.Lrt_C57': ('.rodata', (), r""".Lrt_C57:
    .string "["
"""),
    '.Lrt_C58': ('.rodata', (), r""".Lrt_C58:
    .string " "
"""),
    '.Lrt_C59': ('.rodata', (), r""".Lrt_C59:
    .string " ]"
"""),
    '.Lrt_C60': ('.rodata', (), r""".Lrt_C60:
    .string "]"
"""),
    '.Lrt_C61': ('.rodata', (), r""".Lrt_C61:
    .string "{}"
"""),
    '.Lrt_C62': ('.rodata', (), r""".Lrt_C62:
    .string "set()"
"""),
    '.Lrt_C63': ('.rodata', (), r""".Lrt_C63:
    .string ") { "
"""),
    '.Lrt_C64': ('.rodata', (), r""".Lrt_C64:
    .string ") {"
"""),
    '.Lrt_C65': ('.rodata', (), r""".Lrt_C65:
    .string "Map("
"""),
    '.Lrt_C66': ('.rodata', (), r""".Lrt_C66:
    .string "Set("
"""),
    '.Lrt_C67': ('.rodata', (), r""".Lrt_C67:
    .string "{"
"""),
    '.Lrt_C68': ('.rodata', (), r""".Lrt_C68:
    .string "map["
"""),
    '.Lrt_C69': ('.rodata', (), r""".Lrt_C69:
    .string ":"
"""),
    '.Lrt_C70': ('.rodata', (), r""".Lrt_C70:
    .string " => "
"""),
    '.Lrt_C71': ('.rodata', (), r""".Lrt_C71:
    .string ": "
"""),
    '.Lrt_C72': ('.rodata', (), r""".Lrt_C72:
    .string "="
"""),
    '.Lrt_C73': ('.rodata', (), r""".Lrt_C73:
    .string "}"
"""),
    '.Lrt_C74': ('.rodata', (), r""".Lrt_C74:
    .string " }"
"""),
    '.Lrt_C75': ('.rodata', (), r""".Lrt_C75:
    .string "(object)"
"""),
    '.Lrt_C76': ('.rodata', (), r""".Lrt_C76:
    .string "[]"
"""),
    '.Lrt_C77': ('.rodata', (), r""".Lrt_C77:
    .string ":true"
"""),
    'rt_show_': ('.text', ('rt_whole_', 'rt_real_', 'rt_fresh_', 'rt_text_', '.Lrt_C47', '.Lrt_C46', '.Lrt_C48', '.Lrt_C51', '.Lrt_C49', '.Lrt_C50', '.Lrt_C53', '.Lrt_C52', '.Lrt_C54', '.Lrt_C7', 'rt_quoted_', '.Lrt_C75', '.Lrt_C55', '.Lrt_C56', '.Lrt_C76', '.Lrt_C58', '.Lrt_C57', 'rt_cat_', 'rt_join2', '.Lrt_C60', '.Lrt_C59', 'rt_after_', '.Lrt_C62', '.Lrt_C61', '.Lrt_C63', '.Lrt_C66', '.Lrt_C64', '.Lrt_C65', '.Lrt_C68', '.Lrt_C67', 'rt_live_', 'rt_sort', '.Lrt_C72', '.Lrt_C69', '.Lrt_C70', '.Lrt_C71', '.Lrt_C77', '.Lrt_C74', '.Lrt_C73'), r"""rt_show_:
    lea r10, 8[rsp]
    and rsp, -16
    xor eax, eax
    mov ecx, 101
    push QWORD PTR -8[r10]
    push rbp
    mov rbp, rsp
    push r15
    push r14
    push r13
    push r12
    mov r12, rdi
    lea rdi, -452[rbp]
    push r10
    push rbx
    lea rbx, -452[rbp]
    sub rsp, 496
    rep stosd
    mov al, BYTE PTR [rsi]
    cmp al, 105
    jne .Lrt_1214
    mov rsi, r12
    mov rdi, rbx
    call rt_whole_
    jmp .Lrt_1306
.Lrt_1214:
    cmp al, 102
    jne .Lrt_1216
    movq xmm0, r12
    mov rdi, rbx
    call rt_real_
.Lrt_1306:
    movsx rsi, DWORD PTR -52[rbp]
    mov rdi, rbx
    call rt_fresh_
    jmp .Lrt_1213
.Lrt_1216:
    mov r15, rsi
    xor edi, edi
    xor esi, esi
    mov r13, rdx
    call rt_text_
    mov r14b, BYTE PTR [r15]
    mov QWORD PTR -488[rbp], rax
    cmp r14b, 98
    jne .Lrt_1217
    mov rax, QWORD PTR rt_style[rip]
    cmp rax, 3
    jne .Lrt_1218
    test r12, r12
    lea rsi, .Lrt_C47[rip]
    lea rax, .Lrt_C46[rip]
    jmp .Lrt_1301
.Lrt_1218:
    test rax, -5
    jne .Lrt_1220
    test r12, r12
    lea rsi, .Lrt_C48[rip]
    lea rax, .Lrt_C51[rip]
    jmp .Lrt_1301
.Lrt_1220:
    test r12, r12
    lea rsi, .Lrt_C49[rip]
    lea rax, .Lrt_C50[rip]
.Lrt_1301:
    cmovne rsi, rax
.Lrt_1307:
    mov rdi, QWORD PTR -488[rbp]
    jmp .Lrt_1305
.Lrt_1217:
    test r12, r12
    jne .Lrt_1222
    mov rax, QWORD PTR rt_style[rip]
    lea rsi, .Lrt_C53[rip]
    test rax, rax
    je .Lrt_1307
    lea rsi, .Lrt_C52[rip]
    cmp rax, 5
    je .Lrt_1307
    cmp rax, 4
    lea rsi, .Lrt_C54[rip]
    lea rax, .Lrt_C7[rip]
.Lrt_1308:
    cmove rsi, rax
    jmp .Lrt_1307
.Lrt_1222:
    mov rax, r12
    cmp r14b, 115
    jne .Lrt_1224
    test r13, r13
    je .Lrt_1213
    cmp QWORD PTR rt_style[rip], 1
    ja .Lrt_1213
    mov rdi, r12
    call rt_quoted_
    jmp .Lrt_1213
.Lrt_1224:
    cmp r14b, 111
    jne .Lrt_1225
    mov rdx, QWORD PTR [r12]
    mov rdx, QWORD PTR [rdx]
    test rdx, rdx
    je .Lrt_1226
    mov rdi, r12
    call rdx
    jmp .Lrt_1213
.Lrt_1226:
    lea rsi, .Lrt_C75[rip]
    jmp .Lrt_1307
.Lrt_1225:
    mov r13, QWORD PTR rt_style[rip]
    cmp r13, 5
    je .Lrt_1227
    lea rax, .Lrt_C55[rip]
    mov QWORD PTR -504[rbp], rax
    cmp r14b, 76
    jne .Lrt_1228
    cmp r13, 1
    jne .Lrt_1259
    cmp QWORD PTR [r12], 0
    mov r14, rax
    lea rsi, .Lrt_C56[rip]
    jne .Lrt_1229
    lea rsi, .Lrt_C76[rip]
    jmp .Lrt_1307
.Lrt_1259:
    lea r14, .Lrt_C55[rip]
    jmp .Lrt_1302
.Lrt_1227:
    cmp r14b, 76
    jne .Lrt_1309
    lea r14, .Lrt_C58[rip]
.Lrt_1302:
    lea rsi, .Lrt_C57[rip]
.Lrt_1229:
    mov rdi, QWORD PTR -488[rbp]
    xor ebx, ebx
    call rt_cat_
    mov rcx, rax
    lea rax, 1[r15]
    mov QWORD PTR -488[rbp], rax
.Lrt_1230:
    cmp QWORD PTR [r12], rbx
    jle .Lrt_1310
    mov rax, QWORD PTR 16[r12]
    mov rsi, QWORD PTR -488[rbp]
    mov edx, 1
    mov QWORD PTR -496[rbp], rcx
    mov rdi, QWORD PTR [rax+rbx*8]
    call rt_show_
    test rbx, rbx
    mov rcx, QWORD PTR -496[rbp]
    mov r15, rax
    je .Lrt_1231
    mov rdi, rcx
    mov rsi, r14
    call rt_cat_
    mov rcx, rax
.Lrt_1231:
    mov rdi, rcx
    mov rsi, r15
    inc rbx
    call rt_join2
    mov rcx, rax
    jmp .Lrt_1230
.Lrt_1310:
    dec r13
    lea rsi, .Lrt_C60[rip]
    lea rax, .Lrt_C59[rip]
    mov rdi, rcx
    cmove rsi, rax
    jmp .Lrt_1305
.Lrt_1309:
    lea rax, .Lrt_C58[rip]
    mov QWORD PTR -504[rbp], rax
.Lrt_1228:
    lea rax, 1[r15]
    mov QWORD PTR -496[rbp], rax
    mov QWORD PTR -512[rbp], rax
    cmp r14b, 68
    jne .Lrt_1234
    mov rdi, rax
    call rt_after_
    mov QWORD PTR -512[rbp], rax
.Lrt_1234:
    mov r15, QWORD PTR [r12]
    mov rax, r13
    or rax, r15
    jne .Lrt_1235
    cmp r14b, 68
    lea rsi, .Lrt_C62[rip]
    lea rax, .Lrt_C61[rip]
    jmp .Lrt_1308
.Lrt_1235:
    cmp r13, 1
    jne .Lrt_1237
    mov rdi, rbx
    mov rsi, r15
    call rt_whole_
    movsx rdx, DWORD PTR -52[rbp]
    test r15, r15
    lea rax, .Lrt_C63[rip]
    mov QWORD PTR -464[rbp], rbx
    lea rsi, .Lrt_C66[rip]
    mov rdi, QWORD PTR -488[rbp]
    mov QWORD PTR -472[rbp], rdx
    lea rdx, .Lrt_C64[rip]
    cmove rax, rdx
    cmp r14b, 68
    mov rbx, rax
    lea rax, .Lrt_C65[rip]
    cmove rsi, rax
    call rt_cat_
    lea rsi, -472[rbp]
    mov rdi, rax
    call rt_join2
    mov rsi, rbx
    mov rdi, rax
    jmp .Lrt_1303
.Lrt_1237:
    lea rsi, .Lrt_C68[rip]
    cmp r13, 5
    je .Lrt_1241
    cmp r14b, 68
    je .Lrt_1267
    lea rsi, .Lrt_C57[rip]
    cmp r13, 2
    je .Lrt_1241
.Lrt_1267:
    lea rsi, .Lrt_C67[rip]
.Lrt_1241:
    mov rdi, QWORD PTR -488[rbp]
.Lrt_1303:
    call rt_cat_
    mov rsi, QWORD PTR 24[r12]
    mov rdi, r12
    mov rbx, rax
    call rt_live_
    mov rsi, QWORD PTR 32[r12]
    mov rdi, r12
    mov QWORD PTR -488[rbp], rax
    call rt_live_
    mov QWORD PTR -520[rbp], rax
    cmp r13, 5
    jne .Lrt_1242
    mov rdx, QWORD PTR -496[rbp]
    mov rsi, QWORD PTR -488[rbp]
    xor ecx, ecx
    mov rdi, rax
    call rt_sort
    mov rsi, QWORD PTR -488[rbp]
    mov rdx, QWORD PTR -496[rbp]
    xor ecx, ecx
    mov rdi, rsi
    call rt_sort
.Lrt_1242:
    xor r15d, r15d
.Lrt_1243:
    mov rax, QWORD PTR -488[rbp]
    cmp QWORD PTR [rax], r15
    jle .Lrt_1311
    lea rax, 0[0+r15*8]
    mov rsi, QWORD PTR -496[rbp]
    mov edx, 1
    mov QWORD PTR -528[rbp], rax
    mov rax, QWORD PTR -488[rbp]
    mov rax, QWORD PTR 16[rax]
    mov rdi, QWORD PTR [rax+r15*8]
    call rt_show_
    mov QWORD PTR -536[rbp], rax
    test r15, r15
    je .Lrt_1244
    mov rsi, QWORD PTR -504[rbp]
    mov rdi, rbx
    call rt_cat_
    mov rbx, rax
.Lrt_1244:
    mov rsi, QWORD PTR -536[rbp]
    mov rdi, rbx
    call rt_join2
    mov rbx, rax
    cmp r14b, 68
    jne .Lrt_1245
    mov rax, QWORD PTR -520[rbp]
    mov rcx, QWORD PTR -528[rbp]
    mov edx, 1
    mov rsi, QWORD PTR -512[rbp]
    mov rax, QWORD PTR 16[rax]
    mov rdi, QWORD PTR [rax+rcx]
    call rt_show_
    lea rsi, .Lrt_C72[rip]
    mov QWORD PTR -528[rbp], rax
    cmp r13, 2
    je .Lrt_1246
    lea rsi, .Lrt_C69[rip]
    cmp r13, 5
    je .Lrt_1246
    cmp r13, 1
    lea rsi, .Lrt_C70[rip]
    lea rax, .Lrt_C71[rip]
    cmovne rsi, rax
.Lrt_1246:
    mov rdi, rbx
    call rt_cat_
    mov rsi, QWORD PTR -528[rbp]
    mov rdi, rax
    call rt_join2
    jmp .Lrt_1304
.Lrt_1245:
    cmp r13, 5
    jne .Lrt_1247
    lea rsi, .Lrt_C77[rip]
    mov rdi, rax
    call rt_cat_
.Lrt_1304:
    mov rbx, rax
.Lrt_1247:
    inc r15
    jmp .Lrt_1243
.Lrt_1311:
    cmp r13, 1
    jne .Lrt_1249
    cmp QWORD PTR [r12], 0
    lea rsi, .Lrt_C74[rip]
    lea rax, .Lrt_C73[rip]
    cmove rsi, rax
    jmp .Lrt_1250
.Lrt_1249:
    lea rsi, .Lrt_C60[rip]
    cmp r13, 5
    je .Lrt_1250
    cmp r14b, 68
    je .Lrt_1275
    cmp r13, 2
    je .Lrt_1250
.Lrt_1275:
    lea rsi, .Lrt_C73[rip]
.Lrt_1250:
    mov rdi, rbx
.Lrt_1305:
    call rt_cat_
.Lrt_1213:
    add rsp, 496
    pop rbx
    pop r10
    pop r12
    pop r13
    pop r14
    pop r15
    pop rbp
    lea rsp, -8[r10]
    ret
"""),
    'rt_show': ('.text', ('rt_show_',), r"""rt_show:
    push rbp
    xor edx, edx
    mov rbp, rsp
    and rsp, -16
    call rt_show_
    leave
    ret
"""),
    'rt_js_list': ('.text', ('rt_nothing', 'rt_list', 'rt_show_', 'rt_push', 'rt_comma_4_', 'rt_join'), r"""rt_js_list:
    push rbp
    mov rbp, rsp
    push r14
    push r13
    push r12
    push rbx
    and rsp, -16
    test rdi, rdi
    jne .Lrt_1315
    call rt_nothing
.Lrt_1315:
    mov rbx, rdi
    mov rdi, QWORD PTR [rdi]
    mov r12, rsi
    xor r14d, r14d
    call rt_list
    mov r13, rax
.Lrt_1316:
    cmp QWORD PTR [rbx], r14
    jle .Lrt_1321
    mov rax, QWORD PTR 16[rbx]
    cmp BYTE PTR [r12], 76
    mov rdi, QWORD PTR [rax+r14*8]
    jne .Lrt_1317
    lea rsi, 1[r12]
    call rt_js_list
    jmp .Lrt_1318
.Lrt_1317:
    xor edx, edx
    mov rsi, r12
    call rt_show_
.Lrt_1318:
    mov rsi, rax
    mov rdi, r13
    inc r14
    call rt_push
    jmp .Lrt_1316
.Lrt_1321:
    mov rsi, r13
    lea rdi, rt_comma_4_[rip]
    call rt_join
    lea rsp, -32[rbp]
    pop rbx
    pop r12
    pop r13
    pop r14
    pop rbp
    ret
"""),
    '.Lrt_C78': ('.rodata', (), r""".Lrt_C78:
    .string "s"
"""),
    'rt_print_text': ('.text', ('.Lrt_C78', 'rt_show_', 'rt_put_'), r"""rt_print_text:
    push rbp
    mov rax, rdi
    mov rbp, rsp
    and rsp, -16
    test rdi, rdi
    jne .Lrt_1323
    xor edx, edx
    lea rsi, .Lrt_C78[rip]
    xor edi, edi
    call rt_show_
.Lrt_1323:
    mov rdi, QWORD PTR 8[rax]
    mov rsi, QWORD PTR [rax]
    call rt_put_
    leave
    ret
"""),
    'rt_print': ('.text', ('rt_show_', 'rt_print_text'), r"""rt_print:
    push rbp
    xor edx, edx
    mov rbp, rsp
    and rsp, -16
    call rt_show_
    mov rdi, rax
    call rt_print_text
    leave
    ret
"""),
    'rt_print_whole': ('.text', ('rt_whole_', 'rt_put_'), r"""rt_print_whole:
    push rbx
    mov rsi, rdi
    xor eax, eax
    mov ecx, 101
    sub rsp, 416
    lea rbx, 12[rsp]
    lea rdi, 12[rsp]
    rep stosd
    mov rdi, rbx
    call rt_whole_
    movsx rsi, DWORD PTR 412[rsp]
    mov rdi, rbx
    call rt_put_
    add rsp, 416
    pop rbx
    ret
"""),
    'rt_input': ('.text', ('rt_text_', 'rt_print_text', 'rt_flush', 'rt_in_1_', 'rt_end_2_', 'rt_at_3_', 'rt_why_0_', 'rt_raise', 'rt_letter_', 'rt_join2'), r"""rt_input:
    push rbp
    xor esi, esi
    mov rbp, rsp
    push r12
    mov r12, rdi
    xor edi, edi
    push rbx
    and rsp, -16
    call rt_text_
    mov rbx, rax
    test r12, r12
    je .Lrt_1331
    mov rdi, r12
    call rt_print_text
.Lrt_1331:
    call rt_flush
    xor r12d, r12d
.Lrt_1335:
    lea rsi, rt_in_1_[rip]
    mov edx, 4096
.Lrt_1334:
    mov rax, QWORD PTR rt_end_2_[rip]
    cmp QWORD PTR rt_at_3_[rip], rax
    jne .Lrt_1332
    xor ecx, ecx
    xor eax, eax
    xor r10d, r10d
    xor r8d, r8d
    mov QWORD PTR rt_at_3_[rip], rcx
    xor r9d, r9d
    mov rdi, rax
    syscall
    mov QWORD PTR rt_end_2_[rip], rax
    test rax, rax
    jg .Lrt_1332
    xor eax, eax
    mov QWORD PTR rt_end_2_[rip], rax
    test r12, r12
    jne .Lrt_1330
    lea rdi, rt_why_0_[rip]
    call rt_raise
.Lrt_1332:
    mov rax, QWORD PTR rt_at_3_[rip]
    movzx edi, BYTE PTR [rsi+rax]
    lea rcx, 1[rax]
    mov QWORD PTR rt_at_3_[rip], rcx
    cmp dil, 10
    je .Lrt_1330
    mov r12d, 1
    cmp dil, 13
    je .Lrt_1334
    call rt_letter_
    mov rdi, rbx
    mov rsi, rax
    call rt_join2
    mov rbx, rax
    jmp .Lrt_1335
.Lrt_1330:
    lea rsp, -16[rbp]
    mov rax, rbx
    pop rbx
    pop r12
    pop rbp
    ret
"""),
    '.Lrt_C79': ('.rodata', (), r""".Lrt_C79:
    .string "too many calls inside each other"
"""),
    'rt_why_39_': ('.data', ('.Lrt_C79',), r"""    .balign 16
rt_why_39_:
    .quad 32
    .quad .Lrt_C79
"""),
    '.Lrt_C80': ('.rodata', (), r""".Lrt_C80:
    .string "a whole number grew past 64 bits"
"""),
    'rt_why_38_': ('.data', ('.Lrt_C80',), r"""    .balign 16
rt_why_38_:
    .quad 32
    .quad .Lrt_C80
"""),
    '.Lrt_C81': ('.rodata', (), r""".Lrt_C81:
    .string "a loop that counts by zero"
"""),
    'rt_why_37_': ('.data', ('.Lrt_C81',), r"""    .balign 16
rt_why_37_:
    .quad 26
    .quad .Lrt_C81
"""),
    '.Lrt_C82': ('.rodata', (), r""".Lrt_C82:
    .string "this is empty (None or null)"
"""),
    'rt_why_36_': ('.data', ('.Lrt_C82',), r"""    .balign 16
rt_why_36_:
    .quad 28
    .quad .Lrt_C82
"""),
    '.Lrt_C83': ('.rodata', (), r""".Lrt_C83:
    .string "out of memory"
"""),
    'rt_why_35_': ('.data', ('.Lrt_C83',), r"""    .balign 16
rt_why_35_:
    .quad 13
    .quad .Lrt_C83
"""),
    'rt_all_34_': ('.bss', (), r"""    .balign 32
rt_all_34_:
    .zero 256
"""),
    'rt_one_33_': ('.bss', (), r"""    .balign 32
rt_one_33_:
    .zero 4096
"""),
    '.Lrt_C84': ('.rodata', (), r""".Lrt_C84:
    .string "Index was out of range. Must be non-negative and less than the size of the collection. (Parameter 'index')"
"""),
    'rt_why_32_': ('.data', ('.Lrt_C84',), r"""    .balign 16
rt_why_32_:
    .quad 106
    .quad .Lrt_C84
"""),
    '.Lrt_C85': ('.rodata', (), r""".Lrt_C85:
    .string "list index out of range"
"""),
    'rt_why_31_': ('.data', ('.Lrt_C85',), r"""    .balign 16
rt_why_31_:
    .quad 23
    .quad .Lrt_C85
"""),
    '.Lrt_C86': ('.rodata', (), r""".Lrt_C86:
    .string "a position outside the list or text"
"""),
    'rt_why_30_': ('.data', ('.Lrt_C86',), r"""    .balign 16
rt_why_30_:
    .quad 35
    .quad .Lrt_C86
"""),
    '.Lrt_C87': ('.rodata', (), r""".Lrt_C87:
    .string "string index out of range"
"""),
    'rt_why_29_': ('.data', ('.Lrt_C87',), r"""    .balign 16
rt_why_29_:
    .quad 25
    .quad .Lrt_C87
"""),
    '.Lrt_C88': ('.rodata', (), r""".Lrt_C88:
    .string "the code of a letter that is not there"
"""),
    'rt_why_28_': ('.data', ('.Lrt_C88',), r"""    .balign 16
rt_why_28_:
    .quad 38
    .quad .Lrt_C88
"""),
    '.Lrt_C89': ('.rodata', (), r""".Lrt_C89:
    .string "no letter has that code"
"""),
    'rt_why_27_': ('.data', ('.Lrt_C89',), r"""    .balign 16
rt_why_27_:
    .quad 23
    .quad .Lrt_C89
"""),
    '.Lrt_C90': ('.rodata', (), r""".Lrt_C90:
    .string "a part outside the list or text"
"""),
    'rt_why_26_': ('.data', ('.Lrt_C90',), r"""    .balign 16
rt_why_26_:
    .quad 31
    .quad .Lrt_C90
"""),
    'rt_why_25_': ('.data', ('.Lrt_C83',), r"""    .balign 16
rt_why_25_:
    .quad 13
    .quad .Lrt_C83
"""),
    '.Lrt_C91': ('.rodata', (), r""".Lrt_C91:
    .string "replacing nothing"
"""),
    'rt_why_24_': ('.data', ('.Lrt_C91',), r"""    .balign 16
rt_why_24_:
    .quad 17
    .quad .Lrt_C91
"""),
    '.Lrt_C92': ('.rodata', (), r""".Lrt_C92:
    .string "/ by zero"
"""),
    'rt_why_23_': ('.data', ('.Lrt_C92',), r"""    .balign 16
rt_why_23_:
    .quad 9
    .quad .Lrt_C92
"""),
    '.Lrt_C93': ('.rodata', (), r""".Lrt_C93:
    .string "Attempted to divide by zero."
"""),
    'rt_why_22_': ('.data', ('.Lrt_C93',), r"""    .balign 16
rt_why_22_:
    .quad 28
    .quad .Lrt_C93
"""),
    '.Lrt_C94': ('.rodata', (), r""".Lrt_C94:
    .string "runtime error: integer divide by zero"
"""),
    'rt_why_21_': ('.data', ('.Lrt_C94',), r"""    .balign 16
rt_why_21_:
    .quad 37
    .quad .Lrt_C94
"""),
    '.Lrt_C95': ('.rodata', (), r""".Lrt_C95:
    .string "division by zero"
"""),
    'rt_why_20_': ('.data', ('.Lrt_C95',), r"""    .balign 16
rt_why_20_:
    .quad 16
    .quad .Lrt_C95
"""),
    '.Lrt_C96': ('.rodata', (), r""".Lrt_C96:
    .string "a whole number to a power below zero"
"""),
    'rt_why_19_': ('.data', ('.Lrt_C96',), r"""    .balign 16
rt_why_19_:
    .quad 36
    .quad .Lrt_C96
"""),
    '.Lrt_C97': ('.rodata', (), r""".Lrt_C97:
    .string "moving bits by less than zero"
"""),
    'rt_why_18_': ('.data', ('.Lrt_C97',), r"""    .balign 16
rt_why_18_:
    .quad 29
    .quad .Lrt_C97
"""),
    'rt_why_17_': ('.data', ('.Lrt_C97',), r"""    .balign 16
rt_why_17_:
    .quad 29
    .quad .Lrt_C97
"""),
    '.Lrt_C98': ('.rodata', (), r""".Lrt_C98:
    .string "a number too large to be whole"
"""),
    'rt_why_16_': ('.data', ('.Lrt_C98',), r"""    .balign 16
rt_why_16_:
    .quad 30
    .quad .Lrt_C98
"""),
    '.Lrt_C99': ('.rodata', (), r""".Lrt_C99:
    .string "the square root of a number below zero"
"""),
    'rt_why_15_': ('.data', ('.Lrt_C99',), r"""    .balign 16
rt_why_15_:
    .quad 38
    .quad .Lrt_C99
"""),
    '.Lrt_C100': ('.rodata', (), r""".Lrt_C100:
    .string "a number below zero to a power that is not whole"
"""),
    'rt_why_14_': ('.data', ('.Lrt_C100',), r"""    .balign 16
rt_why_14_:
    .quad 48
    .quad .Lrt_C100
"""),
    'rt_LOW_13_': ('.rodata', (), r"""rt_LOW_13_:
    .ascii "\374\372\375\374\374\374"
"""),
    'rt_HIGH_12_': ('.rodata', (), r"""rt_HIGH_12_:
    .ascii "\020\025\007\006\021\006"
"""),
    'rt_why_11_': ('.data', ('.Lrt_C83',), r"""    .balign 16
rt_why_11_:
    .quad 13
    .quad .Lrt_C83
"""),
    '.Lrt_C101': ('.rodata', (), r""".Lrt_C101:
    .string "pop from empty list"
"""),
    'rt_why_10_': ('.data', ('.Lrt_C101',), r"""    .balign 16
rt_why_10_:
    .quad 19
    .quad .Lrt_C101
"""),
    '.Lrt_C102': ('.rodata', (), r""".Lrt_C102:
    .string "taking something out of an empty list"
"""),
    'rt_why_9_': ('.data', ('.Lrt_C102',), r"""    .balign 16
rt_why_9_:
    .quad 37
    .quad .Lrt_C102
"""),
    'rt_why_8_': ('.data', ('.Lrt_C86',), r"""    .balign 16
rt_why_8_:
    .quad 35
    .quad .Lrt_C86
"""),
    '.Lrt_C103': ('.rodata', (), r""".Lrt_C103:
    .string "that is not in the list"
"""),
    'rt_why_7_': ('.data', ('.Lrt_C103',), r"""    .balign 16
rt_why_7_:
    .quad 23
    .quad .Lrt_C103
"""),
    '.Lrt_C104': ('.rodata', (), r""".Lrt_C104:
    .string "the largest or smallest of an empty list"
"""),
    'rt_why_6_': ('.data', ('.Lrt_C104',), r"""    .balign 16
rt_why_6_:
    .quad 40
    .quad .Lrt_C104
"""),
    '.Lrt_C105': ('.rodata', (), r""".Lrt_C105:
    .string "splitting at nothing"
"""),
    'rt_why_5_': ('.data', ('.Lrt_C105',), r"""    .balign 16
rt_why_5_:
    .quad 20
    .quad .Lrt_C105
"""),
    '.Lrt_C106': ('.rodata', (), r""".Lrt_C106:
    .string ","
"""),
    'rt_comma_4_': ('.data', ('.Lrt_C106',), r"""    .balign 16
rt_comma_4_:
    .quad 1
    .quad .Lrt_C106
"""),
    'rt_at_3_': ('.bss', (), r"""    .balign 8
rt_at_3_:
    .zero 8
"""),
    'rt_end_2_': ('.bss', (), r"""    .balign 8
rt_end_2_:
    .zero 8
"""),
    'rt_in_1_': ('.bss', (), r"""    .balign 32
rt_in_1_:
    .zero 4096
"""),
    '.Lrt_C107': ('.rodata', (), r""".Lrt_C107:
    .string "nothing more to read"
"""),
    'rt_why_0_': ('.data', ('.Lrt_C107',), r"""    .balign 16
rt_why_0_:
    .quad 20
    .quad .Lrt_C107
"""),
    '.Lrt_C9': ('.rodata', ('.Lrt_C13',), r"""    .set .Lrt_C9, .Lrt_C13
"""),
    '.Lrt_C10': ('.rodata', (), r"""    .balign 8
.Lrt_C10:
    .long 0
    .long 1127219200
"""),
    '.Lrt_C11': ('.rodata', (), r"""    .balign 8
.Lrt_C11:
    .long 0
    .long -1020264448
"""),
    '.Lrt_C12': ('.rodata', (), r"""    .balign 8
.Lrt_C12:
    .long 0
    .long 1072693248
"""),
    '.Lrt_C13': ('.rodata', (), r"""    .balign 16
.Lrt_C13:
    .long 0
    .long -2147483648
    .long 0
    .long 0
"""),
    '.Lrt_C15': ('.rodata', (), r"""    .balign 8
.Lrt_C15:
    .long 0
    .long 1138753536
"""),
    '.Lrt_C16': ('.rodata', (), r"""    .balign 8
.Lrt_C16:
    .long 0
    .long -1008730112
"""),
    '.Lrt_C17': ('.rodata', (), r"""    .balign 8
.Lrt_C17:
    .long 0
    .long 1071644672
"""),
    '.Lrt_C19': ('.rodata', (), r"""    .balign 8
.Lrt_C19:
    .long 0
    .long 1083179008
"""),
    '.Lrt_C20': ('.rodata', (), r"""    .balign 8
.Lrt_C20:
    .long 0
    .long -1064304640
"""),
    '.Lrt_C21': ('.rodata', (), r"""    .balign 4
.Lrt_C21:
    .long 1149861888
"""),
    '.Lrt_C22': ('.rodata', (), r"""    .balign 4
.Lrt_C22:
    .long -997621760
"""),
    '.Lrt_C23': ('.rodata', (), r"""    .balign 4
.Lrt_C23:
    .long 1092616192
"""),
    '.Lrt_C24': ('.rodata', (), r"""    .balign 4
.Lrt_C24:
    .long 1602224128
"""),
    '.Lrt_C30': ('.rodata', (), r"""    .balign 8
.Lrt_C30:
    .long -1
    .long 2146435071
"""),
}
