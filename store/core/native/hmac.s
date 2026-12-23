# HMAC-SHA256 (RFC 2104) and SHA-256 over memory, for kos-core.
#
# Both pad IN PLACE to avoid a second copy of a secret: the caller leaves MSG_TAIL writable bytes
# after every message (and after a key longer than 64 bytes), and hmac also needs MSG_HEAD before it.
# No branch and no address depends on the content of a key or a message, only on lengths.

.equ MSG_HEAD, 64
.equ MSG_TAIL, 128

.text

# rdi = message, rsi = length, rdx = 32-byte result
sha256_mem:
    push    rbx
    push    rbp
    push    r12
    push    r13
    sub     rsp, 40
    mov     rbx, rdi                                # next block
    mov     r12, rdx
    lea     rbp, [rdi + rsi]                        # end of the padded message, once padded
    mov     r13, rsi
    movdqu  xmm0, xmmword ptr [rip + sha256_iv]
    movdqu  xmmword ptr [rsp], xmm0
    movdqu  xmm0, xmmword ptr [rip + sha256_iv + 16]
    movdqu  xmmword ptr [rsp + 16], xmm0
    mov     byte ptr [rbp], 0x80
    inc     rbp
1:  mov     rax, rbp
    sub     rax, rbx
    and     eax, 63
    cmp     eax, 56
    je      2f
    mov     byte ptr [rbp], 0
    inc     rbp
    jmp     1b
2:  shl     r13, 3
    bswap   r13
    mov     qword ptr [rbp], r13
    add     rbp, 8
3:  mov     rdi, rsp
    mov     rsi, rbx
    call    sha256_block
    add     rbx, 64
    cmp     rbx, rbp
    jb      3b
    xor     ecx, ecx
4:  mov     eax, dword ptr [rsp + rcx*4]
    bswap   eax
    mov     dword ptr [r12 + rcx*4], eax
    mov     dword ptr [rsp + rcx*4], 0
    inc     ecx
    cmp     ecx, 8
    jb      4b
    add     rsp, 40
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

# rdi = key, rsi = key length, rdx = message, rcx = message length, r8 = 32-byte result
hmac_sha256:
    push    rbx
    push    rbp
    push    r12
    mov     rbx, rdx
    mov     rbp, rcx
    mov     r12, r8
    lea     rdx, [rip + hmac_key]                   # the key block: the key, then zeros
    pxor    xmm0, xmm0
    movdqa  xmmword ptr [rdx], xmm0
    movdqa  xmmword ptr [rdx + 16], xmm0
    movdqa  xmmword ptr [rdx + 32], xmm0
    movdqa  xmmword ptr [rdx + 48], xmm0
    cmp     rsi, 64
    ja      1f
    mov     rcx, rsi
    mov     rsi, rdi
    mov     rdi, rdx
    rep movsb
    jmp     2f
1:  call    sha256_mem                              # a long key is replaced by its hash
2:  lea     rdx, [rip + hmac_key]
    lea     rdi, [rip + hmac_outer]
    xor     ecx, ecx
3:  mov     rax, qword ptr [rdx + rcx]
    movabs  r8, 0x3636363636363636
    xor     r8, rax
    mov     qword ptr [rbx + rcx - MSG_HEAD], r8
    movabs  r8, 0x5c5c5c5c5c5c5c5c
    xor     r8, rax
    mov     qword ptr [rdi + rcx], r8
    add     ecx, 8
    cmp     ecx, 64
    jb      3b
    lea     rdi, [rbx - MSG_HEAD]
    lea     rsi, [rbp + 64]
    lea     rdx, [rip + hmac_outer + 64]
    call    sha256_mem
    lea     rdi, [rip + hmac_outer]
    mov     esi, 96
    mov     rdx, r12
    call    sha256_mem
    pop     r12
    pop     rbp
    pop     rbx
    ret

# ZF set when the 32 bytes at rdi and rsi are the same. Always looks at all of them.
same32:
    xor     eax, eax
    xor     ecx, ecx
1:  mov     rdx, qword ptr [rdi + rcx]
    xor     rdx, qword ptr [rsi + rcx]
    or      rax, rdx
    add     ecx, 8
    cmp     ecx, 32
    jb      1b
    test    rax, rax
    ret
