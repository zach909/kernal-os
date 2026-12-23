# scrypt (RFC 7914) for kos-core, with SSE2, which every x86-64 has.
#
# Words of a 64-byte block are kept in the order i -> 5i mod 16, so one xmm register holds one
# diagonal of the Salsa20 matrix. Word 0 stays in place, which is all "Integerify" needs.
# As scrypt is defined, the second loop reads memory at addresses that depend on the password. Every
# correct scrypt does; code on the same machine that can watch the cache could learn from it.

.text

# scrypt, dkLen = 32, over what check.s put in place:
#   rdi = password, rsi = its length, rdx = 32-byte result
#   scrypt_n, scrypt_r, scrypt_p, salt_len set; the salt at salt_msg, MSG_HEAD and MSG_TAIL around it
# rax = 0, or -errno when there is no memory. The caller has checked the ranges.
scrypt:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 40
    mov     qword ptr [rsp], rdi
    mov     qword ptr [rsp + 8], rsi
    mov     qword ptr [rsp + 16], rdx
    # One mapping:  HEAD | B (p * 128r) | TAIL | X (128r) | Y (128r) | V (N * 128r)
    mov     r12d, dword ptr [rip + scrypt_r]
    shl     r12, 7                                  # r12 = 128r, for the whole function
    mov     r13d, dword ptr [rip + scrypt_p]
    imul    r13, r12                                # r13 = length of B
    mov     rsi, qword ptr [rip + scrypt_n]
    add     rsi, 2
    imul    rsi, r12
    lea     rsi, [rsi + r13 + MSG_HEAD + MSG_TAIL]
    mov     qword ptr [rsp + 24], rsi
    xor     edi, edi
    mov     edx, PROT_READ | PROT_WRITE
    mov     r10d, MAP_PRIVATE | MAP_ANONYMOUS
    mov     r8d, -1
    xor     r9d, r9d
    mov     eax, SYS_mmap
    syscall
    cmp     rax, -4095
    jae     .Lscrypt_out
    lea     rbx, [rax + MSG_HEAD]                   # rbx = B

    # B = PBKDF2(password, salt, 1 round)
    xor     ebp, ebp                                # bytes of B made so far
1:  mov     eax, ebp
    shr     eax, 5
    inc     eax
    bswap   eax
    lea     rdx, [rip + salt_msg]
    mov     ecx, dword ptr [rip + salt_len]
    mov     dword ptr [rdx + rcx], eax
    add     rcx, 4
    mov     rdi, qword ptr [rsp]
    mov     rsi, qword ptr [rsp + 8]
    lea     r8, [rbx + rbp]
    call    hmac_sha256
    add     rbp, 32
    cmp     rbp, r13
    jb      1b

    xor     ebp, ebp                                # each of the p pieces of B
2:  lea     rdi, [rbx + rbp]
    lea     rsi, [rbx + r13 + MSG_TAIL]
    call    romix
    add     rbp, r12
    cmp     rbp, r13
    jb      2b

    mov     dword ptr [rbx + r13], 0x01000000       # block number 1, big endian
    mov     rdi, qword ptr [rsp]
    mov     rsi, qword ptr [rsp + 8]
    mov     rdx, rbx
    lea     rcx, [r13 + 4]
    mov     r8, qword ptr [rsp + 16]
    call    hmac_sha256

    # Wipe B, X and Y. V goes back to the kernel, which clears pages before anyone gets them.
    lea     rdi, [rbx - MSG_HEAD]
    lea     rcx, [r13 + r12*2 + MSG_HEAD + MSG_TAIL]
    xor     eax, eax
    rep stosb
    lea     rdi, [rbx - MSG_HEAD]
    mov     rsi, qword ptr [rsp + 24]
    mov     eax, SYS_munmap
    syscall
.Lscrypt_out:
    add     rsp, 40
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

# One piece of B at rdi, X at rsi (then Y, then V, each 128r long). r12 = 128r.
romix:
    push    rbx
    push    rbp
    push    r13
    push    r14
    push    r15
    push    rdi
    mov     r13, rsi                                # X
    lea     r14, [rsi + r12]                        # Y
    lea     r15, [r14 + r12]                        # V
    # V[0] = the piece, in diagonal order
    xor     ecx, ecx
1:  xor     edx, edx
2:  lea     eax, [rdx + rdx*4]
    and     eax, 15
    lea     r8, [rdi + rcx]
    mov     eax, dword ptr [r8 + rax*4]
    lea     r9, [r15 + rcx]
    mov     dword ptr [r9 + rdx*4], eax
    inc     edx
    cmp     edx, 16
    jb      2b
    add     rcx, 64
    cmp     rcx, r12
    jb      1b
    # V[i + 1] = BlockMix(V[i]);  X = BlockMix(V[N - 1])
    mov     rbx, qword ptr [rip + scrypt_n]
    dec     rbx
    mov     rbp, r15
3:  mov     rdi, rbp
    lea     rsi, [rbp + r12]
    xor     edx, edx
    call    blockmix
    add     rbp, r12
    dec     rbx
    jnz     3b
    mov     rdi, rbp
    mov     rsi, r13
    xor     edx, edx
    call    blockmix
    # N times: X = BlockMix(X xor V[Integerify(X) mod N]). N is even, so the last result is in X.
    mov     rbx, qword ptr [rip + scrypt_n]
4:  mov     edx, dword ptr [r13 + r12 - 64]
    mov     rax, qword ptr [rip + scrypt_n]
    dec     rax
    and     rdx, rax
    imul    rdx, r12
    add     rdx, r15
    mov     rdi, r13
    mov     rsi, r14
    call    blockmix
    xchg    r13, r14
    dec     rbx
    jnz     4b
    # back to the ordinary order
    pop     rdi
    xor     ecx, ecx
5:  xor     edx, edx
6:  lea     eax, [rdx + rdx*4]
    and     eax, 15
    lea     r9, [r13 + rcx]
    mov     r10d, dword ptr [r9 + rdx*4]
    lea     r8, [rdi + rcx]
    mov     dword ptr [r8 + rax*4], r10d
    inc     edx
    cmp     edx, 16
    jb      6b
    add     rcx, 64
    cmp     rcx, r12
    jb      5b
    pop     r15
    pop     r14
    pop     r13
    pop     rbp
    pop     rbx
    ret

.macro QUARTER from1 from2 to n
    movdqa  xmm4, \from1
    paddd   xmm4, \from2
    movdqa  xmm5, xmm4
    pslld   xmm4, \n
    psrld   xmm5, 32 - \n
    pxor    \to, xmm4
    pxor    \to, xmm5
.endm

# rdi = input, rsi = output, rdx = block to xor into the input first, or 0. r12 = 128r.
# The input is not changed. Everything is 16-byte aligned.
blockmix:
    lea     r9, [rdi + r12 - 64]                    # X = the last 64 bytes
    movdqa  xmm0, xmmword ptr [r9]
    movdqa  xmm1, xmmword ptr [r9 + 16]
    movdqa  xmm2, xmmword ptr [r9 + 32]
    movdqa  xmm3, xmmword ptr [r9 + 48]
    test    rdx, rdx
    jz      1f
    lea     r9, [rdx + r12 - 64]
    pxor    xmm0, xmmword ptr [r9]
    pxor    xmm1, xmmword ptr [r9 + 16]
    pxor    xmm2, xmmword ptr [r9 + 32]
    pxor    xmm3, xmmword ptr [r9 + 48]
1:  xor     ecx, ecx                                # offset in the input
    mov     r8, r12
    shr     r8, 1                                   # odd results go in the second half
2:  pxor    xmm0, xmmword ptr [rdi + rcx]
    pxor    xmm1, xmmword ptr [rdi + rcx + 16]
    pxor    xmm2, xmmword ptr [rdi + rcx + 32]
    pxor    xmm3, xmmword ptr [rdi + rcx + 48]
    test    rdx, rdx
    jz      3f
    pxor    xmm0, xmmword ptr [rdx + rcx]
    pxor    xmm1, xmmword ptr [rdx + rcx + 16]
    pxor    xmm2, xmmword ptr [rdx + rcx + 32]
    pxor    xmm3, xmmword ptr [rdx + rcx + 48]
3:  movdqa  xmm8, xmm0
    movdqa  xmm9, xmm1
    movdqa  xmm10, xmm2
    movdqa  xmm11, xmm3
    .rept   4                                       # Salsa20/8: four double rounds
    QUARTER xmm0, xmm3, xmm1, 7
    QUARTER xmm1, xmm0, xmm2, 9
    QUARTER xmm2, xmm1, xmm3, 13
    QUARTER xmm3, xmm2, xmm0, 18
    pshufd  xmm1, xmm1, 0x93
    pshufd  xmm2, xmm2, 0x4E
    pshufd  xmm3, xmm3, 0x39
    QUARTER xmm0, xmm1, xmm3, 7
    QUARTER xmm3, xmm0, xmm2, 9
    QUARTER xmm2, xmm3, xmm1, 13
    QUARTER xmm1, xmm2, xmm0, 18
    pshufd  xmm1, xmm1, 0x39
    pshufd  xmm2, xmm2, 0x4E
    pshufd  xmm3, xmm3, 0x93
    .endr
    paddd   xmm0, xmm8
    paddd   xmm1, xmm9
    paddd   xmm2, xmm10
    paddd   xmm3, xmm11
    mov     rax, rcx                                # block i goes to i/2, plus the half when i is odd
    and     eax, 64
    mov     r9, rcx
    sub     r9, rax
    shr     r9, 1
    test    eax, eax
    jz      4f
    add     r9, r8
4:  movdqa  xmmword ptr [rsi + r9], xmm0
    movdqa  xmmword ptr [rsi + r9 + 16], xmm1
    movdqa  xmmword ptr [rsi + r9 + 32], xmm2
    movdqa  xmmword ptr [rsi + r9 + 48], xmm3
    add     rcx, 64
    cmp     rcx, r12
    jb      2b
    ret
