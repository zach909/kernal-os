# SHA-256 (FIPS 180-4) for kos-core. x86-64, no libc.
#
#   sha256_block   rdi = state (8 words), rsi = one 64-byte block
#   sha256_fd      edi = descriptor, rsi = where the 32-byte digest goes; reads from offset 0 with
#                  pread, so the descriptor's own position does not move. rax = 0, or -errno.
#
# Both keep the System V rule: rbx, rbp and r12-r15 come back as they were.

.intel_syntax noprefix

.equ SHA_CHUNK, 65536                   # a whole number of 64-byte blocks

.section .rodata
.balign 64
K256:
    .long 0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5
    .long 0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174
    .long 0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da
    .long 0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967
    .long 0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85
    .long 0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070
    .long 0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3
    .long 0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
sha256_iv:
    .long 0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19

.section .bss
.balign 64
sha_buf:
    .skip SHA_CHUNK + 128               # room for the padding after the last bytes

.text

# One round. r12d-r14d are scratch, r15 = K256, rbp = index of the first round of this group of 8.
.macro RND a b c d e f g h i
    mov     r12d, \e
    ror     r12d, 6
    mov     r13d, \e
    ror     r13d, 11
    xor     r12d, r13d
    ror     r13d, 14                    # 11 + 14 = 25
    xor     r12d, r13d                  # Sigma1(e)
    mov     r13d, \f
    xor     r13d, \g
    and     r13d, \e
    xor     r13d, \g                    # Ch(e, f, g)
    add     \h, r12d
    add     \h, r13d
    add     \h, dword ptr [r15 + rbp*4 + 4*\i]
    add     \h, dword ptr [rsp + rbp*4 + 4*\i]
    add     \d, \h
    mov     r12d, \a
    ror     r12d, 2
    mov     r13d, \a
    ror     r13d, 13
    xor     r12d, r13d
    ror     r13d, 9                     # 13 + 9 = 22
    xor     r12d, r13d                  # Sigma0(a)
    mov     r13d, \a
    mov     r14d, \a
    or      r13d, \b
    and     r14d, \b
    and     r13d, \c
    or      r13d, r14d                  # Maj(a, b, c)
    add     \h, r12d
    add     \h, r13d
.endm

sha256_block:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 256                    # the message schedule W[0..63]

    xor     ecx, ecx
1:  mov     eax, dword ptr [rsi + rcx*4]
    bswap   eax
    mov     dword ptr [rsp + rcx*4], eax
    inc     ecx
    cmp     ecx, 16
    jb      1b
2:  mov     eax, dword ptr [rsp + rcx*4 - 60]       # W[t-15]
    mov     edx, eax
    mov     r8d, eax
    ror     eax, 7
    ror     edx, 18
    shr     r8d, 3
    xor     eax, edx
    xor     eax, r8d                                # sigma0
    mov     edx, dword ptr [rsp + rcx*4 - 8]        # W[t-2]
    mov     r8d, edx
    mov     r9d, edx
    ror     edx, 17
    ror     r8d, 19
    shr     r9d, 10
    xor     edx, r8d
    xor     edx, r9d                                # sigma1
    add     eax, edx
    add     eax, dword ptr [rsp + rcx*4 - 64]       # W[t-16]
    add     eax, dword ptr [rsp + rcx*4 - 28]       # W[t-7]
    mov     dword ptr [rsp + rcx*4], eax
    inc     ecx
    cmp     ecx, 64
    jb      2b

    mov     eax,  dword ptr [rdi]
    mov     ebx,  dword ptr [rdi + 4]
    mov     ecx,  dword ptr [rdi + 8]
    mov     edx,  dword ptr [rdi + 12]
    mov     r8d,  dword ptr [rdi + 16]
    mov     r9d,  dword ptr [rdi + 20]
    mov     r10d, dword ptr [rdi + 24]
    mov     r11d, dword ptr [rdi + 28]
    lea     r15, [rip + K256]
    xor     ebp, ebp
3:  RND     eax  ebx  ecx  edx  r8d  r9d  r10d r11d 0
    RND     r11d eax  ebx  ecx  edx  r8d  r9d  r10d 1
    RND     r10d r11d eax  ebx  ecx  edx  r8d  r9d  2
    RND     r9d  r10d r11d eax  ebx  ecx  edx  r8d  3
    RND     r8d  r9d  r10d r11d eax  ebx  ecx  edx  4
    RND     edx  r8d  r9d  r10d r11d eax  ebx  ecx  5
    RND     ecx  edx  r8d  r9d  r10d r11d eax  ebx  6
    RND     ebx  ecx  edx  r8d  r9d  r10d r11d eax  7
    add     ebp, 8
    cmp     ebp, 64
    jb      3b
    add     dword ptr [rdi], eax
    add     dword ptr [rdi + 4], ebx
    add     dword ptr [rdi + 8], ecx
    add     dword ptr [rdi + 12], edx
    add     dword ptr [rdi + 16], r8d
    add     dword ptr [rdi + 20], r9d
    add     dword ptr [rdi + 24], r10d
    add     dword ptr [rdi + 28], r11d

    add     rsp, 256
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

sha256_fd:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    sub     rsp, 32                     # the state
    mov     ebx, edi                    # rbx = descriptor
    mov     r14, rsi                    # r14 = where the digest goes
    xor     ebp, ebp                    # rbp = bytes read so far (and the file offset)
    movdqu  xmm0, xmmword ptr [rip + sha256_iv]
    movdqu  xmmword ptr [rsp], xmm0
    movdqu  xmm0, xmmword ptr [rip + sha256_iv + 16]
    movdqu  xmmword ptr [rsp + 16], xmm0

.Lchunk:                                # fill the buffer completely, or reach the end of the file
    xor     r12d, r12d                  # r12 = bytes in the buffer
.Lread:
    mov     edi, ebx
    lea     rsi, [rip + sha_buf]
    add     rsi, r12
    mov     edx, SHA_CHUNK
    sub     rdx, r12
    mov     r10, rbp
    mov     eax, SYS_pread64
    syscall
    cmp     rax, -EINTR
    je      .Lread
    test    rax, rax
    js      .Lout                       # rax is already -errno
    jz      .Llast
    add     r12, rax
    add     rbp, rax
    cmp     r12, SHA_CHUNK
    jb      .Lread
    xor     r13d, r13d
4:  mov     rdi, rsp
    lea     rsi, [rip + sha_buf]
    add     rsi, r13
    call    sha256_block
    add     r13, 64
    cmp     r13, SHA_CHUNK
    jb      4b
    jmp     .Lchunk

.Llast:                                 # r12 < SHA_CHUNK bytes left: 0x80, zeros, the length in bits
    lea     rdi, [rip + sha_buf]
    mov     byte ptr [rdi + r12], 0x80
    inc     r12
5:  mov     eax, r12d
    and     eax, 63
    cmp     eax, 56
    je      6f
    mov     byte ptr [rdi + r12], 0
    inc     r12
    jmp     5b
6:  lea     rax, [rbp*8]
    bswap   rax
    mov     qword ptr [rdi + r12], rax
    add     r12, 8
    xor     r13d, r13d
7:  mov     rdi, rsp
    lea     rsi, [rip + sha_buf]
    add     rsi, r13
    call    sha256_block
    add     r13, 64
    cmp     r13, r12
    jb      7b

    xor     ecx, ecx
8:  mov     eax, dword ptr [rsp + rcx*4]
    bswap   eax
    mov     dword ptr [r14 + rcx*4], eax
    inc     ecx
    cmp     ecx, 8
    jb      8b
    xor     eax, eax
.Lout:
    add     rsp, 32
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
