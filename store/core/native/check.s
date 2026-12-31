# kos-core seal FD: is the app in FD the one that was sealed? Request on stdin. Status 0 = yes, 1 = no,
# 126 = the request was not understood or could not be done, which is never a yes. kos/corecheck.py writes
# the request. All of it is read and checked before any of it is used. Little endian:
#
#   at 0 "KOSSEAL1"   8 u32 whole length   12 u32 zero   16 seal key (32)   48 seal (32)
#   80 u32 name length   84 u32 version length   88 name, version
#
# kos-core seal make: makes one. The same request, with the SHA-256 of the app at 48 in place of the seal. The seal
# comes out as 64 hex digits, with status 0.
#
# The memory here is also what keys.s derives with. Secrets live in one block that is locked out of swap
# and wiped before exit, and the process cannot be dumped or traced.

.equ SEAL_FIXED, 88
.equ SALT_MAX, 1024
.equ PASSWORD_MAX, 65536
.equ LABEL_MAX, 1024
.equ REQUEST_MAX, 2048 + PASSWORD_MAX               # what keys.s reads is the largest
.equ FLAG_CHIP, 1
.equ FLAG_VERIFY, 2
.equ SCRYPT_MEMORY_MAX, 1 << 32                     # 128 * N * r

.section .rodata
word_keys:      .asciz "keys"
word_seal:      .asciz "seal"
word_make:      .asciz "make"
magic_seal:     .ascii "KOSSEAL1"
label_chip:     .ascii "kos:chip:v1:"               # kos/chip.py MIX_LABEL
.equ label_chip_len, . - label_chip
label_verifier: .ascii "kos:v1:verifier"            # kos/auth.py subkey(master, "verifier")
.equ label_verifier_len, . - label_verifier
label_seal:     .ascii "kos-kapp-seal-v1\0"         # kos/kapp.py SEAL_CONTEXT
.equ label_seal_len, . - label_seal

.section .bss
.balign 4096
secrets:
hmac_key:       .skip 64
hmac_outer:     .skip 96 + MSG_TAIL
.balign 16
master:         .skip 32
answer:         .skip 32
request:        .skip REQUEST_MAX + MSG_TAIL
.balign 16
                .skip MSG_HEAD
salt_msg:                                           # also every other short message to hmac
message:        .skip 2 * LABEL_MAX + 256 + MSG_TAIL
.balign 4096
secrets_end:
scrypt_n:       .skip 8
scrypt_r:       .skip 4
scrypt_p:       .skip 4
salt_len:       .skip 4

.text

# Lock the secrets block, forbid core dumps, read the request: rbp = its length.
begin_check:
    mov     edi, PR_SET_DUMPABLE
    xor     esi, esi
    call    prctl0
    test    rax, rax
    js      check_refused
    lea     rdi, [rip + secrets]
    mov     esi, offset secrets_end - secrets
    mov     eax, SYS_mlock                          # best effort: a small memlock limit is not a refusal
    syscall
    lea     rbx, [rip + request]
    xor     ebp, ebp
1:  xor     edi, edi
    lea     rsi, [rbx + rbp]
    mov     edx, REQUEST_MAX + 1
    sub     edx, ebp
    jz      check_refused
    mov     eax, SYS_read
    syscall
    cmp     rax, -EINTR
    je      1b
    test    rax, rax
    js      check_refused
    jz      2f
    add     rbp, rax
    jmp     1b
2:  cmp     rbp, 16
    jb      check_refused
    mov     eax, dword ptr [rbx + 8]
    cmp     rax, rbp
    jne     check_refused
    ret

check_yes:
    xor     ebp, ebp
    jmp     check_done
check_no:
    mov     ebp, 1
check_done:                                         # ebp = exit status
    call    wipe_secrets
    mov     edi, ebp
    mov     eax, SYS_exit_group
    syscall
    ud2
check_refused:
    call    wipe_secrets
    jmp     refuse

wipe_secrets:
    lea     rdi, [rip + secrets]
    mov     ecx, offset secrets_end - secrets
    xor     eax, eax
    rep stosb
    ret

cmd_seal:                                           # rdi = the descriptor, as text, or "make"
    mov     rbx, rdi
    lea     rsi, [rip + word_make]
    call    same
    mov     r15d, -1                                # r15 = the app, or -1 to make a seal
    je      1f
    mov     rdi, rbx
    call    parse_fd
    test    eax, eax
    js      usage
    mov     r15d, eax
1:
    call    begin_check
    cmp     rbp, SEAL_FIXED
    jb      check_refused
    mov     rax, qword ptr [rbx]
    cmp     rax, qword ptr [rip + magic_seal]
    jne     check_refused
    cmp     dword ptr [rbx + 12], 0
    jne     check_refused
    mov     r12d, dword ptr [rbx + 80]              # r12 = name length
    mov     r13d, dword ptr [rbx + 84]              # r13 = version length
    cmp     r12d, LABEL_MAX
    ja      check_refused
    cmp     r13d, LABEL_MAX
    ja      check_refused
    lea     rax, [r12 + r13 + SEAL_FIXED]
    cmp     rax, rbp
    jne     check_refused
    lea     rdi, [rip + answer]
    lea     rsi, [rbx + 48]
    mov     ecx, 32
    rep movsb
    cmp     r15d, -1
    je      1f
    mov     edi, r15d
    lea     rsi, [rip + answer]
    call    sha256_fd
    test    rax, rax
    js      check_refused
1:
    # context | name | 0 | version | 0 | SHA-256 of the app, in hex
    lea     rdi, [rip + message]
    lea     rsi, [rip + label_seal]
    mov     ecx, label_seal_len
    rep movsb
    lea     rsi, [rbx + SEAL_FIXED]
    mov     ecx, r12d
    rep movsb
    mov     byte ptr [rdi], 0
    inc     rdi
    mov     ecx, r13d
    rep movsb
    mov     byte ptr [rdi], 0
    inc     rdi
    lea     rsi, [rip + answer]
    call    to_hex
    lea     rdi, [rbx + 16]
    mov     esi, 32
    lea     rdx, [rip + message]
    lea     rcx, [r12 + r13 + label_seal_len + 2 + 64]
    lea     r8, [rip + answer]
    call    hmac_sha256
    cmp     r15d, -1
    je      .Lseal_made
    lea     rdi, [rip + answer]
    lea     rsi, [rbx + 48]
    call    same32
    je      check_yes
    jmp     check_no
.Lseal_made:
    lea     rsi, [rip + answer]
    lea     rdi, [rip + message]
    call    to_hex
    mov     edi, 1
    lea     rsi, [rip + message]
    mov     edx, 64
    mov     eax, SYS_write
    syscall
    cmp     rax, 64
    je      check_yes
    jmp     check_refused
