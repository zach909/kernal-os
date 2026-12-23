# kos-core password / kos-core seal: the two yes-or-no questions the whole OS rests on.
#
#   kos-core password     is this the password? Request on stdin. Status 0 and the 32-byte master key on
#                         stdout, or status 1 and nothing.
#   kos-core seal FD      is the app in FD the one that was sealed? Request on stdin. Status 0 or 1.
#
# 126 = the request was not understood or could not be done; it is never a yes. kos/corecheck.py writes
# the requests. All of a request is read and checked before any of it is used. Little endian:
#
#   password:  0 "KOSPASS1"   8 u32 whole length   12 u32 flags (1 = mix in the chip secret, 2 = check
#              the verifier; without 2 this only derives)   16 u64 N   24 u32 r   28 u32 p
#              32 u32 salt length   36 u32 password length   40 chip secret (32)   72 verifier (32)
#              104 salt, password
#   seal:      0 "KOSSEAL1"   8 u32 whole length   12 u32 zero   16 seal key (32)   48 seal (32)
#              80 u32 name length   84 u32 version length   88 name, version
#
# Secrets live in one block of memory that is locked out of swap and wiped before exit, and the
# process cannot be dumped or traced.

.equ PASS_FIXED, 104
.equ SEAL_FIXED, 88
.equ SALT_MAX, 1024
.equ PASSWORD_MAX, 65536
.equ LABEL_MAX, 1024
.equ REQUEST_MAX, PASS_FIXED + SALT_MAX + PASSWORD_MAX
.equ FLAG_CHIP, 1
.equ FLAG_VERIFY, 2
.equ SCRYPT_MEMORY_MAX, 1 << 32                     # 128 * N * r

.section .rodata
word_password:  .asciz "password"
word_seal:      .asciz "seal"
magic_password: .ascii "KOSPASS1"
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
request:        .skip REQUEST_MAX + MSG_TAIL        # the password is last: a long one is padded in place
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

cmd_password:
    call    begin_check
    cmp     rbp, PASS_FIXED
    jb      check_refused
    mov     rax, qword ptr [rbx]
    cmp     rax, qword ptr [rip + magic_password]
    jne     check_refused
    test    dword ptr [rbx + 12], ~(FLAG_CHIP | FLAG_VERIFY)
    jnz     check_refused
    mov     r12d, dword ptr [rbx + 32]              # r12 = salt length
    mov     r13d, dword ptr [rbx + 36]              # r13 = password length
    cmp     r12d, SALT_MAX
    ja      check_refused
    cmp     r13d, PASSWORD_MAX
    ja      check_refused
    lea     rax, [r12 + r13 + PASS_FIXED]
    cmp     rax, rbp
    jne     check_refused
    # N: a power of two, 2 or more, small enough that the first 32 bits of a block pick the entry.
    mov     rax, qword ptr [rbx + 16]
    cmp     rax, 2
    jb      check_refused
    lea     rcx, [rax - 1]
    test    rax, rcx
    jnz     check_refused
    mov     ecx, dword ptr [rbx + 24]
    dec     ecx
    cmp     ecx, 64                                 # r = 1..64
    jae     check_refused
    inc     ecx
    mov     edx, dword ptr [rbx + 28]
    dec     edx
    cmp     edx, 16                                 # p = 1..16
    jae     check_refused
    inc     edx
    mov     r8, rax
    shr     r8, 32
    jnz     check_refused
    mov     r8, rax
    imul    r8, rcx
    shl     r8, 7
    movabs  r9, SCRYPT_MEMORY_MAX
    cmp     r8, r9
    ja      check_refused
    mov     qword ptr [rip + scrypt_n], rax
    mov     dword ptr [rip + scrypt_r], ecx
    mov     dword ptr [rip + scrypt_p], edx
    mov     dword ptr [rip + salt_len], r12d

    lea     rsi, [rbx + PASS_FIXED]
    lea     rdi, [rip + salt_msg]
    mov     ecx, r12d
    rep movsb
    mov     rdi, rsi                                # the password follows the salt
    mov     rsi, r13
    lea     rdx, [rip + master]
    call    scrypt
    test    rax, rax
    js      check_refused

    test    dword ptr [rbx + 12], FLAG_CHIP
    jz      1f
    lea     rdi, [rip + message]                    # master = HMAC(chip secret, label | scrypt key)
    lea     rsi, [rip + label_chip]
    mov     ecx, label_chip_len
    rep movsb
    lea     rsi, [rip + master]
    mov     ecx, 32
    rep movsb
    lea     rdi, [rbx + 40]
    mov     esi, 32
    lea     rdx, [rip + message]
    mov     ecx, label_chip_len + 32
    lea     r8, [rip + master]
    call    hmac_sha256
1:
    test    dword ptr [rbx + 12], FLAG_VERIFY
    jz      2f
    lea     rdi, [rip + message]
    lea     rsi, [rip + label_verifier]
    mov     ecx, label_verifier_len
    rep movsb
    lea     rdi, [rip + master]
    mov     esi, 32
    lea     rdx, [rip + message]
    mov     ecx, label_verifier_len
    lea     r8, [rip + answer]
    call    hmac_sha256
    lea     rdi, [rip + answer]
    lea     rsi, [rbx + 72]
    call    same32
    jne     check_no
2:
    mov     edi, 1
    lea     rsi, [rip + master]
    mov     edx, 32
    mov     eax, SYS_write
    syscall
    cmp     rax, 32
    jne     check_refused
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

cmd_seal:                                           # rdi = the descriptor, as text
    call    parse_fd
    test    eax, eax
    js      usage
    mov     r15d, eax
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
    mov     edi, r15d
    lea     rsi, [rip + answer]
    call    sha256_fd
    test    rax, rax
    js      check_refused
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
    lea     rdi, [rip + answer]
    lea     rsi, [rbx + 48]
    call    same32
    je      check_yes
    jmp     check_no
