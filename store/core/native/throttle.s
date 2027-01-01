# kos-core throttle DIR fail|clear|left BASE: the wait after wrong passwords, kept in DIR/auth-throttle.json.
#
#   fail    count one more wrong password
#   clear   the right one was typed
#   left    how many milliseconds to wait before the next try, as a u32 on stdout
#
# The first three are free (typos happen). After that each one doubles the wait, which starts at BASE milliseconds and
# is five minutes at the most. It is on disk, so that starting again does not help. Status 0 = done, 126 = not.
# The file is {"failures": N, "last": SECONDS}; anything else counts as no wrong password (kos/auth.py Throttle).

.equ THR_FREE, 3
.equ THR_MAX_MS, 300000
.equ THR_READ, 256

.section .rodata
word_throttle:  .asciz "throttle"
word_fail:      .asciz "fail"
word_clear:     .asciz "clear"
word_left:      .asciz "left"
thr_name:       .asciz "auth-throttle.json"
TEXT thr_1      "{\"failures\": "
TEXT thr_2      ", \"last\": "
TEXT thr_new    ".auth-throttle.json.tmp."

.section .bss
.balign 8
thr_last:       .skip 8                             # milliseconds
thr_random:     .skip 32
thr_hex:        .skip 64
thr_temp:       .skip 48
thr_text:       .skip THR_READ + 8
thr_answer:     .skip 8

.text
cmd_throttle:                                       # rdi = argv
    mov     rbx, rdi
    mov     rax, qword ptr [rbx + 16]
    mov     qword ptr [rip + aud_dir], rax
    mov     rdi, qword ptr [rbx + 32]
    call    parse_number
    test    rax, rax
    js      usage
    mov     r15, rax                                # r15 = the base
    mov     r14d, 1                                 # r14 = what to do
    .irp    what, fail, clear, left
    mov     rdi, qword ptr [rbx + 24]
    lea     rsi, [rip + word_\what]
    call    same
    je      1f
    inc     r14d
    .endr
    jmp     usage
1:  call    admin_confine
    call    open_folder
    test    rax, rax
    js      refuse
    mov     r13d, eax                               # r13 = the folder
    cmp     r14d, 2
    je      thr_clear
    call    thr_load                                # rbp = wrong passwords so far
    cmp     r14d, 3
    je      thr_left

    lea     rdi, [rip + thr_random]                 # a new file, then its name: never half a file
    mov     esi, 32
    xor     edx, edx
    mov     eax, SYS_getrandom
    syscall
    cmp     rax, 32
    jne     refuse
    lea     rsi, [rip + thr_random]
    lea     rdi, [rip + thr_hex]
    call    to_hex
    lea     rdi, [rip + thr_temp]
    CAT     thr_new
    lea     rsi, [rip + thr_hex]
    mov     ecx, 16
    rep movsb
    mov     edi, r13d
    lea     rsi, [rip + thr_temp]
    mov     edx, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW
    mov     r10d, 0600
    mov     eax, SYS_openat
    syscall
    test    rax, rax
    js      refuse
    mov     r12d, eax                               # r12 = the new file
    lea     rdi, [rip + thr_text]
    CAT     thr_1
    lea     rax, [rbp + 1]
    call    put_digits
    CAT     thr_2
    push    rdi
    xor     edi, edi                                # CLOCK_REALTIME
    call    now_ms
    pop     rdi
    call    put_seconds
    mov     byte ptr [rdi], '}'
    lea     rdx, [rdi + 1]
    lea     rsi, [rip + thr_text]
    sub     rdx, rsi
    mov     edi, r12d
    call    write_all
    test    rax, rax
    js      thr_undo
    mov     edi, r12d
    mov     esi, r13d
    call    hand_over
    test    rax, rax
    js      thr_undo
    mov     edi, r12d
    mov     eax, SYS_fsync
    syscall
    test    rax, rax
    js      thr_undo
    mov     edi, r13d
    lea     rsi, [rip + thr_temp]
    mov     edx, r13d
    lea     r10, [rip + thr_name]
    mov     eax, SYS_renameat
    syscall
    test    rax, rax
    js      thr_undo
thr_done:
    xor     edi, edi
    mov     eax, SYS_exit_group
    syscall
    ud2
thr_undo:
    mov     edi, r13d
    lea     rsi, [rip + thr_temp]
    xor     edx, edx
    mov     eax, SYS_unlinkat
    syscall
    jmp     refuse

thr_clear:
    mov     edi, r13d
    lea     rsi, [rip + thr_name]
    xor     edx, edx
    mov     eax, SYS_unlinkat
    syscall
    test    rax, rax
    jz      thr_done
    cmp     rax, -ENOENT
    je      thr_done
    jmp     refuse

thr_left:
    xor     r12d, r12d                              # r12 = the wait
    cmp     rbp, THR_FREE
    jb      2f
    test    r15, r15
    jz      2f
    lea     rcx, [rbp - THR_FREE]
    cmp     rcx, 20                                 # five minutes long before this
    jb      1f
    mov     ecx, 20
1:  shl     r15, cl
    mov     eax, THR_MAX_MS
    cmp     r15, rax
    cmova   r15, rax
    xor     edi, edi
    call    now_ms
    mov     rcx, qword ptr [rip + thr_last]
    add     rcx, r15
    sub     rcx, rax
    jle     2f
    cmp     rcx, r15                                # a clock that was set back does not make it longer
    cmova   rcx, r15
    mov     r12, rcx
2:  mov     dword ptr [rip + thr_answer], r12d
    mov     edi, 1
    lea     rsi, [rip + thr_answer]
    mov     edx, 4
    call    write_all
    test    rax, rax
    js      refuse
    jmp     thr_done

# What the file says: rbp = wrong passwords, and when the last one was in thr_last. 0 and 0 if it says nothing.
thr_load:
    xor     ebp, ebp
    mov     edi, r13d
    lea     rsi, [rip + thr_name]
    mov     edx, O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK
    xor     r10d, r10d
    mov     eax, SYS_openat
    syscall
    cmp     rax, -ENOENT
    je      9f
    test    rax, rax
    js      refuse
    mov     r12d, eax
    mov     edi, eax
    lea     rsi, [rip + thr_text]                   # the eight bytes after it stay zero
    mov     edx, THR_READ
    xor     eax, eax
    syscall
    push    rax
    mov     edi, r12d
    call    close_fd
    pop     rax
    test    rax, rax
    js      refuse
    lea     rsi, [rip + thr_text]
    lea     rdi, [rip + thr_1]
    mov     ecx, thr_1_len
    call    thr_same
    jne     9f
    call    take_digits
    jc      9f
    mov     r8, rax
    lea     rdi, [rip + thr_2]
    mov     ecx, thr_2_len
    call    thr_same
    jne     9f
    call    take_digits
    jc      9f
    imul    r9, rax, 1000
    cmp     byte ptr [rsi], '.'
    jne     2f
    inc     rsi
    .irp    worth, 100, 10, 1                       # no more of it than milliseconds
    movzx   eax, byte ptr [rsi]
    sub     eax, '0'
    cmp     eax, 9
    ja      2f
    imul    eax, eax, \worth
    add     r9, rax
    inc     rsi
    .endr
2:  mov     rbp, r8
    mov     qword ptr [rip + thr_last], r9
9:  ret

thr_same:                                           # ZF set if the ecx bytes at rsi and rdi are the same; then rsi is after them
    cmp     ecx, ecx
    repe cmpsb
    ret

# The digits at rsi, up to twelve, as rax; rsi = what follows. CF set if there are none, or more.
take_digits:
    xor     eax, eax
    xor     ecx, ecx
1:  movzx   edx, byte ptr [rsi]
    sub     edx, '0'
    cmp     edx, 9
    ja      2f
    cmp     ecx, 12
    jae     3f
    imul    rax, rax, 10
    add     rax, rdx
    inc     rsi
    inc     ecx
    jmp     1b
2:  test    ecx, ecx
    jz      3f
    clc
    ret
3:  stc
    ret

# The whole string at rdi as a number, or -1.
parse_number:
    mov     rsi, rdi
    call    take_digits
    jc      1f
    cmp     byte ptr [rsi], 0
    jne     1f
    ret
1:  mov     rax, -1
    ret
