# A password typed inside an app's screen, collected where the keys are read: in kos-core devices and kos-core tty.
#
# While the OS shows its password box, the keys do not go to Python. They are kept here, and only how many there are
# is said, for the stars. Enter writes the password and a new line into the pipe SECRET_FD, whose other end is
# handed to kos-core keys (kos/session.py, kos/corekeys.py). A key counts as its `plain`, as on a US keyboard.
#
#   events:    {"type":"secret","start":N}      from here on it is about the Nth password, not an earlier one
#              {"type":"secret","length":N}     characters so far, after each key that changed it
#              {"type":"secret","done":true}    Enter: it is in the pipe
#              {"type":"secret","done":false}   Escape: it is gone
#   After either of the last two, and after Ctrl-Q, keys are events again.
#
# More than SECRET_MAX bytes are not kept: a pipe takes that much at once, so this never waits for a reader.

.equ SECRET_MAX, 4095

.section .rodata
TEXT s_start    "{\"type\":\"secret\",\"start\":"
TEXT s_length   "{\"type\":\"secret\",\"length\":"
TEXT s_done     "{\"type\":\"secret\",\"done\":true}"
TEXT s_gone     "{\"type\":\"secret\",\"done\":false}"

.section .bss
.balign 4096
sec_typed:      .skip 4096
sec_len:        .skip 4                             # bytes
sec_chars:      .skip 4
sec_on:         .skip 4
sec_count:      .skip 4                             # passwords asked for so far
sec_fd:         .skip 4                             # 0: this one takes no passwords

.text
# The descriptor named by the string at rdi, or none if rdi is 0. Before the filter.
secret_pipe:
    test    rdi, rdi
    jz      1f
    call    parse_fd
    cmp     eax, 3
    jl      usage
    mov     dword ptr [rip + sec_fd], eax
    lea     rdi, [rip + sec_typed]                  # best effort, as in check.s
    mov     esi, 4096
    mov     eax, SYS_mlock
    syscall
1:  ret

secret_start:
    cmp     dword ptr [rip + sec_fd], 0
    je      strict_exit
    call    secret_stop
    mov     dword ptr [rip + sec_on], 1
    push    rbx
    push    rbp
    lea     r12, [rip + msg_out + 4]
    mov     byte ptr [r12], '['
    inc     r12
    PUT     s_start
    inc     dword ptr [rip + sec_count]
    mov     eax, dword ptr [rip + sec_count]
    call    put_int
    mov     byte ptr [r12], '}'
    inc     r12
    lea     rbp, [rip + msg_in]                     # wipe no keys: some may wait there to be looked at
    call    send_events
    pop     rbp
    pop     rbx
    ret

secret_stop:                                        # keeps rax, rsi and rdi
    push    rax
    push    rdi
    mov     dword ptr [rip + sec_on], 0
    mov     dword ptr [rip + sec_len], 0
    mov     dword ptr [rip + sec_chars], 0
    lea     rdi, [rip + sec_typed]
    mov     ecx, 4096 / 8
    xor     eax, eax
    rep stosq
    pop     rdi
    pop     rax
    ret

# Key rsi (0: it types nothing) while a password is typed.
secret_key:
    mov     rax, rsi
    shr     rax, 32                                 # a chord
    jnz     9f
    cmp     esi, NAMED | NAME_ENTER
    je      .Lsec_enter
    cmp     esi, NAMED | NAME_ESCAPE
    je      .Lsec_escape
    cmp     esi, NAMED | NAME_BACKSPACE
    je      .Lsec_back
    test    esi, esi
    jle     9f                                      # nothing, or another key with a name
    lea     rdi, [rip + sec_typed]                  # one character
    mov     ecx, dword ptr [rip + sec_len]
    lea     edx, [rcx + 4]
    cmp     edx, SECRET_MAX
    ja      9f
    add     rdi, rcx
    mov     eax, esi
    cmp     eax, 0x80
    jae     1f
    mov     byte ptr [rdi], al
    inc     ecx
    jmp     4f
1:  cmp     eax, 0x800
    jae     2f
    shr     eax, 6
    or      eax, 0xC0
    mov     byte ptr [rdi], al
    inc     rdi
    inc     ecx
    jmp     6f
2:  cmp     eax, 0x10000
    jae     3f
    shr     eax, 12
    or      eax, 0xE0
    mov     byte ptr [rdi], al
    inc     rdi
    inc     ecx
    jmp     5f
3:  shr     eax, 18
    or      eax, 0xF0
    mov     byte ptr [rdi], al
    mov     eax, esi
    shr     eax, 12
    and     eax, 0x3F
    or      eax, 0x80
    mov     byte ptr [rdi + 1], al
    add     rdi, 2
    add     ecx, 2
5:  mov     eax, esi
    shr     eax, 6
    and     eax, 0x3F
    or      eax, 0x80
    mov     byte ptr [rdi], al
    inc     rdi
    inc     ecx
6:  mov     eax, esi
    and     eax, 0x3F
    or      eax, 0x80
    mov     byte ptr [rdi], al
    inc     ecx
4:  mov     dword ptr [rip + sec_len], ecx
    inc     dword ptr [rip + sec_chars]
.Lsec_length:
    call    new_event
    PUT     s_length
    mov     eax, dword ptr [rip + sec_chars]
    call    put_int
    mov     byte ptr [r12], '}'
    inc     r12
9:  ret

.Lsec_back:
    mov     ecx, dword ptr [rip + sec_len]
    test    ecx, ecx
    jz      9b
    lea     rdi, [rip + sec_typed]
1:  dec     ecx                                     # back to where the character starts
    movzx   eax, byte ptr [rdi + rcx]
    mov     byte ptr [rdi + rcx], 0
    and     eax, 0xC0
    cmp     eax, 0x80
    je      1b
    mov     dword ptr [rip + sec_len], ecx
    dec     dword ptr [rip + sec_chars]
    jmp     .Lsec_length

.Lsec_escape:
    call    secret_stop
    call    new_event
    PUT     s_gone
    ret

.Lsec_enter:
    lea     rsi, [rip + sec_typed]
    mov     edx, dword ptr [rip + sec_len]
    mov     byte ptr [rsi + rdx], '\n'
    inc     edx
1:  mov     edi, dword ptr [rip + sec_fd]
    mov     eax, SYS_write
    syscall
    cmp     rax, -EINTR
    je      1b
    cmp     rax, rdx                                # at most a pipe's worth goes at once
    jne     strict_exit
    call    secret_stop
    call    new_event
    PUT     s_done
    ret
