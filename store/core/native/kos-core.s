# kos-core: the part of the KOS trusted core that is compiled code, in x86-64 assembly.
#
#   kos-core launch SPECFD ARGV0 [ARG...]    sandbox this process, then become the app (launch.s)
#   kos-core keys                            hold a typed password and its master key, give out derived keys (keys.s, scrypt.s)
#   kos-core seal FD|make                    check an app against its seal, or make the seal (check.s)
#   kos-core messages                        check and rebuild what apps send (messages.s)
#   kos-core draw OUTFD WIDTH HEIGHT         draw the screen, pointer and password box (draw.s, pointer.s, font.s)
#   kos-core screen TTYFD                    the same on the real display, which it opens itself
#   kos-core devices keyboard|mouse WIDTH HEIGHT [FD]   take the real keyboards or mice and read them (devices.s)
#   kos-core input WIDTH HEIGHT              what the keys and the mouse mean (input.s, layouts.s)
#   kos-core tty INFD OUTFD full|plain [FD]       take the terminal, read it, give it back (tty.s)
#   kos-core ask FD KIND                    one question or command line on a terminal, outside an app's screen (ask.s, live.s)
#   kos-core terminal COLS ROWS [FD]         what to write on a terminal (terminal.s, chars.s, printable.s)
#   kos-core admin LISTEN KEYS READY ...     an admin session: what it covers, its keys, its lines in the log (admin.s, actions.s)
#   kos-core audit DIR                       add one decision to the authorization log (audit.s)
#   kos-core throttle DIR fail|clear|left BASE   the wait after wrong passwords (throttle.s)
#   kos-core sha256 FD                       print the SHA-256 of an open file (sha256.s; for tests)
#
# No C library, no dynamic linker, no heap: it talks to the kernel with `syscall` and nothing else,
# and all its memory is fixed at build time. Any other command line is refused.
#
# Exit status 126 means refused. On success `launch` never exits: the process is the app.

.intel_syntax noprefix
.include "linux.inc"

.section .rodata
msg_refused:
    .ascii  "kos-core: refused\n"
.equ msg_refused_len, . - msg_refused
word_launch:
    .asciz  "launch"
word_sha256:
    .asciz  "sha256"
hexdigits:
    .ascii  "0123456789abcdef"

.section .bss
hexline:
    .skip 65

.text
.globl _start
_start:
    cld
    xor     ebp, ebp
    mov     rdi, qword ptr [rsp]                    # argc
    lea     rsi, [rsp + 8]                          # argv
    lea     rdx, [rsi + rdi*8 + 8]                  # envp
    and     rsp, -16
    cmp     rdi, 2
    jb      usage
    cmp     rdi, 0x7FFFFFFF
    ja      usage
    mov     r12, rdi
    mov     r13, rsi
    mov     r14, rdx
    mov     rdi, qword ptr [r13 + 8]
    lea     rsi, [rip + word_launch]
    call    same
    jne     1f
    mov     edi, r12d
    mov     rsi, r13
    mov     rdx, r14
    jmp     cmd_launch
1:  mov     rdi, qword ptr [r13 + 8]
    lea     rsi, [rip + word_keys]
    call    same
    jne     1f
    cmp     r12, 2
    je      cmd_keys
    jmp     usage
1:  mov     rdi, qword ptr [r13 + 8]
    lea     rsi, [rip + word_messages]
    call    same
    jne     1f
    cmp     r12, 2
    je      cmd_messages
    jmp     usage
1:  mov     rdi, qword ptr [r13 + 8]
    lea     rsi, [rip + word_draw]
    call    same
    jne     1f
    mov     rdi, r13
    cmp     r12, 5
    je      cmd_draw
    jmp     usage
1:  mov     rdi, qword ptr [r13 + 8]
    lea     rsi, [rip + word_screen]
    call    same
    jne     1f
    mov     rdi, r13
    cmp     r12, 3
    je      cmd_screen
    jmp     usage
1:  mov     rdi, qword ptr [r13 + 8]
    lea     rsi, [rip + word_devices]
    call    same
    jne     1f
    mov     rdi, r13
    cmp     r12, 5
    je      cmd_devices
    cmp     r12, 6
    je      cmd_devices
    jmp     usage
1:  mov     rdi, qword ptr [r13 + 8]
    lea     rsi, [rip + word_input]
    call    same
    jne     1f
    cmp     r12, 4
    jne     usage
    mov     rdi, r13
    jmp     cmd_input
1:  mov     rdi, qword ptr [r13 + 8]
    lea     rsi, [rip + word_terminal]
    call    same
    jne     1f
    mov     rdi, r13
    cmp     r12, 4
    je      cmd_terminal
    cmp     r12, 5
    je      cmd_terminal
    jmp     usage
1:  mov     rdi, qword ptr [r13 + 8]
    lea     rsi, [rip + word_tty]
    call    same
    jne     1f
    mov     rdi, r13
    cmp     r12, 5
    je      cmd_tty
    cmp     r12, 6
    je      cmd_tty
    jmp     usage
1:  mov     rdi, qword ptr [r13 + 8]
    lea     rsi, [rip + word_ask]
    call    same
    jne     1f
    mov     rdi, r13
    cmp     r12, 4
    je      cmd_ask
    jmp     usage
1:  mov     rdi, qword ptr [r13 + 8]
    lea     rsi, [rip + word_admin]
    call    same
    jne     1f
    mov     rdi, r13
    mov     esi, r12d
    cmp     r12, 10
    je      cmd_admin
    cmp     r12, 12
    je      cmd_admin
    jmp     usage
1:  mov     rdi, qword ptr [r13 + 8]
    lea     rsi, [rip + word_throttle]
    call    same
    jne     1f
    mov     rdi, r13
    cmp     r12, 5
    je      cmd_throttle
    jmp     usage
1:  cmp     r12, 3
    jne     usage
    mov     rdi, qword ptr [r13 + 8]
    lea     rsi, [rip + word_audit]
    call    same
    mov     rdi, qword ptr [r13 + 16]
    je      cmd_audit
    mov     rdi, qword ptr [r13 + 8]
    lea     rsi, [rip + word_seal]
    call    same
    mov     rdi, qword ptr [r13 + 16]
    je      cmd_seal
    mov     rdi, qword ptr [r13 + 8]
    lea     rsi, [rip + word_sha256]
    call    same
    jne     usage

cmd_sha256:
    mov     rdi, qword ptr [r13 + 16]
    call    parse_fd
    test    eax, eax
    js      usage
    mov     edi, eax
    lea     rsi, [rip + digest]
    call    sha256_fd
    test    rax, rax
    js      refuse
    lea     rsi, [rip + digest]
    lea     rdi, [rip + hexline]
    call    to_hex
    lea     rdi, [rip + hexline]
    mov     byte ptr [rdi + 64], '\n'
    mov     rsi, rdi
    mov     edi, 1
    mov     edx, 65
    mov     eax, SYS_write
    syscall
    cmp     rax, 65
    jne     refuse
    xor     edi, edi
    mov     eax, SYS_exit_group
    syscall

usage:
refuse:
    mov     edi, 2
    lea     rsi, [rip + msg_refused]
    mov     edx, msg_refused_len
    mov     eax, SYS_write
    syscall
exit_refused:
    mov     edi, 126
    mov     eax, SYS_exit_group
    syscall
    ud2

# The 32 bytes at rsi as 64 hex digits at rdi.
to_hex:
    xor     ecx, ecx
    lea     r8, [rip + hexdigits]
1:  movzx   eax, byte ptr [rsi + rcx]
    mov     edx, eax
    shr     eax, 4
    and     edx, 15
    mov     al, byte ptr [r8 + rax]
    mov     dl, byte ptr [r8 + rdx]
    mov     byte ptr [rdi + rcx*2], al
    mov     byte ptr [rdi + rcx*2 + 1], dl
    inc     ecx
    cmp     ecx, 32
    jb      1b
    ret

# ZF set when the strings at rdi and rsi are the same.
same:
    mov     al, byte ptr [rdi]
    cmp     al, byte ptr [rsi]
    jne     1f
    inc     rdi
    inc     rsi
    test    al, al
    jnz     same
1:  ret

# The decimal descriptor number at rdi: eax = 0..99999, or -1 for anything else.
parse_fd:
    xor     eax, eax
    xor     ecx, ecx
1:  movzx   edx, byte ptr [rdi + rcx]
    test    edx, edx
    jz      2f
    sub     edx, '0'
    cmp     edx, 9
    ja      3f
    cmp     ecx, 5
    jae     3f
    imul    eax, eax, 10
    add     eax, edx
    inc     ecx
    jmp     1b
2:  test    ecx, ecx
    jz      3f
    ret
3:  mov     eax, -1
    ret

.include "sha256.s"
.include "launch.s"
.include "hmac.s"
.include "scrypt.s"
.include "check.s"
.include "keys.s"
.include "messages.s"
.include "asks.s"
.include "draw.s"
.include "pointer.s"
.include "input.s"
.include "secret.s"
.include "devices.s"
.include "tty.s"
.include "terminal.s"
.include "chars.s"
.include "ask.s"
.include "live.s"
.include "audit.s"
.include "throttle.s"
.include "admin.s"

.section .note.GNU-stack, "", @progbits             # the stack is never executable
