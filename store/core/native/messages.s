# kos-core messages: reads what an app sent, so that nothing else in the OS has to.
#
# A helper process, one per app connection (kos/corewire.py). For each line the app sent:
#   request:   u32 length, u32 mode, the bytes            (mode: 0 none, 1 tui, 2 text, 3 graphical,
#                                                          4 chars, 5 cmd)
#   answer:    u32 status, u32 length, that many bytes
#       0      checked in full, and rebuilt from the values it was allowed (asks.s: request, vault, service)
#       1      valid JSON, rebuilt, but what it means is not checked (only for mode 0)
#       2..39  refused, no bytes; kos/corewire.py WHY has the words. Above the low byte: which argument
#              of which service
#
# The answer is never the app's bytes. The message is parsed into memory, checked, and written out new:
# plain ASCII, no spaces, whole numbers, no control characters in anything that is drawn. Stricter than
# Python's json: UTF-8 only, no key twice in one object, at most 64 keys, 16 levels, 18 digits.
#
# Before it reads a byte this process enters strict seccomp: from then on the kernel kills it for any
# system call but read, write and exit. If this parser has a bug, that is all the bug can use.
#
# While parsing:  rsi = next byte, rdi = end, r12 = next free node, r13 = characters stored,
#                 ebp = depth.  Always:  rbx = stack to return to on refusal, r14 = nodes, r15 = characters.
# While writing:  r12 = next byte of the answer.
#
# A node is 16 bytes: u32 type, u32 offset of the node after this one and everything in it, then the
# number, or (u32 first character, u32 how many), or how many members. An object's members are key,
# value, key, value. Characters are 32-bit code points.

.equ MSG_MAX, 1 << 20
.equ DEPTH_MAX, 16
.equ KEYS_MAX, 64
.equ DIGITS_MAX, 18
.equ LINES_MAX, 500
.equ OPS_MAX, 5000
.equ COORD_MAX, 16384

.equ T_NULL, 1
.equ T_TRUE, 2
.equ T_FALSE, 3
.equ T_INT, 4
.equ T_STRING, 5
.equ T_ARRAY, 6
.equ T_OBJECT, 7

.equ MODE_TUI, 1
.equ MODE_TEXT, 2
.equ MODE_GRAPHICAL, 3
.equ MODE_CHARS, 4
.equ MODE_CMD, 5

.equ S_CHECKED, 0
.equ S_REBUILT, 1
.equ S_JSON, 2
.equ S_NO_CMD, 3
.equ S_NO_SURFACE, 4
.equ S_NOT_ALLOWED, 5
.equ S_LINES, 6
.equ S_STRING, 7
.equ S_OPS, 8
.equ S_OP, 9
.equ S_COLOR, 10
.equ S_INT, 11

.section .rodata
word_messages:  .asciz "messages"
.macro TEXT name text
\name:          .ascii "\text"
.equ \name\()_len, . - \name
.endm
TEXT k_cmd      "cmd"
TEXT k_title    "title"
TEXT k_lines    "lines"
TEXT k_status   "status"
TEXT k_ops      "ops"
TEXT k_msg      "msg"
TEXT k_code     "code"
TEXT v_screen   "screen"
TEXT v_frame    "frame"
TEXT v_log      "log"
TEXT v_exit     "exit"
TEXT v_request  "request"
TEXT v_vault    "vault"
TEXT v_service  "service"
TEXT v_clear    "clear"
TEXT v_rect     "rect"
TEXT v_line     "line"
TEXT v_text     "text"
TEXT o_screen   "{\"cmd\":\"screen\",\"title\":"
TEXT o_lines    ",\"lines\":["
TEXT o_status   "],\"status\":"
TEXT o_frame    "{\"cmd\":\"frame\",\"ops\":["
TEXT o_log      "{\"cmd\":\"log\",\"msg\":"
TEXT o_exit     "{\"cmd\":\"exit\",\"code\":"
TEXT o_clear    "[\"clear\","
TEXT o_rect     "[\"rect\","
TEXT o_line     "[\"line\","
TEXT o_text     "[\"text\","
TEXT o_true     "true"
TEXT o_false    "false"
TEXT o_null     "null"

.section .bss
.balign 16
msg_head:       .skip 8
msg_status:     .skip 4
msg_mode:       .skip 4
msg_keep:       .skip 4
msg_in:         .skip MSG_MAX
.balign 16
nodes:          .skip (MSG_MAX + 2) * 16            # every node uses up at least one byte of the message
msg_chars:      .skip (MSG_MAX + 2) * 4             # and so does every character
msg_out:        .skip MSG_MAX * 6 + 65536           # one byte becomes at most six (\u007f)

.text

.macro PUT name
    lea     rsi, [rip + \name]
    mov     ecx, \name\()_len
    call    put_bytes
.endm

cmd_messages:
    lea     r14, [rip + nodes]
    lea     r15, [rip + msg_chars]
    mov     edi, PR_SET_DUMPABLE
    xor     esi, esi
    call    prctl0
    test    rax, rax
    js      refuse
    mov     edi, PR_SET_SECCOMP
    mov     esi, SECCOMP_MODE_STRICT
    call    prctl0
    test    rax, rax
    js      refuse
    mov     rbx, rsp

.Lmessage:
    mov     rsp, rbx
    lea     rsi, [rip + msg_head]
    mov     edx, 8
    call    read_exactly
    mov     edx, dword ptr [rip + msg_head]
    mov     eax, dword ptr [rip + msg_head + 4]
    mov     dword ptr [rip + msg_mode], eax
    cmp     edx, MSG_MAX
    ja      strict_exit                             # not from corewire.py: stop, which reads as a refusal
    cmp     eax, MODE_CMD
    ja      strict_exit
    lea     rsi, [rip + msg_in]
    call    read_exactly

    # ---- parse all of it ----
    lea     rsi, [rip + msg_in]
    mov     edi, dword ptr [rip + msg_head]
    add     rdi, rsi
    mov     r12, r14
    xor     r13d, r13d
    xor     ebp, ebp
    call    parse_value
    call    skip_space
    cmp     rsi, rdi
    jne     bad_json                                # something after the value

    # ---- check it ----
    lea     r12, [rip + msg_out + 8]
    mov     dword ptr [rip + msg_status], S_REBUILT
    cmp     dword ptr [rip + msg_mode], 0
    je      .Lrebuild
    mov     eax, S_NO_CMD
    cmp     dword ptr [r14], T_OBJECT
    jne     refused_msg
    lea     rsi, [rip + k_cmd]
    mov     ecx, k_cmd_len
    call    find_key
    test    rax, rax
    mov     r13, rax                                # r13 = the value of "cmd"
    mov     eax, S_NO_CMD
    jz      refused_msg
    cmp     dword ptr [r13], T_STRING
    jne     refused_msg

.macro WHEN word target
    mov     rax, r13
    lea     rsi, [rip + \word]
    mov     ecx, \word\()_len
    call    is_word
    je      \target
.endm
    WHEN    v_frame, .Lframe
    WHEN    v_screen, .Lscreen
    WHEN    v_log, .Llog
    WHEN    v_exit, .Lexit
    WHEN    v_request, ask_request
    WHEN    v_vault, ask_vault
    WHEN    v_service, ask_service
not_allowed:
    mov     eax, S_NOT_ALLOWED
    jmp     refused_msg

.Lrebuild:
    mov     rsi, r14
    call    put_node
    jmp     .Lanswer

.Lscreen:
    mov     ecx, dword ptr [rip + msg_mode]
    mov     eax, S_NO_SURFACE
    cmp     ecx, MODE_CMD
    je      refused_msg
    cmp     ecx, MODE_TEXT
    ja      not_allowed
    PUT     o_screen
    lea     rsi, [rip + k_title]
    mov     ecx, k_title_len
    call    find_key
    mov     edx, 80
    call    put_clean
    PUT     o_lines
    lea     rsi, [rip + k_lines]
    mov     ecx, k_lines_len
    call    find_key
    test    rax, rax
    jz      2f                                      # no lines: an empty list
    mov     ecx, S_LINES
    cmp     dword ptr [rax], T_ARRAY
    jne     refused_ecx
    mov     r13, qword ptr [rax + 8]                # r13 = lines left
    cmp     r13, LINES_MAX
    ja      refused_ecx
    lea     rbp, [rax + 16]                         # rbp = this line
1:  test    r13, r13
    jz      2f
    mov     rax, rbp
    mov     edx, 1000
    call    put_clean
    mov     ebp, dword ptr [rbp + 4]
    add     rbp, r14
    dec     r13
    jz      2f
    mov     byte ptr [r12], ','
    inc     r12
    jmp     1b
2:  PUT     o_status
    lea     rsi, [rip + k_status]
    mov     ecx, k_status_len
    call    find_key
    mov     edx, 200
    call    put_clean
    jmp     .Lclose_checked

.Llog:
    PUT     o_log
    lea     rsi, [rip + k_msg]
    mov     ecx, k_msg_len
    call    find_key
    mov     edx, 2000
    call    put_clean
    jmp     .Lclose_checked

.Lexit:
    PUT     o_exit
    lea     rsi, [rip + k_code]
    mov     ecx, k_code_len
    call    find_key
    test    rax, rax
    jz      1f
    mov     r8d, 0
    mov     r9d, 255
    call    put_int_between
    jmp     .Lclose_checked
1:  mov     byte ptr [r12], '0'
    inc     r12
    jmp     .Lclose_checked

.Lframe:
    mov     ecx, dword ptr [rip + msg_mode]
    mov     eax, S_NO_SURFACE
    cmp     ecx, MODE_CMD
    je      refused_msg
    cmp     ecx, MODE_GRAPHICAL
    jb      not_allowed
    PUT     o_frame
    lea     rsi, [rip + k_ops]
    mov     ecx, k_ops_len
    call    find_key
    mov     ecx, S_OPS
    test    rax, rax
    jz      refused_ecx
    cmp     dword ptr [rax], T_ARRAY
    jne     refused_ecx
    mov     r13, qword ptr [rax + 8]                # r13 = ops left
    cmp     r13, OPS_MAX
    ja      refused_ecx
    lea     rbp, [rax + 16]                         # rbp = this op
.Lop:
    test    r13, r13
    jz      .Lops_done
    call    put_op
    mov     ebp, dword ptr [rbp + 4]
    add     rbp, r14
    dec     r13
    jz      .Lops_done
    mov     byte ptr [r12], ','
    inc     r12
    jmp     .Lop
.Lops_done:
    mov     byte ptr [r12], ']'
    inc     r12

.Lclose_checked:
    mov     byte ptr [r12], '}'
    inc     r12
    mov     dword ptr [rip + msg_status], S_CHECKED

.Lanswer:
    lea     rsi, [rip + msg_out]
    mov     eax, dword ptr [rip + msg_status]
    mov     dword ptr [rsi], eax
    mov     rdx, r12
    sub     rdx, rsi
    lea     eax, [rdx - 8]
    mov     dword ptr [rsi + 4], eax
.Lsend:                                             # rsi = bytes, rdx = how many
    mov     edi, 1
    mov     eax, SYS_write
    syscall
    cmp     rax, -EINTR
    je      .Lsend
    test    rax, rax
    jle     strict_exit
    add     rsi, rax
    sub     rdx, rax
    jnz     .Lsend
    # Forget the message: it may have carried a password.
    xor     eax, eax
    lea     rdi, [rip + msg_in]
    mov     ecx, dword ptr [rip + msg_head]
    rep stosb
    lea     rdi, [r15]
    mov     ecx, dword ptr [rip + msg_head]
    rep stosd
    lea     rdi, [rip + msg_out]
    mov     rcx, r12
    sub     rcx, rdi
    rep stosb
    jmp     .Lmessage

bad_json:
    mov     eax, S_JSON
    jmp     refused_msg
refused_ecx:
    mov     eax, ecx
refused_msg:                                        # eax = why. From any depth.
    mov     rsp, rbx
    mov     dword ptr [rip + msg_status], eax
    lea     rax, [rip + msg_out + 8]
    # wipe what was written before the refusal, then answer with nothing
    mov     rcx, r12
    sub     rcx, rax
    jbe     1f
    lea     rdx, [rip + msg_out + MSG_MAX * 6 + 65536]
    cmp     r12, rdx
    ja      1f                                      # r12 was still a parsing pointer
    mov     rdi, rax
    xor     eax, eax
    rep stosb
1:  lea     r12, [rip + msg_out + 8]
    jmp     .Lanswer

# Strict seccomp allows exit, not exit_group. A terminal that was taken is given back first (tty.s).
strict_exit:
    cmp     dword ptr [rip + tty_held], 0
    jne     tty_give_back
    mov     edi, 126
    mov     eax, SYS_exit
    syscall
    ud2

# Read exactly edx bytes to rsi, or end the process: the OS side closed, or died.
read_exactly:
    test    edx, edx
    jz      2f
1:  xor     edi, edi
    mov     eax, SYS_read
    syscall
    cmp     rax, -EINTR
    je      1b
    test    rax, rax
    jle     strict_exit
    add     rsi, rax
    sub     edx, eax
    jnz     1b
2:  ret

# ---- parsing -------------------------------------------------------------------------------------

skip_space:
    cmp     rsi, rdi
    jae     2f
    movzx   eax, byte ptr [rsi]
    cmp     al, ' '
    je      1f
    cmp     al, '\t'
    je      1f
    cmp     al, '\r'
    je      1f
    cmp     al, '\n'
    jne     2f
1:  inc     rsi
    jmp     skip_space
2:  ret

# eax = the next byte that is not a space, which stays unread
peek:
    call    skip_space
    cmp     rsi, rdi
    jae     bad_json
    movzx   eax, byte ptr [rsi]
    ret

parse_value:
    call    peek
    cmp     al, '"'
    je      parse_string
    cmp     al, '['
    je      parse_array
    cmp     al, '{'
    je      parse_object
    cmp     al, '-'
    je      parse_int
    cmp     al, 't'
    je      .Ltrue
    cmp     al, 'f'
    je      .Lfalse
    cmp     al, 'n'
    je      .Lnull
    sub     al, '0'
    cmp     al, 9
    jbe     parse_int
    jmp     bad_json
.Ltrue:
    lea     r8, [rip + o_true]
    mov     ecx, o_true_len
    mov     edx, T_TRUE
    jmp     .Lliteral
.Lfalse:
    lea     r8, [rip + o_false]
    mov     ecx, o_false_len
    mov     edx, T_FALSE
    jmp     .Lliteral
.Lnull:
    lea     r8, [rip + o_null]
    mov     ecx, o_null_len
    mov     edx, T_NULL
.Lliteral:
    mov     rax, rdi
    sub     rax, rsi
    cmp     rax, rcx
    jb      bad_json
1:  mov     al, byte ptr [r8]
    cmp     al, byte ptr [rsi]
    jne     bad_json
    inc     r8
    inc     rsi
    dec     ecx
    jnz     1b
    xor     eax, eax
    jmp     new_node

# edx = type, rax = its 8 bytes. A node with nothing inside.
new_node:
    mov     dword ptr [r12], edx
    mov     qword ptr [r12 + 8], rax
    mov     rcx, r12
    add     r12, 16
    mov     rax, r12
    sub     rax, r14
    mov     dword ptr [rcx + 4], eax
    ret

parse_int:
    xor     r8d, r8d                                # negative?
    cmp     byte ptr [rsi], '-'
    jne     1f
    inc     r8d
    inc     rsi
1:  xor     eax, eax
    xor     ecx, ecx                                # digits
    mov     r9, rsi
2:  cmp     rsi, rdi
    jae     3f
    movzx   edx, byte ptr [rsi]
    sub     edx, '0'
    cmp     edx, 9
    ja      3f
    cmp     ecx, DIGITS_MAX
    jae     bad_json
    imul    rax, rax, 10
    add     rax, rdx
    inc     ecx
    inc     rsi
    jmp     2b
3:  test    ecx, ecx
    jz      bad_json
    cmp     ecx, 1
    je      4f
    cmp     byte ptr [r9], '0'                      # no leading zero
    je      bad_json
4:  test    r8d, r8d
    jz      5f
    neg     rax
5:  mov     edx, T_INT                              # a point or an exponent after it is an error for the caller
    jmp     new_node

parse_array:
    inc     ebp
    cmp     ebp, DEPTH_MAX
    ja      bad_json
    push    r12
    mov     edx, T_ARRAY
    xor     eax, eax
    call    new_node
    inc     rsi
    call    peek
    cmp     al, ']'
    je      2f
1:  call    parse_value
    mov     rax, qword ptr [rsp]
    inc     qword ptr [rax + 8]
    call    peek
    cmp     al, ']'
    je      2f
    cmp     al, ','
    jne     bad_json
    inc     rsi
    jmp     1b
2:  inc     rsi
close_node:                                         # the node on the stack ends here
    pop     rax
    mov     rcx, r12
    sub     rcx, r14
    mov     dword ptr [rax + 4], ecx
    dec     ebp
    ret

parse_object:
    inc     ebp
    cmp     ebp, DEPTH_MAX
    ja      bad_json
    push    r12
    mov     edx, T_OBJECT
    xor     eax, eax
    call    new_node
    inc     rsi
    call    peek
    cmp     al, '}'
    je      7f
1:  call    peek
    cmp     al, '"'
    jne     bad_json
    mov     r11, r12                                # r11 = the new key
    call    parse_string
    mov     r10, qword ptr [rsp]                    # is it there already?
    mov     r9, qword ptr [r10 + 8]
    cmp     r9, KEYS_MAX
    jae     bad_json
    add     r10, 16
3:  test    r9, r9
    jz      6f
    mov     ecx, dword ptr [r10 + 12]
    cmp     ecx, dword ptr [r11 + 12]
    jne     5f
    mov     eax, dword ptr [r10 + 8]
    mov     edx, dword ptr [r11 + 8]
    lea     rax, [r15 + rax*4]
    lea     rdx, [r15 + rdx*4]
4:  test    ecx, ecx
    jz      bad_json                                # the same key twice
    dec     ecx
    mov     r8d, dword ptr [rax + rcx*4]
    cmp     r8d, dword ptr [rdx + rcx*4]
    je      4b
5:  mov     r10d, dword ptr [r10 + 4]               # its value
    mov     r10d, dword ptr [r14 + r10 + 4]         # the next key
    add     r10, r14
    dec     r9
    jmp     3b
6:  call    peek
    cmp     al, ':'
    jne     bad_json
    inc     rsi
    call    parse_value
    mov     rax, qword ptr [rsp]
    inc     qword ptr [rax + 8]
    call    peek
    cmp     al, '}'
    je      7f
    cmp     al, ','
    jne     bad_json
    inc     rsi
    jmp     1b
7:  inc     rsi
    jmp     close_node

parse_string:
    inc     rsi
    mov     r8d, r13d                               # r8 = first character
.Lchar:
    cmp     rsi, rdi
    jae     bad_json
    movzx   eax, byte ptr [rsi]
    inc     rsi
    cmp     eax, '"'
    je      .Lstring_end
    cmp     eax, '\\'
    je      .Lescape
    cmp     eax, 0x20
    jb      bad_json
    cmp     eax, 0x80
    jae     .Lutf8
.Lstore:
    mov     dword ptr [r15 + r13*4], eax
    inc     r13
    jmp     .Lchar
.Lstring_end:
    mov     eax, r13d
    sub     eax, r8d
    shl     rax, 32
    or      rax, r8
    mov     edx, T_STRING
    jmp     new_node

.Lutf8:                                             # r9 = continuation bytes, r10 = smallest value allowed
    cmp     eax, 0xC2
    jb      bad_json
    mov     r9d, 1
    mov     r10d, 0x80
    cmp     eax, 0xE0
    jb      1f
    mov     r9d, 2
    mov     r10d, 0x800
    cmp     eax, 0xF0
    jb      2f
    mov     r9d, 3
    mov     r10d, 0x10000
    cmp     eax, 0xF4
    ja      bad_json
    and     eax, 0x07
    jmp     3f
1:  and     eax, 0x1F
    jmp     3f
2:  and     eax, 0x0F
3:  cmp     rsi, rdi
    jae     bad_json
    movzx   edx, byte ptr [rsi]
    inc     rsi
    mov     ecx, edx
    and     ecx, 0xC0
    cmp     ecx, 0x80
    jne     bad_json
    and     edx, 0x3F
    shl     eax, 6
    or      eax, edx
    dec     r9d
    jnz     3b
    cmp     eax, r10d                               # written longer than it needs
    jb      bad_json
    cmp     eax, 0x10FFFF
    ja      bad_json
    mov     edx, eax
    and     edx, 0xFFFFF800                         # half of a surrogate pair is not a character
    cmp     edx, 0xD800
    je      bad_json
    jmp     .Lstore

.Lescape:
    cmp     rsi, rdi
    jae     bad_json
    movzx   eax, byte ptr [rsi]
    inc     rsi
    cmp     eax, '"'
    je      .Lstore
    cmp     eax, '\\'
    je      .Lstore
    cmp     eax, '/'
    je      .Lstore
    cmp     eax, 'u'
    je      .Lunicode
    mov     edx, 8
    cmp     eax, 'b'
    je      1f
    mov     edx, 9
    cmp     eax, 't'
    je      1f
    mov     edx, 10
    cmp     eax, 'n'
    je      1f
    mov     edx, 12
    cmp     eax, 'f'
    je      1f
    mov     edx, 13
    cmp     eax, 'r'
    jne     bad_json
1:  mov     eax, edx
    jmp     .Lstore
.Lunicode:
    call    hex4
    mov     edx, eax
    and     edx, 0xFFFFFC00
    cmp     edx, 0xD800
    jne     .Lstore
    # a first half: joined to a second half if one follows directly, else kept as it is
    mov     rdx, rdi
    sub     rdx, rsi
    cmp     rdx, 6
    jb      .Lstore
    cmp     word ptr [rsi], 0x755C                  # \u
    jne     .Lstore
    mov     r9d, eax
    mov     r10, rsi
    add     rsi, 2
    call    hex4
    mov     edx, eax
    and     edx, 0xFFFFFC00
    cmp     edx, 0xDC00
    je      2f
    mov     rsi, r10                                # not a second half: read it again on its own
    mov     eax, r9d
    jmp     .Lstore
2:  and     r9d, 0x3FF
    shl     r9d, 10
    and     eax, 0x3FF
    lea     eax, [rax + r9 + 0x10000]
    jmp     .Lstore

# eax = the value of the 4 hex digits at rsi, which are read. Uses rcx, rdx.
hex4:
    mov     rax, rdi
    sub     rax, rsi
    cmp     rax, 4
    jb      bad_json
    xor     eax, eax
    mov     ecx, 4
1:  movzx   edx, byte ptr [rsi]
    inc     rsi
    sub     edx, '0'
    cmp     edx, 9
    jbe     2f
    add     edx, '0'
    or      edx, 0x20
    sub     edx, 'a'
    cmp     edx, 5
    ja      bad_json
    add     edx, 10
2:  shl     eax, 4
    or      eax, edx
    dec     ecx
    jnz     1b
    ret

# ---- looking things up ---------------------------------------------------------------------------

# ZF set when the string node rax is the ecx letters at rsi. Uses rdx, r8.
is_word:
    cmp     dword ptr [rax + 12], ecx
    jne     2f
    mov     edx, dword ptr [rax + 8]
    lea     rdx, [r15 + rdx*4]
1:  movzx   r8d, byte ptr [rsi + rcx - 1]
    cmp     r8d, dword ptr [rdx + rcx*4 - 4]
    jne     2f
    dec     ecx
    jnz     1b
2:  ret

# rax = the value of key (rsi, ecx) in the message, or 0
find_key:
    mov     r10, r14
find_in:                                            # in the object r10
    mov     r9, qword ptr [r10 + 8]
    add     r10, 16
    mov     r11d, ecx
1:  test    r9, r9
    jz      3f
    mov     rax, r10
    mov     ecx, r11d
    call    is_word
    mov     r10d, dword ptr [r10 + 4]
    lea     rax, [r14 + r10]
    je      2f
    mov     r10d, dword ptr [rax + 4]
    add     r10, r14
    dec     r9
    jmp     1b
3:  xor     eax, eax
2:  ret

# ---- writing the new message ---------------------------------------------------------------------

put_bytes:                                          # (rsi, ecx)
    mov     rdi, r12
    rep movsb
    mov     r12, rdi
    ret

# One character, eax, inside quotes. Uses rcx, rdx.
put_char:
    cmp     eax, 0x20
    jb      1f
    cmp     eax, 0x7F
    jae     1f
    cmp     eax, '"'
    je      2f
    cmp     eax, '\\'
    je      2f
    mov     byte ptr [r12], al
    inc     r12
    ret
2:  mov     byte ptr [r12], '\\'
    mov     byte ptr [r12 + 1], al
    add     r12, 2
    ret
1:  cmp     eax, 0x10000
    jb      put_u
    sub     eax, 0x10000
    mov     r8d, eax
    shr     eax, 10
    add     eax, 0xD800
    call    put_u
    mov     eax, r8d
    and     eax, 0x3FF
    add     eax, 0xDC00
put_u:
    mov     word ptr [r12], 0x755C                  # \u
    add     r12, 2
    mov     ecx, 12
1:  mov     edx, eax
    shr     edx, cl
    and     edx, 15
    lea     r9, [rip + hexdigits]
    mov     dl, byte ptr [r9 + rdx]
    mov     byte ptr [r12], dl
    inc     r12
    sub     ecx, 4
    jns     1b
    ret

# String node rax (0: an empty one), without what must never be drawn, at most edx characters.
put_clean:
    mov     r9d, 0x20
    jmp     put_cleaned
put_clean_lines:                                    # and this one keeps the ends of lines
    mov     r9d, '\n'
put_cleaned:
    mov     dword ptr [rip + msg_keep], r9d         # the one character below 0x20 to keep, or none
    mov     byte ptr [r12], '"'
    inc     r12
    test    rax, rax
    jz      4f
    mov     ecx, S_STRING
    cmp     dword ptr [rax], T_STRING
    jne     refused_ecx
    mov     r11d, dword ptr [rax + 12]              # characters left
    mov     r10d, dword ptr [rax + 8]
    lea     r10, [r15 + r10*4]
    mov     edi, edx                                # room left
1:  test    r11d, r11d
    jz      4f
    test    edi, edi
    jz      4f
    mov     eax, dword ptr [r10]
    add     r10, 4
    dec     r11d
    cmp     eax, dword ptr [rip + msg_keep]
    je      5f
    cmp     eax, 0x20                               # control characters
    jb      1b
    lea     ecx, [rax - 0x7F]
    cmp     ecx, 0x9F - 0x7F
    jbe     1b
    lea     ecx, [rax - 0x2028]                     # line and paragraph separators, text direction
    cmp     ecx, 0x202E - 0x2028
    jbe     1b
    lea     ecx, [rax - 0x2066]                     # text direction isolates
    cmp     ecx, 0x2069 - 0x2066
    jbe     1b
    lea     ecx, [rax - 0xD800]                     # half of a pair: not a character
    cmp     ecx, 0xDFFF - 0xD800
    jbe     1b
5:  call    put_char
    dec     edi
    jmp     1b
4:  mov     byte ptr [r12], '"'
    inc     r12
    ret

# Number node rax, refused unless r8 <= it <= r9 (signed 64-bit)
put_int_between:
    mov     ecx, S_INT
    cmp     dword ptr [rax], T_INT
    jne     refused_ecx
    mov     rax, qword ptr [rax + 8]
    cmp     rax, r8
    jl      refused_ecx
    cmp     rax, r9
    jg      refused_ecx
put_int:                                            # rax
    test    rax, rax
    jns     1f
    mov     byte ptr [r12], '-'
    inc     r12
    neg     rax
1:  lea     r10, [rsp - 8]                          # digits, last first, below the stack pointer
    mov     r11, r10                                # (nothing is called and no signal has a handler)
    mov     ecx, 10
2:  xor     edx, edx
    div     rcx
    add     edx, '0'
    dec     r10
    mov     byte ptr [r10], dl
    test    rax, rax
    jnz     2b
3:  mov     al, byte ptr [r10]
    mov     byte ptr [r12], al
    inc     r12
    inc     r10
    cmp     r10, r11
    jb      3b
    ret

# Node rsi and all in it, as it is. Returns rsi = the node after it.
put_node:
    mov     eax, dword ptr [rsi]
    cmp     eax, T_ARRAY
    je      .Lput_array
    cmp     eax, T_OBJECT
    je      .Lput_object
    lea     rcx, [rsi + 16]
    push    rcx
    cmp     eax, T_STRING
    je      .Lput_string
    cmp     eax, T_INT
    je      .Lput_int
    cmp     eax, T_TRUE
    je      1f
    cmp     eax, T_FALSE
    je      2f
    PUT     o_null
    jmp     3f
1:  PUT     o_true
    jmp     3f
2:  PUT     o_false
3:  pop     rsi
    ret
.Lput_int:
    mov     rax, qword ptr [rsi + 8]
    call    put_int
    jmp     3b
.Lput_string:
    mov     r11d, dword ptr [rsi + 12]
    mov     r10d, dword ptr [rsi + 8]
    lea     r10, [r15 + r10*4]
    mov     byte ptr [r12], '"'
    inc     r12
4:  test    r11d, r11d
    jz      5f
    mov     eax, dword ptr [r10]
    add     r10, 4
    dec     r11d
    call    put_char
    jmp     4b
5:  mov     byte ptr [r12], '"'
    inc     r12
    jmp     3b
.Lput_array:
    push    qword ptr [rsi + 8]
    add     rsi, 16
    mov     byte ptr [r12], '['
    inc     r12
    cmp     qword ptr [rsp], 0
    je      7f
6:  call    put_node
    dec     qword ptr [rsp]
    jz      7f
    mov     byte ptr [r12], ','
    inc     r12
    jmp     6b
7:  mov     byte ptr [r12], ']'
    inc     r12
    pop     rax
    ret
.Lput_object:
    push    qword ptr [rsi + 8]
    add     rsi, 16
    mov     byte ptr [r12], '{'
    inc     r12
    cmp     qword ptr [rsp], 0
    je      9f
8:  call    put_node
    mov     byte ptr [r12], ':'
    inc     r12
    call    put_node
    dec     qword ptr [rsp]
    jz      9f
    mov     byte ptr [r12], ','
    inc     r12
    jmp     8b
9:  mov     byte ptr [r12], '}'
    inc     r12
    pop     rax
    ret

# The drawing operation at rbp. Uses everything but rbx, rbp, r13-r15.
put_op:
    mov     ecx, S_OP
    cmp     dword ptr [rbp], T_ARRAY
    jne     refused_ecx
    mov     rdi, qword ptr [rbp + 8]                # how many parts
    test    rdi, rdi
    jz      refused_ecx
    lea     rax, [rbp + 16]
    cmp     dword ptr [rax], T_STRING
    jne     refused_ecx
.macro KIND word target
    lea     rax, [rbp + 16]
    lea     rsi, [rip + \word]
    mov     ecx, \word\()_len
    call    is_word
    je      \target
.endm
    KIND    v_rect, .Lop_rect
    KIND    v_text, .Lop_text
    KIND    v_line, .Lop_line
    KIND    v_clear, .Lop_clear
.Lop_bad:
    mov     eax, S_OP
    jmp     refused_msg

    # Parts are checked to be numbers, strings and so on as they are written; those have nothing
    # inside, so the next part is always 16 bytes on. A list there is refused before it is stepped over.
.Lop_clear:
    cmp     rdi, 2
    jne     .Lop_bad
    PUT     o_clear
    lea     rax, [rbp + 32]
    call    put_color
    jmp     .Lop_end
.Lop_rect:
    cmp     rdi, 6
    jne     .Lop_bad
    PUT     o_rect
    mov     r8, -COORD_MAX
    call    put_two
    xor     r8d, r8d                                # width and height are never negative
    call    put_two_more
    lea     rax, [rbp + 96]
    call    put_color
    jmp     .Lop_end
.Lop_line:
    cmp     rdi, 6
    jne     .Lop_bad
    PUT     o_line
    mov     r8, -COORD_MAX
    call    put_two
    mov     r8, -COORD_MAX
    call    put_two_more
    lea     rax, [rbp + 96]
    call    put_color
    jmp     .Lop_end
.Lop_text:
    lea     rax, [rdi - 5]
    cmp     rax, 1
    ja      .Lop_bad
    push    rdi
    PUT     o_text
    mov     r8, -COORD_MAX
    call    put_two
    lea     rax, [rbp + 64]
    mov     edx, 256
    call    put_clean
    mov     byte ptr [r12], ','
    inc     r12
    lea     rax, [rbp + 80]
    call    put_color
    mov     byte ptr [r12], ','
    inc     r12
    pop     rdi
    cmp     rdi, 6
    je      1f
    mov     byte ptr [r12], '1'                     # the scale, when it was left out
    inc     r12
    jmp     .Lop_end
1:  lea     rax, [rbp + 96]
    mov     r8d, 1
    mov     r9d, 8
    call    put_int_between
.Lop_end:
    mov     byte ptr [r12], ']'
    inc     r12
    ret

put_two:                                            # parts 1 and 2, from r8 to COORD_MAX, each with a comma
    lea     rax, [rbp + 32]
    mov     r9d, COORD_MAX
    call    put_int_between
    mov     byte ptr [r12], ','
    inc     r12
    lea     rax, [rbp + 48]
    jmp     put_last
put_two_more:                                       # parts 3 and 4
    lea     rax, [rbp + 64]
    mov     r9d, COORD_MAX
    call    put_int_between
    mov     byte ptr [r12], ','
    inc     r12
    lea     rax, [rbp + 80]
put_last:
    mov     r9d, COORD_MAX
    call    put_int_between
    mov     byte ptr [r12], ','
    inc     r12
    ret

# String node rax must be # and six hex digits; written in lower case.
put_color:
    mov     ecx, S_COLOR
    cmp     dword ptr [rax], T_STRING
    jne     refused_ecx
    cmp     dword ptr [rax + 12], 7
    jne     refused_ecx
    mov     edx, dword ptr [rax + 8]
    lea     rdx, [r15 + rdx*4]
    cmp     dword ptr [rdx], '#'
    jne     refused_ecx
    mov     word ptr [r12], 0x2322                  # "#
    add     r12, 2
    mov     r8d, 1
1:  mov     eax, dword ptr [rdx + r8*4]
    lea     r9d, [rax - '0']
    cmp     r9d, 9
    jbe     2f
    or      eax, 0x20
    lea     r9d, [rax - 'a']
    cmp     r9d, 5
    ja      refused_ecx
2:  mov     byte ptr [r12], al
    inc     r12
    inc     r8d
    cmp     r8d, 7
    jb      1b
    mov     byte ptr [r12], '"'
    inc     r12
    ret
