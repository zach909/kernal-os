# What an app asks for: request, vault and service messages, for messages.s.
#
# The rules are those of kos/protocol.py (_request, _vault, _service), kos/address.py and kos/servicespec.py,
# and tests/test_corewire.py compares the two. The message is already parsed; here every field is checked and
# written out new, and a field that is not known is left out or refused, as there. Whether this app may ask for
# it, and the password, are decided afterwards by the OS. Registers as in messages.s: rbx, r12, r14 and r15 are
# taken; rbp and r13 are free here and survive every call.

.equ C_LOWER, 1                                     # char_class, in the order of mkservices.py CLASSES
.equ C_DIGIT, 2
.equ C_DASH, 4
.equ C_DOT, 8                                       # . and _
.equ C_HEX, 16
.equ C_ADDRESS, 32

.equ S_REQUEST, 12
.equ S_APP, 13
.equ S_MODE, 14
.equ S_ADDRESS, 15
.equ S_COMMAND, 16
.equ S_ADMIN, 17
.equ S_INSTANCE, 18
.equ S_FIELD, 19
.equ S_ASK, 20
.equ S_TOPIC, 21
.equ S_COPY, 22
.equ S_WRITE_PATH, 23
.equ S_WRITE_TEXT, 24
.equ S_BACKUP_PATH, 25
.equ S_BACKUP_ID, 26
.equ S_VAULT_OP, 27
.equ S_VAULT_ID, 28
.equ S_SPACE, 29
.equ S_VAULT_COMMAND, 30
.equ S_STORE, 31
.equ S_KEY, 32
.equ S_VALUE, 33
.equ S_SERVICE, 34
.equ S_SERVICE_ID, 35
.equ S_ARGS, 36
.equ S_UNKNOWN_ARG, 37                              # these three also say which: argument << 8 | service << 16
.equ S_MISSING_ARG, 38
.equ S_BAD_ARG, 39

.equ ID_MAX, 200
.equ ADDRESS_MAX, 300
.equ LAUNCH_MAX, 256
.equ PATH_MAX, 1024
.equ QUESTION_MAX, 2000                             # kos/ai.py
.equ CONTEXT_MAX, 12000
.equ SOURCE_MAX, 200
.equ CLIP_MAX, 10000                                # kos/clip.py
.equ WRITE_MAX, 200000
.equ VALUE_MAX, 400000
.equ WORDS_MAX, 16
.equ WORD_MAX, 256

.section .rodata
.include "services.s"
TEXT k_action   "action"
TEXT k_app      "app"
TEXT k_address  "address"
TEXT k_mode     "mode"
TEXT k_command  "command"
TEXT k_admin    "admin"
TEXT k_id       "id"
TEXT k_text     "text"
TEXT k_context  "context"
TEXT k_source   "source"
TEXT k_topic    "topic"
TEXT k_path     "path"
TEXT k_op       "op"
TEXT k_space    "space"
TEXT k_store    "store"
TEXT k_key      "key"
TEXT k_value    "value"
TEXT k_name     "name"
TEXT k_args     "args"
TEXT v_apps     "apps"
TEXT v_open     "open"
TEXT v_focus    "focus"
TEXT v_close    "close"
TEXT v_ask      "ask"
TEXT v_copy     "copy"
TEXT v_kernel   "kernel"
TEXT v_write    "write"
TEXT v_backup   "backup"
TEXT v_backup_add "backup_add"
TEXT v_backup_remove "backup_remove"
TEXT v_put      "put"
TEXT v_list     "list"
TEXT v_spaces   "spaces"
TEXT o_request  "{\"cmd\":\"request\",\"action\":"
TEXT o_app      ",\"app\":"
TEXT o_mode     ",\"mode\":"
TEXT o_mode_tui ",\"mode\":\"tui\""
TEXT o_address  ",\"address\":\""
TEXT o_command  ",\"command\":"
TEXT o_admin    ",\"admin\":true"
TEXT o_id       ",\"id\":"
TEXT o_ask_text ",\"text\":"
TEXT o_context  ",\"context\":"
TEXT o_source   ",\"source\":"
TEXT o_topic    ",\"topic\":"
TEXT o_path     ",\"path\":"
TEXT o_vault    "{\"cmd\":\"vault\",\"op\":"
TEXT o_space    ",\"space\":"
TEXT o_store    ",\"store\":"
TEXT o_key      ",\"key\":"
TEXT o_value    ",\"value\":"
TEXT o_service  "{\"cmd\":\"service\",\"name\":"
TEXT o_args     ",\"args\":{"
scheme:         .ascii "kos://"
.equ scheme_len, . - scheme

.section .bss
.balign 8
addr_mode:      .skip 8                             # first character of the mode an address names, or 0
addr_mode_len:  .skip 4
svc_found:      .skip 4                             # arguments the app gave that the service has
svc_args:       .skip 8                             # the app's arguments: an object, or 0
svc_which:      .skip 4                             # which service and argument, for the refusal
svc_left:       .skip 4

.text
.macro FIND name
    lea     rsi, [rip + \name]
    mov     ecx, \name\()_len
    call    find_key
.endm
.macro RAW                                          # the node rax as it is
    mov     rsi, rax
    call    put_node
.endm

# Node rax (0: not there) must be a string, or the refusal is ecx: r10 = its characters, r11d = how many
want_string:
    test    rax, rax
    jz      refused_ecx
    cmp     dword ptr [rax], T_STRING
    jne     refused_ecx
    mov     r11d, dword ptr [rax + 12]
    mov     r10d, dword ptr [rax + 8]
    lea     r10, [r15 + r10*4]
    ret

# ZF set when (r10, r11d) is one character of the kinds r8b, then at most edx of the kinds r9b. Keeps rax.
is_name:
    push    rax
    cmp     r11d, edx
    ja      3f
    test    r11d, r11d
    jz      2f
    lea     rsi, [rip + char_class]
    xor     edi, edi
1:  mov     eax, dword ptr [r10 + rdi*4]
    cmp     eax, 128
    jae     3f
    test    byte ptr [rsi + rax], r8b
    jz      2f
    mov     r8d, r9d
    inc     edi
    cmp     edi, r11d
    jb      1b
    jmp     3f                                      # ZF is set: they are the same
2:  or      esi, 1
3:  pop     rax
    ret

# ZF set for [a-z][a-z0-9-]{0,31}
is_plain:
    mov     r8d, C_LOWER
    mov     r9d, C_LOWER | C_DIGIT | C_DASH
    mov     edx, 32
    jmp     is_name

# ZF set when (r10, r11d) is an app's id: plain names joined with dots, at most ID_MAX long. Keeps rax.
is_id:
    push    rax
    cmp     r11d, ID_MAX
    ja      4f
    lea     rsi, [rip + char_class]
    xor     edi, edi
1:  xor     ecx, ecx                                # characters in this name
2:  cmp     edi, r11d
    jae     3f
    mov     eax, dword ptr [r10 + rdi*4]
    cmp     eax, 128
    jae     4f
    inc     edi
    mov     dl, C_LOWER
    test    ecx, ecx
    jz      5f
    cmp     eax, '.'
    je      1b
    mov     dl, C_LOWER | C_DIGIT | C_DASH
5:  test    byte ptr [rsi + rax], dl
    jz      4f
    inc     ecx
    cmp     ecx, 32
    ja      4f
    jmp     2b
3:  test    ecx, ecx                                # empty, or a dot at the end
    jz      4f
    xor     eax, eax
    pop     rax
    ret
4:  or      esi, 1
    pop     rax
    ret

# ZF set when (r10, r11d) is one of the words at rsi. Keeps rax, r10, r11.
in_words:
    push    rax
    movzx   ecx, byte ptr [rsi]
    inc     rsi
1:  test    ecx, ecx
    jz      4f
    movzx   edx, byte ptr [rsi]
    inc     rsi
    mov     edi, edx
    cmp     edx, r11d
    jne     3f
2:  dec     edi
    js      5f
    movzx   eax, byte ptr [rsi + rdi]
    cmp     eax, dword ptr [r10 + rdi*4]
    je      2b
3:  add     rsi, rdx
    dec     ecx
    jmp     1b
5:  xor     eax, eax
    pop     rax
    ret
4:  or      esi, 1
    pop     rax
    ret

# ZF set when nothing in (r10, r11d) could move a cursor or turn the text round: what put_clean takes out, but
# half a surrogate pair is allowed. Keeps rax.
no_controls:
    mov     edi, r11d
1:  dec     edi
    js      2f
    mov     edx, dword ptr [r10 + rdi*4]
    cmp     edx, 0x20
    jb      3f
    lea     ecx, [rdx - 0x7F]
    cmp     ecx, 0x9F - 0x7F
    jbe     3f
    lea     ecx, [rdx - 0x2028]
    cmp     ecx, 0x202E - 0x2028
    jbe     3f
    lea     ecx, [rdx - 0x2066]
    cmp     ecx, 0x2069 - 0x2066
    ja      1b
3:  or      ecx, 1
    ret
2:  xor     ecx, ecx
    ret

# ZF set when there is no zero character in (r10, r11d). Keeps rax.
no_zeros:
    mov     edi, r11d
1:  dec     edi
    js      2f
    cmp     dword ptr [r10 + rdi*4], 0
    jne     1b
    or      ecx, 1
    ret
2:  xor     ecx, ecx
    ret

# The message has exactly ebp fields, so none that this request does not have
no_more_fields:
    mov     ecx, S_FIELD
    cmp     qword ptr [r14 + 8], rbp
    jne     refused_ecx
    ret

put_quote:
    mov     byte ptr [r12], '"'
    inc     r12
    ret

# ---- request -------------------------------------------------------------------------------------

ask_request:
    FIND    k_action
    mov     ecx, S_REQUEST
    call    want_string
    mov     r13, rax
    PUT     o_request
    mov     rax, r13                                # written before it is known: a refusal wipes it
    RAW
    WHEN    v_apps, .Lclose_checked
    WHEN    v_backup, .Lclose_checked
    WHEN    v_open, .Lask_open
    WHEN    v_focus, .Lask_instance
    WHEN    v_close, .Lask_instance
    WHEN    v_ask, .Lask_ask
    WHEN    k_status, .Lask_status
    WHEN    v_copy, .Lask_copy
    WHEN    v_kernel, .Lask_nothing
    WHEN    k_admin, .Lask_nothing
    WHEN    v_write, .Lask_write
    WHEN    v_backup_add, .Lask_backup_add
    WHEN    v_backup_remove, .Lask_backup_remove
    mov     eax, S_REQUEST
    jmp     refused_msg

.Lask_nothing:
    mov     ebp, 2
    call    no_more_fields
    jmp     .Lclose_checked

.Lask_open:
    mov     qword ptr [rip + addr_mode], 0
    PUT     o_address
    FIND    k_app
    mov     rbp, rax                                # rbp = the app, when it is named
    FIND    k_address
    test    rax, rax
    jz      1f
    mov     ecx, S_ADDRESS
    test    rbp, rbp
    jnz     refused_ecx                             # one or the other, not both
    call    put_address
    jmp     2f
1:  call    put_quote                               # no address: an empty one
    mov     rax, rbp
    mov     ecx, S_APP
    call    want_string
    call    is_id
    mov     ecx, S_APP
    jne     refused_ecx
    PUT     o_app
    mov     rax, rbp
    RAW
2:  mov     r10, qword ptr [rip + addr_mode]        # the address's own mode wins
    test    r10, r10
    jz      3f
    mov     r11d, dword ptr [rip + addr_mode_len]
    PUT     o_mode
    call    put_quote
    call    put_plain
    call    put_quote
    jmp     5f
3:  FIND    k_mode
    test    rax, rax
    jnz     4f
    PUT     o_mode_tui
    jmp     5f
4:  mov     ecx, S_MODE
    call    want_string
    lea     rsi, [rip + run_modes]
    call    in_words
    mov     ecx, S_MODE
    jne     refused_ecx
    mov     rbp, rax
    PUT     o_mode
    mov     rax, rbp
    RAW
5:  FIND    k_command
    test    rax, rax
    jz      6f
    mov     ecx, S_COMMAND
    call    want_string
    call    is_id
    mov     ecx, S_COMMAND
    jne     refused_ecx
    mov     rbp, rax
    PUT     o_command
    mov     rax, rbp
    RAW
6:  FIND    k_admin
    test    rax, rax
    jz      .Lclose_checked
    cmp     dword ptr [rax], T_FALSE
    je      .Lclose_checked
    mov     ecx, S_ADMIN
    cmp     dword ptr [rax], T_TRUE
    jne     refused_ecx
    PUT     o_admin
    jmp     .Lclose_checked

.Lask_instance:                                     # an app's id, a dash, six hex digits
    FIND    k_id
    mov     ecx, S_INSTANCE
    call    want_string
    mov     rbp, rax
    mov     ecx, S_INSTANCE
    sub     r11d, 7
    jbe     refused_ecx
    call    is_id
    mov     ecx, S_INSTANCE
    jne     refused_ecx
    mov     eax, r11d
    lea     r10, [r10 + rax*4]
    cmp     dword ptr [r10], '-'
    jne     refused_ecx
    add     r10, 4
    mov     r11d, 6
.Lhex_id:
    push    rcx
    mov     r8d, C_HEX
    mov     r9d, C_HEX
    mov     edx, 12
    call    is_name
    pop     rcx
    jne     refused_ecx
    PUT     o_id
    mov     rax, rbp
    RAW
    jmp     .Lclose_checked

.Lask_backup_remove:                                # twelve hex digits
    FIND    k_id
    mov     ecx, S_BACKUP_ID
    call    want_string
    mov     rbp, rax
    cmp     r11d, 12
    jne     refused_ecx
    jmp     .Lhex_id

.Lask_backup_add:
    FIND    k_path
    mov     ecx, S_BACKUP_PATH
    call    want_string
    mov     rbp, rax
    lea     edx, [r11 - 1]
    cmp     edx, PATH_MAX - 1
    ja      refused_ecx
    call    no_zeros
    mov     ecx, S_BACKUP_PATH
    jne     refused_ecx
    PUT     o_path
    mov     rax, rbp
    RAW
    jmp     .Lclose_checked

.Lask_ask:
    PUT     o_ask_text
    mov     ebp, 3
    FIND    k_text
    mov     edx, QUESTION_MAX
    test    rax, rax
    mov     ecx, S_ASK
    jz      refused_ecx
    call    put_within
    PUT     o_context
    FIND    k_context
    mov     edx, CONTEXT_MAX
    call    put_counted
    PUT     o_source
    FIND    k_source
    cmp     rax, 1
    sbb     ebp, -1                                 # one field more, when it is there
    mov     edx, SOURCE_MAX
    call    put_clean                               # this one is cut, not refused
    call    no_more_fields
    jmp     .Lclose_checked

put_counted:                                        # node rax, or an empty string when it is 0
    cmp     rax, 1
    sbb     ebp, -1
    test    rax, rax
    jz      put_clean
put_within:                                         # string node rax, refused when longer than edx, cleaned
    mov     ecx, S_ASK
    cmp     dword ptr [rax], T_STRING
    jne     refused_ecx
    cmp     dword ptr [rax + 12], edx
    ja      refused_ecx
    jmp     put_clean

.Lask_status:
    mov     ebp, 3
    call    no_more_fields
    FIND    k_topic
    mov     ecx, S_TOPIC
    call    want_string
    lea     rsi, [rip + status_topics]
    call    in_words
    mov     ecx, S_TOPIC
    jne     refused_ecx
    mov     rbp, rax
    PUT     o_topic
    mov     rax, rbp
    RAW
    jmp     .Lclose_checked

.Lask_copy:
    mov     ebp, 3
    call    no_more_fields
    FIND    k_text
    mov     ecx, S_COPY
    call    want_string
    cmp     r11d, CLIP_MAX
    ja      refused_ecx
    mov     rbp, rax
    PUT     o_ask_text
    mov     rax, rbp
    mov     edx, CLIP_MAX
    call    put_clean_lines
    jmp     .Lclose_checked

.Lask_write:
    mov     ebp, 4
    call    no_more_fields
    FIND    k_path
    mov     ecx, S_WRITE_PATH
    call    want_string
    lea     edx, [r11 - 1]
    cmp     edx, PATH_MAX - 1
    ja      refused_ecx
    cmp     dword ptr [r10], '/'
    jne     refused_ecx
    call    no_controls
    mov     ecx, S_WRITE_PATH
    jne     refused_ecx
    mov     rbp, rax
    PUT     o_path
    mov     rax, rbp
    RAW
    FIND    k_text
    mov     ecx, S_WRITE_TEXT
    call    want_string
    cmp     r11d, WRITE_MAX
    ja      refused_ecx
1:  dec     r11d                                    # half a surrogate pair cannot be written to a file
    js      2f
    mov     edx, dword ptr [r10 + r11*4]
    and     edx, 0xFFFFF800
    cmp     edx, 0xD800
    jne     1b
    jmp     refused_ecx
2:  mov     rbp, rax
    PUT     o_ask_text
    mov     rax, rbp
    RAW
    jmp     .Lclose_checked

# Characters (r10, r11d), all plain: written as they are
put_plain:
    test    r11d, r11d
    jz      2f
1:  mov     eax, dword ptr [r10]
    mov     byte ptr [r12], al
    inc     r12
    add     r10, 4
    dec     r11d
    jnz     1b
2:  ret

# The address in node rax (kos/address.py): writes path and query, the closing quote and the app, and leaves the
# mode it names in addr_mode. Uses rbp and r13.
#   r10 = next character, rdi = end, rbp = the app, r13d = its length, r11 = where the output began
put_address:
    mov     ecx, S_ADDRESS
    call    want_string
    lea     edx, [r11 - 1]
    cmp     edx, ADDRESS_MAX - 1
    ja      refused_ecx
    mov     eax, r11d
    lea     rdi, [r10 + rax*4]
    lea     rsi, [rip + scheme]
    xor     edx, edx
    cmp     r11d, scheme_len
    jb      2f
1:  mov     eax, dword ptr [r10 + rdx*4]
    lea     r8d, [rax - 'A']
    cmp     r8d, 'Z' - 'A'
    ja      3f
    or      eax, 0x20
3:  movzx   r8d, byte ptr [rsi + rdx]
    cmp     eax, r8d
    jne     2f
    inc     edx
    cmp     edx, scheme_len
    jb      1b
    add     r10, scheme_len * 4
    jmp     5f
2:  lea     rdx, [rdi - 12]                         # no scheme: then :// may not be anywhere
    mov     rax, r10
4:  cmp     rax, rdx
    ja      5f
    add     rax, 4
    cmp     dword ptr [rax - 4], ':'
    jne     4b
    cmp     dword ptr [rax], '/'
    jne     4b
    cmp     dword ptr [rax + 4], '/'
    jne     4b
    jmp     refused_ecx

5:  mov     rbp, r10                                # the app: up to / or ? or the end
6:  cmp     r10, rdi
    jae     7f
    mov     eax, dword ptr [r10]
    cmp     eax, '/'
    je      7f
    cmp     eax, '?'
    je      7f
    add     r10, 4
    jmp     6b
7:  mov     r13, r10
    sub     r13, rbp
    shr     r13d, 2
    push    r10
    push    rdi
    mov     r10, rbp
    mov     r11d, r13d
    call    is_id
    pop     rdi
    pop     r10
    mov     ecx, S_ADDRESS
    jne     refused_ecx
    mov     r11, r12
    lea     rsi, [rip + char_class]

.Laddr_path:                                        # r8d = dots so far in a segment of nothing else, or 9
    cmp     r10, rdi
    jae     .Laddr_done
    mov     r8d, 9
1:  cmp     r10, rdi
    jae     3f
    mov     eax, dword ptr [r10]
    add     r10, 4
    cmp     eax, '?'
    je      3f
    cmp     eax, '/'
    jne     2f
    lea     edx, [r8 - 1]
    cmp     edx, 1
    jbe     refused_ecx                             # . or .. before this /
    xor     r8d, r8d
    jmp     4f
2:  call    address_char
    mov     edx, 9
    cmp     eax, '.'
    lea     eax, [r8 + 1]
    cmove   edx, eax
    mov     r8d, edx
    mov     eax, dword ptr [r10 - 4]
4:  mov     byte ptr [r12], al
    inc     r12
    jmp     1b
3:  lea     edx, [r8 - 1]                           # the same at the end of the path
    cmp     edx, 1
    jbe     refused_ecx
    cmp     r10, rdi
    jae     .Laddr_done

    mov     r9d, '?'                                # r9 = what goes before the next part that is kept
.Laddr_part:
    mov     r8, r10                                 # r8 = this part; find its end
1:  cmp     r10, rdi
    jae     2f
    mov     eax, dword ptr [r10]
    cmp     eax, '&'
    je      2f
    call    address_char
    add     r10, 4
    jmp     1b
2:  mov     rdx, r10
    sub     rdx, r8
    shr     edx, 2                                  # edx = its length
    jz      5f                                      # nothing between two &
    cmp     edx, 5
    jb      3f
    cmp     dword ptr [r8], 'm'
    jne     3f
    cmp     dword ptr [r8 + 4], 'o'
    jne     3f
    cmp     dword ptr [r8 + 8], 'd'
    jne     3f
    cmp     dword ptr [r8 + 12], 'e'
    jne     3f
    cmp     dword ptr [r8 + 16], '='
    jne     3f
    cmp     qword ptr [rip + addr_mode], 0
    jne     refused_ecx                             # named twice
    add     r8, 20
    sub     edx, 5
    mov     qword ptr [rip + addr_mode], r8
    mov     dword ptr [rip + addr_mode_len], edx
    push    rsi
    push    rdi
    push    r10
    push    r11
    mov     r10, r8
    mov     r11d, edx
    lea     rsi, [rip + run_modes]
    call    in_words
    pop     r11
    pop     r10
    pop     rdi
    pop     rsi
    mov     ecx, S_ADDRESS
    jne     refused_ecx
    jmp     5f
3:  mov     byte ptr [r12], r9b
    inc     r12
    mov     r9d, '&'
4:  mov     eax, dword ptr [r8]
    mov     byte ptr [r12], al
    inc     r12
    add     r8, 4
    dec     edx
    jnz     4b
5:  cmp     r10, rdi
    jae     .Laddr_done
    add     r10, 4                                  # over the &
    jmp     .Laddr_part
.Laddr_done:
    mov     rax, r12
    sub     rax, r11
    cmp     rax, LAUNCH_MAX
    ja      refused_ecx
    call    put_quote
    PUT     o_app
    call    put_quote
    mov     r10, rbp
    mov     r11d, r13d
    call    put_plain
    jmp     put_quote

address_char:                                       # eax must be one an address may have; ecx is the refusal
    cmp     eax, 128
    jae     refused_ecx
    test    byte ptr [rsi + rax], C_ADDRESS
    jz      refused_ecx
    ret

# ---- vault ---------------------------------------------------------------------------------------

ask_vault:
    FIND    k_op
    mov     ecx, S_VAULT_OP
    call    want_string
    lea     rsi, [rip + vault_ops]
    call    in_words
    mov     ecx, S_VAULT_OP
    jne     refused_ecx
    mov     r13, rax                                # r13 = the op
    PUT     o_vault
    mov     rax, r13
    RAW
    mov     ecx, S_VAULT_ID
    call    put_ident

    FIND    k_space
    xor     ebp, ebp                                # rbp = the space, when there is one
    call    is_given
    je      1f
    mov     ecx, S_SPACE
    call    want_string
    call    is_plain
    mov     ecx, S_SPACE
    jne     refused_ecx
    mov     rbp, rax
    WHEN    v_spaces, .Lvault_no_space
    PUT     o_space
    mov     rax, rbp
    RAW
1:  FIND    k_command
    call    is_given
    je      2f
    mov     ecx, S_VAULT_COMMAND
    call    want_string
    call    is_plain
    mov     ecx, S_VAULT_COMMAND
    jne     refused_ecx
    push    rax
    PUT     o_command
    pop     rax
    RAW
2:  FIND    k_store
    call    is_given
    je      3f
    mov     ecx, S_STORE
    test    rbp, rbp
    jnz     refused_ecx
    call    want_string
    lea     rsi, [rip + vault_stores]
    call    in_words
    mov     ecx, S_STORE
    jne     refused_ecx
    mov     rbp, rax
    WHEN    v_spaces, .Lvault_no_store
    PUT     o_store
    mov     rax, rbp
    RAW
3:  WHEN    v_list, .Lclose_checked
    WHEN    v_spaces, .Lclose_checked
    FIND    k_key
    mov     ecx, S_KEY
    call    want_string
    mov     r8d, C_LOWER | C_DIGIT
    mov     r9d, C_LOWER | C_DIGIT | C_DASH | C_DOT
    mov     edx, 64
    call    is_name
    mov     ecx, S_KEY
    jne     refused_ecx
    mov     rbp, rax
    PUT     o_key
    mov     rax, rbp
    RAW
    WHEN    v_put, 4f
    jmp     .Lclose_checked
4:  FIND    k_value                                 # data, never drawn by the OS: kept as it is
    mov     ecx, S_VALUE
    call    want_string
    cmp     r11d, VALUE_MAX
    ja      refused_ecx
    mov     rbp, rax
    PUT     o_value
    mov     rax, rbp
    RAW
    jmp     .Lclose_checked
.Lvault_no_space:
    mov     eax, S_SPACE
    jmp     refused_msg
.Lvault_no_store:
    mov     eax, S_STORE
    jmp     refused_msg

is_given:                                           # ZF set when node rax is not there, or null
    test    rax, rax
    jz      1f
    cmp     dword ptr [rax], T_NULL
1:  ret

# The message's "id", a number from 0 to 2^31. The refusal is ecx.
put_ident:
    push    rcx
    PUT     o_id
    FIND    k_id
    pop     rcx
    test    rax, rax
    jz      refused_ecx
    cmp     dword ptr [rax], T_INT
    jne     refused_ecx
    mov     rax, qword ptr [rax + 8]
    mov     edx, 1 << 31
    cmp     rax, rdx
    ja      refused_ecx                             # unsigned, so below 0 too
    jmp     put_int

# ---- service -------------------------------------------------------------------------------------
#
# services: for each one  u16 its size, u8 how many arguments, u8 length, the name, then the arguments:
#   0 u16 size   2 u8 kind   3 u8 required?   4 i64 lowest   12 i64 highest, or longest   20 u8 length, the name
#   then u8 length, the default as JSON;  then the choices, as in_words reads them
.equ ARG_KIND, 2
.equ ARG_REQUIRED, 3
.equ ARG_LOW, 4
.equ ARG_HIGH, 12
.equ ARG_NAME, 20

ask_service:
    FIND    k_name
    mov     ecx, S_SERVICE
    call    want_string
    mov     rbp, rax
    lea     r13, [rip + services]
    xor     r8d, r8d                                # r8 = its number
1:  movzx   edx, word ptr [r13]
    test    edx, edx
    jz      refused_ecx
    movzx   eax, byte ptr [r13 + 3]
    cmp     eax, r11d
    jne     3f
2:  dec     eax
    js      4f
    movzx   edi, byte ptr [r13 + rax + 4]
    cmp     edi, dword ptr [r10 + rax*4]
    je      2b
3:  add     r13, rdx
    inc     r8d
    jmp     1b
4:  shl     r8d, 16
    mov     dword ptr [rip + svc_which], r8d
    movzx   eax, byte ptr [r13 + 2]
    mov     dword ptr [rip + svc_left], eax
    mov     dword ptr [rip + svc_found], 0
    movzx   eax, byte ptr [r13 + 3]
    lea     r13, [r13 + rax + 4]                    # r13 = its next argument
    PUT     o_service
    mov     rax, rbp
    RAW
    mov     ecx, S_SERVICE_ID
    call    put_ident
    PUT     o_args
    FIND    k_args
    mov     qword ptr [rip + svc_args], rax
    test    rax, rax
    jz      .Larg
    mov     ecx, S_ARGS
    cmp     dword ptr [rax], T_OBJECT
    jne     refused_ecx

.Larg:
    cmp     dword ptr [rip + svc_left], 0
    je      .Largs_done
    call    put_quote
    movzx   ecx, byte ptr [r13 + ARG_NAME]
    lea     rsi, [r13 + ARG_NAME + 1]
    call    put_bytes
    mov     word ptr [r12], 0x3A22                  # ":
    add     r12, 2
    mov     r10, qword ptr [rip + svc_args]
    mov     rax, r10
    test    rax, rax
    jz      1f
    lea     rsi, [r13 + ARG_NAME + 1]
    movzx   ecx, byte ptr [r13 + ARG_NAME]
    call    find_in
1:  test    rax, rax
    jz      3f
    inc     dword ptr [rip + svc_found]
    cmp     dword ptr [rax], T_NULL
    jne     5f
    cmp     byte ptr [r13 + ARG_REQUIRED], 0
    jne     bad_arg
    jmp     4f                                      # null for an optional one: the default
3:  mov     ecx, S_MISSING_ARG
    cmp     byte ptr [r13 + ARG_REQUIRED], 0
    jne     refused_arg
4:  movzx   eax, byte ptr [r13 + ARG_NAME]
    lea     rsi, [r13 + rax + ARG_NAME + 1]
    movzx   ecx, byte ptr [rsi]
    inc     rsi
    call    put_bytes
    jmp     .Larg_next
5:  mov     rbp, rax                                # rbp = what the app gave
    movzx   edx, byte ptr [r13 + ARG_KIND]
    cmp     edx, A_INT
    je      .Larg_int
    cmp     edx, A_BOOL
    je      .Larg_bool
    cmp     edx, A_WORDS
    je      .Larg_words
    cmp     dword ptr [rax], T_STRING
    jne     bad_arg
    call    want_string
    movzx   edx, byte ptr [r13 + ARG_KIND]
    cmp     edx, A_PATH
    je      .Larg_path
    cmp     edx, A_NAME
    je      .Larg_name
    cmp     edx, A_TEXT
    je      .Larg_text
    cmp     edx, A_CHOICE
    jne     bad_arg
    movzx   eax, byte ptr [r13 + ARG_NAME]
    lea     rsi, [r13 + rax + ARG_NAME + 1]
    movzx   eax, byte ptr [rsi]
    lea     rsi, [rsi + rax + 1]                    # the choices follow the default
    call    in_words
    jne     bad_arg
    jmp     .Larg_put
.Larg_path:
    lea     eax, [r11 - 1]
    cmp     eax, PATH_MAX - 1
    ja      bad_arg
    call    no_controls
    jne     bad_arg
    jmp     .Larg_put
.Larg_name:
    call    is_plain
    jne     bad_arg
    jmp     .Larg_put
.Larg_text:
    mov     eax, r11d
    cmp     rax, qword ptr [r13 + ARG_HIGH]
    ja      bad_arg
    call    no_zeros
    jne     bad_arg
    jmp     .Larg_put
.Larg_int:
    cmp     dword ptr [rax], T_INT
    jne     bad_arg
    mov     rax, qword ptr [rax + 8]
    cmp     rax, qword ptr [r13 + ARG_LOW]
    jl      bad_arg
    cmp     rax, qword ptr [r13 + ARG_HIGH]
    jg      bad_arg
    jmp     .Larg_put
.Larg_bool:
    mov     eax, dword ptr [rax]
    sub     eax, T_TRUE
    cmp     eax, T_FALSE - T_TRUE
    ja      bad_arg
    jmp     .Larg_put
.Larg_words:
    cmp     dword ptr [rax], T_ARRAY
    jne     bad_arg
    mov     r9, qword ptr [rax + 8]
    cmp     r9, WORDS_MAX
    ja      bad_arg
6:  test    r9, r9
    jz      .Larg_put
    add     rax, 16                                 # a word has nothing inside, so the next is right after it
    cmp     dword ptr [rax], T_STRING
    jne     bad_arg
    call    want_string
    lea     edx, [r11 - 1]
    cmp     edx, WORD_MAX - 1
    ja      bad_arg
    call    no_controls
    jne     bad_arg
    dec     r9
    jmp     6b
.Larg_put:
    mov     rax, rbp
    RAW
.Larg_next:
    movzx   eax, word ptr [r13]
    add     r13, rax
    add     dword ptr [rip + svc_which], 1 << 8
    dec     dword ptr [rip + svc_left]
    jz      .Largs_done
    mov     byte ptr [r12], ','
    inc     r12
    jmp     .Larg
.Largs_done:
    mov     rax, qword ptr [rip + svc_args]
    test    rax, rax
    jz      7f
    mov     edx, dword ptr [rip + svc_found]
    mov     ecx, S_UNKNOWN_ARG
    cmp     qword ptr [rax + 8], rdx
    jne     refused_arg
7:  mov     byte ptr [r12], '}'
    inc     r12
    jmp     .Lclose_checked

bad_arg:
    mov     ecx, S_BAD_ARG
refused_arg:
    or      ecx, dword ptr [rip + svc_which]
    jmp     refused_ecx
