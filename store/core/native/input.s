# kos-core input WIDTH HEIGHT: turns what a keyboard and mouse send into KOS input events.
#
# A helper process, one per open keyboard (kos/coreinput.py). It never opens a device: kos/devices.py takes
# the keyboard for itself and passes on the raw records. WIDTH and HEIGHT are how far the pointer can go.
#
#   request:   u32 length, u32 command, the bytes
#   command 1  whole `struct input_event` records (24 bytes). Answer: u32 length, then the events as a JSON list.
#   command 2  the owner's keyboard: u8 layout, u8 is repeat off, u8 what Caps Lock does (CAPS_*), u8 0.
#              Answer: u32 2, then "[]". Until this is sent every key is US and Caps Lock does nothing, which
#              is how passwords are always read.
#
# It does the same as EvdevTranslator in kos/devices.py, which says what the events mean; the tables are in
# layouts.s. Ctrl-C is the event "interrupt" in every layout and with every other modifier, so an app can
# never keep it. Anything out of range ends the process with status 126.
#
# It enters strict seccomp before it reads a request, and wipes keys from its memory after each answer: some
# of them are passwords.
#
# While translating:  rbx = this record, rbp = the end of them, r12 = next byte of the answer.
#                     r13 = key code, r14 = what a password prompt takes this key for.
#
# A key is one 64-bit number, so that two are the same key exactly when the numbers are the same:
#   low half   the character, or NAMED + a place in key_names
#   high half  M_* of the modifiers in front of its name (only M_CTRL: "ctrl-x"; more: a chord, "ctrl-shift-x")
# 0 is no key, INTERRUPT is Ctrl-C.

.equ EVENT_SIZE, 24
.equ EVENTS_MAX, 64 << 10
.equ EV_SYN, 0
.equ EV_KEY, 1
.equ EV_REL, 2
.equ REL_X, 0
.equ REL_Y, 1
.equ REL_WHEEL, 8
.equ BTN_LEFT, 0x110
.equ KEY_LEFTCTRL, 29
.equ KEY_LEFTSHIFT, 42
.equ KEY_RIGHTSHIFT, 54
.equ KEY_LEFTALT, 56
.equ KEY_SPACE, 57
.equ KEY_CAPSLOCK, 58
.equ KEY_RIGHTCTRL, 97
.equ KEY_RIGHTALT, 100
.equ KEY_LEFTMETA, 125
.equ KEY_RIGHTMETA, 126

.equ CAPS_LOCK, 0
.equ CAPS_CTRL, 1
.equ CAPS_ESCAPE, 2
.equ CAPS_OFF, 3

.equ NAMED, 0x80000000
.equ INTERRUPT, 1
.equ M_CTRL, 1
.equ M_ALT, 2
.equ M_SHIFT, 4
.equ M_META, 8

# One key of one layout in layout_keys
.equ K_PLAIN, 0
.equ K_SHIFT, 2
.equ K_THIRD, 4
.equ K_CAPITAL, 6
.equ K_THIRD_CAPITAL, 8
.equ K_CHORD, 10
.equ K_SIZE, 12

.section .rodata
word_input:     .asciz "input"
.include "layouts.s"
TEXT i_key      "{\"type\":\"key\",\"key\":\""
TEXT i_plain    "\",\"plain\":\""
TEXT i_dead     "{\"type\":\"dead\",\"plain\":\""
TEXT i_close    "\"}"
TEXT i_interrupt "{\"type\":\"interrupt\"}"
TEXT i_search   "{\"type\":\"search\"}"
TEXT i_pointer  "{\"type\":\"pointer\",\"x\":"
TEXT i_scroll   "{\"type\":\"scroll\",\"dy\":"
TEXT i_x        ",\"x\":"
TEXT i_y        ",\"y\":"
TEXT i_left     "{\"type\":\"button\",\"button\":\"left\",\"pressed\":"
TEXT i_right    "{\"type\":\"button\",\"button\":\"right\",\"pressed\":"
TEXT i_middle   "{\"type\":\"button\",\"button\":\"middle\",\"pressed\":"
TEXT i_ctrl     "ctrl-"
TEXT i_alt      "alt-"
TEXT i_shift    "shift-"
TEXT i_super    "super-"

.section .bss
.balign 8
in_width:       .skip 8
in_height:      .skip 8
in_x:           .skip 8
in_y:           .skip 8
in_head:        .skip 8
in_moved:       .skip 4
in_shift:       .skip 4
in_ctrl:        .skip 4
in_left_alt:    .skip 4
in_right_alt:   .skip 4
in_meta:        .skip 4                             # the Windows key is held
in_meta_used:   .skip 4                             # ... and another key was pressed with it
in_have:        .skip 4                             # the owner's keyboard is set
in_layout:      .skip 4
in_no_repeat:   .skip 4
in_caps_use:    .skip 4
in_caps:        .skip 4                             # Caps Lock is on
in_accent:      .skip 4                             # 1 + the place in accent_marks of a waiting dead key, or 0

.text
cmd_input:                                          # rdi = argv
    mov     rbx, rdi
    mov     rdi, qword ptr [rbx + 16]
    call    parse_side
    mov     qword ptr [rip + in_width], rax
    shr     eax, 1
    mov     qword ptr [rip + in_x], rax
    mov     rdi, qword ptr [rbx + 24]
    call    parse_side
    mov     qword ptr [rip + in_height], rax
    shr     eax, 1
    mov     qword ptr [rip + in_y], rax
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

.Linput:
    lea     rsi, [rip + in_head]
    mov     edx, 8
    call    read_exactly
    mov     edx, dword ptr [rip + in_head]
    cmp     edx, EVENTS_MAX
    ja      strict_exit
    lea     rbx, [rip + msg_in]
    lea     rbp, [rbx + rdx]
    mov     rsi, rbx
    call    read_exactly
    lea     r12, [rip + msg_out + 4]
    mov     byte ptr [r12], '['
    inc     r12
    mov     eax, dword ptr [rip + in_head + 4]
    cmp     eax, 2
    je      .Lin_settings
    cmp     eax, 1
    jne     strict_exit
.Lin_record:
    cmp     rbx, rbp
    je      .Lin_answer
    lea     rax, [rbx + EVENT_SIZE]
    cmp     rax, rbp
    ja      strict_exit
    call    one_record
    add     rbx, EVENT_SIZE
    jmp     .Lin_record

.Lin_settings:
    cmp     dword ptr [rip + in_head], 4
    jne     strict_exit
    movzx   eax, byte ptr [rbx]
    movzx   ecx, byte ptr [rbx + 1]
    movzx   edx, byte ptr [rbx + 2]
    cmp     eax, LAYOUT_COUNT
    jae     strict_exit
    cmp     ecx, 1
    ja      strict_exit
    cmp     edx, CAPS_OFF
    ja      strict_exit
    cmp     byte ptr [rbx + 3], 0
    jne     strict_exit
    mov     dword ptr [rip + in_layout], eax
    mov     dword ptr [rip + in_no_repeat], ecx
    mov     dword ptr [rip + in_caps_use], edx
    mov     dword ptr [rip + in_have], 1
    mov     dword ptr [rip + in_caps], 0
    mov     dword ptr [rip + in_accent], 0

.Lin_answer:
    mov     byte ptr [r12], ']'
    inc     r12
    lea     rsi, [rip + msg_out]
    mov     rdx, r12
    sub     rdx, rsi
    lea     eax, [rdx - 4]
    mov     dword ptr [rsi], eax
1:  mov     edi, 1
    mov     eax, SYS_write
    syscall
    cmp     rax, -EINTR
    je      1b
    test    rax, rax
    jle     strict_exit
    add     rsi, rax
    sub     rdx, rax
    jnz     1b
    xor     eax, eax
    lea     rdi, [rip + msg_out]
    mov     rcx, r12
    sub     rcx, rdi
    rep stosb
    lea     rdi, [rip + msg_in]
    mov     rcx, rbp
    sub     rcx, rdi
    rep stosb
    jmp     .Linput

# The record at rbx: s64, s64 time, u16 type, u16 code, s32 value.
one_record:
    movzx   eax, word ptr [rbx + 16]
    movzx   r13d, word ptr [rbx + 18]
    movsxd  r15, dword ptr [rbx + 20]
    cmp     eax, EV_KEY
    je      .Lkey
    cmp     eax, EV_REL
    je      .Lmove
    cmp     eax, EV_SYN
    jne     9f
    cmp     dword ptr [rip + in_moved], 0
    je      9f
    mov     dword ptr [rip + in_moved], 0
    call    new_event
    PUT     i_pointer
    jmp     put_place
9:  ret

.Lmove:
    lea     rsi, [rip + in_x]
    lea     rdi, [rip + in_width]
    cmp     r13d, REL_X
    je      1f
    lea     rsi, [rip + in_y]
    lea     rdi, [rip + in_height]
    cmp     r13d, REL_Y
    je      1f
    cmp     r13d, REL_WHEEL
    jne     9b
    call    new_event
    PUT     i_scroll
    mov     rax, r15
    neg     rax
    call    put_int
    PUT     i_x
    jmp     put_place
1:  mov     rax, qword ptr [rsi]                    # stays inside the screen
    add     rax, r15
    mov     rcx, qword ptr [rdi]
    dec     rcx
    cmp     rax, rcx
    cmovg   rax, rcx
    xor     ecx, ecx
    test    rax, rax
    cmovs   rax, rcx
    mov     qword ptr [rsi], rax
    mov     dword ptr [rip + in_moved], 1
    ret

.Lkey:
    xor     edx, edx                                # edx = is it held
    test    r15, r15
    setne   dl
    lea     eax, [r13 - BTN_LEFT]
    cmp     eax, 2
    jbe     .Lbutton
    cmp     r13d, KEY_LEFTSHIFT
    je      1f
    cmp     r13d, KEY_RIGHTSHIFT
    jne     2f
1:  mov     dword ptr [rip + in_shift], edx
    ret
2:  cmp     r13d, KEY_LEFTCTRL
    je      1f
    cmp     r13d, KEY_RIGHTCTRL
    jne     2f
1:  mov     dword ptr [rip + in_ctrl], edx
    ret
2:  cmp     r13d, KEY_LEFTALT
    jne     2f
    mov     dword ptr [rip + in_left_alt], edx
    ret
2:  cmp     r13d, KEY_RIGHTALT
    jne     2f
    mov     dword ptr [rip + in_right_alt], edx
    ret
2:  cmp     r13d, KEY_CAPSLOCK
    je      .Lcaps
    cmp     r13d, KEY_LEFTMETA
    je      .Lmeta
    cmp     r13d, KEY_RIGHTMETA
    je      .Lmeta

    lea     rax, [r15 - 1]                          # any other key: pressed (1) or repeating (2)
    cmp     rax, 1
    ja      9f
    cmp     dword ptr [rip + in_meta], 0
    je      1f
    mov     dword ptr [rip + in_meta_used], 1
1:  cmp     dword ptr [rip + in_have], 0
    je      1f
    cmp     r15, 1
    je      .Llaid_out
    cmp     dword ptr [rip + in_no_repeat], 0
    je      .Llaid_out
9:  ret
1:  call    us_key
    test    rax, rax
    jz      9b
    cmp     rax, INTERRUPT
    je      put_interrupt
    mov     rdi, rax
    mov     rsi, rax
    jmp     put_key

.Lbutton:
    cmp     r15, 1
    ja      9b                                      # unsigned: only 0 and 1
    push    rax
    call    new_event
    pop     rax
    cmp     eax, 1
    jb      1f
    ja      2f
    PUT     i_right
    jmp     3f
1:  PUT     i_left
    jmp     3f
2:  PUT     i_middle
3:  test    r15, r15
    jz      1f
    PUT     o_true
    jmp     2f
1:  PUT     o_false
2:  PUT     i_x
    jmp     put_place

.Lmeta:                                             # alone it is the search popup, with another key a chord
    cmp     r15, 1
    jne     1f
    mov     dword ptr [rip + in_meta], 1
    mov     dword ptr [rip + in_meta_used], 0
    ret
1:  test    r15, r15
    jnz     9b
    cmp     dword ptr [rip + in_meta], 0
    je      9b
    cmp     dword ptr [rip + in_meta_used], 0
    mov     dword ptr [rip + in_meta], 0
    mov     dword ptr [rip + in_meta_used], 0
    jne     9b
    call    new_event
    PUT     i_search
    ret

.Lcaps:
    cmp     dword ptr [rip + in_have], 0
    je      9b
    mov     eax, dword ptr [rip + in_caps_use]
    cmp     eax, CAPS_CTRL
    jne     1f
    mov     dword ptr [rip + in_ctrl], edx
    ret
1:  cmp     r15, 1
    jne     9b
    cmp     eax, CAPS_LOCK
    jne     1f
    xor     dword ptr [rip + in_caps], 1
    ret
1:  cmp     eax, CAPS_ESCAPE
    jne     9b
    mov     dword ptr [rip + in_accent], 0
    mov     edi, NAMED | NAME_ESCAPE
    xor     esi, esi
    jmp     put_key

# Key r13 read with the owner's layout: no event, one, or two (an accent that did not fit its letter, then
# the letter). r15 = the key in the layout's table.
.Llaid_out:
    call    us_key
    xor     r14d, r14d
    cmp     rax, INTERRUPT
    cmovne  r14, rax
    lea     rcx, [rip + layout_altgr]
    mov     eax, dword ptr [rip + in_layout]
    movzx   r8d, byte ptr [rcx + rax]               # r8 = the right Alt is a third level
    mov     r9d, dword ptr [rip + in_right_alt]     # r9 = Alt is held
    test    r8d, r8d
    jz      1f
    xor     r9d, r9d
1:  or      r9d, dword ptr [rip + in_left_alt]
    call    name_of_key
    mov     r10d, ' '
    cmp     r13d, KEY_CODES
    jb      1f
    test    eax, eax                                # not a character key
    jnz     .Lchord
    ret
1:  imul    ecx, dword ptr [rip + in_layout], KEY_CODES
    add     ecx, r13d
    imul    ecx, ecx, K_SIZE
    lea     r15, [rip + layout_keys]
    add     r15, rcx
    movzx   r10d, word ptr [r15 + K_CHORD]
    test    eax, eax
    jnz     .Lchord
    cmp     word ptr [r15 + K_PLAIN], 0
    je      1f
    mov     eax, r9d
    or      eax, dword ptr [rip + in_meta]
    or      eax, dword ptr [rip + in_ctrl]
    jz      .Ltypes
1:  test    r10d, r10d                              # the extra key beside the left shift has no chord name
    jnz     .Lchord
    ret

.Lchord:                                            # a named key, the space bar or a chord
    call    key_now
    test    rax, rax
    jz      9f
    cmp     rax, INTERRUPT
    je      put_interrupt
    call    take_accent
    test    ecx, ecx
    jz      2f
    mov     edx, NAMED | NAME_BACKSPACE
    cmp     rax, rdx
    je      put_dead                                # it takes back the accent, and nothing else
    mov     edx, NAMED | NAME_ESCAPE
    cmp     rax, rdx
    je      put_dead
    cmp     rax, ' '
    jne     1f
    mov     edi, ecx
    mov     rsi, r14
    jmp     put_key
1:  push    rax
    mov     edi, ecx
    xor     esi, esi
    call    put_key
    pop     rax
2:  mov     rdi, rax
    mov     rsi, r14
    jmp     put_key
9:  ret

.Ltypes:                                            # eax = the character this key types now
    mov     ecx, dword ptr [rip + in_shift]
    mov     edx, dword ptr [rip + in_caps]
    test    r8d, r8d
    jz      1f
    cmp     dword ptr [rip + in_right_alt], 0
    je      1f
    or      ecx, edx
    movzx   eax, word ptr [r15 + K_THIRD]
    jz      4f
    movzx   eax, word ptr [r15 + K_THIRD_CAPITAL]
    jmp     4f
1:  test    edx, edx
    jz      3f
    movzx   eax, word ptr [r15 + K_CAPITAL]
    cmp     ax, word ptr [r15 + K_PLAIN]
    je      3f                                      # not a letter
    cmp     ax, word ptr [r15 + K_SHIFT]
    je      2f
    test    ecx, ecx                                # a letter whose shift is something else (the AZERTY e acute)
    jz      4f
    jmp     3f
2:  xor     ecx, 1
3:  movzx   eax, word ptr [r15 + K_PLAIN]
    test    ecx, ecx
    jz      4f
    movzx   eax, word ptr [r15 + K_SHIFT]
4:  test    eax, eax
    jz      put_dead
    push    rax
    call    take_accent                             # ecx = what it types alone, edx = the mark
    pop     rax
    xor     edi, edi                                # is this one a dead key?
    lea     rsi, [rip + accent_marks]
1:  cmp     ax, word ptr [rsi + rdi*2]
    je      .Laccent
    inc     edi
    cmp     edi, ACCENT_COUNT
    jb      1b
    test    ecx, ecx
    jz      3f
    lea     rsi, [rip + accent_pairs]
1:  movzx   edi, word ptr [rsi]
    test    edi, edi
    jz      2f
    cmp     edi, edx
    jne     4f
    cmp     ax, word ptr [rsi + 2]
    je      5f
4:  add     rsi, 6
    jmp     1b
5:  movzx   eax, word ptr [rsi + 4]
    jmp     3f
2:  push    rax                                     # they do not go together: both
    mov     edi, ecx
    xor     esi, esi
    call    put_key
    pop     rax
3:  mov     edi, eax
    mov     rsi, r14
    jmp     put_key

.Laccent:
    cmp     eax, edx
    jne     1f
    mov     edi, ecx                                # twice: the accent itself
    mov     rsi, r14
    jmp     put_key
1:  inc     edi
    mov     dword ptr [rip + in_accent], edi
    test    ecx, ecx
    jz      put_dead
    mov     edi, ecx
    xor     esi, esi
    call    put_key
    jmp     put_dead

# The waiting accent, which no longer waits: ecx = what it types alone, edx = the mark. Both 0 if none. Keeps rax.
take_accent:
    xor     ecx, ecx
    xor     edx, edx
    mov     edi, dword ptr [rip + in_accent]
    test    edi, edi
    jz      1f
    mov     dword ptr [rip + in_accent], 0
    lea     rsi, [rip + accent_typed]
    movzx   ecx, word ptr [rsi + rdi*2 - 2]
    lea     rsi, [rip + accent_marks]
    movzx   edx, word ptr [rsi + rdi*2 - 2]
1:  ret

# eax = the place in key_names of key r13, or 0.
name_of_key:
    xor     eax, eax
    cmp     r13d, NAME_CODES
    jae     1f
    lea     rcx, [rip + name_of_code]
    movzx   eax, byte ptr [rcx + r13]
1:  ret

# rax = key r13 as a US keyboard has it.
us_key:
    mov     r9d, dword ptr [rip + in_left_alt]
    or      r9d, dword ptr [rip + in_right_alt]
    xor     r10d, r10d
# rax = key r13 with Alt as r9 says. r10: the character it is named by, or 0 to read it as US.
key_now:
    call    name_of_key
    mov     edx, eax
    or      edx, NAMED                              # edx = the key if it has a name (eax not 0)
    xor     esi, esi                                # esi, edi = what a US key types: plain, with shift
    xor     edi, edi
    cmp     r13d, KEY_CODES
    jae     1f
    lea     rcx, [rip + us_keys]
    movzx   esi, byte ptr [rcx + r13*2]
    movzx   edi, byte ptr [rcx + r13*2 + 1]
1:  test    r10d, r10d
    jz      1f
    cmp     r13d, KEY_SPACE
    je      1f
    mov     esi, r10d
    mov     edi, r10d
1:  mov     ecx, dword ptr [rip + in_ctrl]
    and     ecx, dword ptr [rip + in_shift]
    or      ecx, r9d
    or      ecx, dword ptr [rip + in_meta]
    jnz     3f

    test    eax, eax
    jnz     8f
    mov     edx, esi
    cmp     dword ptr [rip + in_shift], 0
    cmovne  edx, edi
    test    edx, edx
    jz      7f
    cmp     dword ptr [rip + in_ctrl], 0
    je      8f
    cmp     edx, 'c'
    je      6f
    mov     ecx, M_CTRL
    jmp     5f

3:  test    eax, eax                                # a chord
    jnz     4f
    mov     edx, esi
    test    edx, edx
    jz      7f
    cmp     edx, 'c'
    jne     4f
    cmp     dword ptr [rip + in_ctrl], 0
    jne     6f
4:  mov     ecx, dword ptr [rip + in_meta]          # M_META, M_SHIFT, M_ALT, M_CTRL from the top bit down
    lea     ecx, [rcx*2]
    or      ecx, dword ptr [rip + in_shift]
    lea     ecx, [rcx*2]
    or      ecx, r9d
    lea     ecx, [rcx*2]
    or      ecx, dword ptr [rip + in_ctrl]
5:  shl     rcx, 32
    mov     eax, edx
    or      rax, rcx
    ret
6:  mov     eax, INTERRUPT
    ret
7:  xor     eax, eax
    ret
8:  mov     eax, edx
    ret

# ---- writing events ----
new_event:                                          # a comma, unless it is the first
    lea     rax, [rip + msg_out + 5]
    cmp     r12, rax
    je      1f
    mov     byte ptr [r12], ','
    inc     r12
1:  ret

put_place:                                          # x, y and the end
    mov     rax, qword ptr [rip + in_x]
    call    put_int
    PUT     i_y
    mov     rax, qword ptr [rip + in_y]
    call    put_int
    mov     byte ptr [r12], '}'
    inc     r12
    ret

put_interrupt:
    call    new_event
    PUT     i_interrupt
    ret

put_dead:                                           # a key that types nothing (yet)
    call    new_event
    PUT     i_dead
    mov     rax, r14
    call    put_name
    PUT     i_close
    ret

put_key:                                            # key rdi, which a password prompt takes for key rsi
    push    rsi
    push    rdi
    call    new_event
    PUT     i_key
    mov     rax, qword ptr [rsp]
    call    put_name
    pop     rdi
    pop     rsi
    cmp     rdi, rsi
    je      1f
    push    rsi
    PUT     i_plain
    pop     rax
    call    put_name
1:  PUT     i_close
    ret

put_name:                                           # the name of key rax; nothing for 0
    test    rax, rax
    jz      9f
    push    rax
    mov     rcx, rax
    shr     rcx, 32
    jz      5f
    push    rcx
    test    cl, M_CTRL
    jz      1f
    PUT     i_ctrl
1:  test    byte ptr [rsp], M_ALT
    jz      1f
    PUT     i_alt
1:  test    byte ptr [rsp], M_SHIFT
    jz      1f
    PUT     i_shift
1:  test    byte ptr [rsp], M_META
    jz      1f
    PUT     i_super
1:  pop     rcx
5:  pop     rax
    mov     eax, eax
    test    eax, eax
    js      6f
    cmp     ecx, M_CTRL                             # more than Ctrl: a chord, where "/" is "slash"
    jbe     put_char
    cmp     eax, 128
    jae     put_char
    lea     rsi, [rip + name_of_char]
    movzx   ecx, byte ptr [rsi + rax]
    test    ecx, ecx
    jz      put_char
    mov     eax, ecx
6:  and     eax, NAMED - 1
    shl     eax, 4
    lea     rsi, [rip + key_names]
    add     rsi, rax
    movzx   ecx, byte ptr [rsi]
    inc     rsi
    jmp     put_bytes
9:  ret
