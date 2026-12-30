# kos-core devices keyboard|mouse WIDTH HEIGHT: finds the real keyboards or mice, takes them so that nothing
# else on the system can read them, and says what their owner does.
#
# A helper process: one for the keyboards, and one for the mice once the owner allowed the mouse
# (kos/devices.py EvdevDevices). Python never opens /dev/input or sees a raw record, only events. What a record
# means is in input.s.
#
#   request:   u8 layout (255: none given, only allowed first), u8 is repeat off, u8 what Caps Lock does, u8 0,
#              as command 2 of input.s; then u32 repeat delay and u32 repeat period in ms (delay 0: leave them).
#              The first request comes before any device is opened. A later one has no answer: it counts for
#              every key that is pressed once it has been sent.
#   answers:   u32 length, then a JSON list. The first one says how it went:
#                ["ok", the devices that were taken]     ["none"]
#                ["busy", a device something else has taken]     ["error", what could not be opened, errno]
#              After anything but "ok" the program ends, and what it had taken is free again. Every later one is
#              a list of events, whenever there are any.
#
# Which device is what is read from /proc/bus/input/devices, by the rules of find_evdev in kos/devices.py. The
# movement and buttons of a keyboard are left out: the owner may not have allowed the mouse. Its wheel is not.
#
# Once the devices are open it gives up every system call except reading, writing, waiting, ending, and setting
# a keyboard's repeat. It ends when the OS side closes, or with its last keyboard; a mouse that is pulled out
# only goes quiet. Anything out of range ends it with status 126.

.equ DEVICES_MAX, 64
.equ RECORDS_MAX, 64                    # read at a time
.equ SETTINGS_SIZE, 12
.equ NO_LAYOUT, 255
.equ EVENT_NAME_MAX, 12                 # "event" and at most 7 digits
.equ KEY_WORDS, 5                       # 64 keys each, up to the one BTN_LEFT is in
.equ EVIOCGRAB, 0x40044590
.equ EVIOCSREP, 0x40084503

.section .rodata
word_devices:   .asciz "devices"
word_keyboard:  .asciz "keyboard"
word_mouse:     .asciz "mouse"
proc_devices:   .asciz "/proc/bus/input/devices"
.equ proc_devices_len, . - proc_devices - 1
dev_folder:     .ascii "/dev/input/"
.equ dev_folder_len, . - dev_folder
TEXT l_handlers "H: Handlers="
TEXT l_ev       "B: EV="
TEXT l_rel      "B: REL="
TEXT l_key      "B: KEY="
TEXT h_event    "event"
TEXT h_kbd      "kbd"
TEXT d_ok       "\"ok\""
TEXT d_none     "\"none\""
TEXT d_busy     "\"busy\",\""
TEXT d_error    "\"error\",\""

.equ DEVICES_CALLS, 5
.equ DEVICES_KILL, 3 + DEVICES_CALLS + 3
.balign 8
devices_filter:
    BPF     0x20, 0, 0, 4                           # load arch
    BPF     0x15, 0, (DEVICES_KILL - 2), 0xC000003E # x86-64?
    BPF     0x20, 0, 0, 0                           # load the system call number
    .set    devices_i, 0
    .irp    nr, SYS_read, SYS_write, SYS_poll, SYS_restart_syscall, SYS_exit
    BPF     0x15, (DEVICES_KILL + 1 - (3 + devices_i + 1)), 0, \nr
    .set    devices_i, devices_i + 1
    .endr
    BPF     0x15, 0, 2, SYS_ioctl
    BPF     0x20, 0, 0, 24                          # what is asked of the device
    BPF     0x15, 1, 0, EVIOCSREP
    BPF     0x06, 0, 0, 0x80000000                  # kill the process
    BPF     0x06, 0, 0, 0x7FFF0000                  # allow
devices_filter_end:
.if devices_i - DEVICES_CALLS
.error "DEVICES_CALLS does not match the list"
.endif
.if (devices_filter_end - devices_filter) / 8 - (DEVICES_KILL + 2)
.error "DEVICES_KILL is not where the kill is"
.endif

.section .bss
.balign 8
dev_prog:       .skip 16                            # struct sock_fprog
dev_settings:   .skip SETTINGS_SIZE
dev_is_mouse:   .skip 4
dev_count:      .skip 4                             # devices taken
dev_open:       .skip 4                             # ... that are still there
dev_polls:      .skip 8 * (DEVICES_MAX + 1)         # the OS side first
dev_path:       .skip 32
.balign 8
this_event:     .skip 8                             # the device being read about: where its eventN is, or 0
this_event_len: .skip 4
this_kbd:       .skip 4
this_ev:        .skip 8
this_rel:       .skip 8
this_key:       .skip 8 * KEY_WORDS                 # lowest first
this_end:
dev_words:      .skip 8 * KEY_WORDS

.text
cmd_devices:                                        # rdi = argv
    mov     rbx, rdi
    mov     rdi, qword ptr [rbx + 16]
    lea     rsi, [rip + word_keyboard]
    call    same
    je      1f
    mov     rdi, qword ptr [rbx + 16]
    lea     rsi, [rip + word_mouse]
    call    same
    jne     usage
    mov     dword ptr [rip + dev_is_mouse], 1
1:  mov     rdi, qword ptr [rbx + 24]
    mov     rsi, qword ptr [rbx + 32]
    call    pointer_room
    mov     edi, PR_SET_DUMPABLE
    xor     esi, esi
    call    prctl0
    test    rax, rax
    js      refuse
    lea     rsi, [rip + dev_settings]
    mov     edx, SETTINGS_SIZE
    call    read_exactly
    cmp     byte ptr [rip + dev_settings], NO_LAYOUT
    je      1f
    lea     rbx, [rip + dev_settings]
    call    set_layout

1:  lea     rbx, [rip + msg_in]                     # rbx = next line, rbp = the end of the list
    mov     rbp, rbx
    lea     r12, [rip + msg_out + 4]
    mov     byte ptr [r12], '['
    inc     r12
    lea     rdi, [rip + proc_devices]
    xor     esi, esi
    mov     eax, SYS_open
    syscall
    test    rax, rax
    js      no_list
    mov     r13d, eax
2:  mov     edi, r13d
    mov     rsi, rbp
    lea     rdx, [rip + msg_in + MSG_MAX]
    sub     rdx, rbp
    jz      refuse                                  # no real list is a mebibyte
    xor     eax, eax
    syscall
    cmp     rax, -EINTR
    je      2b
    test    rax, rax
    js      no_list
    add     rbp, rax
    test    rax, rax
    jnz     2b
    mov     edi, r13d
    mov     eax, SYS_close
    syscall

    PUT     d_ok
    call    forget_device
.Ldev_line:
    cmp     rbx, rbp
    jae     .Ldev_all
    mov     rdi, rbx                                # r13 = the end of this line
    mov     rcx, rbp
    sub     rcx, rbx
    mov     al, '\n'
    repne scasb
    mov     r13, rdi
    jne     1f
    dec     r13
1:  cmp     r13, rbx
    jne     1f
    call    one_device                              # an empty line: that was all about this one
    jmp     .Ldev_next
.macro LINE start target
    lea     rsi, [rip + \start]
    mov     ecx, \start\()_len
    call    line_starts
    je      \target
.endm
1:  LINE    l_handlers, .Ldev_handlers
    LINE    l_ev, .Ldev_ev
    LINE    l_rel, .Ldev_rel
    LINE    l_key, .Ldev_key
.Ldev_next:
    lea     rbx, [r13 + 1]
    jmp     .Ldev_line
.Ldev_ev:
    call    read_words
    mov     rax, qword ptr [rip + dev_words]
    mov     qword ptr [rip + this_ev], rax
    jmp     .Ldev_next
.Ldev_rel:
    call    read_words
    mov     rax, qword ptr [rip + dev_words]
    mov     qword ptr [rip + this_rel], rax
    jmp     .Ldev_next
.Ldev_key:
    call    read_words
    lea     rsi, [rip + dev_words]
    lea     rdi, [rip + this_key]
    mov     ecx, KEY_WORDS
    rep movsq
    jmp     .Ldev_next
.Ldev_handlers:                                     # rdi = the first name
    mov     r14, rdi
1:  cmp     r14, r13
    jae     .Ldev_next
    mov     rbx, r14                                # rbx = this name, r14 = its end
2:  cmp     byte ptr [r14], ' '
    je      3f
    inc     r14
    cmp     r14, r13
    jb      2b
3:  mov     rax, r14
    sub     rax, rbx
    cmp     rax, h_kbd_len
    jne     4f
    LINE    h_kbd, .Ldev_is_kbd
4:  cmp     qword ptr [rip + this_event], 0
    jne     5f
    LINE    h_event, .Ldev_is_event
5:  inc     r14
    jmp     1b
.Ldev_is_kbd:
    mov     dword ptr [rip + this_kbd], 1
    jmp     5b
.Ldev_is_event:                                     # rdi = after "event": only digits, to the end of the name
    mov     rcx, r14
    sub     rcx, rdi
    jz      5b
    cmp     rcx, EVENT_NAME_MAX - h_event_len
    ja      5b
6:  movzx   eax, byte ptr [rdi]
    sub     eax, '0'
    cmp     eax, 9
    ja      5b
    inc     rdi
    cmp     rdi, r14
    jb      6b
    mov     qword ptr [rip + this_event], rbx
    mov     rax, r14
    sub     rax, rbx
    mov     dword ptr [rip + this_event_len], eax
    jmp     5b

.Ldev_all:
    call    one_device
    cmp     dword ptr [rip + dev_count], 0
    jne     1f
    lea     r12, [rip + msg_out + 5]
    PUT     d_none
    call    send_events
    jmp     strict_exit
1:  mov     eax, dword ptr [rip + dev_count]
    mov     dword ptr [rip + dev_open], eax
    call    set_repeat
    mov     dword ptr [rip + dev_polls + 4], POLLIN # descriptor 0, the OS side
    mov     edi, PR_SET_NO_NEW_PRIVS
    mov     esi, 1
    call    prctl0
    test    rax, rax
    js      refuse
    lea     rdx, [rip + dev_prog]
    mov     qword ptr [rdx], (devices_filter_end - devices_filter) / 8
    lea     rax, [rip + devices_filter]
    mov     qword ptr [rdx + 8], rax
    mov     edi, PR_SET_SECCOMP
    mov     esi, SECCOMP_MODE_FILTER
    xor     r10d, r10d
    xor     r8d, r8d
    mov     eax, SYS_prctl
    syscall
    test    rax, rax
    js      refuse
    call    send_events                             # "ok", and which

.Ldev_wait:
    lea     rdi, [rip + dev_polls]
    mov     esi, dword ptr [rip + dev_count]
    inc     esi
    mov     edx, -1
    mov     eax, SYS_poll
    syscall
    cmp     rax, -EINTR
    je      .Ldev_wait
    test    rax, rax
    js      strict_exit
    cmp     word ptr [rip + dev_polls + 6], 0
    je      1f
    call    new_settings
1:  mov     ebx, 1
2:  lea     rax, [rip + dev_polls]
    cmp     word ptr [rax + rbx*8 + 6], 0
    je      3f
    push    rbx
    lea     rdi, [rax + rbx*8]
    call    read_device
    pop     rbx
3:  inc     ebx
    cmp     ebx, dword ptr [rip + dev_count]
    jbe     2b
    jmp     .Ldev_wait

new_settings:
    lea     rsi, [rip + dev_settings]
    mov     edx, SETTINGS_SIZE
    call    read_exactly
    lea     rbx, [rip + dev_settings]
    call    set_layout
    jmp     set_repeat

# What the device of the struct pollfd at rdi has to say
read_device:
    push    rdi
    mov     edi, dword ptr [rdi]
    lea     rbx, [rip + msg_in + TERM_MAX]
    mov     rsi, rbx
    mov     edx, EVENT_SIZE * RECORDS_MAX
    xor     eax, eax
    syscall
    pop     rdi
    cmp     rax, -EINTR
    je      9f
    cmp     rax, -EAGAIN
    je      9f
    test    rax, rax
    jg      1f
    mov     dword ptr [rdi], -1                     # pulled out. poll passes over -1
    mov     word ptr [rdi + 6], 0
    dec     dword ptr [rip + dev_open]
    jnz     9f
    cmp     dword ptr [rip + dev_is_mouse], 0
    je      strict_exit                             # the last keyboard
9:  ret
1:  lea     rbp, [rbx + rax]
    # Settings that came since the wait: the owner was told they are in use before pressing what was just read.
    push    rbx
    lea     rdi, [rip + dev_polls]                  # only the OS side
    mov     esi, 1
    xor     edx, edx
    mov     eax, SYS_poll
    syscall
    cmp     rax, 1
    jne     1f
    call    new_settings
1:  pop     rbx
    lea     r12, [rip + msg_out + 4]
    mov     byte ptr [r12], '['
    inc     r12
2:  cmp     rbx, rbp
    je      4f
    lea     rax, [rbx + EVENT_SIZE]
    cmp     rax, rbp
    ja      strict_exit
    cmp     dword ptr [rip + dev_is_mouse], 0
    jne     3f
    movzx   eax, word ptr [rbx + 16]                # a keyboard's movement and buttons
    movzx   ecx, word ptr [rbx + 18]
    cmp     eax, EV_REL
    jne     1f
    cmp     ecx, REL_WHEEL
    jne     5f
1:  cmp     eax, EV_KEY
    jne     3f
    sub     ecx, BTN_LEFT
    cmp     ecx, 2
    jbe     5f
3:  call    one_record
5:  add     rbx, EVENT_SIZE
    jmp     2b
4:  lea     rax, [rip + msg_out + 5]
    cmp     r12, rax
    je      wipe_events
    jmp     send_events

# ZF set when what is at rbx, before r13, begins with (rsi, ecx). Then rdi = what comes after it.
line_starts:
    mov     rdi, rbx
    lea     rax, [rbx + rcx]
    cmp     rax, r13
    ja      1f                                      # and ZF is clear
    repe cmpsb
1:  ret

# The hexadecimal words from rdi to r13, highest first: the last ones in dev_words, lowest first.
read_words:
    xor     eax, eax
    lea     rsi, [rip + dev_words]
    mov     ecx, KEY_WORDS
1:  mov     qword ptr [rsi + rcx*8 - 8], rax
    dec     ecx
    jnz     1b
2:  cmp     rdi, r13                                # the next word
    jae     9f
    cmp     byte ptr [rdi], ' '
    jne     3f
    inc     rdi
    jmp     2b
3:  mov     ecx, KEY_WORDS - 1                      # makes room
4:  mov     rax, qword ptr [rsi + rcx*8 - 8]
    mov     qword ptr [rsi + rcx*8], rax
    dec     ecx
    jnz     4b
    xor     eax, eax
5:  movzx   edx, byte ptr [rdi]
    sub     edx, '0'
    cmp     edx, 9
    jbe     6f
    sub     edx, 'a' - '0'
    cmp     edx, 5
    ja      7f
    add     edx, 10
6:  shl     rax, 4
    or      rax, rdx
    inc     rdi
    cmp     rdi, r13
    jb      5b
    jmp     8f
7:  cmp     byte ptr [rdi], ' '
    jne     refuse                                  # the kernel does not write that
8:  mov     qword ptr [rsi], rax
    jmp     2b
9:  ret

forget_device:
    lea     rdi, [rip + this_event]
    mov     ecx, offset this_end - this_event
    xor     eax, eax
    rep stosb
    ret

# All about one device is read: take it, if it is one of those wanted.
one_device:
    cmp     qword ptr [rip + this_event], 0
    je      forget_device
    xor     edx, edx                                # edx = is it a mouse: moves both ways and has a left button
    test    dword ptr [rip + this_ev], 1 << EV_REL
    jz      1f
    mov     eax, dword ptr [rip + this_rel]
    and     eax, (1 << REL_X) | (1 << REL_Y)
    cmp     eax, (1 << REL_X) | (1 << REL_Y)
    jne     1f
    test    dword ptr [rip + this_key + (BTN_LEFT / 64) * 8], 1 << (BTN_LEFT % 64)
    setnz   dl
1:  cmp     edx, dword ptr [rip + dev_is_mouse]
    jne     forget_device
    test    edx, edx
    jnz     take_device
    cmp     dword ptr [rip + this_kbd], 0           # a keyboard: "kbd" handles it, and it has keys
    je      forget_device
    test    dword ptr [rip + this_ev], 1 << EV_KEY
    jz      forget_device
    cmp     qword ptr [rip + this_key], 0
    je      forget_device

take_device:
    lea     rdi, [rip + dev_path]
    lea     rsi, [rip + dev_folder]
    mov     ecx, dev_folder_len
    rep movsb
    mov     rsi, qword ptr [rip + this_event]
    mov     ecx, dword ptr [rip + this_event_len]
    rep movsb
    mov     byte ptr [rdi], 0
    mov     eax, E2BIG
    cmp     dword ptr [rip + dev_count], DEVICES_MAX
    je      cannot_open
    lea     rdi, [rip + dev_path]
    mov     esi, O_NONBLOCK | O_CLOEXEC             # and only to read
    mov     eax, SYS_open
    syscall
    test    rax, rax
    js      1f
    mov     r14d, eax
    mov     edi, eax
    mov     esi, EVIOCGRAB
    mov     edx, 1
    mov     eax, SYS_ioctl
    syscall
    test    rax, rax
    jnz     2f
    inc     dword ptr [rip + dev_count]
    mov     eax, dword ptr [rip + dev_count]
    lea     rcx, [rip + dev_polls]
    mov     dword ptr [rcx + rax*8], r14d
    mov     dword ptr [rcx + rax*8 + 4], POLLIN
    mov     word ptr [r12], 0x222C                  # ,"
    add     r12, 2
    call    put_device
    jmp     forget_device
1:  neg     eax
cannot_open:                                        # eax = why not
    mov     r14d, eax
    lea     r12, [rip + msg_out + 5]
    PUT     d_error
    call    put_device
.Ldev_errno:
    mov     byte ptr [r12], ','
    inc     r12
    mov     eax, r14d
    call    put_int
    jmp     3f
2:  lea     r12, [rip + msg_out + 5]
    PUT     d_busy
    call    put_device
3:  call    send_events
    jmp     strict_exit
no_list:                                            # rax = -errno
    neg     eax
    mov     r14d, eax
    PUT     d_error
    PUT     proc_devices
    mov     byte ptr [r12], '"'
    inc     r12
    jmp     .Ldev_errno

put_device:                                         # the path that was tried, and the closing quote
    lea     rsi, [rip + dev_path]
    mov     ecx, dword ptr [rip + this_event_len]
    add     ecx, dev_folder_len
    call    put_bytes
    mov     byte ptr [r12], '"'
    inc     r12
    ret

# The owner's repeat delay and period, for every device taken. One without a repeat of its own says no; fine.
set_repeat:
    cmp     dword ptr [rip + dev_settings + 4], 0
    je      2f
    mov     r13d, dword ptr [rip + dev_count]
1:  lea     rax, [rip + dev_polls]
    mov     edi, dword ptr [rax + r13*8]
    test    edi, edi
    js      3f
    mov     esi, EVIOCSREP
    lea     rdx, [rip + dev_settings + 4]
    mov     eax, SYS_ioctl
    syscall
3:  dec     r13d
    jnz     1b
2:  ret
