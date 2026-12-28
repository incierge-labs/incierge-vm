// A bare-metal guest for Virtualization.framework, in the arm64 Linux `Image`
// format so that VZLinuxBootLoader accepts it.
//
// It drives the virtio console over PCI with one-entry queues: everything it
// receives is sent back with bit 5 of each byte inverted, which no loopback on
// the host side would do. After echoing a chunk that contains a zero byte it
// powers off. If the console is missing or refuses to work, it powers off
// without having sent anything.
//
// The caches stay off, so memory shared with the device is cleaned and
// invalidated explicitly around each access.
//
// The PCI addresses are where macOS places them; a kernel would read them from
// the device tree.

.equ ECAM, 0x40000000
.equ PCI_MEMORY, 0x50000000
.equ BAR_SPACING, 0x100000

.equ IMAGE_SIZE, 0x10000
// Offsets from the start of the image; each queue has three pages.
.equ RX_QUEUE, 0x1000
.equ TX_QUEUE, 0x4000
.equ AVAIL, 0x1000
.equ USED, 0x2000
.equ BUFFER, 0x7000
.equ BUFFER_LEN, 256

// struct virtio_pci_common_cfg
.equ DRIVER_FEATURE_SELECT, 8
.equ DRIVER_FEATURE, 12
.equ DEVICE_STATUS, 20
.equ QUEUE_SELECT, 22
.equ QUEUE_SIZE, 24
.equ QUEUE_ENABLE, 28
.equ QUEUE_NOTIFY_OFF, 30
.equ QUEUE_DESC, 32

.section __TEXT,__vz_echo
.globl _vz_echo_start
.globl _vz_echo_end
.balign 8
_vz_echo_start:
    b       Lboot
    .long   0
    .quad   0                       // text_offset
    .quad   IMAGE_SIZE
    .quad   0xa                     // little endian, 4K pages, any address
    .quad   0, 0, 0
    .ascii  "ARM\x64"
    .long   0

// x19 image, x22 PCI function, x24 common config, x25 notify base, w26 notify
// multiplier, x27/x28 notify addresses of the receive and transmit queue,
// w21 number of completed rounds
Lboot:
    adr     x19, _vz_echo_start
    mov     x20, #ECAM
    mov     x21, #0
1:  add     x22, x20, x21, lsl #15
    ldr     w0, [x22]
    mov     w1, #0x1af4             // virtio
    movk    w1, #0x1043, lsl #16    // console
    cmp     w0, w1
    b.eq    Lassign_bars
    add     x21, x21, #1
    cmp     x21, #32
    b.ne    1b
    b       Lpower_off

Lassign_bars:
    mov     x0, #0x10
    mov     x1, #PCI_MEMORY
1:  add     x2, x22, x0
    mov     w3, #-1
    str     w3, [x2]
    ldr     w3, [x2]
    cbz     w3, 2f                  // not implemented
    tbnz    w3, #0, 2f              // I/O space
    str     w1, [x2]
    add     x1, x1, #BAR_SPACING
    tbz     w3, #2, 2f
    str     wzr, [x2, #4]           // upper half of a 64-bit BAR
    add     x0, x0, #4
2:  add     x0, x0, #4
    cmp     x0, #0x28
    b.lo    1b
    ldrh    w0, [x22, #4]
    orr     w0, w0, #6              // memory space, bus master
    strh    w0, [x22, #4]

    mov     x24, #0
    mov     x25, #0
    ldrb    w0, [x22, #0x34]
Lfind_capabilities:
    cbz     w0, Linitialize
    add     x1, x22, x0
    ldrb    w2, [x1]
    cmp     w2, #9                  // vendor specific
    b.ne    2f
    ldrb    w3, [x1, #4]            // BAR index
    add     x3, x22, x3, lsl #2
    ldr     w3, [x3, #0x10]
    and     w3, w3, #0xfffffff0
    ldr     w4, [x1, #8]
    add     x3, x3, x4
    ldrb    w2, [x1, #3]
    cmp     w2, #1
    csel    x24, x3, x24, eq
    cmp     w2, #2
    b.ne    2f
    mov     x25, x3
    ldr     w26, [x1, #16]
2:  ldrb    w0, [x1, #1]
    b       Lfind_capabilities

Linitialize:
    cbz     x24, Lpower_off
    cbz     x25, Lpower_off
    strb    wzr, [x24, #DEVICE_STATUS]
1:  ldrb    w0, [x24, #DEVICE_STATUS]
    cbnz    w0, 1b
    mov     w0, #3                  // ACKNOWLEDGE | DRIVER
    strb    w0, [x24, #DEVICE_STATUS]
    str     wzr, [x24, #DRIVER_FEATURE_SELECT]
    str     wzr, [x24, #DRIVER_FEATURE]
    mov     w0, #1
    str     w0, [x24, #DRIVER_FEATURE_SELECT]
    str     w0, [x24, #DRIVER_FEATURE]  // VIRTIO_F_VERSION_1
    mov     w0, #11                 // ... | FEATURES_OK
    strb    w0, [x24, #DEVICE_STATUS]
    ldrb    w0, [x24, #DEVICE_STATUS]
    tbz     w0, #3, Lpower_off
    mov     w0, #0
    add     x1, x19, #RX_QUEUE
    bl      Lsetup_queue
    mov     x27, x0
    mov     w0, #1
    add     x1, x19, #TX_QUEUE
    bl      Lsetup_queue
    mov     x28, x0
    mov     w0, #15                 // ... | DRIVER_OK
    strb    w0, [x24, #DEVICE_STATUS]
    mov     w21, #0

Lecho:
    add     w21, w21, #1
    add     x0, x19, #RX_QUEUE
    mov     w1, #BUFFER_LEN
    mov     w2, #2                  // written by the device
    mov     x3, x27
    mov     w4, #0
    bl      Ltransfer
    mov     w5, w0                  // length
    add     x6, x19, #BUFFER
    mov     w7, #0
    mov     w8, #0                  // whether a zero was seen
1:  cmp     w7, w5
    b.hs    2f
    ldrb    w0, [x6, x7]
    cmp     w0, #0
    csinc   w8, w8, wzr, ne
    eor     w0, w0, #0x20
    strb    w0, [x6, x7]
    add     w7, w7, #1
    b       1b
2:  add     x0, x19, #TX_QUEUE
    mov     w1, w5
    mov     w2, #0
    mov     x3, x28
    mov     w4, #1
    bl      Ltransfer
    cbz     w8, Lecho

Lpower_off:
    mov     w0, #0x0008             // PSCI SYSTEM_OFF
    movk    w0, #0x8400, lsl #16
    hvc     #0
    b       .

// w0 = queue index, x1 = queue memory. Returns the notify address in x0.
Lsetup_queue:
    strh    w0, [x24, #QUEUE_SELECT]
    mov     w2, #1
    strh    w2, [x24, #QUEUE_SIZE]
    add     x3, x24, #QUEUE_DESC
    mov     w4, #3                  // descriptors, available ring, used ring
1:  str     w1, [x3], #4
    lsr     x5, x1, #32
    str     w5, [x3], #4
    add     x1, x1, #0x1000
    subs    w4, w4, #1
    b.ne    1b
    ldrh    w0, [x24, #QUEUE_NOTIFY_OFF]
    umaddl  x0, w0, w26, x25
    strh    w2, [x24, #QUEUE_ENABLE]
    ret

// Pass the buffer to the device and wait until it is done with it.
// x0 = queue memory, w1 = length, w2 = descriptor flags, x3 = notify address,
// w4 = queue index. Returns the number of bytes the device wrote in w0.
Ltransfer:
    add     x9, x19, #BUFFER
    mov     w10, #0
1:  add     x11, x9, x10
    dc      civac, x11
    add     w10, w10, #64
    cmp     w10, #BUFFER_LEN
    b.lo    1b
    str     x9, [x0]
    str     w1, [x0, #8]
    strh    w2, [x0, #12]
    dc      civac, x0
    dmb     sy
    add     x10, x0, #AVAIL
    strh    w21, [x10, #2]          // idx; the only ring entry is always 0
    dc      civac, x10
    dsb     sy
    strh    w4, [x3]
    add     x10, x0, #USED
2:  dc      civac, x10
    dsb     sy
    ldrh    w11, [x10, #2]
    cmp     w11, w21, uxth
    b.ne    2b
    ldr     w0, [x10, #8]
    mov     w10, #0
3:  add     x11, x9, x10
    dc      civac, x11
    add     w10, w10, #64
    cmp     w10, #BUFFER_LEN
    b.lo    3b
    dsb     sy
    ret
.balign 8
_vz_echo_end:
.text
