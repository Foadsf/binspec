// Mixed Thumb->ARM functions (non-stubs), Thumb-target PIC stubs, and neighbouring Thumb code.
// zig cc -target arm-linux-gnueabihf -mcpu=cortex_a7 -mthumb -shared -nostdlib -Wl,-z,undefs -s tests/programs/arm_mixed.S -o tests/bin/arm-mixed.arm-linux-gnueabihf

.syntax unified
.text

.globl mixed_unaligned
.type mixed_unaligned,%function
.p2align 2
.thumb_func
mixed_unaligned:
    adds r0, #3
    bx pc
.arm
    add r0, r0, #5
    bx lr
.size mixed_unaligned, .-mixed_unaligned

.globl mixed_aligned
.type mixed_aligned,%function
.p2align 2
.thumb_func
mixed_aligned:
    bx pc
    nop
.arm
    add r0, r0, #11
    bx lr
.size mixed_aligned, .-mixed_aligned

.globl thumb_after
.type thumb_after,%function
.p2align 2
.thumb_func
thumb_after:
    adds r0, r0, r1
    bx lr
.size thumb_after, .-thumb_after

.globl call_via_pic_thumb
.type call_via_pic_thumb,%function
.p2align 2
.thumb_func
call_via_pic_thumb:
    push {r4, lr}
    bl stub_pic_thumb
    adds r0, #1
    pop {r4, pc}
.size call_via_pic_thumb, .-call_via_pic_thumb

.globl call_via_v7_thumb
.type call_via_v7_thumb,%function
.p2align 2
.thumb_func
call_via_v7_thumb:
    push {r4, lr}
    bl stub_v7_thumb
    adds r0, #2
    pop {r4, pc}
.size call_via_v7_thumb, .-call_via_v7_thumb

.p2align 2
.thumb_func
thumb_helper:
    adds r0, #19
    bx lr

.p2align 2
.thumb_func
stub_pic_thumb:
    bx pc
    nop
.arm
    ldr ip, [pc, #4]
    add ip, pc, ip
    bx ip
    .word thumb_helper + 1 - .

.p2align 2
.thumb_func
stub_v7_thumb:
    movw ip, #:lower16:(thumb_helper + 1 - 1f - 4)
    movt ip, #:upper16:(thumb_helper + 1 - 1f - 4)
1:  add ip, pc
    bx ip
