// Thumb callers of __stack_chk_fail through ARM/Thumb interworking stubs, and without stubs.
// Built as stripped shared libraries (and non-PIE for absolute ldr pc,[pc,#-4]):
// zig cc -target arm-linux-gnueabihf -mcpu=cortex_a7 -mthumb -shared -nostdlib -Wl,-z,undefs -s -DDIRECT tests/programs/arm_stubs.S -o tests/bin/stubs-direct.arm-linux-gnueabihf
// zig cc -target arm-linux-gnueabihf -mcpu=cortex_a7 -mthumb -shared -nostdlib -Wl,-z,undefs -s -DSTUB_B tests/programs/arm_stubs.S -o tests/bin/stubs-b.arm-linux-gnueabihf
// zig cc -target arm-linux-gnueabihf -mcpu=cortex_a7 -mthumb -shared -nostdlib -Wl,-z,undefs -s -DSTUB_PIC tests/programs/arm_stubs.S -o tests/bin/stubs-pic.arm-linux-gnueabihf
// zig cc -target arm-linux-gnueabihf -mcpu=cortex_a7 -mthumb -shared -nostdlib -Wl,-z,undefs,-z,notext -s -DSTUB_LDR tests/programs/arm_stubs.S -o tests/bin/stubs-ldr.arm-linux-gnueabihf
// zig cc -target arm-linux-gnueabihf -mcpu=cortex_a7 -mthumb -shared -nostdlib -g0 -Wl,-z,undefs -DSTUB_PLT tests/programs/arm_stubs.S -o tests/bin/stubs-plt.arm-linux-gnueabihf
// zig cc -target arm-linux-gnueabihf -mcpu=cortex_a7 -mthumb -shared -nostdlib -Wl,-z,undefs -s -DSTUB_V7 tests/programs/arm_stubs.S -o tests/bin/stubs-v7.arm-linux-gnueabihf

.syntax unified
.text

.globl checked
.type checked,%function
.thumb_func
checked:
    push {r4, lr}
    bl get
    cbz r0, 1f
    pop {r4, pc}
1:
#ifdef DIRECT
    blx __stack_chk_fail(PLT)
#else
    bl fail_stub
#endif
.size checked, .-checked

.globl next
.type next,%function
.thumb_func
next:
    push {r4, lr}
    bl get
    adds r0, #7
    pop {r4, pc}
.size next, .-next

.globl get
.type get,%function
.thumb_func
get:
    ldr r0, [r0]
    bx lr
.size get, .-get

#ifdef STUB_B
.p2align 2
.thumb_func
fail_stub:
    bx pc
    nop
.arm
    b __stack_chk_fail(PLT)
#endif

#ifdef STUB_PIC
.p2align 2
.thumb_func
fail_stub:
    bx pc
    nop
.arm
    ldr ip, [pc]
    add pc, ip, pc
    .word fail_arm - . - 4
fail_arm:
    b __stack_chk_fail(PLT)
#endif

#ifdef STUB_LDR
.p2align 2
.thumb_func
fail_stub:
    bx pc
    nop
.arm
    ldr pc, [pc, #-4]
    .word fail_arm
fail_arm:
    b __stack_chk_fail(PLT)
#endif

#ifdef STUB_PLT
.section .plt.sec,"ax",%progbits
.p2align 2
.thumb_func
fail_stub:
    bx pc
    mov r8, r8
.arm
    ldr ip, [pc, #4]
1:  add ip, pc, ip
    ldr pc, [ip]
    .word __stack_chk_fail(GOT_PREL) + (. - 1b - 8)
#endif

#ifdef STUB_V7
.p2align 2
.thumb_func
fail_stub:
    movw ip, #:lower16:(fail_arm - 1f - 4)
    movt ip, #:upper16:(fail_arm - 1f - 4)
1:  add ip, pc
    bx ip
.p2align 2
.arm
fail_arm:
    b __stack_chk_fail(PLT)
#endif
