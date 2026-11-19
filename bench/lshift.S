/*
 * EABI 64-bit shifts (RTABI): value r1:r0, shift amount r2 in 0..63, result r1:r0.
 * Benchmark image only, like lmul.S: the toolchain here has no compiler-rt for thumbv6m.
 * Monocypher's SHA-512 (Ed25519) calls __aeabi_llsl and __aeabi_llsr; the other
 * comparators do not. About 12 cycles per call, counted with the caller.
 */
    .syntax unified
    .thumb
    .text
    .p2align 1
    .global __aeabi_llsl
    .type __aeabi_llsl, %function
    .thumb_func
__aeabi_llsl:
    cmp r2, #32
    bhs 1f
    push {r4}
    movs r4, #32
    subs r4, r4, r2
    movs r3, r0
    lsrs r3, r4
    lsls r1, r2
    orrs r1, r3
    lsls r0, r2
    pop {r4}
    bx lr
1:  subs r2, #32
    lsls r0, r2
    movs r1, r0
    movs r0, #0
    bx lr

    .global __aeabi_llsr
    .type __aeabi_llsr, %function
    .thumb_func
__aeabi_llsr:
    cmp r2, #32
    bhs 1f
    push {r4}
    movs r4, #32
    subs r4, r4, r2
    movs r3, r1
    lsls r3, r4
    lsrs r0, r2
    orrs r0, r3
    lsrs r1, r2
    pop {r4}
    bx lr
1:  subs r2, #32
    lsrs r1, r2
    movs r0, r1
    movs r1, #0
    bx lr

    .global __aeabi_lasr
    .type __aeabi_lasr, %function
    .thumb_func
__aeabi_lasr:
    cmp r2, #32
    bhs 1f
    push {r4}
    movs r4, #32
    subs r4, r4, r2
    movs r3, r1
    lsls r3, r4
    lsrs r0, r2
    orrs r0, r3
    asrs r1, r2
    pop {r4}
    bx lr
1:  subs r2, #32
    movs r0, r1
    asrs r0, r2
    asrs r1, r1, #31
    bx lr
