/* SPDX-License-Identifier: MIT */
/* Fold the signed radix-2^16 vector at r0 in place across bit 255. */
.syntax unified
.cpu cortex-m0plus
.thumb
.section .text.safegcd_fold,"ax",%progbits

.global safegcd_fold
.type safegcd_fold,%function
.thumb_func
safegcd_fold:
    ldr r1, [r0, #64]
    lsls r1, r1, #1
    ldr r2, [r0, #60]
    lsrs r3, r2, #15
    adds r1, r3
    lsls r2, r2, #17
    lsrs r2, r2, #17
    str r2, [r0, #60]
    movs r2, #19
    muls r1, r2
    .irp i, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
        ldr r2, [r0, #4*\i]
        adds r1, r2
        uxth r2, r1
        str r2, [r0, #4*\i]
        asrs r1, r1, #16
    .endr
    str r1, [r0, #64]
    bx lr
.size safegcd_fold, .-safegcd_fold
