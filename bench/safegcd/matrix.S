/* SPDX-License-Identifier: MIT */
/* Packed 14-step half-delta matrix of the shared Curve25519 inversion.
 * Inputs in r0-r2 are the low words of f and g and the signed counter.
 * Returns the new counter in r2 and the two signed rows in r3-r6.
 */
.syntax unified
.cpu cortex-m0plus
.thumb
.section .text.safegcd_matrix,"ax",%progbits

.global safegcd_matrix
.type safegcd_matrix,%function
.thumb_func
safegcd_matrix:
    movs r3, #1
    movs r4, #1
    lsls r4, r4, #16
    .rept 14
        rsbs r5, r2, #0
        asrs r5, r5, #31
        lsls r7, r1, #31
        asrs r7, r7, #31
        mov r6, r0
        eors r6, r5
        subs r6, r5
        ands r6, r7
        adds r1, r6
        mov r6, r3
        eors r6, r5
        subs r6, r5
        ands r6, r7
        adds r4, r6
        ands r5, r7
        mov r6, r1
        ands r6, r5
        adds r0, r6
        mov r6, r4
        ands r6, r5
        adds r3, r6
        eors r2, r5
        subs r2, r5
        adds r2, #2
        asrs r1, r1, #1
        lsls r3, r3, #1
    .endr
    sxth r5, r4
    subs r6, r4, r5
    asrs r6, r6, #16
    sxth r7, r3
    subs r4, r3, r7
    asrs r4, r4, #16
    mov r3, r7
    bx lr
.size safegcd_matrix, .-safegcd_matrix
