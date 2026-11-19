/* SPDX-License-Identifier: MIT */
/* Standalone copy of the shared sparse modular row from the inversion pilot.
 * Private convention: r0=out, r1=x, r2=y, r3=a, r4=b, r5=t.
 * Each vector occupies 17 words. The low 16 limbs are unsigned 16-bit
 * values, and the final word holds a signed limb.
 */
.syntax unified
.cpu cortex-m0plus
.thumb
.section .text.safegcd_row,"ax",%progbits

.macro accumulate i
    mov r6, r8
    ldr r0, [r6, #4*\i]
    mov r6, r10
    ldr r1, [r6, #4*\i]
    muls r0, r2
    muls r1, r3
    adds r0, r1
    adds r0, r5
.endm

.macro split_accumulator
    asrs r5, r0, #16
    uxth r0, r0
.endm

.macro emit_shifted i
    lsls r1, r0, #2
    orrs r1, r4
    uxth r1, r1
    str r1, [r7, #4*\i]
    lsrs r4, r0, #14
.endm

.global safegcd_row
.type safegcd_row,%function
.thumb_func
safegcd_row:
    mov r12, lr
    mov r7, r0
    mov r8, r1
    mov r10, r2
    mov r2, r3
    mov r3, r4
#ifndef M0C_EXACT_ROW
    mov lr, r5
    movs r6, #19
    muls r6, r5
    rsbs r6, r6, #0
    mov r11, r6
#endif
    movs r5, #0

    accumulate 0
#ifndef M0C_EXACT_ROW
    mov r6, r11
    adds r0, r6
#endif
    split_accumulator
    lsrs r4, r0, #14

    .irp i, 1,2,3,4,5,6,7,8,9,10,11,12,13,14
        accumulate \i
        split_accumulator
        emit_shifted (\i-1)
    .endr

    accumulate 15
#ifndef M0C_EXACT_ROW
    mov r6, lr
    lsls r6, r6, #15
    adds r0, r6
#endif
    split_accumulator
    emit_shifted 14

    accumulate 16
    split_accumulator
    emit_shifted 15
    lsls r5, r5, #2
    orrs r4, r5
    str r4, [r7, #64]
    bx r12
.size safegcd_row, .-safegcd_row
