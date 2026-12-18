.syntax unified
.cpu cortex-m0plus
.thumb

/* Parameterised STK8321 Health-default / temporary-Gesture helpers for the
 * unified adapter (docs/UNIFIED_ADAPTER.md 8.5). OFF-RING SOURCE ONLY.
 *
 * Every absolute is a -D parameter; the code is position independent
 * (absolute literals + blx/bx), so the object has NO relocations and the four
 * sections can be placed at any 4-aligned host. The pinned template bytes are
 * authoritative; building an image never runs a toolchain.
 *
 *   RAW_MODE             raw-mode byte (mode_byte_ram)
 *   RAW_BASE             raw state base (state_base_ram); timer slot = RAW_BASE + 0x10
 *   LAYOUT_B             0: mode at [RAW_BASE] (3.12.07 lineage; RAW_MODE == RAW_BASE)
 *                        1: active at [RAW_BASE], mode at [RAW_BASE + 1] (3.12.02, RT12COL 1.00.00)
 *   LINK_STATE           BLE link-state byte (link_state_ram); 2 = connected
 *   SENSOR_SETUP         Thumb address of indicator_cancel (the displaced BL target)
 *   SENSOR_ENABLE_NEXT   Thumb address of sensor_enable + 8 (resume after the displaced prologue)
 *   CHIP_WRITE           Thumb address of the VC30F register writer
 *   DISCONNECT_ORIGINAL  Thumb address of the vendor disconnect cleanup
 *   TIMER_STOP_DELETE    Thumb address of the null-safe timer stop/delete wrapper
 *
 * With LAYOUT_B=0 and the 25 Hz values this assembles to exactly
 * whip.fwoptical_unified.HELPER_BLOB (184 bytes); with LAYOUT_B=1 it is 188 bytes.
 * Behaviour (unchanged from the compact candidate; known gaps listed in every
 * manifest): stock Health is untouched unless the raw-mode byte equals four.
 */

.section .text.sensor_enable_gate,"ax",%progbits
.global sensor_enable_gate
.type sensor_enable_gate,%function
.thumb_func
sensor_enable_gate:
    /* Entry hook: `mov r3,lr; bl sensor_enable_gate` replaced
     * `push {r3-r7,lr}; mov r4,r0; bl indicator_cancel`. */
    ldr     r1, =RAW_MODE
    ldrb    r1, [r1]
    cmp     r1, #4
    beq     1f
    mov     lr, r3              /* recreate the displaced prologue with the caller's lr */
    push    {r3-r7, lr}
    mov     r4, r0
    ldr     r3, =SENSOR_SETUP
    blx     r3
    ldr     r3, =SENSOR_ENABLE_NEXT
    bx      r3
1:  bx      r3                  /* mode 4: return to the caller, no optical work */
.size sensor_enable_gate, .-sensor_enable_gate

.section .text.idle_guard,"ax",%progbits
.global idle_guard
.type idle_guard,%function
.thumb_func
idle_guard:
    /* Replaces `ldrb r0,[r4,#6]; cmp r0,#0` in the accelerometer idle machine. */
    ldr     r0, =RAW_MODE
    ldrb    r0, [r0]
    cmp     r0, #4
    bne     1f
    ldr     r0, =LINK_STATE
    ldrb    r0, [r0]
    cmp     r0, #2
    bne     1f
    movs    r0, #0              /* connected gesture: refuse the idle request (Z set) */
    bx      lr
1:  ldrb    r0, [r4, #6]
    cmp     r0, #0
    bx      lr
.size idle_guard, .-idle_guard

.section .text.chip_control,"ax",%progbits
.global chip_control
.type chip_control,%function
.thumb_func
chip_control:
    /* Whole-function replacement of the 48-byte VC30F control (register 0x7b):
     * op 0 -> 0x00, op 1 (RUN) -> 0x5a (0x00 while raw mode is 4), op 2 -> 0xa5. */
    mov     lr, r3
    push    {r3, lr}
    movs    r1, #0
    mov     r2, sp
    strb    r1, [r2]
    cmp     r0, #0
    beq     1f
    cmp     r0, #1
    beq     2f
    cmp     r0, #2
    beq     4f
    movs    r0, #1
    pop     {r3, pc}
1:  strb    r1, [r2]
    b       5f
2:  ldr     r3, =RAW_MODE
    ldrb    r3, [r3]
    cmp     r3, #4
    bne     3f
    movs    r0, #0
    b       5f
3:  movs    r0, #0x5a
    b       5f
4:  movs    r0, #0xa5
5:  strb    r0, [r2]
    movs    r2, #1
    mov     r1, sp
    movs    r0, #0x7b
    ldr     r3, =CHIP_WRITE
    blx     r3
    pop     {r3, pc}
.size chip_control, .-chip_control

.section .text.disconnect_cleanup,"ax",%progbits
.global disconnect_cleanup
.type disconnect_cleanup,%function
.thumb_func
disconnect_cleanup:
    /* Replaces the disconnect handler's BL to the vendor cleanup. */
    push    {r4, lr}
    ldr     r3, =DISCONNECT_ORIGINAL
    blx     r3                  /* vendor cleanup first */
    ldr     r4, =RAW_BASE
    ldrb    r0, [r4, #LAYOUT_B] /* raw-mode byte */
    cmp     r0, #4
    bne     1f
    movs    r0, #0
    strb    r0, [r4, #LAYOUT_B] /* clear mode 4 */
#if LAYOUT_B
    strb    r0, [r4]            /* layout B: clear the active byte as A1 05 does */
#endif
    mov     r0, r4
    adds    r0, #0x10           /* the raw producer's timer slot */
    ldr     r3, =TIMER_STOP_DELETE
    blx     r3
1:  pop     {r4, pc}
.size disconnect_cleanup, .-disconnect_cleanup
