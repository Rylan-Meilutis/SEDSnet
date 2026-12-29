/*
 * Bare-metal start-up for the pq-measure harness on QEMU's MPS2 boards
 * (mps2-an386 Cortex-M4, mps2-an505 Cortex-M33, mps2-an500 Cortex-M7).
 * Measurement only: never built into firmware or flashed.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include <stdint.h>
#include <string.h>

extern uint32_t _sidata, _sdata, _edata, _sbss, _ebss, _estack, _sstack;
int main(void);
void SysTick_Handler(void);

static void reset_handler(void);
static void default_handler(void) { for (;;) {} }

__attribute__((section(".isr_vector"), used))
const void *const vector_table[16] = {
    &_estack, (void *)reset_handler, (void *)default_handler,
    (void *)default_handler, (void *)default_handler, (void *)default_handler,
    (void *)default_handler, 0, 0, 0, 0, (void *)default_handler,
    (void *)default_handler, 0, (void *)default_handler,
    (void *)SysTick_Handler,
};

/* Semihosting SYS_EXIT (ADP_Stopped_ApplicationExit) with a status. */
void semihost_exit(int code) {
    uint32_t block[2] = {0x20026u, (uint32_t)code};
    register uint32_t r0 __asm__("r0") = 0x20;
    register uint32_t r1 __asm__("r1") = (uint32_t)block;
    __asm__ volatile("bkpt 0xAB" : : "r"(r0), "r"(r1) : "memory");
    for (;;) {}
}

/* Semihosting SYS_WRITE0. */
void semihost_puts(const char *s) {
    register uint32_t r0 __asm__("r0") = 0x04;
    register uint32_t r1 __asm__("r1") = (uint32_t)s;
    __asm__ volatile("bkpt 0xAB" : : "r"(r0), "r"(r1) : "memory");
}

static void reset_handler(void) {
    uint32_t *src = &_sidata;
    for (uint32_t *dst = &_sdata; dst < &_edata;) *dst++ = *src++;
    for (uint32_t *dst = &_sbss; dst < &_ebss;) *dst++ = 0;
#if defined(__ARM_FP)
    /* CPACR: full access to CP10/CP11 (FPU). */
    *(volatile uint32_t *)0xE000ED88u |= (0xFu << 20);
    __asm__ volatile("dsb\n isb");
#endif
    semihost_exit(main());
}
