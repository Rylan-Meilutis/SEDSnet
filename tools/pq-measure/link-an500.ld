/* pq-measure memory map for QEMU mps2-an500 (measurement only). */
MEMORY
{
  FLASH (rx)  : ORIGIN = 0x00000000, LENGTH = 4M
  RAM   (rwx) : ORIGIN = 0x20000000, LENGTH = 2M
}
ENTRY(vector_table)
SECTIONS
{
  .isr_vector : { KEEP(*(.isr_vector)) } > FLASH
  .text : { *(.text*) *(.rodata*) . = ALIGN(4); } > FLASH
  .ARM.exidx : { *(.ARM.exidx*) } > FLASH
  _sidata = LOADADDR(.data);
  .data : { _sdata = .; *(.data*) . = ALIGN(4); _edata = .; } > RAM AT > FLASH
  .bss (NOLOAD) : { _sbss = .; *(.bss*) *(COMMON) . = ALIGN(4); _ebss = .; } > RAM
  /* The stack gets the top 256 KB; the harness paints it to find peaks. */
  _estack = ORIGIN(RAM) + LENGTH(RAM);
  _sstack = _estack - 256K;
  ASSERT(_ebss <= _sstack, "RAM overflow into the stack area")
}
