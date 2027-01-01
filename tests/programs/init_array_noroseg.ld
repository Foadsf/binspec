/* Places the ELF header, program headers, and .text into one R E PT_LOAD segment, matching ld.lld --no-rosegment. */
PHDRS {
  phdr PT_PHDR PHDRS ;
  text PT_LOAD FILEHDR PHDRS FLAGS(5) ;
  data PT_LOAD FLAGS(6) ;
  dynamic PT_DYNAMIC FLAGS(6) ;
}
SECTIONS {
  . = SIZEOF_HEADERS;
  .dynsym : { *(.dynsym) } :text
  .gnu.hash : { *(.gnu.hash) } :text
  .hash : { *(.hash) } :text
  .dynstr : { *(.dynstr) } :text
  .rela.dyn : { *(.rela.dyn) } :text
  .rel.dyn : { *(.rel.dyn) } :text
  .rela.plt : { *(.rela.plt) } :text
  .rel.plt : { *(.rel.plt) } :text
  .text : { *(.text .text.*) } :text
  .plt : { *(.plt .plt.*) } :text
  .rodata : { *(.rodata .rodata.*) } :text
  . = ALIGN(0x1000);
  .preinit_array : { *(.preinit_array .preinit_array.*) } :data
  .init_array : { *(.init_array .init_array.*) } :data
  .fini_array : { *(.fini_array .fini_array.*) } :data
  .ctors : { *(.ctors .ctors.*) } :data
  .dtors : { *(.dtors .dtors.*) } :data
  .dynamic : { *(.dynamic) } :data :dynamic
  .got : { *(.got) } :data
  .got.plt : { *(.got.plt) } :data
  .data : { *(.data .data.*) } :data
  .bss : { *(.bss .bss.*) } :data
}
