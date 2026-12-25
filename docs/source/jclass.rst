Java Class Files
================

The ``JCLASS`` plugin opens Java class files (``.class``). A file is recognized by its magic (``CA FE BA BE``) and by
its major version, 45 or more: the fat Mach-O files start with the same magic.

The listing
-----------

The disassembly view shows the whole class, in the order of the file:

* the version, the access flags, the class, its super class and its interfaces;
* the constant pool: every constant with its index, its kind, the indexes it uses and the text they lead to;
* the fields and the methods, with their descriptor, their flags and their attributes;
* the code of every method: the offset, the mnemonic and the operands of each instruction, then the exception table;
* the attributes of the class, with the bootstrap methods of the dynamic calls.

.. code-block:: text

    Methods: 1
        int table(int)
            descriptor: (I)I
            flags: 0x0000
            Code: stack=1, locals=2, length=31
                    0: iload_1
                    1: tableswitch     1 .. 2
                              1: 24
                              2: 27
                        default: 29
                   24: bipush          10
                   26: ireturn
                   27: iconst_2
                   28: ireturn
                   29: iconst_0
                   30: ireturn

The targets of the branches are offsets in the code of the method. The characters of the names and of the strings that
are not printable ASCII are escaped (``\n``, ``\u00e9``, ``\xff`` for a byte that is not valid modified UTF-8).
The attributes without a listing of their own are shown with their name and size.

The view can select and collapse the listing, and a jump from another view reaches the line of the offset. The labels,
comments and cross references of the native code are not available for Java bytecode.

Damaged files
-------------

An index that is not valid is shown in the place of its text, for example ``<#300 is not in the constant pool>``. An
unknown constant or a file that ends too early stops the reading: the listing keeps what was read and tells the reason
at its start and at its end. An invalid instruction stops only the code of its method. The bytes after the end of the
class are reported.

Limits
------

* At most 16 MB of a file are read. Real class files have a few MB at most, and a big file that only starts with the
  magic of a class must not be read whole.
* A listing has at most 500000 lines and 64 MB of text; its last line tells when it was cut.
* A line has at most 512 characters, a name or a string at most 256; ``...`` marks the ones that were cut.

Command line
------------

``GView analyze <file.class> --out <file.json> --listing <file.txt>`` writes the class, its fields and its methods as
JSON, and the listing as text.
