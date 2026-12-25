GView configuration file
=================================

GView is configured via ``GView.ini`` file (that should be located next to GView executable). If the file is missing, running a simple ``GView reset`` command from the CLI should restore it.

The following section should be seen in a ``GView.ini`` file:

* ``[GView]`` - a section with the general configuration for GView (cache size, update checks, etc). The ``Update*`` keys are described in :doc:`updates`.
* ``[AppCUI]`` - a section with the general configuration for AppCUI framework (color, frontend, keyboard profile ``Keyboard.Ctrl`` / ``Keyboard.Alt``, etc)
* ``[Keys.<xxx>]`` - the keyboard shortcuts changed by the user from the *Keyboard shortcuts* window (see :doc:`keyboard_shortcuts`)
* ``[Type.<XXX>]`` - various sections that describe characteristics of each supported type in GView
* ``[View.<xxx>]`` - various section for each smart view
* ``[SmartAssistants]`` - the API keys and the settings of the smart assistants (see `Smart assistants`_ below)

Themes
------

*Options > Change theme* opens the theme picker. It lists the 9 built-in themes (*Default*, *Dark*, *Light*, *High
Contrast*, *Midnight*, *Ocean*, *Forest*, *Retro Green*, *Amethyst*), then the themes stored in ``GView.ini`` and the ``*.theme``
files of the ``Themes`` folder next to the executable. Moving through the list previews the theme on the whole window.
**Apply** (or ``Enter``) keeps it, and **Cancel** (or ``Escape``) restores the previous one. **Edit...** opens the
theme editor (also *Options > Open Theme Editor*) on the selected theme. *High Contrast* draws bright text on black, with
every highlight (focus, selection, cursor) on a solid background. *Amethyst* is a dark purple theme made for reading
disassembly for hours: black windows in purple surroundings, and a disassembly color scheme for teaching - jumps
yellow, ``call`` / ``ret`` pink, ``cmp`` / ``test`` teal, work registers cyan, stack registers blue, memory operands
red, numbers green, local variables white, comments gray, padding (``int3`` / ``nop``) faint purple, system and
anti-debug instructions on a red badge, every use of the name under the cursor black on green.

After **Apply**, GView asks *Keep this theme after a restart?*. **Yes** writes the name to ``GView.ini``; **No** keeps
the theme for this session only. Colors changed in the theme editor are saved as ``Custom.theme`` in the ``Themes``
folder, and GView writes ``Theme = Custom`` (the web version stores them in an ``[AppCUI.Theme.Custom]`` section of the
settings file instead, see :doc:`wasm`).

..  code-block:: ini

    [AppCUI]
    Theme = HighContrast

The value can also be edited by hand: a built-in name (spaces, ``-`` and ``_`` are ignored, so ``High Contrast`` works
too), the name of an ``[AppCUI.Theme.<name>]`` section or of a ``<name>.theme`` file. ``GView reset`` writes
``Theme = Default`` and removes the ``[AppCUI.Theme.<name>]`` sections.

The colors of the disassembly view, of the script viewer (the token colors) and of the strings found by the buffer view
are part of the theme too: the ``DissamColors``, ``LexicalColors`` and ``BufferColors`` categories of the theme editor.
The *Light* (light windows), *Retro Green* (shades of green) and *Amethyst* themes have their own values for them, and
*High Contrast* has its own string colors; the other built-in themes share the default ones. The
theme editor shows and previews the values of the theme it starts from, and they can be changed and saved like any
other color.

Disassembly view columns
------------------------

Each code line of the disassembly view starts with three columns: the address, the bytes of the instruction (*Op
Codes*) and the same bytes as text (printable ASCII characters, ``.`` for the others). Their widths are settings of the
``[View.Dissasm]`` section:

* ``Config.AddressWidth`` - characters of the address column. ``0`` (default) fits the addresses of each zone: as many
  hex digits as its largest address (at least 4), without leading zeros (``0x401030``). A narrower column shows the end of the
  address after ``…`` (``…1030``); the status bar keeps the full address of the cursor.
* ``Config.OpCodeBytes`` - bytes shown in the *Op Codes* column (default ``8``, at most ``16``; ``0`` hides the column).
  A longer instruction ends with ``..``.
* ``Config.TextBytes`` - bytes shown in the *Text* column (default ``8``, at most ``16``; ``0`` hides the column).

Three ways to change them:

* drag a separator of the columns header with the mouse (the width is saved to ``GView.ini`` when the button is
  released); a double click on a separator gives the column its default width back;
* the view's properties panel (the ``≡`` button of the window, page *Dissasm View*, *Config* group), then **Save**;
* edit ``GView.ini``. ``GView reset`` writes the defaults.

*Show only the dissasm* (``F3``) still hides both byte columns, whatever their widths.

Disassembly view file content
-----------------------------

The bytes of the file that belong to no structure, code or collapsible zone are shown as text between the zones and
after the last one. ``Ctrl+F9`` (``ShowOrHideFileContent``) hides or shows them; ``Config.ShowFileContent`` (default
``true``) in the ``[View.Dissasm]`` section and the view's properties panel are the same option. As for ``F3``, the key
changes the option until GView is closed; it applies to every opened disassembly view.

* The zones stay, with their edits and their collapsed state. The selection is cleared; a cursor or a place of the
  jumps history that was in the hidden bytes moves to the closest zone.
* GoTo an address reaches only the code zones: an address outside of them is refused, whether its bytes are shown or hidden.
* A file without zones shows only a message while its content is hidden.
* The option is independent of *Show only the dissasm* (``F3``), which hides the byte columns of the code lines and no
  zone.

Editing a code zone
-------------------

*Edit zone* in the right-click menu of the disassembly view changes the zone of the cursor: its name, its range (the start as a
file offset and the size, hexadecimal), its entry point (a file offset, empty when it has none) and its language.

* The range must be inside the file and can not overlap another zone, a structure or a collapsible zone. Of a data zone only
  the name can be changed.
* A new range, entry point or language analyzes the zone again. The names, the comments and the other annotations keep their
  file offsets; GView asks before it drops the ones outside of the new range, or the undo history of the zone.
* The change can not be undone with the undo key: edit the zone again. It is saved in the cache of the file, with the annotations.
* It is not available in the read-only windows of Learning and Evaluation Mode, and the start of a zone can not be changed in
  the window of a task.

*Split zone* in the same menu splits the zone of the cursor in two; the instruction, the data line or the ``align`` line under
the cursor starts the second zone.

* On a label or a local variable the split is at the instruction below it, on a collapsed zone at its first instruction. The
  title, the columns header and the first instruction of the zone can not be used, a data zone can not be split.
* A dialog shows the place of the split and asks for the names of the two zones: the first one keeps the name, the second one
  gets the next number (``.text`` and ``.text_2``). The entry point stays in the zone that contains it.
* The annotations stay at their addresses. A collapsible zone or a data range that crosses the split is dropped, after a
  confirmation. A function that is called only from the other zone is kept as a function created by the user.
* *Merge with next zone* is the inverse: the zone of the cursor and the next one become one zone, with the name of the first.
  Only neighbouring parts of the same original zone, in the same language, can be merged.
* Both are saved in the cache of the file, can not be undone with the undo key and are not available in the read-only windows
  and in the window of a task.

Structures
----------

The *Structure* entries of the right-click menu of the disassembly view place a structure over the bytes of the file, change it or
delete it.

* *New structure* starts from the byte under the cursor in the file content (``Ctrl+F9`` shows it), or from the first byte after the
  structure of the cursor. The offset (a hexadecimal file offset) can be changed in the dialog. *Edit structure* and *Delete
  structure* need the cursor on a structure.
* The definition is a list of fields, each one with a ``;`` after it: ``UInt32 size;UInt16 ids[4];UInt8 key[2][8];AsciiZ name;``. The
  types are ``UInt8``, ``UInt16``, ``UInt32``, ``UInt64``, ``Int8``, ``Int16``, ``Int32``, ``Int64`` and the zero terminated strings
  ``AsciiZ``, ``Utf16Z``, ``Utf32Z``. An array has one or two dimensions, ``name[rows][cells]``; a size is decimal or ``0x`` hexadecimal.
* The alignment places the fields as a C compiler does: packed (no padding), at most 2, 4, 8 or 16 bytes (``#pragma pack``), or the
  natural alignment of each type.
* A structure must be inside the file and can not overlap a zone or another structure. A name has at most 255 printable ASCII
  characters, a definition at most 4096 characters and 256 fields; a file has at most 1024 edited structures, with 65536 lines (fields
  and array cells) all together.
* The structures of the file type (the DOS header of a PE) can be edited and deleted too. *Restore* in the *Edit structure* dialog
  brings back the original one; after it was deleted, *Restore* in the *New structure* dialog does it, for the offset written there.
* The names, definitions, alignments and offsets, and the deleted structures of the file type, are saved in the cache of the file. The
  changes can not be undone with the undo key. They are not available in the read-only windows of Learning and Evaluation Mode.

Cache files
-----------

What GView has to remember about an analysed file is saved in one cache file per analysed file: the annotations of the disassembly
view (names, comments, edited zones and structures) and the records of the plugins that use the cache (see :doc:`plugin_development`).

* The cache file is ``<file>.gview.cache``, next to the analysed file.
* With ``Config.CacheSameLocationAsAnalyzedFile = false`` in the ``[GView]`` section it is in the cache folder of the user, as
  ``<file name>.<hash of the path>.gview.cache``: ``%LOCALAPPDATA%\GView\FileCache`` on Windows, ``$XDG_CACHE_HOME/gview/files`` or
  ``~/.cache/gview/files`` elsewhere. The option is also in the *GView* page of the properties window.
* An object that is not a file on the disk (extracted from an archive, a decoded buffer) always uses the folder of the user, whatever
  the option: its name and its path come from the analysed file and never select a place on the disk. The cache is found again by the
  content of the object.
* A cache file that can not be used (corrupted, saved for another content of the file, written by a newer version of GView) is
  ignored, and it is copied to ``<cache file>.bak`` before it is replaced. It is at most 256 MiB.
* A cache file that comes with a file from somebody else is not trusted, but its names and comments are shown: delete it to see only the
  analysis.

..  code-block:: ini

    [GView]
    Config.CacheSameLocationAsAnalyzedFile = true

The option was in the ``[View.Dissasm]`` section before. That value is used until ``[GView]`` has its own; ``GView reset`` moves it.

**Older cache files.** The disassembly view used a file of its own, ``<file>.dissasm.cache`` (or a file of
``%LOCALAPPDATA%\GView\DissasmCache``, ``$XDG_CACHE_HOME/gview/dissasm``, ``~/.cache/gview/dissasm``). When the cache of a file has
nothing from the disassembly view, that file is still read, and the next save writes the annotations to the new one. The old file is not
changed and not deleted: it can be deleted by hand once the new one exists. The earlier versions of GView do not read the new files.

Learning and Evaluation Mode never reads nor writes a cache for memory-only task content or for the window of a teacher's solution, and
writes none while the course policy restricts ``Export``.

Temporary folder
----------------

Some operations need a real file on disk: the WinTrust verification of a PE extracted from a container, or a ZIP
archive nested in another one that is larger than the cache. GView then writes a copy of that object to a private
folder ``GView-<random>``, created on first use, that only the current user can access. Each copy is deleted as soon
as it is no longer needed and the folder is deleted when GView exits. Copies are named ``<n>-<object name>``, using
only ``[A-Za-z0-9._-]`` characters; names taken from archive entries are never used as paths.

The folder is created in the system temporary directory, or in the folder set by ``Config.TemporaryFolder`` in the
``[GView]`` section. Because these copies are often malware, pointing this setting to a folder excluded from the
antivirus avoids copies being quarantined while they are in use. If the configured folder does not exist, nothing is
written anywhere else: the operation is skipped (WinTrust) or fails (archives that do not fit in the cache).

..  code-block:: ini

    [GView]
    Config.TemporaryFolder = D:\Analysis\GViewTemp

Learning and Evaluation Mode never writes memory-only task content (or anything extracted from it) to this folder, and
nothing at all while the course policy restricts ``Export``.

Smart assistants
----------------

The ``[SmartAssistants]`` section configures the LLM assistants shown in the *Smart Assistants* panel:

* ``<AssistantName> = <API key>`` - the API key of an assistant, using its name as the key (``GeminiPro1.5``,
  ``GPT4o``). An assistant without a key (or with an empty one) is shown as not configured and can not be used.
* ``PromptRetries`` - how many times some queries (for example the function name suggestions of the disassembly view)
  are sent to the assistant to collect more answers (default ``1``).
* ``ContextCharacterLimit`` - the maximum size, in characters, of the file context (the information the type plugin
  extracts from the file, serialized as JSON) that is sent with each prompt. It applies to every assistant. The fields
  most relevant to the prompt are added first; a field that does not fit is skipped and smaller fields can still be
  added. The default is ``65536`` (64K characters, roughly 16K tokens: well inside the context window of the built-in
  models, while keeping each request small and fast). Values are clamped to ``1024`` - ``1048576`` (1K - 1M).

..  code-block:: ini

    [SmartAssistants]
    GeminiPro1.5 = <your Gemini API key>
    GPT4o = <your OpenAI API key>
    PromptRetries = 1
    ContextCharacterLimit = 131072

Types
-----

A ``[Type.xxx]`` section usually contains the following:

* a `Description` field that explains the type of the plugin
* a `Extension` field that can be a simple string or a list of strings containing the list of extensions associated with this field.


  ..  code-block:: ini

      Extension = exe
      
  or
  
  ..  code-block:: ini

      Extension = ["h","hpp","cpp","c"]
      
      
* an optional ``Viewers`` field with the order of the viewers, see `Order of the viewers`_ below.
* a ``Pattern`` field that provides some rules that if match the entire plugin is loaded in memory and checked against the content. This ensures quick validation of the content so that not all plugins are loaded in memory.
  A pattern is a string with the following format: **rule**:`parameters`, where **rule** can be one of the following:
  
+------------------+---------+--------------------------------------------------+--------------------------------+
| Rule             | Type    | Usage                                            | Example                        |
+==================+=========+==================================================+================================+
| magic            | Binary  | Identifies a binary magic from the start of the  | **magic**:FF 20 30             |
|                  | Files   | file. A magic must be followed by a list of hex  |                                |
|                  |         | values separated with spaces                     |                                |
+------------------+---------+--------------------------------------------------+--------------------------------+
| startswith       | Text    | Checks if a file starts with a specific text     | **startswith**:#include        |
|                  | Files   |                                                  |                                |
+------------------+---------+--------------------------------------------------+--------------------------------+
| linestartswith   | Text    | Checks if one of the first 10 lines from a text  | **linestartswith**:#define     |
|                  | Files   | file starts with a specific text                 |                                |
+------------------+---------+--------------------------------------------------+--------------------------------+

  Examples:
  
  ..  code-block:: ini

      Pattern = "magic:4D 5A" ; identifies possible Windows binary files (that starts with a ``MZ``)
      
  or
  
  ..  code-block:: ini

      Pattern = ["startswith:ABC","linestartswith:test"] ; identifies a text file where either the first line starts with `ABC`  
                                                         ; or there is a line within the first 10 lines that starts with `test`

Order of the viewers
~~~~~~~~~~~~~~~~~~~~

A type plugin creates the viewers of its files in its own order: the first one is shown when a file is opened, and the *next
view* key goes through them in that order. ``Viewers`` changes the order for one type:

..  code-block:: ini

    [Type.PE]
    Viewers = [DissasmViewer, BufferViewer]

A PE file now opens in the disassembly view, and the next view is the buffer view.

* A name is the kind of a viewer - ``BufferViewer``, ``ContainerViewer``, ``DissasmViewer``, ``GridViewer``, ``ImageViewer``,
  ``LexicalViewer`` or ``TextViewer`` - or the name the plugin gave to the viewer (the one shown in the command bar, for example
  ``StreamView`` for PCAP).
* The case, the spaces, ``-``, ``_`` and a ``Viewer`` or ``View`` at the end do not matter: ``DissasmViewer``, ``Dissasm View`` and
  ``dissasm`` are the same name. A name with spaces is written between quotes.
* The kind of several viewers of a window moves all of them, in the order of the plugin. A viewer listed by its own name takes
  the place of that name instead.
* The viewers that are not listed come after the listed ones, in the order of the plugin.
* A name that no viewer of the window has and a name that was already listed are ignored, as are the entries after the first 32
  and the names longer than 64 characters.
* A single name can be written without brackets (``Viewers = DissasmViewer``). An empty list is written ``[]``, and there must be
  no space after the ``[``.

Without the field the order is the one of the plugin. The field is not in the default configuration, and ``GView reset`` removes
it. A change is used after GView is started again.
