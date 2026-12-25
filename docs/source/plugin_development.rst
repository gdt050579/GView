Plugin development
==================

This page is for developers who want to add new file format support (Type plugins) or
extend GView. Use the public API only; internal APIs are not stable for plugins.

Public vs internal API
----------------------

* **GView.hpp** (``GViewCore/include/GView.hpp``) — Public API. All types, interfaces,
  and utilities for plugins live here. Plugins must rely only on this header.

* **Internal.hpp** (``GViewCore/src/include/Internal.hpp``) — Private implementation.
  Used only inside GViewCore. Do not use in Type or Generic plugins.

Type plugin contract
--------------------

Every Type plugin must export these C functions (``extern "C"``):

* **Validate** — Return whether a buffer matches this file type (magic, extension, etc.).
* **CreateInstance** — Return a new instance of your TypeInterface implementation.
* **PopulateWindow** — Configure viewers and panels for the opened file.
* **UpdateSettings** — Register patterns, priority, and commands in the INI layer.

Your plugin class must inherit ``GView::TypeInterface`` and implement:

* **GetTypeName()** — Plugin display name.
* **RunCommand(string_view)** — Handle custom commands (e.g. from menus).
* **UpdateKeys(KeyboardControlsInterface*)** — Register keyboard shortcuts.
* **GetSmartAssistantContext(...)** — Provide context for the smart assistant (can return minimal JSON).

Keyboard shortcuts
------------------

Every key handled by a plugin must be a named ``KeyboardControl`` (``AppCUI::Input::KeyBinding``) so that it is listed
in the *Keyboard shortcuts* window (``F1``) and can be changed by the user (see :doc:`keyboard_shortcuts`):

.. code-block:: cpp

   namespace GView::Type::MyType
   {
   // `inline` -> a single object shared by every .cpp file of the plugin (the registry writes the user key into it)
   inline KeyboardControl MY_COMMANDS[] = {
       { Input::Key::Alt | Input::Key::F8, "Verify", "Verify the signature", MY_COMMAND_VERIFY },
   };
   inline GView::StandardPanelKeys PANEL_KEYS; // F9 Select / F2 Dec-Hex of the list panels
   inline KeyboardControl PANEL_OPEN = { Input::Key::Ctrl | Input::Key::O, "PanelOpen", "Open the current entry", 0 };
   }

   bool MyTypeFile::UpdateKeys(KeyboardControlsInterface* interface)
   {
       for (auto& cmd : MY_COMMANDS)
           interface->RegisterKey(&cmd);
       PANEL_KEYS.Register(interface);          // starts the "Panels" category
       interface->RegisterKey(&PANEL_OPEN);
       return true;
   }

Rules:

* The ``Caption`` is the identifier saved in the settings - keep it stable and unique for the plugin.
* Commands executed through ``RunCommand`` are declared in ``UpdateSettings`` as ``Command.<Caption>`` using
  ``DefaultKey`` (``sect["Command.Verify"] = cmd.DefaultKey;``) and registered in ``UpdateKeys`` with the same caption.
* Read the key when it is used (``commandBar.SetCommand(PANEL_OPEN.Key, "Open", ID)``, ``PANEL_OPEN.Matches(keyCode)``),
  never copy it at construction time. ``Matches`` never matches an unassigned (``Key::None``) shortcut.
* ``interface->BeginCategory("Panels")`` groups keys in the window; panel categories must start with ``Panel``
  (e.g. ``"Panel: Resources"``) - keys of different panel categories are never reported as conflicts.
* ``interface->RegisterKeyText("0-9", "Bookmarks", "...")`` lists keys that can not be configured (character keys,
  keys handled by AppCUI controls).
* Keys of modal dialogs are shown in the dialog command bar and are not registered.

The ``KeyboardControl`` layout and the ``KeyboardControlsInterface`` virtual table are part of the plugin ABI: changing
them requires rebuilding GViewCore, AppCUI and every plugin.

Smart viewers
-------------

Each Type plugin chooses which viewers to create in ``PopulateWindow``. Available
viewers and their settings classes:

* **BufferViewer** — Hex/binary with zones, colors, bookmarks. Settings:
  ``GView::View::BufferViewer::Settings``
* **TextViewer** — Plain text with line wrapping. Settings:
  ``GView::View::TextViewer::Settings``
* **LexicalViewer** — Syntax-highlighted code with folding. Settings:
  ``GView::View::LexicalViewer::Settings``
* **ImageViewer** — Image display. Settings: ``GView::View::ImageViewer::Settings``
* **GridViewer** — Tabular data (CSV, etc.). Settings:
  ``GView::View::GridViewer::Settings``
* **DissasmViewer** — Disassembly (Capstone) with type annotations. Settings:
  ``GView::View::DissasmViewer::Settings``. ``AddType(name, definition)`` declares a packed structure
  (``"UInt8 a;UInt32 b;"``); a third argument aligns its fields as a C compiler does:
  ``StructureAlignment::Natural``, or ``Pack2`` ... ``Pack16`` for ``#pragma pack(N)``. The offsets are aligned from
  the start of the structure and the padding is not shown.
* **ContainerViewer** — Tree view for archives / container content. Settings:
  ``GView::View::ContainerViewer::Settings``. ``SetItemDetailsCallback`` is optional: it shows the metadata and a
  preview of the current item (see `Describing the items of a container`_).

The viewers are shown in the order in which they are created, the first one when the file is opened. The user can change
that order with the ``Viewers`` key of the ``[Type.<name>]`` section (see :doc:`configuration`), after ``PopulateWindow``
returned: a plugin must not depend on the index of a viewer. A viewer is found there by its kind or by its name (the one shown in
the command bar; ``SetName`` of ``ContainerViewer::Settings`` changes it).

Key interfaces
--------------

**Object** — The opened file, buffer, or process. From ``TypeInterface`` you get
``obj`` (pointer to Object). Use ``obj->GetData()`` for a ``DataCache&`` and
``obj->GetName()`` / ``obj->GetPath()`` for identification.

**DataCache** — Cached access to file/buffer data. Use ``Get(offset, size, failIfCannotRead)``
for a ``BufferView``, ``CopyToBuffer(...)`` for a copy, and ``Copy<T>(offset, object)`` to
read a struct. ``GetSize()`` gives the total size.

**WindowInterface** — In ``PopulateWindow`` you receive a ``Reference<WindowInterface>``.
Call ``GetObject()`` to get the Object, ``CreateViewer(settings)`` for each viewer,
and ``AddPanel(Pointer<TabPage>(...), vertical)`` for custom panels.

Adding a new Type plugin
-------------------------

1. Create a directory under ``Types/YOUR_PLUGIN/`` (e.g. ``Types/MyFormat/``).
2. Add ``include/your_plugin.hpp`` with your TypeInterface implementation.
3. Add ``src/your_plugin.cpp`` (and optional panels) with the exported functions
   (Validate, CreateInstance, PopulateWindow, UpdateSettings).
4. Add a ``CMakeLists.txt`` (copy from an existing Type such as ``Types/PREFETCH``).
5. In the repository root ``CMakeLists.txt``, add ``add_subdirectory(Types/YOUR_PLUGIN)``.

Coding conventions
------------------

* **C++20** — Required (set in CMake).
* **Naming** — PascalCase for types and functions, camelCase for variables.
* **Strings** — Prefer ``std::string_view``; use ``FixSizeString<N>`` or
  ``LocalString<N>`` for fixed/stack buffers.
* **Pointers** — Use ``Reference<T>`` (non-owning) and ``Pointer<T>`` (owning) from
  AppCUI; avoid raw ``new``/``delete``.
* **Errors** — Use ``CHECK(condition, returnValue, "message")`` for validation;
  ``GView::Utils::ErrorList`` for multiple errors; ``GView::Utils::GStatus`` when
  returning a status message.
* **Data access** — Use ``DataCache`` and ``BufferView``; avoid unnecessary copies.

Common patterns
---------------

Creating viewers in PopulateWindow
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Get your type from the window, configure the settings (zones, callbacks), then create
the viewer and add panels::

   PLUGIN_EXPORT bool PopulateWindow(Reference<GView::View::WindowInterface> win) {
       auto myType = win->GetObject()->GetContentType<MyTypeFile>();

       BufferViewer::Settings settings;
       settings.AddZone(0, sizeof(Header), ColorPair{Color::White, Color::DarkBlue}, "Header");
       settings.SetPositionToColorCallback(myType.ToBase<BufferViewer::PositionToColorInterface>());
       win->CreateViewer(settings);

       win->AddPanel(Pointer<TabPage>(new MyPanel(myType, win)), true);
       return true;
   }

Reading file data
~~~~~~~~~~~~~~~~~

Use ``Object::GetData()`` to get a ``DataCache&``. Use ``Copy<T>`` for structs and
``Get()`` for variable-length data::

   bool MyTypeFile::Update() {
       auto& data = obj->GetData();
       if (!data.Copy<MyHeader>(0, header)) return false;
       auto buf = data.Get(offset, size, true);
       if (!buf.IsValid()) return false;
       return true;
   }

When a library or OS API needs a real file and the object is not ``Object::Type::File`` (e.g. it was extracted from
a container), use ``GView::App::DropToTemporaryFile``. Never write the content next to the container or under a
path built from the object's path. The copy lives in GView's private temporary folder (see :doc:`configuration`) and
is deleted when the ``TemporaryFile`` handle is destroyed. Close the file before that happens. The call fails
(silently) for Learning and Evaluation Mode content that must stay in memory, so always keep a fallback::

   GView::App::TemporaryFile copy;
   if (auto status = GView::App::DropToTemporaryFile(obj, copy); status.ok) {
       VerifyWithAnApiThatNeedsAFile(copy.GetPath());
   } else {
       // in-memory processing, or report status.message
   }

Keeping data between sessions
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

``GView::App::FileCache`` keeps named binary records about the analysed file. Type plugins, generic plugins and the viewers share one
cache file per analysed file (see :doc:`configuration` for its place); the *owner* name (``[A-Za-z0-9._-]``, use the name of the plugin)
separates their records. Never write a file of your own next to the analysed one::

   constexpr uint32 NOTES_VERSION = 1;

   bool MyTypeFile::LoadNotes() {
       GView::App::FileCache cache;
       if (cache.Open(obj, "MyFormat") != GView::App::FileCacheStatus::Loaded)
           return false; // GetStatus and GetErrorText tell a file without a cache from one that can not be used
       auto record    = cache.Get("Notes"); // valid as long as `cache`
       uint32 version = 0;
       if (record.GetLength() < sizeof(version))
           return false;
       memcpy(&version, record.GetData(), sizeof(version));
       return version == NOTES_VERSION && ParseNotes(record);
   }

   bool MyTypeFile::SaveNotes(const std::vector<uint8>& notes) {
       GView::App::FileCache cache;
       cache.Open(obj, "MyFormat");
       if (!cache.Set("Notes", BufferView(notes.data(), notes.size())))
           return false;
       return cache.Save().ok; // the records of the other owners are kept
   }

* **The records are hostile input.** A crafted cache file can come with a sample: GView checks the structure of the file, the plugin
  checks the content of its records as it does for the analysed file. Start a record with a version.
* The records are loaded only for the content they were saved for: the size of the file and a hash of its first and last 64 KiB. When
  they depend on other bytes, keep a hash of those bytes in a record; with ``acceptChangedFile`` the records are given for a changed file
  too and the plugin decides.
* ``Open`` moves the window of the ``DataCache``: a ``BufferView`` of the object obtained before can not be used after it. ``Open`` and
  ``Save`` read the cache file: call them for a command or when the window is opened, never while painting.
* ``Save`` replaces the file only when the new one is complete. A file that could not be used is copied to ``.bak`` first;
  ``KeepBackupOnSave`` asks for that copy when the plugin finds that its records are not valid.
* ``Save`` fails (silently) for Learning and Evaluation Mode content that must stay in memory and while ``Export`` is restricted.
  The data has to be usable without a cache.
* Limits: 128 MiB for a record, 256 MiB for the file, 262144 records for an owner.

Describing the items of a container
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

A container plugin can implement ``ContainerViewer::ItemDetailsInterface`` and register it with
``Settings::SetItemDetailsCallback``. The viewer calls it once when another item becomes current (never for the root of
the tree) and shows what it receives next to the icon: a list of fields and a preview. An area without content is not
shown, and a plugin that does not set the callback keeps the viewer without these areas::

   bool MyArchive::OnItemDetails(std::u16string_view path, TreeViewItem item, uint32 maxPreviewSize,
                                 ContainerViewer::ItemDetails& details) {
       const auto index = item.GetData(static_cast<uint64>(-1));  // set in PopulateItem
       if (index >= entries.size()) return false;                 // nothing is shown
       const auto& entry = entries[index];
       details.AddField("Name", entry.name);
       details.AddField("Encrypted", entry.encrypted ? "yes" : "no");
       if (entry.encrypted) return true;                          // metadata only
       const auto size = std::min<uint64>(entry.size, maxPreviewSize);
       details.SetPreview(obj->GetData().Get(entry.offset, static_cast<uint32>(size), false));
       return true;
   }

* The callback runs while the user moves through the tree: do not open dialogs, ask for passwords or decompress an
  entire item. Skip the preview when it is not cheap.
* Read at most ``maxPreviewSize`` bytes, never a size taken from the file. The viewer copies at most that many.
* ``SetDeflatedPreview`` takes the start of a raw deflate stream (at most ``ItemDetails::MAX_COMPRESSED_PREVIEW`` bytes
  are read) and keeps the first ``maxPreviewSize`` bytes of the result. It returns ``false`` for an invalid stream.
* The viewer decides between text (UTF-8 or UTF-16 without control characters) and a hex dump, and replaces the
  characters of names and values that would disturb the screen.

The ZIP plugin (``Types/ZIP/src/ItemDetails.cpp``) is the reference implementation.

PositionToColorInterface (buffer highlighting)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Implement this interface so the buffer viewer can color ranges by offset::

   bool MyTypeFile::GetColorForBuffer(uint64 offset, BufferView buf, BufferColor& result) {
       if (offset >= section.start && offset < section.end) {
           result.start = section.start;
           result.end = section.end;
           result.color = ColorPair{Color::Yellow, Color::DarkRed};
           return true;
       }
       result.Reset();
       return false;
   }


Generic plugins
---------------

Generic plugins work with any file type and are registered via ``GView.ini``
(see :doc:`configuration`). They usually provide dialogs or operations (e.g. hashes,
entropy, comparison). Implement them under ``GenericPlugins/`` and register in INI;
they do not implement the Type plugin contract above.

Quick reference
---------------

* **Add new file format** — ``Types/NEW_TYPE/`` — TypeInterface, Validate, PopulateWindow
* **Add generic operation** — ``GenericPlugins/`` — Window-based dialogs
* **Add hash algorithm** — ``GViewCore/src/Hashes/`` — Hash classes in GView.hpp
* **Add decoding** — ``GViewCore/src/Decoding/`` — Decoding namespace
* **Modify viewer behavior** — ``GViewCore/src/View/`` — ViewControl, Settings
* **Add keyboard shortcut** — TypeInterface — ``inline KeyboardControl`` + UpdateKeys() (see *Keyboard shortcuts*)
* **Add panel to Type** — ``Types/*/src/Panel*.cpp`` — TabPage, ListView
* **AI assistant context** — TypeInterface — GetSmartAssistantContext()
