GView usage
===========

First run
---------

Pre-built archives are produced by the CI/CD pipeline for each supported operating
system. Download the archive for your platform and run the main binary (``GView`` or
``GView.exe`` on Windows).

Windows
~~~~~~~
Unzip the release archive and run ``GView.exe`` (tested on Windows 10 x64).

Linux
~~~~~
Builds are made on Ubuntu 20.04 (Intel). Precompiled binaries run on Ubuntu 20.04 and
Ubuntu 22.04. Older images (e.g. Ubuntu 18.04) may have incompatible GLIBC.

macOS / OS X
~~~~~~~~~~~~
You may see a warning that macOS cannot verify the app. Until binaries are digitally
signed and notarized, you must manually allow each binary to run in System Preferences
→ Security & Privacy. Do not disable Gatekeeper system-wide.

Web browser
~~~~~~~~~~~
`Open GView in your browser <app/GView.html>`_ - nothing to install, and the files you
open never leave the browser tab. Each release also carries the same build as
``GView-<version>-Web-wasm32.zip``. See :doc:`wasm` for what differs from the native
GView.

Building from source
--------------------

* **CMake** is used to build the project on all platforms.
* **vcpkg** is used for dependencies; see the repository `.github/workflows/ci.yml`
  for the build pipeline.

Clone with submodules::

   git clone --recurse-submodules <repo-url>/GView.git

Configure and build:

**Windows (Visual Studio):**

   cmake -B build -S . -DCMAKE_BUILD_TYPE=Release
   cmake --build build --config Release

**Linux / macOS:**

   cmake -B build -S . -DCMAKE_BUILD_TYPE=Release
   cmake --build build

**With tests:** add ``-DENABLE_TESTS=ON``. The build produces a ``GViewTesting``
executable; unit tests live in ``**/tests_*.cpp`` and are driven by
``cmake/core_testing.cmake``.

Configuration
-------------

GView is configured via ``GView.ini`` next to the executable. If the file is missing,
run ``GView reset`` from the CLI to create a default one. See :doc:`configuration`
for the INI format and options.

Tutorial
--------

The first run shows a short tutorial, available later in *Help > Tutorial*. *Help > Tutorial editor* makes your own; see
:doc:`tutorial_editor`.

Archives and other containers
-----------------------------

The container view lists the items of a file such as a ZIP archive or an ISO image as a tree. ``Enter`` opens the current
item in a new window.

For the formats that support it (ZIP for now) the space next to the icon describes the current item: its metadata (sizes,
method, time, CRC, flags) and a preview of its first bytes, shown as text or as a hex dump. ``Shift+Tab`` moves from the tree to these areas
and the arrow keys scroll them. The preview has at most 4096 bytes and is not available for encrypted items, or for the
items of a ZIP archive that are neither stored nor deflated. The time and the CRC of a ZIP item come from its local header.
On the root of the tree the properties of the container are shown instead. In a narrow window only the metadata is
shown, and in a very narrow one only the properties of the container.

Dependencies
------------

Dependencies are managed via vcpkg (``vcpkg.json``). Main third-party libraries:
AppCUI (terminal UI, subproject), Capstone (disassembly), OpenSSL (crypto), SQLite3,
zlib, PCRE2, LLVMDemangle (symbol demangling).
