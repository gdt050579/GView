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

Running in Docker
-----------------

``docker/Dockerfile`` builds an image with the Linux release of GView and its terminal interface; the host needs no
graphical environment. Build it from the root of the repository::

   docker build -t gview docker

The image holds the release set by ``GVIEW_VERSION`` in the Dockerfile. For another one add
``--build-arg GVIEW_VERSION=<version>``. The releases are x64 only: on an ARM host add ``--platform linux/amd64`` to
``docker build`` and ``docker run`` (not tested).

Run it with the folder to analyze mounted in ``/data``, the working directory of the container::

   docker run -it --rm --detach-keys=ctrl-_ -v <folder>:/data gview
   docker run -it --rm --detach-keys=ctrl-_ -v <folder>:/data gview open sample.exe

The first command opens the folder, the second one a file from it. The arguments after the image name are those of
``GView`` (see ``docker run --rm gview help``).

* ``-it`` is required: without a terminal, ``open`` shows nothing and does not end. Commands with no interface, such as
  ``analyze``, do not need it.
* ``--detach-keys=ctrl-_`` gives ``Ctrl+P`` and ``Ctrl+Q`` back to GView. By default Docker keeps ``Ctrl+P`` until the
  next key, and ``Ctrl+P`` followed by ``Ctrl+Q`` leaves GView running in the background (``docker attach`` returns to it).
  It can be set once for all the containers with ``"detachKeys": "ctrl-_"`` in ``~/.docker/config.json``.
* Add ``:ro`` after ``/data`` when the files must not be changed.
* GView runs as a user with the id 1000. On a Linux host add ``--user $(id -u):$(id -g)`` when it can not read or write
  the files of the folder.
* The settings (``GView.ini``) are inside the container, and ``--rm`` deletes them with it. To keep them, replace
  ``--rm`` with ``--name <name>`` and start the same container again with
  ``docker start -ai --detach-keys=ctrl-_ <name>``.
* The daily update check is disabled in the image: build a new image to update.

The image sets ``TERM=xterm-256color`` and a UTF-8 locale. Without them (``docker run`` sets ``TERM=xterm``) the
bright colors, the borders and the symbols of the interface are missing. The terminal has to use UTF-8 and to send the
keys as xterm does.

Some keys can not work in a terminal:

* ``Ctrl+I`` is the same as ``Tab``, and ``Ctrl+J`` and ``Ctrl+M`` are the same as ``Enter``.
* ``Alt+Shift+F4`` - ``Alt+Shift+F12`` and the function keys with ``Ctrl+Alt`` or ``Ctrl+Alt+Shift`` are not recognized:
  they are read as ``Escape``, which can close the file, followed by other characters. Two default shortcuts are among
  them: ``Ctrl+Alt+Shift+F1`` (*CharacterTable*) and ``Ctrl+Alt+Shift+F2`` (*FileDownloader*).
* The keys that the terminal program or the operating system keeps for itself never reach GView.

For such a key use the combo mode (the backtick key) or assign another one, see :doc:`keyboard_shortcuts`. The edit dialog of the
**Keyboard shortcuts** window shows the key that GView receives.

The copy commands do not work either: the terminal interface of GView has no clipboard. Export to a file in ``/data``
instead.

The image was tried with ``docker run -it`` inside ``tmux`` (``TERM=xterm-256color`` outside it), on Docker Desktop for
Windows. Other terminals (Windows Terminal, the Windows console, the macOS Terminal) were not tried.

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
