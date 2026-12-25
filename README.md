# GView

[![Build](https://github.com/gdt050579/GView/actions/workflows/ci.yml/badge.svg)](https://github.com/gdt050579/GView/actions/workflows/ci.yml)
[![Unit testing](https://github.com/gdt050579/GView/actions/workflows/testing.yml/badge.svg)](https://github.com/gdt050579/GView/actions/workflows/testing.yml)
[![CodeQL](https://github.com/gdt050579/GView/actions/workflows/codeql-analysis.yml/badge.svg)](https://github.com/gdt050579/GView/actions/workflows/codeql-analysis.yml)
[![Deploy release](https://github.com/gdt050579/GView/actions/workflows/deploy_release.yml/badge.svg)](https://github.com/gdt050579/GView/actions/workflows/deploy_release.yml)
[![Documentation](https://github.com/gdt050579/GView/actions/workflows/docs.yml/badge.svg)](https://gdt050579.github.io/GView/)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/gdt050579/GView/badge)](https://scorecard.dev/viewer/?uri=github.com/gdt050579/GView)
[![Latest release](https://img.shields.io/github/v/release/gdt050579/GView?include_prereleases&sort=semver)](https://github.com/gdt050579/GView/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

GView framework is a powerful tool for examining files or any data with a defined structure, such as buffers or memory zones.

**[Try GView in your browser](https://gdt050579.github.io/GView/app/GView.html)**: GView compiled to WebAssembly, with nothing to install. The files you open never leave your browser tab. It is rebuilt from every commit to `main`.

![Logo](./docs/source/_static/logo.png)

- [GView](#gview)
	- [General description](#general-description)
		- [See GView in action](#see-gview-in-action)
	- [Smart Viewers](#smart-viewers)
		- [Buffer Viewer](#buffer-viewer)
		- [Text Viewer](#text-viewer)
		- [Lexical Viewer](#lexical-viewer)
		- [Image Viewer](#image-viewer)
		- [Table Viewer](#table-viewer)
		- [Dissasm Viewer](#dissasm-viewer)
		- [Container Viewer](#container-viewer)
	- [Data Identifier Plugins](#data-identifier-plugins)
	- [Architecture](#architecture)
	- [Building](#building)
		- [Tools used](#tools-used)
		- [Supported platforms](#supported-platforms)
			- [Windows](#windows)
			- [OSX](#osx)
			- [Linux (Intel)](#linux-intel)
			- [Linux (ARM (M1))](#linux-arm-m1)
			- [WebAssembly (browser)](#webassembly-browser)
	- [CI/CD](#cicd)
	- [Documentation](#documentation)
	- [First run](#first-run)
		- [Windows](#windows-1)
		- [Linux](#linux)
		- [MacOS / OSX](#macos--osx)
		- [Web browser](#web-browser)
	- [Start contributing](#start-contributing)

## General description 
**GView** framework is a powerful tool for examining files or any data with a defined structure, such as buffers or memory zones. Users can leverage the diverse range of available visualization options to effectively analyze and interpret the information.

On the other hand, from the perspective of developers, **GView** offers a flexible platform to create plugins that can parse various data structures. Developers can harness this capability to develop customized views and enhance the analysis capabilities of **GView**. By creating plugins, developers can extend the framework's functionality and tailor it to specific data formats or requirements, enabling more efficient and insightful data analysis.

### See GView in action
**Scenario 1: Malicious Infection**
A screencast demonstrates how GView can be used to analyze the contents of a compromised system. By examining the network traffic, a security analysts can uncover the methods used by malicious actors to gain unauthorized access. GView's visualization capabilities enable rapid identification of suspicios hints and help to understand the attack's impact. [Open video](https://youtu.be/Z1nTRKPewCg).

**Scenario 2: Suspicious Email**
GView is used to analyze and observe the impact of a brach after a victim has been infected to determine its potential threat.
The cause was a suspicious email received. By analyzing the email headers, attachments, and embedded content, security experts can uncover hidden malicious code or phishing attempts. GView's ability to handle various file types and data structures provides a comprehensive view of the email's components, aiding in threat assessment. [Open video](https://youtu.be/LpsvcgCkII8).

## Smart Viewers

**Smart viewers** are software components designed to display data in various formats or representations. In the context of a **data identifier plugin**, multiple smart viewers are usually available, with one being designated as the primary viewer. This setup allows users to effortlessly switch between different viewers, selecting the visualization method that most effectively meets their specific needs.

### Buffer Viewer

Interprets data as a binary buffer and possesses the ability to identify and highlight specific portions of the buffer using various specifications such as regular expressions, offsets, content patterns, and more. It can effectively detect and highlight strings in both ASCII and Unicode formats. Additionally, the view is equipped with the capability to adjust code pages, enabling the clear representation of characters from diverse languages.

![Buffer Viewer](./docs/source/_static/BufferView.gif)

### Text Viewer
Interprets data as a sequence of characters arranged in lines, each separated by an identifier. It offers comprehensive support for various line separators, including CR, LF, CRLF, and LFCR. The view also provides flexible options for alignment, allowing different interpretations of the TAB character, and offers customizable wrapping settings for each line.

![Text Viewer](./docs/source/_static/TextView.gif)

### Lexical Viewer
This viewer leverages the lexer provided by the **data identifier plugin**. It offers advanced functionalities such as displaying text with highlighted colors, enabling the folding or collapsing of code blocks, and incorporating diverse refactoring operations like variable and function renaming. Additionally, a data identification plugin can provide a range of language-specific transformations that can be applied to the text.

![Lexical Viewer](./docs/source/_static/LexicalView.gif)

### Image Viewer
Visualize graphical representation of different image formats.

![Image Viewer](./docs/source/_static/ImageView.gif)

### Table Viewer
Represents data that has a tabular format in an organized manner (CSV, TSV, SQL databases).

![Table Viewer](./docs/source/_static/GridView.gif)

### Dissasm Viewer
Presents the content of binary files through a disassembly process that examines the code and deduces relevant details like imported function names, parameter names, and string pointers. This disassembly process relies on the Capstone library. In addition, the **data identifier plugin** plays a crucial role by providing essential information such as the required decoding method (e.g., x86, x64) and the code's entry point offset.

![Dissasm Viewer](./docs/source/_static/DissasmView.gif)

### Container Viewer
The viewer displays a range of components that can be extracted using the current **data identifier plugin**. This versatile functionality can be applied in various scenarios, such as extracting files from an archive or extracting streams from a PCAP file.

![Container Viewer](./docs/source/_static/FolderView.gif)

## Data Identifier Plugins

In the context of data analysis, a **data identifier plugin** serves as a valuable component capable of examining a buffer, whether in its binary form or translated into a textual representation. Its primary function is to automatically extract relevant and specific information from the buffer based on its type. To facilitate a comprehensive analysis, each data identifier plugin is equipped with dedicated panels designed to display detailed information specific to the identified data type.

| Plugin name | Data Type | Capabilities |
| ----------- | --------- | ------------ |
| BMP         | BMP (Bitmap) format is a widely used file format for storing raster graphics images | Open and view BMP files, providing a graphical representation of the image contained within the file |
| CPP         | CPP files are files with the .cpp file extension, which indicates that they contain C++ source code | Parse .cpp files, remove comments |
| CSV         | CSV and TSV files are both common file formats used for storing and organizing tabular data. | Parse .csv or .tsv files, sort columns, resize table, multiple selection, copy & paste |
| ELF         | ELF (Executable and Linkable Format) files are a standard file format used in many Unix-like operating systems, including Linux | Parse ELF formats (including detailed information about binaries built from GO language), highlight opcodes, extract sections, segments, symbols (static & dynamic) |
| ICO         | ICO (Icon) files are image files used to represent icons in Windows operating systems | Open and view ICO files, providing a graphical representation of the image(s) contained within the file |
| INI         | INI files are plain text files with a simple structure consisting of sections, keys, and values | Parse .ini files (TOML), remove comments |
| ISO         | ISO (International Organization for Standardization) files are archive files that contain an exact copy or image of a CD, DVD, or Blu-ray disc | Parse ISO files (ECMA 119) building a navigable tree from their content |
| JCLASS      | Java class files (.class) contain the bytecode of one compiled Java class | List the constant pool, the fields and the methods with their bytecode; see `docs/source/jclass.rst` |
| JOB         |JOB files are associated with Task Scheduler, a built-in Windows utility that allows users to schedule and automate tasks on their system. These .job files are binary files that store the configuration and settings for a scheduled task created using Task Scheduler | Parse .job files, highlight each component |
| JS          | A .js file is a file that contains JavaScript code | Parse .js files, remove comments, const propagation, reverse strings. Work in progress. |
| JSON        | A JSON (JavaScript Object Notation) file is a file format used to store and exchange structured data in a lightweight and human-readable manner | Parse .json files, converts all keys to uppercase  |
| JT          | Jupiter Tessellation (JT) is a 3D data format which corresponds to ISO 14306:2012 standard | Parse .jt files, highlight each component |
| LNK         | A .lnk file, also known as a Windows Shortcut file, is a file type used in the Windows operating system to create shortcuts to files, folders, programs, or specific locations within the system | Parse .lnk file, extract all available data (detailed "ExtraData", "LinkTargetIDList" and "LocationInformation"), highlight components |
| MACHO       | Mach-O (Mach Object) and Mach-O Fat files are file formats used primarily in macOS and iOS systems for executable and object code | Parse Mach-O and Mach-O Fat formats (including detailed information about binaries built from GO language), highlight opcodes, extract sections, segments, symbols (static & dynamic), including validation of digital signature (hashes created on the sections binary) |
| PREFETCH    | Prefetch files contain metadata and information about the program's file access patterns and dependencies. They include details such as the program's executable file name, related DLL (Dynamic Link Library) files, and the order in which files are accessed during program execution | Parse Prefetch files extracting in an organized manner all the available data (paths, volumes, dependencies) |
| MAM         | MAM files are Prefetch files stored in a compressed form | Decompresses MAM files |
| PCAP        | PCAP (Packet Capture) files, also known as pcap files, are a common file format used for capturing and storing network packet data | Support built for HTTP streams (more to follow) |
| PDF | PDF (Portable Document Format) files - the ISO standard for electronic documents containing text, images, and embedded objects | Parse and view PDFs; show binary, structural, and text layers; extract text; list objects/streams; flag JavaScript, embedded files, and other potential IOCs |
| PE          | PE (Portable Executable) files are a file format used by Windows operating systems for executable programs, DLL (Dynamic Link Library) files, and other system components | Parse PE format (including detailed information about binaries built from GO language), highlight opcodes, extract sections, segments, symbols (static & dynamic), including validation of digital signature (CRL revocation on Windows or OpenSSL manual parsing & validation on Unix systems) |
| PYEXTRACTOR | PyInstaller combines a Python application and its associated dependencies into a unified package, enabling the execution of the packaged application without the need for a separate Python interpreter or individual module installations | Extract the PyInstaller-generated package of the bundled Python application and its dependencies from the packaged format (ELF, Mach-O, PE) |
| VBA         | VBA (Visual Basic for Applications) format refers to the file format used to store VBA code modules and associated macros within Microsoft Office documents, such as Excel workbooks, Word documents, PowerPoint presentations, and Access databases | Parse .VB (Visual Basic) files. Work in progress. |
| ZIP         | ZIP is a widely used file compression and archival format | Parse .zip files building a navigable tree from their content |

## Architecture

The architecture flow can be summarized as it follows:
1. Determine whether the content is binary or textual in nature. In the case of textual content, make an attempt to identify the encoding and decode it into a standardized format such as UTF-16.

2. Explore all available **data identifier plugins** to locate one capable of interpreting the given data. If no specific plugin is found, fallback to a generic plugin that solely distinguishes between binary and textual files.

3. The **data identifier plugin** selects suitable smart viewers tailored to the current data. Users have the flexibility to switch between these plugins and employ them to extract artifacts or data from the existing content.

4. Repeat steps 1 to 3 for the extracted components. This iterative process relies on artifacts obtained in previous steps to drive subsequent analysis and extraction.

As for the actual code components involved in the project, here are a high-level view and a core view:

![alt text for screen readers](/docs/source/_static/GView.svg "High-level architecture at the current moment.")

![alt text for screen readers](/docs/source/_static/GViewCore.svg "Core architecture at the current moment.")

## Building
### Tools used
CMake is used to build the entire project regardless of the platform.README.md
Usage of [vcpkg](https://github.com/microsoft/vcpkg) in our build pipeline can be seen [here](/.github/workflows/ci.yml).
### Supported platforms
#### Windows
Works out of the box using [vcpkg](https://github.com/microsoft/vcpkg).                                                  
#### OSX
We are using [vcpkg](https://github.com/microsoft/vcpkg). It requires [curl](https://curl.se) installation.

Unfortunately, some vcpkg ports require manual installation via [brew package manager](https://brew.sh) of [pkg-config](https://formulae.brew.sh/formula/pkg-config) before building the project.
#### Linux (Intel)
Requires pkg-config and the autotools that some vcpkg ports run (the packages the CI installs, see `.github/actions/build`):
```bash
sudo apt install build-essential ninja-build pkg-config libsdl2-dev libsdl2-ttf-dev libltdl-dev autoconf autoconf-archive automake libtool
```

Works using [vcpkg](https://github.com/microsoft/vcpkg) and [curl](https://curl.se) (for vcpkg).

#### Linux (ARM (M1))
Requires the same packages as Linux (Intel). vcpkg downloads its own CMake and Ninja for arm64 as well, so do not set `VCPKG_FORCE_SYSTEM_BINARIES`. With it set, vcpkg uses the system CMake, and CMake 3.x can no longer run the vcpkg scripts.

#### WebAssembly (browser)
GView compiles with [Emscripten](https://emscripten.org) into a static web site (`GView.html`, `GView.mjs`, `GView.wasm`). Every plugin is linked into the module. The PDF plugin, FileDownloader and the network features (auto-updater, Learning Mode, Smart Assistant) are not available in this build.
```bash
# with an activated emsdk (EMSDK set) and ninja in PATH
cmake --preset wasm
cmake --build build/wasm --target GView
python bin/wasm/serve.py GView
```
See the [WebAssembly documentation](https://gdt050579.github.io/GView/wasm.html) for the requirements and the differences from the native GView.
## CI/CD
All automation lives in `.github/workflows/` and shares one composite build action (`.github/actions/build`, plus `.github/actions/build-wasm` for the WebAssembly build). Every third-party action is pinned to a commit SHA and kept current by Dependabot.

| Workflow | Runs on | What it does |
|---|---|---|
| `ci.yml` | push, PR | Release build on Windows, macOS (Intel) and Linux, plus the WebAssembly build (the site is kept as the `GView-Web-wasm32` artifact). Apple Silicon and Linux arm64 run as non-blocking experimental lanes. |
| `testing.yml` | push, PR | Catch2 unit tests (`-DENABLE_TESTS=ON`). Windows is gating; Linux and macOS report only until proven green. |
| `codeql-analysis.yml` | push, PR, weekly | CodeQL `security-extended` for C/C++, Python and the workflows themselves. |
| `sanitizers.yml` | weekly, manual | Unit tests under AddressSanitizer + UndefinedBehaviorSanitizer. |
| `format-check.yml` | PR | `clang-format` (LLVM 19) on the changed lines only. |
| `workflow-lint.yml` | push, PR | `zizmor` security audit and `actionlint` for the workflow files. |
| `scorecard.yml` | push, weekly | OpenSSF Scorecard supply-chain health checks. |
| `docs.yml` | push, PR | Builds the Sphinx documentation (warnings are errors). On every push to `main`, it also builds the WebAssembly app and publishes both to GitHub Pages. |
| `increase_version.yml` | push to `main` | Bumps `GVIEW_VERSION` automatically. |
| `deploy_release.yml` | manual, push to `release` | Builds from source on all platforms (plus `GView-<version>-Web-wasm32.zip`), signs every binary with Sigstore, attests the archives (SLSA provenance) and publishes a GitHub Release. |

### Verifying a release
Each release page lists the exact commands. In short: `gh attestation verify <archive>.zip --repo gdt050579/GView` checks the archive provenance, `sha256sum -c SHA256SUMS` checks the checksums, and `cosign verify-blob` with the `.bundle` next to every binary checks the individual files.

## Documentation 
The project uses Sphinx as the main documentation engine. Sphinx sources can be located under `docs` folder.

On every commit to `main`, the Sphinx documentation is published to [GitHub Pages](https://gdt050579.github.io/GView/). The same deployment delivers GView compiled to WebAssembly: the [live app](https://gdt050579.github.io/GView/app/GView.html) and a [downloadable archive](https://gdt050579.github.io/GView/app/GView-Web-wasm32.zip) of the same files.

## First run

There's currently a pre-release/beta GitHub CI/CD pipeline that creates an archive for each supported operating system.
It can be downloaded and the package can be run (via main binary - `GView` - but there's a catch depending on the platform).
The supported process architecture (via GitHub Actions) is Intel, but it can be built for ARM as well.

### Windows

Runs out of the box (tested on Windows 10 x64), just unzip the release archive and run `GView.exe`.

### Linux

Ubuntu 18.04 is [deprecated](https://github.blog/changelog/2022-08-09-github-actions-the-ubuntu-18-04-actions-runner-image-is-being-deprecated-and-will-be-removed-by-12-1-22) in GitHub actions. Our precompiled binaries doesn't work there (GLIBC version is too old).

We are currently building on Ubuntu 20.04 (Intel) and this allows us to run `GView` on Ubuntu 20.04 and Ubuntu 22.04.

### MacOS / OSX

You'll get this warning for each GView binary from the package you're downloading:
```
macOS cannot verify that this app is free from malware.
Chrome downloaded this file today at 22:31.
```
Unfortunately, unless you entirely temporarily disable `Gatekeeper` (which would put your computer to a risk) you need to manually allow all the binaries, one by one, to run. This process cannot be avoided until we digitally sign the binaries (MacOS signing and notarization). 

### Web browser

[Open GView in your browser](https://gdt050579.github.io/GView/app/GView.html). There is nothing to install, and the files you open never leave the browser tab. To run a pinned version offline, download `GView-<version>-Web-wasm32.zip` from a [release](https://github.com/gdt050579/GView/releases), unzip it and run `python serve.py GView`. Browsers do not load WebAssembly from `file://` URLs.

## Similar tools:
* [Qiew](https://github.com/mtivadar/qiew) - a reverse engineering in tool in Python

## Start contributing
- Clone this repository using recurse submodules: 
```bash
    git clone --recurse-submodules <your-repo-link/GView.git>
```

Contributors can install sphinx using `pip install -r requirements.txt`, this will install Sphinx tooling and `sphinx_rtd_theme`. Local building is done with `make html`

After the command executes successfully, the html pages can be found in the `build` folder.
