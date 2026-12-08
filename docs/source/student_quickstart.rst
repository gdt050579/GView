Student quick start
===================

This page is for students who use GView in a course: how to get GView, connect to the course server, work on a
problem, save your work and submit a flag. The same summary is inside GView: *Help > Course quick guide* (or
*Course > Course quick guide*). Teachers find the design of the course features in :doc:`education`.

Desktop or browser?
-------------------

Both connect to the same course server and show the same problems, so use the one that suits you:

* **Browser** - nothing to install or update. Use the *Open GView in the browser* button on the course page: GView
  opens already connected.
* **Desktop** (Windows, Linux, macOS) - download it from the
  `releases page <https://github.com/gdt050579/GView/releases>`_. From version 0.400.0 on it checks for a new
  version once a day and offers to install it (*Help > Check for updates* runs the check at once). An older version
  has to be replaced by hand one last time. Updates are not offered while you are connected to the course: update
  before you connect.

On a macOS terminal, enable *Use Option as Meta key* (Terminal: *Settings > Profiles > Keyboard*) so that the
``Option`` shortcuts reach GView; :doc:`keyboard_shortcuts` has the other macOS notes.

Connect
-------

* **Browser:** the course page button does it.
* **Desktop:** open *Course > Problem list*, paste the connection string from the course page and press *Connect*.
  GView remembers it: the next time, *Course > Problem list* - or ``F12`` when no window is open - connects again.

The window shows your name, your score and how long the course policy is valid. Some features (copy, export, ...)
may be blocked by the course: GView says so when you try them.

Find a problem
--------------

The list shows the published **weeks**, the newest first (*Weeks: newest first* or ``Alt+K`` switches the order).
Each week has **problems** (graded) and **resources** (files, notes and links from the teacher).

* Fold the weeks you are done with (``Space`` on the week): GView remembers it. When the teacher changes a folded
  week, it is marked ``[updated]`` until you unfold it.
* Select a problem and press *Open* (``Enter``). *Details* shows its full description.
* *Points* (also *Course > Score details*) lists your points per problem and week: solved, attempted or not started,
  your attempts, the points you got, the maximum and what an unsolved problem is worth now. When the course server
  provides it, the list also has the weeks that are no longer shown and the bonuses or penalties of your teacher.

A worked example
----------------

Say the problem asks for the XOR key a program uses.

1. Open the problem. GView shows the file with the best viewer for its type.
2. ``F4`` switches to the next view: press it until the disassembly is shown. Its first row, ``REQ:``, is what the
   problem asks: hover it to read all of it, click it (or press ``F9``) to open it in a window of its own.
3. ``F2`` goes to the entry point. Move with the arrows; ``Space`` follows the call or the jump under the cursor,
   ``Ctrl+Q`` jumps back to where you were (``Ctrl+E`` forward again).
4. Name what you understand: ``N`` renames a function, a label or a variable, ``C`` adds a comment. The name under
   the cursor is highlighted everywhere it is used.
5. ``Ctrl+B`` shows the graph of the current function, when the branches get complicated.
6. When you have the answer, press ``F10`` (*Submit flag*) and type it, with an explanation when the teacher asks
   for one. The result and your attempts show in the problem list. When your teacher asks for it, the dialog says
   that your work in the task (names, comments and the steps you took in the disassembly) is sent with the flag.

For a script (JavaScript, PowerShell, ...), the text viewer folds and unfolds blocks (``F9`` / ``Ctrl+F9``) and
``F2`` lists the plugins that can process the selected text. ``F1`` shows every key of the window you are in, and
lets you change them.

Save your work and come back to it
----------------------------------

``F12`` in a problem window opens its *Course* menu:

* **Problem list** - back to the list, with this problem selected.
* **Task requirement** - the description of the problem (``F9`` in the disassembly; the buffer and lexical views
  keep ``F9`` for their own command).
* **Score details** - your points per problem and week (as *Points* in the problem list).
* **Save work to course** (windows with a disassembly view) - your names, comments and the steps you took, kept on
  the course server. On another
  computer or in the browser, *Resume work from course* (or *Open with work* in the list) brings them back.
* **Compare with / Replay the teacher's solution** - once the teacher publishes it. In a replay, ``]`` / ``[`` go
  one step forward / back and ``}`` / ``{`` jump to the end / start; the status line shows where you are.
* **Course note**, **Submit flag** (also ``F10``).
* **Reset the task file to the original** - downloads the file again when something went wrong with your copy.

Closing a problem window with unsaved work asks whether to save it to the course first.

If you get lost
---------------

* ``F12`` with no window open, or *Course > Problem list*, always brings back the problem list.
* Once you are connected (and always in the browser), ``Escape`` on an empty screen asks before closing GView (a
  second ``Escape`` cancels). In the browser, if GView was closed or the page reloaded, press ``F12``: it reconnects
  with your saved connection.
* *Windows > Windows manager* (``Alt+0``) lists the open windows.
* *Help > Tutorial* shows the basics of GView again.
