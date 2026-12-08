Keyboard shortcuts
==================

Every key used by GView (the main window, every viewer, the type plugins, their panels and the generic plugins) is a
named shortcut that can be listed and changed from one place: the **Keyboard shortcuts** window.

Opening the window
------------------

* Press ``F1`` in a file window, or
* use the **Help → Keyboard shortcuts** menu (it also works when no file is opened and when ``F1`` is taken by the
  operating system or by the terminal).

The window takes 80% of the screen and shows two lists:

* **Plugin & GView** (top) - the keys of the current type plugin (its commands and the keys of its panels), the commands
  of the generic plugins (Hashes, Dropper, SyncCompare, ...) and the GView keys (GoTo, Find, change viewer, ...).
* **Viewer** (bottom) - the keys of the current viewer: its commands and its *Navigation & editing* keys.

Use the **Show** box to switch between *This file* (only the keys that are active for the current file and viewer) and
*All keys* (every viewer, every generic plugin and the commands of every type plugin). Each list has its own search:
just start typing. ``Tab`` moves between the lists.

Columns
~~~~~~~

* **Key** - the key you have to press (with the current keyboard profile applied, see below).
* **Command** - the name of the shortcut (this is also the name used in the settings file).
* **Description** - what it does.
* **Status**:

  * *custom (default X)* - the key was changed by you;
  * *changed (unsaved)* - the key was changed in this window and not saved yet;
  * *Conflict: ...* - another shortcut that can be active at the same time uses the same key (only one of them works);
  * *unassigned* - the shortcut has no key;
  * *fixed* - the key is handled by a UI control (list, tree, grid) and is listed only for reference.

Changing a key
--------------

Select a shortcut and press ``Enter`` (or the **Edit** button). In the edit dialog you can:

* press the new key in the *Press the new key* field - it shows exactly what your terminal sends, which is also a quick
  way to check if a key combination reaches GView at all; or
* compose the key with the *Ctrl* / *Alt* / *Shift* boxes and the key list (useful for keys your terminal can not send,
  e.g. when preparing a configuration for another computer).

The dialog shows the default key and any conflict. **Unassign** removes the key (the command stays available from the
menus and the command bar), **Default** restores the built-in key.

Other actions: ``F3`` / **Reset** restores the default key of the selected shortcut, ``F4`` / ``Delete`` / **Unassign**
removes it, **Reset all** restores every default and the standard keyboard profile.

Nothing is applied until you press ``F2`` / **Save**. Saved keys work immediately, in every opened window. The shortcuts
of the main menus (*Windows manager*, *Exit*, *Keyboard shortcuts*) are used after GView is restarted.

Navigation keys marked *Shift extends selection* also work with ``Shift`` to extend the selection, so ``Shift`` can not be
part of their key.

Keyboard profile (Ctrl / Alt)
-----------------------------

The **Ctrl key acts as** and **Alt key acts as** boxes choose what the physical ``Ctrl`` and ``Alt`` (``Option`` on
macOS) keys mean for GView. The two possible profiles are:

* **Standard** - ``Ctrl`` is ``Ctrl`` and ``Alt`` is ``Alt`` (default on every operating system).
* **Swapped** - ``Ctrl`` acts as ``Alt`` and ``Alt`` acts as ``Ctrl``.

The profile is applied to every key (including menus, lists and dialogs) and every key label is shown as you have to
press it. The profile is stored in the ``[AppCUI]`` section (``Keyboard.Ctrl`` / ``Keyboard.Alt``).

macOS and Linux terminals
~~~~~~~~~~~~~~~~~~~~~~~~~

* ``Cmd`` is never sent to terminal applications.
* ``Option`` is sent as ``Alt`` only when the terminal is configured for it: *Terminal.app* → Settings → Profiles →
  Keyboard → **Use Option as Meta key**; *iTerm2* → Profiles → Keys → **Left Option key: Esc+**. Without it, either
  use the *Swapped* profile or the combo mode below.
* *Terminal.app* sends ``Option+Left`` / ``Option+Right`` as ``Alt+B`` / ``Alt+F`` (the same bytes), so the replay keys
  ``Alt+Left`` / ``Alt+Right`` need a change of the profile's key list: edit ``⌥←`` and ``⌥→`` (*Send Text*), press
  ``Escape`` in the text field (it shows ``\033``), then type ``[1;3D`` for ``⌥←`` and ``[1;3C`` for ``⌥→``.
* ``Shift+F5`` - ``Shift+F12`` of *Terminal.app*, ``Ctrl+H`` and the non-ASCII characters (letters of the keyboard
  layout such as ``ș`` or ``ă``, and the characters ``Option`` types without *Use Option as Meta key*, such as ``ƒ``)
  work since GView uses AppCUI 1.259.0 (the GView release after 0.412.0). Older versions read ``Shift+F5`` -
  ``Shift+F12`` as ``Escape`` followed by typed characters, ``Ctrl+H`` as ``Backspace`` and drop the non-ASCII
  characters. ``Option+<letter>`` still types a character unless *Use Option as Meta key* is on: it never reaches
  GView as ``Alt+<letter>`` otherwise.
* ``Backspace`` and ``Ctrl+H`` are told apart by the erase character of the terminal (``stty erase``, what Backspace
  really sends). A terminal whose Backspace sends ``^H`` while ``stty erase`` is ``^?`` (PuTTY set to "Control-H", some
  serial or telnet hops) delivers Backspace as ``Ctrl+H``: run ``stty erase ^H`` there before starting GView.
* Function keys may require ``Fn`` (macOS uses some of them for system functions).
* **Combo mode**: press the backtick key (left of ``1``), then ``a`` / ``c`` / ``s`` to toggle ``Alt`` / ``Ctrl`` / ``Shift`` and finally
  the key (a letter, or ``1``-``0`` for ``F1``-``F10``). ``Space`` keeps the combo mode active, ``Escape`` leaves it.
* The command bar of a terminal only shows the commands without modifiers - use ``F1`` to see all of them.

Learning and Evaluation Mode keys
---------------------------------

=================== ============================== ==============================================================================
Key                 Command (section)              What it does
=================== ============================== ==============================================================================
``F12``             ``LearningCourse``             *Course* menu of a task window opened from the course catalogue: the
                    (``Keys.GView``)               problem list, save / resume the work, the teacher's solution, publish
                                                   (course staff). With no window opened: the Learning and Evaluation Mode
                                                   window (*SeeServerWindow* when connected, *LearningMode* before: it
                                                   connects with the saved connection string)
``F10``             ``LearningSubmitFlag``         Submit the flag of the student's task window
                    (``Keys.GView``)
``F9``              ``LearningRequirement``        The requirement (description) of the problem of a task window, word
                    (``Keys.GView``)               wrapped; ``F9``, ``Enter`` or ``Escape`` closes it. A viewer that uses the
                                                   key keeps it (the buffer and lexical viewers): there the *Course* menu
                                                   (``F12``) has *Task requirement*
``Alt+Left``        ``ReplayBack``                 Replay of a teacher's solution: one step back
                    (``Keys.View.Dissasm``)
``Alt+Right``       ``ReplayForward``              Replay: one step forward
``Alt+Home``        ``ReplayToStart``              Replay: back to the start
``Alt+End``         ``ReplayToEnd``                Replay: to the end
(none)              ``EditReplayJournal``          The replay journal editor of the disassembly view (also from the command
                    (``Keys.View.Dissasm``)        palette, ``Ctrl+P``)
=================== ============================== ==============================================================================

In the disassembly view of a task window the first row is the ``REQ:`` banner: the start of the requirement on one
line. Hovering it shows all of it in a tooltip, a click opens the same window as ``F9``. The command bar shows
``F9 Requirement`` only where ``F9`` opens it.

The replay keys are on the command bar only in a window that plays a teacher's solution back. In such a window the
characters ``[`` / ``]`` (one step back / forward) and ``{`` / ``}`` (to the start / end) do the same on every terminal,
also on macOS where ``Option+Left`` / ``Option+Right`` are not ``Alt+Left`` / ``Alt+Right`` by default. They are not
configurable (AppCUI has no key code for them) and the status line of the replay always names them. While the
disassembly view of a replay window has the focus, its replay keys (``Alt+Left`` / ``Alt+Right`` / ``Alt+Home`` /
``Alt+End`` by default) are handled by the view, so they no longer move the focus to the panel on that side
(``Alt+Up`` / ``Alt+Down`` still do).

The course keys are bare function keys because a terminal shows only the keys without a modifier on the command
bar. They work only in a window of the course, where they take precedence over a command of the type plugin or a key
of a panel (e.g. the ``F10`` of the PDF *Objects* panel), so the **Keyboard shortcuts** window does not report those
as conflicts; a viewer key on the same key is still a conflict (the viewer handles it first). ``F11`` is not used: Windows Terminal, the Windows console, GNOME Terminal and macOS keep it for
themselves (full screen, show desktop).

The **Course** menu of the menu bar (``Alt+U``) has the same commands without keys: *Problem list (server window)*,
*Course commands of this task* (``F12`` in a task window), *Task requirement* (``F9``), *Submit flag* (``F10``) and
*Score details* (the *Points* button of the Learning window). Closing the last window keeps GView
open on the empty desktop. ``Escape`` there closes GView; in Learning and Evaluation Mode (and always in the browser build)
it asks first, and a second ``Escape`` answers *Cancel*. *File > Exit* (``Shift+Escape``) closes without asking.

Settings file
-------------

Only the changed keys are stored, one section per owner:

.. code-block:: ini

   [Keys.View.Buffer]
   ChangeColumnsCount = Ctrl+F6

   [Keys.Type.PE]
   DigitalSignature = Alt+F9

   [Keys.Generic.Hashes]
   Hashes = None            ; unassigned

   [AppCUI]
   Keyboard.Ctrl = Ctrl
   Keyboard.Alt  = Alt

The sections are ``Keys.GView``, ``Keys.View.<Buffer|Text|Image|Grid|Dissasm|Container|Lexical>``,
``Keys.Type.<plugin>`` and ``Keys.Generic.<plugin>``. Removing a line restores the default key. The ``Command.*``
values of the ``[Type.*]`` and ``[Generic.*]`` sections are the defaults declared by the plugins and should not be
edited. Keys stored by older versions (``Key.*`` values in ``[GView]`` and ``[View.*]``) are still read; they are moved
to the new sections the first time the shortcuts are saved.
