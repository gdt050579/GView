Tutorial editor
===============

*Help > Tutorial* shows a tutorial: a list of steps, each with two lines of text and a drawing of a screen. It is also
shown when GView starts for the first time. *Help > Tutorial editor* creates and changes tutorials and saves them in
``.tutorial`` files.

Editing
-------

The window has the list of steps, the title and the hint of the current step, the two colors used for drawing, and the
canvas of the step (70 columns, 14 rows). ``Tab`` moves between them, ``PageUp`` / ``PageDown`` change the step.

On the canvas:

* The arrows, ``Home`` and ``End`` move the cursor. With ``Shift`` (or by dragging the mouse) they select a rectangle.
* Typing writes with the current colors. ``Enter`` goes to the next row, under the character where the typing started,
  and ``Backspace`` erases the previous character.
* ``Delete`` clears the selection, ``Ctrl+A`` selects the whole canvas.

The commands of the *Draw* menu work on the selection, which is the cell under the cursor when nothing else is selected:

* **Recolor** (``F5``) changes only the colors.
* **Fill with a character** (``F6``) opens a table of characters, for example for lines, arrows and blocks. Typing
  hexadecimal digits there goes to the character with that code.
* **Box** (``F7``) and **Double line box** (``F8``) draw a border on the margins of the selection and keep what is inside.

*Transparent* as text color or background means that a drawing command, or typing, keeps that color of the cell.

The *Step* menu adds, duplicates, deletes and moves steps (a tutorial has 1 to 32) and *Preview the tutorial* (``F9``)
plays the tutorial as *Help > Tutorial* would. The *File* menu opens and saves files (``F2`` saves). GView asks before
changes that are not saved are lost.

These keys are fixed: they are not in the *Keyboard shortcuts* window.

Using a tutorial
----------------

*File > Use as the GView tutorial* writes the tutorial to ``GView.tutorial``, next to ``GView.ini`` (in the browser: in the
home folder, see :doc:`wasm`). *Help > Tutorial* shows that file when it exists and is valid. A file that is not valid is
never used in part: GView says which line is wrong and shows the built-in tutorial.

A ``.tutorial`` file can also be copied there by hand. *File > Restore the built-in tutorial* renames the file to
``GView.tutorial.bak`` (replacing an older one), and *File > Open the tutorial GView shows* opens the current one, for
example to start from the built-in tutorial.

The editor is not available while Learning and Evaluation Mode is in use (a session with a course server, or a course
policy): the text of a tutorial is free, so saving one would be a way to write task content to a file.

File format
-----------

A ``.tutorial`` file is UTF-8 text without a byte order mark, with LF or CRLF line ends, of at most 512 KiB:

..  code-block:: none

    GView-tutorial 1
    size 70 14

    step
    title Welcome to the GView tutorial
    hint You can follow the tutorial using the buttons
    text
    |<70 characters>|        14 rows
    foreground
    |<70 color codes>|       14 rows
    background
    |<70 color codes>|       14 rows

    end

* The first line has the version of the format (``1``) and the second one the size of the canvas, always ``70 14``.
* 1 to 32 steps follow. The lines of a step are all required, in this order. Empty lines are allowed only before
  ``step``, before ``end`` and after it. There are no comments.
* ``title`` and ``hint`` have at most 60 characters after one space, and do not start or end with a space. The word alone
  means an empty text.
* A row has exactly 70 characters between two ``|``, which keep the spaces at its ends visible. A ``|`` can also be one of
  the 70 characters.
* ``foreground`` and ``background`` have the colors of the character at the same place in ``text``:

  ..  code-block:: none

      0 black       4 dark red    8 gray     c red
      1 dark blue   5 magenta     9 blue     d pink
      2 dark green  6 olive       a green    e yellow
      3 teal        7 silver      b aqua     f white

* The allowed characters take one column each: U+0020 - U+007E, U+00A1 - U+024F (without U+00AD), U+2010 - U+2027, U+205E,
  U+20AC, U+2190 - U+22FF (arrows, mathematical operators), U+2302, U+2310, U+2320, U+2321, U+2500 - U+25FF (lines,
  blocks and shapes, without U+25FD and U+25FE) and U+263A - U+263C, U+2640, U+2642, U+2660, U+2663, U+2665, U+2666,
  U+266A, U+266B.

GView always writes the same tutorial as the same bytes, so the changes between two versions of a file are easy to compare.

The built-in tutorial
---------------------

The built-in tutorial is ``GViewCore/src/App/default.tutorial``, embedded in GView when it is built. To change it, open
that file in the editor, save it and build GView again. The unit tests check that it is valid, and its texts.
