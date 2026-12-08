GView use in education
======================

This page describes how GView can be used in educational settings for learning and
evaluation, including the Learning and Evaluation Mode (built on :doc:`security`),
the typical workflow, and security considerations. The exact protocol, data formats and
enforcement points are documented in :doc:`learning_mode_protocol`.

Use case
--------

Step-by-step workflow
~~~~~~~~~~~~~~~~~~~~~

**Step 1: Launch GView and connect to the course server.**

The student launches GView, selects *Course > Problem list* (or presses ``F12`` with no window
open; *Options > Learning and Evaluation Mode* opens the same window; or
starts ``GView learn <connectionString>``) and pastes the connection string received from
the teacher. With the browser build, the course page can do this step for the student: its
*Open GView in the browser* button opens GView already connected, through a one-time launch code
(:doc:`wasm`, *Opening GView from a course page*). The connection string contains the student's secret access token, the server
address and the public key used to verify policies. GView connects over verified TLS; if
the server accepts the token, it returns a policy (JSON) signed with Ed25519.

**Step 2: Load and apply the policy in GView.**

After the policy is received, GView verifies its signature, the student binding and its
validity window before applying it (a policy that does not verify is refused and nothing is
restricted or unlocked). Features that are disabled by the policy become unusable (e.g., save,
copy, export) and plugins outside the whitelist become unavailable; blocked actions show a
"Blocked by course policy" notice. The window shows the policy, its remaining time, the
storage mode and whether screen protection could be applied on this platform. From this point on, the student works in a
controlled environment that allows a fair evaluation of their skills. The features
needed for the student to perform the analysis remain accessible, so their
workflow is not impacted.

**Step 3: Request a task.**

The window lists the published **weeks**; each week contains **problems** (graded tasks,
with current points and the student's attempts) and **resources** (files, text notes and
links shared by the teacher). Disabled weeks and items are never shown. *Details* shows the
description, word wrapped to the window (the description may be one long paragraph per
language); *Open* (or Enter) downloads the selected item.

Once a problem is open, its description stays at hand. The first row of the disassembly view
is the ``REQ:`` banner (in every window of the problem: the student's, the teacher's solution
and its replay): the description on one line, cut with ``...``; hovering it shows all of it in
a tooltip and a click opens it in a window of its own, word wrapped. ``F9`` opens the same
window, and *Task requirement* in the ``F12`` *Course* menu (the second row, every window)
reaches it from the views that keep ``F9`` for themselves (buffer, lexical).

The newest week is listed first; the *Weeks: newest first* / *Weeks: oldest first* button
(``Alt+K``) switches the order. GView remembers the order and the weeks the student folded,
per course server and per student (the ``[LearningCourse.<server>.<key>]`` section of
``GView.ini``: the order, and for each folded week its id and a hash of its content; the key
is a hash of the access token, not the token). When the teacher changes a week the student
has folded (its description, or a problem or resource added, removed or changed), the week is
marked ``[updated]`` and the line above the list names it, until the student unfolds it. The
changes are seen when the catalogue is loaded: at connect and with *Refresh*. Typing in the
list searches it and unfolds the weeks where something matches; those weeks then count as
unfolded.

Typically this is binary executable files (e.g., PE files). Depending on the policy and the
item, the content is either kept in memory only (encrypted in transit, decrypted into locked
memory, never written to disk) or saved to a folder chosen by the student and opened from
there. In both cases its SHA-256 is verified. When something went wrong with a task file saved to
disk, *Reset the task file to the original* (the last row of the ``F12`` *Course* menu of the task
window) downloads it again, replaces the local copy and reopens it. The work saved to the course
stays (unsaved work is offered to be saved first); the local names and comments stay too when the
policy allows the local cache and the change to the file did not touch the code.

**Resume where you left off.** When the page reloads or GView crashes, the next connection
offers to reopen the task the student was in (after a lost connection the task window simply stays
open): "Continue <problem> where you
left off?" (*Continue*, *Continue always* to reopen without asking next time, *Not now*). It
opens in the same viewer at the same place; for task files on disk, the names and comments not yet
saved to the course come back too (for a task kept in memory only, just the place: nothing derived
from its content is kept). Closing the task window, leaving GView or ending the session on purpose,
and solving the task, forget it. :doc:`learning_mode_protocol` has the details.

**Step 4: Perform the analysis.**

The student follows the usual process used in laboratories. First, the student
inspects the raw bytes from a binary perspective using the Buffer Viewer. This
helps get a bigger picture and understand the global structure and the kind of data
involved.

If working with an executable file, the student then analyzes the content using the
Disassembly Viewer to observe the disassembled code. The student can follow jump and
call instructions to see control flow and destinations. To keep track of
information, they can add comments to the code.

In an example scenario, the requirement might be to identify the value of the third
variable from the stack. Upon inspection, the student can determine that the
correct value is 3.

**Taking notes (when the course offers course notes).**

While analysing, the student can keep notes: *Notes* in the Learning window, or Ctrl+F11
(*AddNote*) in a task window opened from the catalogue, which opens the note of that task (or
starts one). The Notes window has two lists:

* **My notes** - the student's private notes, kept by the course server and shown only to
  their author. Each note has a title, a plain-text body (handy for assembly snippets) and a
  scope: general, or one week, problem or resource (preselected to the open task; the notes of
  the open task are listed first). Notes are saved automatically about two seconds after the
  last keystroke, when the window closes and when the session ends; the status line shows
  *Saved*, *Unsaved changes*, *Saving...* or, after a network problem, *retrying* - the text is
  kept and sent again. If the same note was changed elsewhere in the meantime (another computer),
  the server version is kept and the student's text is saved as a new note "... (local copy)".
  *End session* warns if some note text could not be sent yet.
* **Course notes** - notes written by the teachers for everyone or for one lab group, grouped by
  week and task (the open task first). Students read them; course staff see *New course note*,
  *Save course note* and *Delete course note* and can set the audience, the order and whether a
  note is shown.

When the teacher turns notes off (for example during an exam), the Notes window is not
available and GView says "Course notes are disabled by your teacher". Note text is only ever
sent to the course server: GView never writes it to disk and never puts it in telemetry (which
only counts that a note was started). Outside Learning mode, Ctrl+F11 keeps adding the usual
local note to the window.

**Saving the work and continuing on another computer (when the course keeps course work).**

The names, comments, variables and collapsible zones the student adds in the disassembly, and
the *replay journal* of how they got there (the lines visited, the jumps followed, the edits),
can be saved on the course server: *Course* (F12) in the task window, then *Save work
to course*. The dialog shows what is sent and its size; *Include replay journal* is checked by
default. Only these changes are sent, never the task file or the local disassembly cache.
The journal also notes the pauses - *idle* when there was no key or mouse input in the
disassembly view for a minute or more (the student may have been working elsewhere), *session*
when the work continued in a new window - so a teacher can tell a gap spent working from a
break. A teacher's published solution never contains these notes.
Closing a task window with changes that are not on the server asks *Save and close*,
*Close without saving* or *Cancel*.

On another computer, opening the task from the Learning window offers to load the saved work
(when the window is still empty); *Open with work* loads it directly, and *Resume work from
course* in the *Course* menu adds it to a window that already has annotations (where both have
a name or a comment, the saved one wins; nothing is deleted). If the same work was saved from
another computer in the meantime, GView says when, and the student chooses: keep the server
copy (it is loaded into the window) or overwrite it. The *Course* column of the Learning window
shows when the work was last saved.

**Comparing with the teacher's solution and replaying it.**

When the teacher publishes a solution of a problem (for everyone or for one lab group), the
*Course* column says *solution* (or *solution+replay*) and the *Course* menu offers:

* *Compare with the teacher's solution* - a second, read-only window of the same task with the
  teacher's names and comments, tiled next to the student's window (the student's window on the
  left keeps the focus). It never changes the student's files or disassembly cache.
* *Replay the teacher's solution* - a read-only window that starts without the teacher's
  annotations and replays the teacher's steps: ``]`` / ``[`` one step forward / back, ``}`` /
  ``{`` to the end / start (these work on every terminal, also on macOS), or ``Alt+Right`` /
  ``Alt+Left`` and ``Alt+End`` / ``Alt+Home`` (the command bar shows *Forward*, *Back*, *To end*,
  *To start*). The status line names the keys and says which step is shown, e.g. "Replay 12/57
  ([ ] step, { } start / end): rename 0x401080 sub_401080 -> decrypt".

*Open solution* in the Learning window opens the same window on its own. Course staff publish a
solution from their own task window (*Course* > *Publish solution...*: audience, with or
without the replay) and can first remove steps from the journal with *Edit replay journal...*
(delete a step, delete the visits before a step, compact the visits).

**Step 5: Submit the solution.**

The student submits the solution directly from GView (*Submit flag* in the catalogue, or
F10 in the task window), optionally - or, if the course requires it, mandatorily -
together with a short explanation of the reasoning:

* If the solution is wrong, the server returns a failure response, and the student
  can try again.
* If the solution is correct, the server returns a success response and the number
  of points assigned for that task.
* *Points* in the Learning window (also *Course* > *Score details*, and the ``F12`` *Course*
  menu of a task window) lists the student's points per problem, grouped by week: solved,
  attempted or not started, the attempts, the points received, the maximum and what an
  unsolved problem is worth now, with a subtotal per week. When the course server offers
  score details (``GetScore``), the list also has the problems of the weeks that are no longer
  visible and the teacher's manual adjustments, and the total is fully explained; otherwise
  it shows the visible weeks and names the rest of the total *Other points*.
* If the network fails, *Retry* resends the same submission (same submission id), so a
  retry is never counted as an extra attempt.
* When the course policy asks for it (``submission.attachWork``), the student's work in the
  task (annotations and the replay journal) goes with every submission, so the teacher sees
  how each answer was reached next to it on the course website; the dialog says so before
  *Submit* is pressed, and a submission is never refused because of it.

This immediate feedback lets students receive grading instantly, without waiting for
human evaluation and intervention.

**Step 6: Send telemetry.**

When the policy enables it, telemetry is sent to the server in the background. It is used
for course improvement only. No invasive data is collected: GView records that an action
happened (a followed jump, a comment added, a viewer opened) but never comment text, labels,
notes, clipboard content, keystrokes or files outside the course. In this use case, the
focus is on the following metrics:

* time to solve;
* number of attempts;
* feature usage of GView.

Why this use case is important in education
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

One main advantage of this approach is that it supports both learning and
evaluation in the same way. During labs, students learn to use GView and its
features (e.g., following jumps, annotating code) and gain confidence. Because the
same process is used for evaluation, when the evaluation starts we can measure
reverse engineering skills rather than tool setup skills.

Telemetry is useful from a teaching perspective. We monitor whether features are
used and how often. If some features are not used, this can mean one of three
things:

1. The feature was not properly explained.
2. The student is not yet familiar with it.
3. The student prefers not to use it (e.g., personal preference).

This information helps improve the entire course. Depending on how students behave
in certain situations, we can see which topics need clearer explanations, which
tasks are confusing, or which GView features need better integration in the
learning workflow. We also track whether the tool reaches invalid states (e.g.,
crashes). In this way, we can better understand where students struggle and where
support is needed, even when that is not explicitly communicated to the teachers.

Security and limitations
-------------------------

The Learning and Evaluation Mode is designed to reduce the risk of leakage, improve
fairness, and make cheating harder during evaluation, but it cannot achieve that
perfectly.

The mode provides a secure way to send tasks and receive metrics and responses over
a secured network connection. Leaking binaries is harder when they are kept in
secured memory only (not on disk). This is reinforced by disabling copy, save, and
export. On Windows, the screen is protected from screenshots.

However, students can still bypass these protections: for example, by taking a
photo of the screen with a phone, typing the content manually into another
application, patching GView (since it is open source), or using an external tool.

We treat the Learning and Evaluation Mode as a best-effort protection that
substantially raises the effort required to cheat, rather than as a perfect
solution. In an educational environment, students might be tempted to copy
binaries to use other tools or to share them. The goal is to reduce easy access
without making the tool so restrictive that students fight the tool instead of
working with it.
