#pragma once

// "Resume where I left off" (Learning and Evaluation Mode, LearningResume.cpp): the checkpoint and the local draft of the task
// window the student works in, and the events that forget them.

#include "Internal.hpp"
#include "Learning/ResumeState.hpp"

#include <optional>
#include <string_view>

namespace GView::App::Resume
{
// every frame of the desktop: the checkpoint (about 2 s after the place stopped changing) and the draft of the focused task
// window (task files on disk, at most every few seconds)
bool OnFrame();
// the page is being hidden (web build: a reload may follow): what is pending is written now
void OnPageHidden();

// the records of the student of the current session
std::optional<GView::Security::Learning::ResumeCheckpoint> LoadCheckpoint();
void ClearCheckpoint();
std::optional<GView::Security::Learning::ResumeDraft> LoadDraft(std::string_view item);
void ClearDraft(std::string_view item);
// the student kept the draft over newer server work: the draft now starts from that work (the question is not asked again)
void RebaseDraft(std::string_view item, uint64 serverWorkSavedAt);
// the student put off the choice about the draft (Cancel): it is kept as it is - the open window does not overwrite it -
// and offered again the next time the task is opened
void HoldDraft(std::string_view item);

// a task window of the item was opened from the list: a checkpoint is kept for it again, a held draft is offered again
void OnTaskOpened(std::string_view item);
// the student left on purpose: no reopening after a reload (not even while a window of the item stays open). The draft of the
// annotations stays until Save work to course.
void OnTaskWindowClosedByUser(const GView::Object* obj); // the close button / Close of a task window
void OnLeftOnPurpose();                                  // File > Exit, Escape on the empty desktop, End session
void OnFlagCorrect(std::string_view item);               // the task is solved
void OnWorkSaved(std::string_view item);                 // Save work to course succeeded: the draft is dropped

// Ask (the default) or Automatic, per course server and student
GView::Security::Learning::ResumeMode GetMode();
void SetMode(GView::Security::Learning::ResumeMode mode);
} // namespace GView::App::Resume
