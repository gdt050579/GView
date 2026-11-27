#pragma once

// The disclosure trace tau_X = (b_0, K_0) -e_0-> (b_1, K_1) -e_1-> ... (b_n, K_n), K_i = (Gamma_i, mu_i) = Fix(b_i). The step
// record e_i = (beta_i, b_beta_i, st_i) is a transition: the selected action, the status, and the range of `reports` that holds
// every assertion the execution returned with its base certainty (also those that were already known). Knowledge states
// are prefixes of the append-only AssertionBase (assertions and certainty log), so a transition stores index ranges:
//   [reportBegin, reportEnd)             - b_beta_i: every report of the execution (DisclosureTrace::reports)
//   [fromCount, disclosedBegin)          - empty (kept for the formal reading: Gamma_i = [0, fromCount))
//   [disclosedBegin, disclosedEnd)       - the assertions of Gamma_beta that were new
//   completionAssertion                  - D_beta = { Done_a(c1..ck) } (successful non-repeatable actions only)
//   [disclosedEnd(+1), toCount)          - what Fix(b) derived; Gamma_i+1 = [0, toCount)
//   [certaintyLogFrom, certaintyLogTo)   - the certainty raises of existing assertions (a stronger report or a better
//                                          derivation); mu_i+1 = the certainties after certaintyLogTo entries

#include "Term.hpp"

#include <span>
#include <vector>

namespace GView::HDF
{
// K_i = (Gamma_i, mu_i) as a snapshot of the log (8 bytes)
struct KnowledgeState {
    uint32 assertionCount{ 0 };    // Gamma_i = AssertionBase[0, assertionCount)
    uint32 certaintyLogCount{ 0 }; // mu_i = AssertionBase::CertaintyAt(., certaintyLogCount)
};

// one assertion returned by an execution, with the base certainty it was reported at (an element of b_beta)
struct BaseReport {
    AssertionId assertion{ INVALID_ASSERTION_ID };
    double certainty{ 1.0 };
};

enum class TransitionKind : uint8 {
    InitialExtraction = 0, // Init_T(X): what the type plugin disclosed when the subject was opened
    Action            = 1, // the execution of a selected ground action beta_i
    Observation       = 2, // facts produced by a tool operation that is not an HDF action (plugin command, Disclose)
};
std::string_view TransitionKindName(TransitionKind kind);

struct DisclosureTransition {
    TransitionKind kind{ TransitionKind::InitialExtraction };
    ActionStatus status{ ActionStatus::Success };
    uint8 closureIncomplete{ 0 }; // MAX_DERIVED_PER_STEP was reached while closing this transition
    uint8 reserved{ 0 };
    SubjectId subject{ INVALID_SUBJECT_ID };           // the subject of an initial extraction / observation, beta's subject otherwise
    GroundActionId action{ INVALID_GROUND_ACTION_ID }; // beta_i (id in the session's GroundActionSet)
    StringId label{ EMPTY_STRING_ID };                 // observation label
    uint32 fromCount{ 0 };
    uint32 disclosedBegin{ 0 };
    uint32 disclosedEnd{ 0 };
    AssertionId completionAssertion{ INVALID_ASSERTION_ID };
    uint32 toCount{ 0 };
    uint32 certaintyLogFrom{ 0 };
    uint32 certaintyLogTo{ 0 };
    uint32 reportBegin{ 0 }; // b_beta_i = DisclosureTrace::reports[reportBegin, reportEnd)
    uint32 reportEnd{ 0 };
    int64 timestamp{ 0 }; // milliseconds since the epoch
};
static_assert(sizeof(DisclosureTransition) == 64, "DisclosureTransition layout changed");

class DisclosureTrace
{
  public:
    std::vector<DisclosureTransition> transitions;
    std::vector<BaseReport> reports; // the b_beta of every transition, in disclosure order

    inline uint32 Size() const
    {
        return static_cast<uint32>(transitions.size());
    }
    // number of executed ground actions (the n of beta_0 .. beta_n-1)
    uint32 ActionCount() const;
    // the step index i of transition t (only meaningful for kind == Action)
    uint32 StepIndex(uint32 transition) const;
    // b_beta of transition t: every assertion its execution (or extraction / observation) returned, with its base certainty
    std::span<const BaseReport> Reports(const DisclosureTransition& t) const
    {
        return { reports.data() + t.reportBegin, t.reportEnd - t.reportBegin };
    }
};

} // namespace GView::HDF
