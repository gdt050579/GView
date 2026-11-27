#pragma once

// E: the explanation of an outcome. Conclusive: the label, per clause of the winning condition the satisfying verdict
// assertion (its certainty and the DT that attains it, with the strength of every rule and the certainty of every premise
// on it) or the statement that no such assertion exists, the per-subject outcomes of X and of the deciding Y, the
// provenance path X -> .. -> Y. Inconclusive: the reason (no label satisfied: the first failed clause of every label;
// conflict: the labels in conflict; provisional: the candidate outcome, the condition it satisfied and the non-repeatable
// actions not executed) and the core-level stop reason. A leaf of a DT (a directly disclosed assertion) is shown with its
// action provenance (the action that reported it, the step, the assertions that enabled the action), next to the tree.
// Rendered by ExplanationFormatter; denotations den(gamma) / den(beta) are rendered from the templates of the signature.

#include "DisclosureSession.hpp"
#include "Interpretation.hpp"

namespace GView::HDF
{
class Denotation
{
  public:
    // a constant as text: subjects by name, strings as-is, reals with %.2f
    static std::string Constant(const ConstantPool& pool, const SubjectRegistry& registry, ConstantId c);
    static std::string Render(
          const DenotationTemplate& den,
          std::string_view symbolName,
          std::span<const ConstantId> args,
          const ConstantPool& pool,
          const SubjectRegistry& registry);
    // den(gamma) (falls back to "P(c1, .., ck)" when the predicate has no denotation)
    static std::string Assertion(const DisclosureSession& session, AssertionId id);
    // "P(c1, .., ck)"
    static std::string Atom(const DisclosureSession& session, AssertionId id);
    // den(beta)
    static std::string Action(const DisclosureSession& session, GroundActionId beta);
    // "<a>(c1, .., ck)"
    static std::string ActionAtom(const DisclosureSession& session, GroundActionId beta);
    // where an assertion comes from: "rule R (strength 0.75)", "action <a>(..) (step i)", "initial extraction", ...
    static std::string Source(const DisclosureSession& session, AssertionId id);
    // " @ 0.75" when the certainty of the assertion is below 1, "" otherwise (the views omit full certainty)
    static std::string CertaintySuffix(const DisclosureSession& session, AssertionId id);
    // " @ 0.75" for a reported (base) certainty below 1, "" otherwise
    static std::string CertaintySuffix(double certainty);
};

struct Explanation {
    const DisclosureSession* session{ nullptr };
    SubjectId root{ INVALID_SUBJECT_ID };
    InterpretationDecision decision;
    std::string outcome;
    // one DT per present clause of the winning label (the candidate when provisional) of the deciding subject
    std::vector<std::pair<AssertionId, DerivationTree>> witnesses;
    StopReason stopReason{ StopReason::None };
    KnowledgeState finalState;

    static Explanation Build(const DisclosureSession& session, const Interpretation& interpretation, SubjectId root);
};

class ExplanationFormatter
{
  public:
    static std::string ToMarkdown(const Explanation& explanation, const Interpretation& interpretation);
    // indented textual DT: one line per node with den(gamma), the atom, its certainty and its source
    static std::string DerivationTreeText(const DisclosureSession& session, const DerivationTree& tree);
    // the interpretation step: label of X (and of the deciding Y), then one line per clause of the winning condition
    // ("HasMaliciousness(Y) @ 0.75 >= 0.70 [holds]"), or the reason of Inconclusive
    static std::string InterpretationStep(const Explanation& explanation, const Interpretation& interpretation);
    // one clause of a label evaluated for one subject
    static std::string ClauseText(
          const DisclosureSession& session,
          const Interpretation& interpretation,
          const SubjectDecision& subject,
          const Clause& clause,
          const ClauseEvaluation& eval);
    // "Malicious (conclusive, via payload.exe)", "Inconclusive (no label satisfied)", "Inconclusive (conflict: Malicious, Benign)",
    // "Inconclusive (provisional Benign: settles at exhaustion, 2 non-repeatable action(s) not executed)"
    static std::string DecisionSummary(const InterpretationDecision& decision, const Interpretation& interpretation, const SubjectRegistry& registry);
    // | step | beta_i | Gamma_beta_i | |Gamma_i+1| | table of the trace (markdown)
    static std::string TraceTable(const DisclosureSession& session);
};

} // namespace GView::HDF
