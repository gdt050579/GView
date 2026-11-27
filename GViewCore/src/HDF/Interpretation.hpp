#pragma once

// I : K_X -> Omega with Omega = Omega_c u { Inconclusive }. The instantiation declares the conclusive labels
// Omega_c, each with a condition = conjunction of clauses over the certainty mu_n(V(Y)) of the verdict assertions of one
// subject (one assertion per verdict predicate and subject: the uncertainty model already aggregated every derivation):
//   presence  V(Y) present and mu(V(Y)) OP t      absence  no V(Y) present with mu(V(Y)) OP t      OP in { >=, >, <=, < }
// An absence clause also holds when V(Y) is absent (absent is not "present at certainty 0"); it is evaluated by the
// interpretation on K_i, it is not negation in the calculus. The chapter's three steps:
//   1. label(Y) for every Y in Subj_X(Gamma) = { X } u descendants of X along ExtractedFrom: the certainty of
//                 every V(Y) is read, then exactly one label holds -> that label; none -> Inconclusive (no label
//                 satisfied); several -> Inconclusive (conflict). Labels are evaluated in declaration order, no priority.
//   2. cand(K):   the candidate outcome for X, through a replaceable hook. Default: a propagating label (Malicious) holds
//                 for X when it holds for any Y; a non-propagating label (Benign) holds for X when label(X) is that label
//                 and no propagating label holds for any Y; exactly-one rule again. Strict: a non-propagating label also
//                 needs its absence clauses to hold for every Y (e.g. no HasMaliciousness > 0.30 anywhere).
//   3. settled:   cand(K) is conclusive and settle(cand) = immediate or Exhausted(Gamma) (no non-repeatable action is
//                 selectable). I(K) = cand(K) when settled, Inconclusive (provisional) otherwise; the explanation then
//                 reports the candidate, the condition it satisfied and the non-repeatable actions left unexecuted.
// Inconclusive is added by the framework: it has no condition and carries a structured reason; an instantiation may only
// give it a display alias. Nothing here is an assertion rule: the interpretation reads K_n, it never writes it.

#include "AssertionBase.hpp"
#include "Signature.hpp"
#include "SubjectRegistry.hpp"

namespace GView::HDF
{
class ConstantPool;
class Interpretation;

struct Outcome {
    uint8 index{ 0 };
};

// Omega = Omega_c u { Inconclusive }: the conclusive labels in declaration order, then "Inconclusive" (appended by the
// framework when the specification is loaded; it can not be declared)
struct OutcomeSet {
    std::vector<std::string> labels;
    uint8 inconclusiveIndex{ 0 };  // == |Omega_c|; Outcome{ inconclusiveIndex } is Inconclusive
    std::string inconclusiveAlias; // optional display name (e.g. "Unknown"); the semantics never change

    // finds a declared label or "Inconclusive" (not the alias)
    std::optional<uint8> Find(std::string_view label) const;
    inline std::string_view Label(Outcome o) const
    {
        if (o.index == inconclusiveIndex && !inconclusiveAlias.empty())
            return inconclusiveAlias;
        return o.index < labels.size() ? std::string_view(labels[o.index]) : std::string_view("?");
    }
    inline bool IsConclusive(Outcome o) const
    {
        return o.index < inconclusiveIndex;
    }
    inline Outcome Inconclusive() const
    {
        return { inconclusiveIndex };
    }
    inline uint32 ConclusiveCount() const
    {
        return inconclusiveIndex;
    }
};

enum class ComparisonOperator : uint8 { GreaterEqual = 0, Greater, LessEqual, Less };
std::string_view ComparisonOperatorName(ComparisonOperator op);
std::optional<ComparisonOperator> ComparisonOperatorFromName(std::string_view name);

enum class ClauseKind : uint8 { Present = 0, Absent };
struct Clause {
    ClauseKind kind{ ClauseKind::Present };
    PredicateId predicate{ INVALID_PREDICATE_ID };
    ComparisonOperator op{ ComparisonOperator::GreaterEqual };
    double threshold{ 0.0 };
};

// settle : Omega_c -> { immediate, at exhaustion }: Immediate = the candidate is settled as soon as it holds; Exhaustion =
// only when Exhausted(Gamma_i) (no non-repeatable action is selectable: such an action may still disclose the evidence
// an absence clause excludes; the repeatable ones are left out, they would keep the exploration open forever)
enum class SettleMode : uint8 { Immediate = 0, Exhaustion };
std::string_view SettleModeName(SettleMode mode);
std::optional<SettleMode> SettleModeFromName(std::string_view name);

// the condition of one conclusive label: a conjunction of clauses; propagate = the label holds for X when it holds for
// any subject of the provenance tree of X (maliciousness propagates upward, benignity does not)
struct LabelCondition {
    uint8 outcome{ 0 };
    bool propagate{ false };
    SettleMode settle{ SettleMode::Immediate };
    std::vector<Clause> clauses;
};

enum class SubjectAggregationKind : uint8 { Default = 0, Strict };
std::string_view SubjectAggregationKindName(SubjectAggregationKind kind);
std::optional<SubjectAggregationKind> SubjectAggregationKindFromName(std::string_view name);

// ---- results ------------------------------------------------------------------------------------------------------

// mu_n(V(Y)): the certainty of the verdict assertion V(Y); only produced when V(Y) is in Gamma
struct VerdictCertainty {
    PredicateId predicate{ INVALID_PREDICATE_ID };
    double certainty{ 0.0 };
    AssertionId assertion{ INVALID_ASSERTION_ID }; // V(Y) (its DT is the one that attains the certainty)
};

struct ClauseEvaluation {
    uint32 clause{ 0 };
    bool holds{ false };
    bool present{ false };                       // V(Y) is in Gamma
    double certainty{ 0.0 };                     // mu_n(V(Y)) (when present)
    AssertionId witness{ INVALID_ASSERTION_ID }; // V(Y) (INVALID when absent)
};

struct LabelEvaluation {
    uint8 outcome{ 0 };
    bool holds{ false };
    int32 firstFailedClause{ -1 }; // -1: every clause holds
    std::vector<ClauseEvaluation> clauses;
};

// Provisional: the candidate outcome cand(K) is conclusive but not settled (the exploration it requires is incomplete)
enum class InconclusiveReason : uint8 { None = 0, NoLabelSatisfied, Conflict, NotEvaluated, Provisional };
std::string_view InconclusiveReasonName(InconclusiveReason reason);

// label(Y)
struct SubjectDecision {
    SubjectId subject{ INVALID_SUBJECT_ID };
    Outcome outcome;
    InconclusiveReason reason{ InconclusiveReason::NotEvaluated };
    std::vector<LabelEvaluation> labels;       // one per label condition, in declaration order
    std::vector<VerdictCertainty> certainties; // one per verdict predicate whose assertion about Y is present

    const VerdictCertainty* FindCertainty(PredicateId p) const;
    const LabelEvaluation* FindLabel(uint8 outcome) const;
};

// I(K_i)
struct InterpretationDecision {
    Outcome outcome;                                               // I(K_i)
    InconclusiveReason reason{ InconclusiveReason::NotEvaluated }; // why outcome is Inconclusive (None when conclusive)
    bool conclusive{ false };                                      // outcome in Omega_c (<=> settled)
    bool settled{ false };                                         // settled(K_i): cand conclusive and its settle policy met
    Outcome candidate;                                             // cand(K_i), the label before the settlement check
    SettleMode settle{ SettleMode::Immediate };                    // settle(cand) when cand is conclusive
    uint32 pendingCount{ 0 };                                      // selectable non-repeatable actions of K_i (0 <=> Exhausted(Gamma_i))
    static constexpr uint8 NO_LABEL = 0xFF;
    uint8 blockedLabel{ NO_LABEL };           // strict aggregation: the label of X blocked by the absence clause failed on `deciding`
    SubjectId input{ INVALID_SUBJECT_ID };    // X
    SubjectId deciding{ INVALID_SUBJECT_ID }; // the Y whose per-subject outcome decided (== input when not propagated)
    std::vector<SubjectId> provenancePath;    // deciding -> ... -> input
    std::vector<SubjectDecision> subjects;    // X first, then its descendants in pre-order
    std::vector<uint8> conflictingLabels;     // the labels in conflict (reason == Conflict)

    const SubjectDecision* FindSubject(SubjectId s) const;
};

// the replaceable aggregation over subjects(X); subjects[0] is label(X), the rest are the descendants in pre-order. It
// fills outcome, reason, conclusive, deciding and conflictingLabels of out (Interpret sets the rest).
struct SubjectAggregationInterface {
    virtual void Aggregate(
          const Interpretation& interpretation,
          const SubjectRegistry& registry,
          SubjectId input,
          std::span<const SubjectDecision> subjects,
          InterpretationDecision& out) const = 0;
    virtual ~SubjectAggregationInterface()   = default;
};

// propagating labels hold for X when they hold for any Y (the first Y in pre-order decides); non-propagating labels hold
// for X when label(X) is that label and no propagating label holds; then the exactly-one rule
class DefaultSubjectAggregation : public SubjectAggregationInterface
{
  protected:
    // strict: a non-propagating label is also blocked when any Y != X fails one of its absence clauses
    void Run(const Interpretation& interpretation, std::span<const SubjectDecision> subjects, InterpretationDecision& out, bool strict) const;

  public:
    void Aggregate(
          const Interpretation& interpretation,
          const SubjectRegistry& registry,
          SubjectId input,
          std::span<const SubjectDecision> subjects,
          InterpretationDecision& out) const override;
};

class StrictSubjectAggregation : public DefaultSubjectAggregation
{
  public:
    void Aggregate(
          const Interpretation& interpretation,
          const SubjectRegistry& registry,
          SubjectId input,
          std::span<const SubjectDecision> subjects,
          InterpretationDecision& out) const override;
};

class Interpretation
{
  public:
    OutcomeSet outcomes;
    std::vector<PredicateId> verdictPredicates; // V: the only predicates the interpretation reads
    std::vector<LabelCondition> labels;         // at most one condition per conclusive outcome, in declaration order
    SubjectAggregationKind aggregation{ SubjectAggregationKind::Default };

    // Omega = { Inconclusive }, no labels (HDF.json without an interpretation section)
    void SetDefault();
    static bool Compare(ComparisonOperator op, double certainty, double value);
    const LabelCondition* ConditionOf(uint8 outcome) const;
    // the hook selected by `aggregation`
    const SubjectAggregationInterface& DefaultHook() const;

    // label(Y)
    SubjectDecision InterpretSubject(const AssertionBase& gamma, const Signature& signature, const ConstantPool& pool, SubjectId y, ConstantId yConstant) const;
    // I(K) for the input subject x over its provenance tree (x and its descendants); hook == nullptr: the hook of
    // `aggregation`. pendingCount = the selectable non-repeatable actions of the session (Exhausted(Gamma) <=> 0)
    InterpretationDecision Interpret(
          const AssertionBase& gamma,
          const Signature& signature,
          const ConstantPool& pool,
          const SubjectRegistry& registry,
          SubjectId x,
          uint32 pendingCount,
          const SubjectAggregationInterface* hook = nullptr) const;
    // Inconclusive / NotEvaluated for x (the decision of a session that has not been interpreted yet)
    InterpretationDecision NotEvaluated(SubjectId x) const;
};

} // namespace GView::HDF
