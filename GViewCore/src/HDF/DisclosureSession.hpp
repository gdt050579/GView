#pragma once

// One disclosure process (X, H) -> (K_n, tau_X) per input subject X, with the reason it stopped. The session owns K =
// (Gamma, mu) (AssertionBase), the derivation records, the trace and the incrementally maintained Enabled set; every
// subject extracted from X (and their windows) discloses into the same session.

#include "DisclosureTrace.hpp"
#include "Entailment.hpp"
#include "Interpretation.hpp"
#include "SubjectRegistry.hpp"

namespace GView::HDF
{
enum class StopReason : uint8 { None = 0, Conclusive, ManualStop, NoSelectableActions, PolicyLimit };
std::string_view StopReasonName(StopReason reason);

class DisclosureSession;

// pi: when the process stops by itself. After every transition the session evaluates I on K_i+1 and asks the policy.
//   Conclusive (default): stop as soon as I(K_i) is in Omega_c, i.e. the candidate outcome is conclusive and settled (a
//                         label with settle = exhaustion settles only when Exhausted(Gamma_i): no non-repeatable action is
//                         selectable; a conflict is not a stop: the outcome is Inconclusive)
//   Manual:               never stop by itself (the analyst stops)
//   Exhaustive:           stop (freeze the session) when the exploration is exhausted (stop reason PolicyLimit; it is
//                         NoSelectableActions when nothing at all is selectable)
// Independently of the policy, the loop over A has ended whenever Selectable(Gamma_i) is empty: CurrentStopReason() then
// reports NoSelectableActions without freezing the session, which GView can still extend through transitions outside A
// (observations, items opened by hand).
enum class StoppingPolicyKind : uint8 { Conclusive = 0, Manual, Exhaustive };
std::string_view StoppingPolicyKindName(StoppingPolicyKind kind);
std::optional<StoppingPolicyKind> StoppingPolicyKindFromName(std::string_view name);

// a custom policy: a stop reason stops the process, nullopt lets it continue
struct StoppingPolicyInterface {
    virtual std::optional<StopReason> ShouldStop(const DisclosureSession& session, const InterpretationDecision& decision) const = 0;
    virtual ~StoppingPolicyInterface()                                                                                           = default;
};

struct StoppingPolicy {
    StoppingPolicyKind kind{ StoppingPolicyKind::Conclusive };
    uint32 maxSteps{ 0 };                             // 0 = unlimited (applies when the policy gives no reason)
    const StoppingPolicyInterface* custom{ nullptr }; // replaces kind when set (not owned)
};

// (K_n, tau_X) and the reason the process stopped
struct DisclosureResult {
    KnowledgeState finalState;
    const DisclosureTrace* trace{ nullptr };
    StopReason stopReason{ StopReason::None };
};

enum class StepStatus : uint8 { Executed = 0, Finished, Busy, InvalidAction, NotSelectable, NoExecutor };
std::string_view StepStatusName(StepStatus status);

struct StepResult {
    StepStatus status{ StepStatus::InvalidAction };
    ActionStatus actionStatus{ ActionStatus::Failed };
    uint32 transition{ INVALID_INDEX };
};

// the environment of a session: the tool T (executors) and the observers (Engine at runtime, a fixture in tests)
struct SessionHost {
    virtual ActionExecutorInterface* ExecutorFor(const DisclosureSession& session, GroundActionId beta) = 0;
    virtual void OnTransition([[maybe_unused]] DisclosureSession& session, [[maybe_unused]] uint32 transition)
    {
    }
    virtual void OnSubjectCreated([[maybe_unused]] DisclosureSession& session, [[maybe_unused]] SubjectId subject)
    {
    }
    // runtime drift check: disclosures on this predicate are rejected (arity/sort mismatch between a module and HDF.json)
    virtual bool IsPredicateRejected([[maybe_unused]] PredicateId p) const
    {
        return false;
    }
    virtual ~SessionHost() = default;
};

class DisclosureSession
{
    const uint32 index;
    const Signature& signature;
    const Specification& specification;
    const Interpretation& interpretation;
    ConstantPool& pool;
    SubjectRegistry& registry;
    SessionHost* host;
    StoppingPolicy policy;
    uint32 maxDerived;

    AssertionBase gamma;
    DerivationIndex derivations;
    DisclosureTrace trace;
    GroundActionSet enabled;
    std::vector<uint8> completed; // per beta of enabled
    std::vector<GroundActionId> selectable;
    uint32 pendingCount{ 0 }; // selectable non-repeatable actions a tool can execute (0 <=> Exhausted(Gamma_i))
    uint32 enabledUpTo{ 0 };  // Enabled has been computed for Gamma[0, enabledUpTo)
    uint64 generation{ 0 };

    struct Scope {
        DisclosureTransition transition;
        uint32 nesting{ 0 };
        uint32 premiseOffset{ 0 };
        uint8 premiseCount{ 0 };
        bool open{ false };
        std::vector<AssertionId> raised; // existing assertions re-disclosed with a higher base certainty (closure delta)
    } scope;

    SubjectId root{ INVALID_SUBJECT_ID };
    SubjectId pendingSubject{ INVALID_SUBJECT_ID }; // created by the running step, waiting for its window
    KnowledgeState initialState;                    // Gamma_0
    StopReason stopReason{ StopReason::None };
    InterpretationDecision lastDecision; // I(Gamma_i, tau_X) after the last transition (or the stop)
    bool decisionValid{ false };
    bool stepInProgress{ false };
    bool finished{ false };
    bool groundRulesFired{ false };
    bool hasInitialState{ false };

    bool OpenScope(TransitionKind kind, SubjectId subject, StringId label);
    void CloseScope();
    void AfterTransition(uint32 transitionIndex);
    // pendingCount from the selectable actions and the executors the host has now
    void CountPending();
    void RefreshDecision();
    bool InsertDisclosed(PredicateId p, std::span<const ConstantId> args, StringId expl, double certainty);
    bool ConvertArgs(PredicateId p, std::span<const ArgValue> values, ConstantId* out, std::string& error);

  public:
    DisclosureSession(
          uint32 index,
          const Signature& signature,
          const Specification& specification,
          const Interpretation& interpretation,
          ConstantPool& pool,
          SubjectRegistry& registry,
          SessionHost* host,
          StoppingPolicy policy,
          uint32 maxDerivedPerStep);
    DisclosureSession(const DisclosureSession&)            = delete;
    DisclosureSession& operator=(const DisclosureSession&) = delete;

    // --- subjects ------------------------------------------------------------------------------------------------
    // the input subject X (opens the initial extraction scope; HasName(X, name) and HasContent(X) are part of Init_T(X))
    SubjectId BeginRoot(std::string_view name, bool hasContent);
    // a fresh subject y with ExtractedFrom(y, parent), HasName(y, name) (+ HasContent(y)); requires an open scope
    SubjectId CreateSubject(std::string_view name, SubjectId parent, bool hasContent, bool markPending);
    // a subject opened from parent outside of the pending-subject protocol (the analyst opened an item): opens Init_T(y)
    // (or joins the open transition); close it with EndInitialExtraction
    SubjectId BeginChild(std::string_view name, SubjectId parent, bool hasContent);
    // the subject of the open transition (INVALID_SUBJECT_ID when no scope is open)
    inline SubjectId ScopeSubject() const
    {
        return scope.open ? scope.transition.subject : INVALID_SUBJECT_ID;
    }
    inline SubjectId Root() const
    {
        return root;
    }
    inline SubjectId PendingSubject() const
    {
        return pendingSubject;
    }
    inline void ConsumePendingSubject()
    {
        pendingSubject = INVALID_SUBJECT_ID;
    }
    ConstantId SubjectConstant(SubjectId s) const;
    bool OwnsSubject(SubjectId s) const;

    // --- scopes (transitions that are not selected actions) -----------------------------------------------------
    // Init_T(subject); nested calls inside an open scope are no-ops (the facts join the open transition)
    void BeginInitialExtraction(SubjectId subject);
    void EndInitialExtraction();
    void BeginObservation(SubjectId subject, std::string_view label);
    void EndObservation();
    inline bool IsScopeOpen() const
    {
        return scope.open;
    }

    // --- disclosure ------------------------------------------------------------------------------------------------
    // asserts p(args) about the current scope (a one-call observation is opened when no scope is open) with the direct
    // certainty reported by the tool (in [0, 1]; 1 when the tool reports none); an assertion disclosed again keeps the
    // largest certainty reported for it
    bool Disclose(PredicateId p, std::span<const ArgValue> args, std::string_view explanation, std::string* error = nullptr, double certainty = 1.0);
    bool Disclose(PredicateId p, std::initializer_list<ArgValue> args, std::string_view explanation = {}, std::string* error = nullptr, double certainty = 1.0)
    {
        return Disclose(p, std::span<const ArgValue>(args.begin(), args.size()), explanation, error, certainty);
    }

    // engine-internal: inserts a ground assertion (built-ins allowed) into the open scope, at full certainty
    bool AssertGround(PredicateId p, std::span<const ConstantId> args);

    // --- the disclosure step Gamma_i ->beta_i Gamma_i+1 ---------------------------------------------------------
    StepResult Step(GroundActionId beta, const ActionInput* input = nullptr);
    GroundActionId FindSelectable(ActionId action, std::span<const ConstantId> args) const;
    void Finish(StopReason reason);

    // --- read-only views -------------------------------------------------------------------------------------------
    inline uint32 Index() const
    {
        return index;
    }
    inline const AssertionBase& Gamma() const
    {
        return gamma;
    }
    inline const DerivationIndex& Derivations() const
    {
        return derivations;
    }
    inline const DisclosureTrace& Trace() const
    {
        return trace;
    }
    inline const GroundActionSet& Enabled() const
    {
        return enabled;
    }
    inline std::span<const GroundActionId> Selectable() const
    {
        return selectable;
    }
    // Exhausted(Gamma_i): no non-repeatable action is selectable that a tool can execute (the repeatable ones are left out
    // on purpose, as in the chapter; GView also leaves out the actions no executor can run now, e.g. an action no plugin
    // implements or one that needs the window of a subject that was closed: they could never complete)
    inline bool IsExhausted() const
    {
        return pendingCount == 0;
    }
    // |{ beta in Selectable(Gamma_i) | beta = <a>(..), a non-repeatable, an executor can run beta }|
    inline uint32 PendingCount() const
    {
        return pendingCount;
    }
    // the executors changed outside a transition (a window closed): recount the pending actions and re-interpret K_i
    void RefreshExecutability();
    inline bool IsCompleted(GroundActionId beta) const
    {
        return beta < completed.size() && completed[beta] != 0;
    }
    // K_i = (Gamma_i, mu_i) as a snapshot of the log
    inline KnowledgeState State() const
    {
        return { gamma.Size(), gamma.CertaintyLogSize() };
    }
    inline KnowledgeState InitialState() const
    {
        return initialState;
    }
    inline bool HasInitialState() const
    {
        return hasInitialState;
    }
    inline bool IsFinished() const
    {
        return finished;
    }
    inline bool IsStepInProgress() const
    {
        return stepInProgress;
    }
    // I(Gamma_i, tau_X) evaluated after the last transition and on Finish (Inconclusive / NotEvaluated before the first one)
    inline const InterpretationDecision& LastDecision() const
    {
        return lastDecision;
    }
    inline bool HasDecision() const
    {
        return decisionValid;
    }
    // the reason the session was frozen (None while it accepts transitions)
    inline StopReason GetStopReason() const
    {
        return stopReason;
    }
    // the reason the process stopped as the chapter reads it: the frozen reason, or NoSelectableActions while the loop
    // over A cannot continue (nothing is selectable) although the session is not frozen
    StopReason CurrentStopReason() const;
    inline uint64 Generation() const
    {
        return generation;
    }
    inline const StoppingPolicy& Policy() const
    {
        return policy;
    }
    DisclosureResult Result() const;
    // K_i: the knowledge state after transition t
    KnowledgeState StateAfter(uint32 transition) const;

    inline const Signature& GetSignature() const
    {
        return signature;
    }
    inline const Specification& GetSpecification() const
    {
        return specification;
    }
    inline const Interpretation& GetInterpretation() const
    {
        return interpretation;
    }
    inline const ConstantPool& Pool() const
    {
        return pool;
    }
    inline const SubjectRegistry& Registry() const
    {
        return registry;
    }
    GroundActionView ViewOf(GroundActionId beta) const;
};

} // namespace GView::HDF
