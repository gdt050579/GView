#include "Explanation.hpp"

#include <algorithm>
#include <cstdio>
#include <unordered_set>

namespace GView::HDF
{
namespace
{
    std::string Number(double value)
    {
        char text[64];
        snprintf(text, sizeof(text), "%.2f", value);
        return text;
    }
} // namespace

std::string Denotation::Constant(const ConstantPool& pool, const SubjectRegistry& registry, ConstantId c)
{
    if (pool.IsValid(c) && pool.Kind(c) == SortKind::Subject) {
        const auto s = pool.AsSubject(c);
        if (registry.IsValid(s) && !registry.Get(s).name.empty())
            return registry.Get(s).name;
    }
    return pool.Format(c, false);
}

std::string Denotation::Render(
      const DenotationTemplate& den, std::string_view symbolName, std::span<const ConstantId> args, const ConstantPool& pool, const SubjectRegistry& registry)
{
    std::string result;
    if (den.Empty()) {
        result.append(symbolName);
        result.push_back('(');
        for (size_t i = 0; i < args.size(); i++) {
            if (i > 0)
                result.append(", ");
            result.append(Constant(pool, registry, args[i]));
        }
        result.push_back(')');
        return result;
    }
    for (const auto& piece : den.pieces) {
        if (piece.argument < 0)
            result.append(den.text, piece.offset, piece.length);
        else if (static_cast<size_t>(piece.argument) < args.size())
            result.append(Constant(pool, registry, args[piece.argument]));
    }
    return result;
}

std::string Denotation::Assertion(const DisclosureSession& session, AssertionId id)
{
    const auto& gamma = session.Gamma();
    if (id >= gamma.Size())
        return "?";
    const auto& symbol = session.GetSignature().predicates.Get(gamma.Predicate(id));
    return Render(symbol.denotation, symbol.name, gamma.Args(id), session.Pool(), session.Registry());
}

std::string Denotation::Atom(const DisclosureSession& session, AssertionId id)
{
    const auto& gamma = session.Gamma();
    if (id >= gamma.Size())
        return "?";
    const auto& symbol = session.GetSignature().predicates.Get(gamma.Predicate(id));
    return Render(DenotationTemplate{}, symbol.name, gamma.Args(id), session.Pool(), session.Registry());
}

std::string Denotation::Action(const DisclosureSession& session, GroundActionId beta)
{
    const auto& enabled = session.Enabled();
    if (beta >= enabled.Size())
        return "?";
    const auto& symbol = session.GetSignature().actions.Get(enabled.Get(beta).action);
    return Render(symbol.denotation, symbol.name, enabled.Args(beta), session.Pool(), session.Registry());
}

std::string Denotation::ActionAtom(const DisclosureSession& session, GroundActionId beta)
{
    const auto& enabled = session.Enabled();
    if (beta >= enabled.Size())
        return "?";
    const auto& symbol = session.GetSignature().actions.Get(enabled.Get(beta).action);
    std::string result = "<" + symbol.name + ">";
    result += Render(DenotationTemplate{}, "", enabled.Args(beta), session.Pool(), session.Registry());
    return result;
}

std::string Denotation::Source(const DisclosureSession& session, AssertionId id)
{
    const auto& dt = session.Derivations();
    if (id >= dt.Size())
        return "?";
    const auto& record = dt.Get(id);
    switch (record.kind) {
    case DerivationKind::InitialExtraction:
        return "initial extraction";
    case DerivationKind::Observation:
        return "observation '" + std::string(session.Pool().Strings().Get(record.ruleOrAction)) + "'";
    case DerivationKind::Rule: {
        const auto& rules = session.GetSpecification().assertionRules;
        if (record.ruleOrAction >= rules.size())
            return "rule ?";
        const auto& rule = rules[record.ruleOrAction];
        return "rule " + rule.name + (rule.strength < 1.0 ? " (strength " + Number(rule.strength) + ")" : std::string());
    }
    case DerivationKind::Action:
    case DerivationKind::Completion: {
        std::string text = record.kind == DerivationKind::Action ? "disclosed by " : "completion of ";
        text += ActionAtom(session, record.ruleOrAction);
        if (record.transition < session.Trace().Size())
            text += " (step " + std::to_string(session.Trace().StepIndex(record.transition)) + ")";
        return text;
    }
    }
    return "?";
}

std::string Denotation::CertaintySuffix(const DisclosureSession& session, AssertionId id)
{
    if (id >= session.Gamma().Size() || session.Gamma().Certainty(id) >= 1.0)
        return {};
    return CertaintySuffix(session.Gamma().Certainty(id));
}

std::string Denotation::CertaintySuffix(double certainty)
{
    return certainty < 1.0 ? " @ " + Number(certainty) : std::string();
}

Explanation Explanation::Build(const DisclosureSession& session, const Interpretation& interpretation, SubjectId root)
{
    Explanation e;
    e.session    = &session;
    e.root       = root;
    e.decision   = interpretation.Interpret(session.Gamma(), session.GetSignature(), session.Pool(), session.Registry(), root, session.PendingCount());
    e.outcome    = std::string(interpretation.outcomes.Label(e.decision.outcome));
    e.stopReason = session.CurrentStopReason();
    e.finalState = session.State();
    const bool provisional = e.decision.reason == InconclusiveReason::Provisional;
    if (!e.decision.conclusive && !provisional)
        return e;
    // the witnesses: the verdict assertion of every present clause of the winning label (the candidate outcome when it
    // is provisional), for the deciding subject
    const uint8 winner    = e.decision.candidate.index;
    const auto* deciding  = e.decision.FindSubject(e.decision.deciding);
    const auto* condition = interpretation.ConditionOf(winner);
    const auto* label     = deciding ? deciding->FindLabel(winner) : nullptr;
    if (!condition || !label)
        return e;
    for (const auto& eval : label->clauses) {
        if (eval.clause >= condition->clauses.size() || condition->clauses[eval.clause].kind != ClauseKind::Present)
            continue;
        if (!eval.present || eval.witness >= session.Gamma().Size())
            continue;
        bool known = false;
        for (const auto& [a, tree] : e.witnesses)
            known |= a == eval.witness;
        if (!known)
            e.witnesses.emplace_back(eval.witness, DerivationTree::Build(session.Derivations(), eval.witness));
    }
    return e;
}

std::string ExplanationFormatter::DerivationTreeText(const DisclosureSession& session, const DerivationTree& tree)
{
    std::string text;
    for (const auto& node : tree.nodes) {
        text.append(static_cast<size_t>(node.depth) * 2, ' ');
        text.append("- ");
        text.append(Denotation::Assertion(session, node.assertion));
        text.append("   [");
        text.append(Denotation::Atom(session, node.assertion));
        text.append(" @ ");
        text.append(Number(session.Gamma().Certainty(node.assertion)));
        text.append("; ");
        text.append(Denotation::Source(session, node.assertion));
        const auto& record = session.Derivations().Get(node.assertion);
        if (record.kind == DerivationKind::Action && record.premiseCount > 0) {
            // the action provenance of the leaf (kept next to the tree: enabling premises pass no certainty)
            text.append("; enabled by ");
            bool first = true;
            for (const auto premise : session.Derivations().Premises(record)) {
                text.append(first ? "" : ", ");
                text.append(Denotation::Atom(session, premise));
                first = false;
            }
        }
        text.append(node.repeated ? "; derivation shown above]\n" : "]\n");
    }
    if (tree.truncated)
        text.append("  ... (derivation tree truncated)\n");
    return text;
}

namespace
{
    constexpr size_t MAX_SUBJECTS_SHOWN = 32;
    constexpr size_t MAX_ACTIONS_SHOWN  = 32;

    std::string SubjectName(const SubjectRegistry& registry, SubjectId s)
    {
        return registry.IsValid(s) ? registry.Get(s).name : std::string("?");
    }

    // "w (x) s1 (x) .. (x) sn = min(w, s1, .., sn) = s": how the certainty of a rule-derived assertion was composed
    std::string Composition(const DisclosureSession& session, AssertionId a)
    {
        const auto& record = session.Derivations().Get(a);
        const auto& rules  = session.GetSpecification().assertionRules;
        if (record.kind != DerivationKind::Rule || record.ruleOrAction >= rules.size())
            return "certainty " + Number(session.Gamma().Certainty(a)) + " (base certainty reported by the tool)";
        const std::string w  = Number(rules[record.ruleOrAction].strength);
        std::string composed = w, values = w;
        for (const auto premise : session.Derivations().Premises(record)) {
            composed += " (x) " + Number(session.Gamma().Certainty(premise));
            values += ", " + Number(session.Gamma().Certainty(premise));
        }
        return "certainty: " + composed + " = min(" + values + ") = " + Number(session.Gamma().Certainty(a));
    }

    std::string LabelList(const Interpretation& interpretation, std::span<const uint8> labels)
    {
        std::string text;
        for (const auto l : labels)
            text += (text.empty() ? "" : ", ") + std::string(interpretation.outcomes.Label({ l }));
        return text;
    }

    // "label(Y) = <label>" (+ the reason when Inconclusive)
    std::string SubjectOutcome(const Interpretation& interpretation, const SubjectRegistry& registry, const SubjectDecision& d)
    {
        std::string text = "label(" + SubjectName(registry, d.subject) + ") = " + std::string(interpretation.outcomes.Label(d.outcome));
        if (!interpretation.outcomes.IsConclusive(d.outcome))
            text += " (" + std::string(InconclusiveReasonName(d.reason)) + ")";
        return text;
    }

    // "  <Label> holds for Y:" + one line per clause
    std::string HoldingCondition(
          const DisclosureSession& session, const Interpretation& interpretation, const SubjectDecision& subject, const LabelCondition& condition)
    {
        const auto* label = subject.FindLabel(condition.outcome);
        if (!label)
            return {};
        std::string text =
              std::string(interpretation.outcomes.Label({ condition.outcome })) + " holds for " + SubjectName(session.Registry(), subject.subject) + ":\n";
        for (const auto& eval : label->clauses)
            if (eval.clause < condition.clauses.size())
                text += "  " + ExplanationFormatter::ClauseText(session, interpretation, subject, condition.clauses[eval.clause], eval) + "\n";
        return text;
    }
} // namespace

std::string ExplanationFormatter::ClauseText(
      const DisclosureSession& session,
      [[maybe_unused]] const Interpretation& interpretation,
      const SubjectDecision& subject,
      const Clause& clause,
      const ClauseEvaluation& eval)
{
    const auto& predicates = session.GetSignature().predicates;
    const std::string name = predicates.IsValid(clause.predicate) ? predicates.Get(clause.predicate).name : std::string("?");
    const std::string y    = SubjectName(session.Registry(), subject.subject);
    const std::string op   = std::string(ComparisonOperatorName(clause.op)) + " " + Number(clause.threshold);
    const std::string atom = name + "(" + y + ")";
    if (clause.kind == ClauseKind::Present) {
        if (!eval.present)
            return atom + " absent [fails]";
        const std::string value = atom + " @ " + Number(eval.certainty);
        return eval.holds ? value + " " + op + " [holds]" : value + ", not " + op + " [fails]";
    }
    const std::string statement = "no " + atom + " with certainty " + op;
    if (!eval.present)
        return statement + " [holds: absent]";
    if (eval.holds)
        return statement + " [holds: @ " + Number(eval.certainty) + ", not " + op + "]";
    return statement + " [fails: " + atom + " @ " + Number(eval.certainty) + " " + op + " present]";
}

std::string ExplanationFormatter::DecisionSummary(const InterpretationDecision& d, const Interpretation& interpretation, const SubjectRegistry& registry)
{
    std::string text(interpretation.outcomes.Label(d.outcome));
    if (d.conclusive) {
        if (d.settle == SettleMode::Exhaustion)
            text += " (conclusive, settled: the exploration is exhausted";
        else
            text += " (conclusive";
        if (d.deciding != d.input && registry.IsValid(d.deciding))
            text += ", via " + registry.Get(d.deciding).name;
        return text + ")";
    }
    if (d.reason == InconclusiveReason::Conflict)
        return text + " (conflict: " + LabelList(interpretation, d.conflictingLabels) + ")";
    if (d.reason == InconclusiveReason::Provisional)
        return text + " (provisional " + std::string(interpretation.outcomes.Label(d.candidate)) + ": settles at exhaustion, " +
               std::to_string(d.pendingCount) + " non-repeatable action(s) not executed)";
    return text + " (" + std::string(InconclusiveReasonName(d.reason)) + ")";
}

std::string ExplanationFormatter::InterpretationStep(const Explanation& e, const Interpretation& interpretation)
{
    const auto& d = e.decision;
    if (!e.session)
        return "no disclosure session";
    const auto& session  = *e.session;
    const auto& registry = session.Registry();
    const auto* x        = d.FindSubject(d.input);
    if (!x)
        return "I(" + SubjectName(registry, d.input) + ") = " + e.outcome + " (" + std::string(InconclusiveReasonName(d.reason)) +
               ")\ncore stop reason: " + std::string(StopReasonName(e.stopReason));

    std::string text = SubjectOutcome(interpretation, registry, *x) + "\n";
    const auto* y    = d.FindSubject(d.deciding);
    if (d.conclusive) {
        if (y && y != x) {
            // X -> ... -> Y (the path is stored from Y up to X)
            std::string along;
            for (size_t i = d.provenancePath.size(); i-- > 0;)
                along += SubjectName(registry, d.provenancePath[i]) + (i > 0 ? " -> " : "");
            text += SubjectOutcome(interpretation, registry, *y) + ", propagated to " + SubjectName(registry, d.input) + " along " + along + "\n";
        }
        if (const auto* condition = interpretation.ConditionOf(d.outcome.index); condition && y)
            text += HoldingCondition(session, interpretation, *y, *condition);
        text += "=> " + e.outcome + " (aggregation over subjects: " + std::string(SubjectAggregationKindName(interpretation.aggregation)) + ")";
        // a label that settles at exhaustion is given only once no non-repeatable action is selectable (such an action may
        // still disclose the evidence one of its absence clauses excludes)
        if (d.settle == SettleMode::Exhaustion)
            text += "\nsettled: the exploration is exhausted, no non-repeatable action is selectable (" + e.outcome + " settles at exhaustion)";
        return text;
    }

    if (d.reason == InconclusiveReason::Provisional) {
        // the candidate outcome is conclusive but not settled: the condition it satisfied and the non-repeatable actions
        // that were not executed (the exploration the label requires)
        const std::string label(interpretation.outcomes.Label(d.candidate));
        text += "reason: provisional candidate outcome " + label + " (it settles at exhaustion and " + std::to_string(d.pendingCount) +
                " non-repeatable action(s) are not executed: exploration incomplete)\n";
        if (y && y != x)
            text += SubjectOutcome(interpretation, registry, *y) + "\n";
        if (const auto* condition = interpretation.ConditionOf(d.candidate.index); condition && y)
            text += HoldingCondition(session, interpretation, *y, *condition);
        text += "non-repeatable actions not executed:\n";
        size_t shown = 0;
        for (const auto beta : session.Selectable()) {
            if (session.GetSignature().actions.Get(session.Enabled().Get(beta).action).repeatable)
                continue;
            if (shown == MAX_ACTIONS_SHOWN) {
                text += "  ... (more)\n";
                break;
            }
            text += "  - " + Denotation::Action(session, beta) + "  [" + Denotation::ActionAtom(session, beta) + "]\n";
            shown++;
        }
    } else if (d.reason == InconclusiveReason::Conflict) {
        text += "reason: conflict (" + LabelList(interpretation, d.conflictingLabels) + ")";
        if (y && y != x)
            text += " on " + SubjectName(registry, y->subject) + " (" + std::string(SubjectAggregationKindName(interpretation.aggregation)) +
                    " aggregation over subjects)";
        text += "\n";
        // every label in conflict with the first subject (pre-order) it holds for
        for (const auto l : d.conflictingLabels) {
            const auto* condition = interpretation.ConditionOf(l);
            if (!condition)
                continue;
            for (const auto& s : d.subjects)
                if (const auto* label = s.FindLabel(l); label && label->holds) {
                    text += HoldingCondition(session, interpretation, s, *condition);
                    break;
                }
        }
    } else {
        text += "reason: " + std::string(InconclusiveReasonName(d.reason)) + "\n";
        // strict aggregation: the label of X is blocked by an absence clause that fails on a derived subject
        if (d.blockedLabel != InterpretationDecision::NO_LABEL && y && y != x)
            if (const auto* condition = interpretation.ConditionOf(d.blockedLabel); condition)
                if (const auto* label = y->FindLabel(d.blockedLabel); label)
                    for (const auto& eval : label->clauses)
                        if (eval.clause < condition->clauses.size() && condition->clauses[eval.clause].kind == ClauseKind::Absent && !eval.holds) {
                            text += "  " + std::string(interpretation.outcomes.Label({ d.blockedLabel })) + " holds for " + SubjectName(registry, d.input) +
                                    " but is blocked on " + SubjectName(registry, y->subject) +
                                    " (strict aggregation over subjects): " + ClauseText(session, interpretation, *y, condition->clauses[eval.clause], eval) +
                                    "\n";
                            break;
                        }
        // the first failed clause of every label: for X, and for every subject of the tree when the label propagates (it
        // would hold for X if it held for any of them)
        for (const auto& condition : interpretation.labels) {
            const std::string name(interpretation.outcomes.Label({ condition.outcome }));
            const bool perSubject = condition.propagate && d.subjects.size() > 1;
            if (perSubject)
                text += "  " + name + " (propagating) fails for all " + std::to_string(d.subjects.size()) + " subjects of the provenance tree:\n";
            size_t shown = 0;
            for (const auto& s : d.subjects) {
                if (!perSubject && &s != x)
                    continue;
                const auto* label = s.FindLabel(condition.outcome);
                if (!label || label->firstFailedClause < 0 || static_cast<size_t>(label->firstFailedClause) >= label->clauses.size())
                    continue;
                const auto& eval = label->clauses[label->firstFailedClause];
                if (eval.clause >= condition.clauses.size())
                    continue;
                if (shown == MAX_SUBJECTS_SHOWN) {
                    text += "    ... (" + std::to_string(d.subjects.size() - shown) + " more)\n";
                    break;
                }
                text += (perSubject ? "    " : "  " + name + ": ") + ClauseText(session, interpretation, s, condition.clauses[eval.clause], eval) + "\n";
                shown++;
            }
        }
        if (interpretation.labels.empty())
            text += "  (the specification declares no label condition)\n";
    }
    text += "core stop reason: " + std::string(StopReasonName(e.stopReason));
    return text;
}

std::string ExplanationFormatter::TraceTable(const DisclosureSession& session)
{
    std::string text  = "| step | beta_i | Gamma_beta_i | |Gamma_i+1| |\n|---|---|---|---|\n";
    const auto& trace = session.Trace();
    const auto& gamma = session.Gamma();
    for (uint32 t = 0; t < trace.Size(); t++) {
        const auto& tr = trace.transitions[t];
        std::string step, beta;
        switch (tr.kind) {
        case TransitionKind::InitialExtraction:
            step = "init";
            beta = "Init_T(" + (session.Registry().IsValid(tr.subject) ? session.Registry().Get(tr.subject).name : std::string("?")) + ")";
            break;
        case TransitionKind::Observation:
            step = "obs";
            beta = "observation '" + std::string(session.Pool().Strings().Get(tr.label)) + "'";
            break;
        case TransitionKind::Action:
            step = std::to_string(trace.StepIndex(t));
            beta = Denotation::ActionAtom(session, tr.action);
            if (tr.status != ActionStatus::Success)
                beta += tr.status == ActionStatus::Failed ? " (failed)" : " (cancelled)";
            break;
        }
        std::string disclosed;
        // b_beta of the step record: every assertion the execution returned, with the certainty it was reported at
        for (const auto& report : trace.Reports(tr)) {
            if (report.assertion >= gamma.Size() || gamma.Predicate(report.assertion) == session.GetSignature().hasName)
                continue; // provenance names are implied by the subject names
            if (!disclosed.empty())
                disclosed += ", ";
            disclosed += Denotation::Atom(session, report.assertion) + Denotation::CertaintySuffix(report.certainty);
        }
        if (tr.completionAssertion != INVALID_ASSERTION_ID && tr.completionAssertion < gamma.Size()) {
            if (!disclosed.empty())
                disclosed += ", ";
            disclosed += Denotation::Atom(session, tr.completionAssertion);
        }
        for (AssertionId a = std::max(tr.disclosedEnd, tr.completionAssertion == INVALID_ASSERTION_ID ? 0u : tr.completionAssertion + 1);
             a < tr.toCount && a < gamma.Size();
             a++) {
            if (!disclosed.empty())
                disclosed += ", ";
            disclosed += Denotation::Atom(session, a) + Denotation::CertaintySuffix(session, a) + " (derived)";
        }
        // the certainty raises of the assertions known before the transition (direct re-disclosure or a better derivation);
        // an assertion new in this transition is listed above (a report at its reported certainty, a derived one at mu);
        // several raises of one assertion in a transition are shown as one, from the value before the transition to the
        // value after it
        const auto logEnd = std::min(tr.certaintyLogTo, gamma.CertaintyLogSize());
        std::unordered_set<AssertionId> raised;
        for (uint32 i = tr.certaintyLogFrom; i < logEnd; i++) {
            const auto& change = gamma.CertaintyLog()[i];
            if (change.assertion >= tr.fromCount || !raised.insert(change.assertion).second)
                continue;
            if (!disclosed.empty())
                disclosed += ", ";
            disclosed += Denotation::Atom(session, change.assertion) + " (certainty " + Number(change.previous) + " -> " +
                         Number(gamma.CertaintyAt(change.assertion, logEnd)) + ")";
        }
        text += "| " + step + " | " + beta + " | " + (disclosed.empty() ? std::string("-") : disclosed) + " | " + std::to_string(tr.toCount) + " |\n";
    }
    return text;
}

std::string ExplanationFormatter::ToMarkdown(const Explanation& e, const Interpretation& interpretation)
{
    if (!e.session)
        return "No disclosure session.";
    const auto& session  = *e.session;
    const auto& registry = session.Registry();
    std::string md;
    const std::string rootName = registry.IsValid(e.root) ? registry.Get(e.root).name : std::string("?");
    md += "# HDF explanation: " + rootName + "\n\n";
    md += "## Outcome\n" + e.outcome + "  (|Gamma_n| = " + std::to_string(e.finalState.assertionCount) + ", " + std::to_string(session.Trace().ActionCount()) +
          " action step(s))\n\n";
    md += "## Interpretation\n" + InterpretationStep(e, interpretation) + "\n\n";
    if (!e.witnesses.empty()) {
        md += "## Verdict assertions\n";
        for (const auto& [a, tree] : e.witnesses) {
            const auto& record = session.Derivations().Get(a);
            md += Denotation::Atom(session, a) + " @ " + Number(session.Gamma().Certainty(a)) + "  -- " + Denotation::Assertion(session, a) + "\n";
            if (record.kind == DerivationKind::Rule && record.ruleOrAction < session.GetSpecification().assertionRules.size()) {
                const auto& rule = session.GetSpecification().assertionRules[record.ruleOrAction];
                md += "Rule " + rule.name + ": " + session.GetSpecification().FormatRule(rule, session.GetSignature(), session.Pool()) + "\n";
                if (!rule.explanation.empty())
                    md += "Why: " + rule.explanation + "\n";
                md += "Instantiated premises:\n";
                for (const auto premise : session.Derivations().Premises(record))
                    md += "  - " + Denotation::Atom(session, premise) + " @ " + Number(session.Gamma().Certainty(premise)) + "  -- " +
                          Denotation::Assertion(session, premise) + "\n";
            } else {
                md += "Source: " + Denotation::Source(session, a) + "\n";
            }
            md += Composition(session, a) + "\n\n";
        }
        md += "## Derivation trees\n";
        for (const auto& [a, tree] : e.witnesses)
            md += Denotation::Atom(session, a) + "\n" + DerivationTreeText(session, tree) + "\n";
    }
    md += "## Provenance\n";
    if (e.decision.provenancePath.empty()) {
        md += rootName + "\n\n";
    } else {
        // X -> ... -> Y (the path is stored from Y up to X)
        for (size_t i = e.decision.provenancePath.size(); i-- > 0;) {
            md += registry.Get(e.decision.provenancePath[i]).name;
            if (i > 0)
                md += " -> ";
        }
        md += "\n\n";
    }
    md += "## Disclosure trace\n" + TraceTable(session) + "\n";
    md += "## Stop reason\n" + std::string(StopReasonName(e.stopReason)) + "\n";
    return md;
}

} // namespace GView::HDF
