#include "SpecificationLoader.hpp"

#include <algorithm>
#include <fstream>

namespace GView::HDF
{
using nlohmann::ordered_json;

namespace
{
    constexpr size_t MAX_SPECIFICATION_FILE = 16 * 1024 * 1024;

    std::string Path(std::string_view base, size_t index)
    {
        return std::string(base) + "[" + std::to_string(index) + "]";
    }
    std::string Path(std::string_view base, std::string_view key)
    {
        return std::string(base) + "." + std::string(key);
    }

    // the string at key (nullopt + error when present with a wrong type; nullopt when absent and not required)
    std::optional<std::string> GetString(const ordered_json& obj, std::string_view key, const std::string& path, Diagnostics& d, bool required)
    {
        auto it = obj.find(key);
        if (it == obj.end()) {
            if (required)
                d.Error(path, "missing \"" + std::string(key) + "\"");
            return std::nullopt;
        }
        if (!it->is_string()) {
            d.Error(Path(path, key), "must be a string");
            return std::nullopt;
        }
        return it->get_ref<const std::string&>();
    }

    void WarnUnknownKeys(const ordered_json& obj, std::initializer_list<std::string_view> known, const std::string& path, Diagnostics& d)
    {
        for (auto it = obj.begin(); it != obj.end(); ++it) {
            bool found = false;
            for (auto k : known)
                if (it.key() == k)
                    found = true;
            if (!found)
                d.Warning(path, "unknown key \"" + it.key() + "\" (ignored)");
        }
    }

    // "arity": [ { "name": "x", "sort": "Subject" } ]
    bool ReadArity(const ordered_json& entry, const std::string& path, Diagnostics& d, std::vector<std::string>& storage, std::vector<ArgumentDeclaration>& out)
    {
        out.clear();
        storage.clear();
        auto it = entry.find("arity");
        if (it == entry.end())
            return true; // arity 0
        if (!it->is_array()) {
            d.Error(Path(path, "arity"), "must be an array");
            return false;
        }
        if (it->size() > MAX_ARITY) {
            d.Error(Path(path, "arity"), "more than MAX_ARITY (" + std::to_string(MAX_ARITY) + ") arguments");
            return false;
        }
        storage.reserve(it->size() * 2); // stable addresses for the views below
        for (size_t i = 0; i < it->size(); i++) {
            const auto& arg    = (*it)[i];
            const auto argPath = Path(Path(path, "arity"), i);
            if (!arg.is_object()) {
                d.Error(argPath, "must be an object { \"name\": .., \"sort\": .. }");
                return false;
            }
            auto name = GetString(arg, "name", argPath, d, true);
            auto sort = GetString(arg, "sort", argPath, d, true);
            if (!name || !sort)
                return false;
            if (!IsIdentifier(*name)) {
                d.Error(argPath, "argument name '" + *name + "' is not an identifier");
                return false;
            }
            storage.push_back(*name);
            storage.push_back(*sort);
        }
        for (size_t i = 0; i < storage.size(); i += 2)
            out.push_back({ storage[i], storage[i + 1] });
        return true;
    }

    // "generator": [ "Plugin:PE", ... ]
    void ReadGenerators(
          const ordered_json& entry, const std::string& path, Diagnostics& d, const LoaderOptions& options, Signature& signature, std::vector<GeneratorId>& out)
    {
        auto it = entry.find("generator");
        if (it == entry.end()) {
            if (options.requireGenerators)
                d.Error(path, "missing \"generator\" list");
            return;
        }
        if (!it->is_array()) {
            d.Error(Path(path, "generator"), "must be an array of strings");
            return;
        }
        if (it->empty() && options.requireGenerators)
            d.Error(Path(path, "generator"), "empty generator list");
        for (size_t i = 0; i < it->size(); i++) {
            if (!(*it)[i].is_string()) {
                d.Error(Path(Path(path, "generator"), i), "must be a string");
                continue;
            }
            const auto id = signature.generators.Intern((*it)[i].get_ref<const std::string&>());
            if (std::find(out.begin(), out.end(), id) == out.end())
                out.push_back(id);
        }
    }

    void LoadSorts(const ordered_json& doc, LoadedSpecification& spec, Diagnostics& d)
    {
        auto it = doc.find("sorts");
        if (it == doc.end())
            return;
        if (!it->is_array()) {
            d.Error("sorts", "must be an array");
            return;
        }
        for (size_t i = 0; i < it->size(); i++) {
            const auto& entry = (*it)[i];
            const auto path   = Path("sorts", i);
            if (!entry.is_object()) {
                d.Error(path, "must be an object");
                continue;
            }
            WarnUnknownKeys(entry, { "name", "kind", "generator", "description" }, path, d);
            auto name = GetString(entry, "name", path, d, true);
            auto kind = GetString(entry, "kind", path, d, true);
            if (!name || !kind)
                continue;
            const auto k = SortKindFromName(*kind);
            if (!k) {
                d.Error(Path(path, "kind"), "unknown sort kind '" + *kind + "' (Subject, String, Int, Real or Bool)");
                continue;
            }
            if (!IsIdentifier(*name)) {
                d.Error(Path(path, "name"), "'" + *name + "' is not an identifier");
                continue;
            }
            const auto existing = spec.signature.sorts.Find(*name);
            if (existing != INVALID_SORT_ID) {
                if (spec.signature.sorts.Get(existing).isBuiltin && spec.signature.sorts.Kind(existing) == *k)
                    continue; // a built-in written down for documentation
                d.Error(path, "duplicate sort '" + *name + "'");
                continue;
            }
            if (!spec.signature.sorts.Add(*name, *k))
                d.Error(path, "cannot add sort '" + *name + "'");
        }
    }

    void LoadActions(const ordered_json& doc, LoadedSpecification& spec, Diagnostics& d, const LoaderOptions& options)
    {
        auto it = doc.find("actions");
        if (it == doc.end())
            return;
        if (!it->is_array()) {
            d.Error("actions", "must be an array");
            return;
        }
        auto& sig = spec.signature;
        std::vector<std::string> storage;
        std::vector<ArgumentDeclaration> arity;
        for (size_t i = 0; i < it->size(); i++) {
            const auto& entry = (*it)[i];
            const auto path   = Path("actions", i);
            if (!entry.is_object()) {
                d.Error(path, "must be an object");
                continue;
            }
            WarnUnknownKeys(entry, { "name", "arity", "denotation", "repeatable", "generator", "description" }, path, d);
            auto name       = GetString(entry, "name", path, d, true);
            auto denotation = GetString(entry, "denotation", path, d, false);
            if (!name || !ReadArity(entry, path, d, storage, arity))
                continue;
            if (!IsIdentifier(*name)) {
                d.Error(Path(path, "name"), "'" + *name + "' is not an identifier");
                continue;
            }
            bool repeatable = false;
            if (auto r = entry.find("repeatable"); r != entry.end()) {
                if (!r->is_boolean())
                    d.Error(Path(path, "repeatable"), "must be a boolean");
                else
                    repeatable = r->get<bool>();
            }
            const auto existing = sig.actions.Find(*name);
            if (existing != INVALID_ACTION_ID) {
                auto& symbol = sig.actions.GetMutable(existing);
                if (!symbol.isBuiltin) {
                    d.Error(path, "duplicate action '" + *name + "'");
                    continue;
                }
                if (!sig.SameArity(symbol.arity, arity) || symbol.repeatable != repeatable)
                    d.Error(
                          path,
                          "built-in action '" + *name + "' must be declared as " + *name + "(" + sig.FormatArity(symbol.arity) + ")" +
                                (symbol.repeatable ? " (repeatable)" : ""));
                ReadGenerators(entry, path, d, options, sig, symbol.generators);
                continue;
            }
            std::string error;
            auto id = sig.AddAction(*name, arity, denotation.value_or(""), repeatable, error);
            if (!id) {
                d.Error(path, error);
                continue;
            }
            ReadGenerators(entry, path, d, options, sig, sig.actions.GetMutable(*id).generators);
        }
    }

    void LoadPredicates(const ordered_json& doc, LoadedSpecification& spec, Diagnostics& d, const LoaderOptions& options)
    {
        auto it = doc.find("predicates");
        if (it == doc.end())
            return;
        if (!it->is_array()) {
            d.Error("predicates", "must be an array");
            return;
        }
        auto& sig = spec.signature;
        std::vector<std::string> storage;
        std::vector<ArgumentDeclaration> arity;
        for (size_t i = 0; i < it->size(); i++) {
            const auto& entry = (*it)[i];
            const auto path   = Path("predicates", i);
            if (!entry.is_object()) {
                d.Error(path, "must be an object");
                continue;
            }
            WarnUnknownKeys(entry, { "name", "arity", "denotation", "generator", "description" }, path, d);
            auto name       = GetString(entry, "name", path, d, true);
            auto denotation = GetString(entry, "denotation", path, d, false);
            if (!name || !ReadArity(entry, path, d, storage, arity))
                continue;
            if (!IsIdentifier(*name)) {
                d.Error(Path(path, "name"), "'" + *name + "' is not an identifier");
                continue;
            }
            const auto existing = sig.predicates.Find(*name);
            if (existing != INVALID_PREDICATE_ID) {
                // built-ins and the completion predicates Done_a may be listed (generated by "hdf augment")
                auto& symbol = sig.predicates.GetMutable(existing);
                if (!symbol.isBuiltin && !symbol.IsCompletion()) {
                    d.Error(path, "duplicate predicate '" + *name + "'");
                    continue;
                }
                if (!sig.SameArity(symbol.arity, arity)) {
                    d.Error(path, "predicate '" + *name + "' must be declared as " + *name + "(" + sig.FormatArity(symbol.arity) + ")");
                    continue;
                }
                if (denotation && !denotation->empty()) {
                    std::string error;
                    DenotationTemplate den;
                    if (den.Compile(*denotation, symbol.arity, error)) {
                        symbol.denotation       = std::move(den);
                        symbol.denotationSource = *denotation;
                    } else {
                        d.Error(Path(path, "denotation"), error);
                    }
                }
                ReadGenerators(entry, path, d, options, sig, symbol.generators);
                continue;
            }
            if (name->size() > 5 && name->starts_with("Done_")) {
                d.Warning(path, "'" + *name + "' looks like a completion predicate but no non-repeatable action '" + name->substr(5) + "' exists");
            }
            std::string error;
            auto id = sig.AddPredicate(*name, arity, denotation.value_or(""), error);
            if (!id) {
                d.Error(path, error);
                continue;
            }
            ReadGenerators(entry, path, d, options, sig, sig.predicates.GetMutable(*id).generators);
        }
    }

    void LoadVerdicts(const ordered_json& doc, LoadedSpecification& spec, Diagnostics& d)
    {
        auto it = doc.find("verdicts");
        if (it == doc.end())
            return;
        if (!it->is_array()) {
            d.Error("verdicts", "must be an array of predicate names");
            return;
        }
        for (size_t i = 0; i < it->size(); i++) {
            const auto path = Path("verdicts", i);
            if (!(*it)[i].is_string()) {
                d.Error(path, "must be a predicate name");
                continue;
            }
            const auto& name = (*it)[i].get_ref<const std::string&>();
            const auto p     = spec.signature.predicates.Find(name);
            if (p == INVALID_PREDICATE_ID) {
                d.Error(path, "unknown verdict predicate '" + name + "'");
                continue;
            }
            std::string error;
            if (!spec.specification.AddVerdictPredicate(p, spec.signature, error))
                d.Error(path, error);
        }
    }

    void LoadRules(const ordered_json& doc, LoadedSpecification& spec, Diagnostics& d, bool actionRules)
    {
        const char* section = actionRules ? "action_rules" : "assertion_rules";
        auto it             = doc.find(section);
        if (it == doc.end())
            return;
        if (!it->is_array()) {
            d.Error(section, "must be an array");
            return;
        }
        for (size_t i = 0; i < it->size(); i++) {
            const auto& entry = (*it)[i];
            const auto path   = Path(section, i);
            if (!entry.is_object()) {
                d.Error(path, "must be an object");
                continue;
            }
            WarnUnknownKeys(entry, { "name", "body", "head", "strength", "explanation", "description" }, path, d);
            auto name        = GetString(entry, "name", path, d, true);
            auto head        = GetString(entry, "head", path, d, true);
            auto explanation = GetString(entry, "explanation", path, d, false);
            if (!name || !head)
                continue;
            // the strength w in (0, 1] of an assertion rule (1 when absent); action rules have none
            double strength = 1.0;
            if (auto s = entry.find("strength"); s != entry.end()) {
                if (actionRules) {
                    d.Error(Path(path, "strength"), "action rules have no strength (an action is enabled or not)");
                    continue;
                }
                if (!s->is_number()) {
                    d.Error(Path(path, "strength"), "must be a number in (0, 1]");
                    continue;
                }
                strength = s->get<double>();
            }
            std::vector<ParsedLiteral> body;
            bool ok = true;
            if (auto b = entry.find("body"); b != entry.end()) {
                if (!b->is_array()) {
                    d.Error(Path(path, "body"), "must be an array of literals");
                    continue;
                }
                for (size_t l = 0; l < b->size(); l++) {
                    if (!(*b)[l].is_string()) {
                        d.Error(Path(Path(path, "body"), l), "must be a literal string");
                        ok = false;
                        break;
                    }
                    ParsedLiteral literal;
                    std::string error;
                    if (!ParseLiteral((*b)[l].get_ref<const std::string&>(), literal, error)) {
                        d.Error(Path(Path(path, "body"), l), error);
                        ok = false;
                        break;
                    }
                    body.push_back(std::move(literal));
                }
            }
            if (!ok)
                continue;
            ParsedLiteral parsedHead;
            std::string error;
            if (!ParseLiteral(*head, parsedHead, error)) {
                d.Error(Path(path, "head"), error);
                continue;
            }
            const bool added =
                  actionRules
                        ? spec.specification.AddActionRule(*name, body, parsedHead, explanation.value_or(""), spec.signature, spec.pool, error)
                        : spec.specification.AddAssertionRule(*name, body, parsedHead, explanation.value_or(""), strength, spec.signature, spec.pool, error);
            if (!added)
                d.Error(path, error);
        }
    }

    bool EqualsIgnoreCase(std::string_view a, std::string_view b)
    {
        if (a.size() != b.size())
            return false;
        for (size_t i = 0; i < a.size(); i++) {
            const char ca = (a[i] >= 'A' && a[i] <= 'Z') ? static_cast<char>(a[i] - 'A' + 'a') : a[i];
            const char cb = (b[i] >= 'A' && b[i] <= 'Z') ? static_cast<char>(b[i] - 'A' + 'a') : b[i];
            if (ca != cb)
                return false;
        }
        return true;
    }

    constexpr std::string_view INCONCLUSIVE = "Inconclusive";

    // a verdict predicate named at path (nullopt + error otherwise)
    std::optional<PredicateId> ReadVerdictPredicate(const std::string& name, const std::string& path, const LoadedSpecification& spec, Diagnostics& d)
    {
        const auto p = spec.signature.predicates.Find(name);
        if (p == INVALID_PREDICATE_ID || !spec.specification.IsVerdict(p)) {
            d.Error(path, "'" + name + "' is not a verdict predicate (list it in \"verdicts\")");
            return std::nullopt;
        }
        return p;
    }

    // { "present" | "absent": "<V>", "op": ">=", "value": 0.7 }
    std::optional<Clause> ReadClause(const ordered_json& entry, const std::string& path, const LoadedSpecification& spec, Diagnostics& d)
    {
        if (!entry.is_object()) {
            d.Error(path, "must be an object { \"present\" | \"absent\": .., \"op\": .., \"value\": .. }");
            return std::nullopt;
        }
        WarnUnknownKeys(entry, { "present", "absent", "op", "value", "description" }, path, d);
        const bool hasPresent = entry.contains("present");
        const bool hasAbsent  = entry.contains("absent");
        if (hasPresent == hasAbsent) {
            d.Error(path, "a clause names its verdict predicate with exactly one of \"present\" or \"absent\"");
            return std::nullopt;
        }
        Clause clause;
        clause.kind           = hasPresent ? ClauseKind::Present : ClauseKind::Absent;
        const std::string key = hasPresent ? "present" : "absent";
        auto predicate        = GetString(entry, key, path, d, true);
        auto op               = GetString(entry, "op", path, d, true);
        auto value            = entry.find("value");
        if (!predicate || !op)
            return std::nullopt;
        const auto p = ReadVerdictPredicate(*predicate, Path(path, key), spec, d);
        if (!p)
            return std::nullopt;
        clause.predicate = *p;
        const auto co    = ComparisonOperatorFromName(*op);
        if (!co) {
            d.Error(Path(path, "op"), "unknown operator '" + *op + "' (>=, >, <=, <)");
            return std::nullopt;
        }
        clause.op = *co;
        if (value == entry.end() || !value->is_number()) {
            d.Error(path, "\"value\" must be a number");
            return std::nullopt;
        }
        clause.threshold = value->get<double>();
        return clause;
    }

    void LoadLabels(const ordered_json& section, LoadedSpecification& spec, Diagnostics& d)
    {
        auto& interpretation = spec.interpretation;
        auto it              = section.find("labels");
        if (it == section.end())
            return;
        if (!it->is_array()) {
            d.Error("interpretation.labels", "must be an array");
            return;
        }
        for (size_t i = 0; i < it->size(); i++) {
            const auto& entry = (*it)[i];
            const auto path   = Path("interpretation.labels", i);
            if (!entry.is_object()) {
                d.Error(path, "must be an object");
                continue;
            }
            WarnUnknownKeys(entry, { "outcome", "propagate", "settle", "clauses", "description" }, path, d);
            auto outcome = GetString(entry, "outcome", path, d, true);
            if (!outcome)
                continue;
            if (EqualsIgnoreCase(*outcome, INCONCLUSIVE)) {
                d.Error(Path(path, "outcome"), "Inconclusive has no condition (it is the outcome when no label or more than one label holds)");
                continue;
            }
            const auto o = interpretation.outcomes.Find(*outcome);
            if (!o || !interpretation.outcomes.IsConclusive({ *o })) {
                d.Error(Path(path, "outcome"), "unknown outcome '" + *outcome + "' (declare it in \"outcomes\")");
                continue;
            }
            if (interpretation.ConditionOf(*o)) {
                d.Error(Path(path, "outcome"), "two conditions for the outcome '" + *outcome + "' (a condition is one conjunction of clauses)");
                continue;
            }
            LabelCondition condition;
            condition.outcome = *o;
            if (auto propagate = entry.find("propagate"); propagate != entry.end()) {
                if (!propagate->is_boolean()) {
                    d.Error(Path(path, "propagate"), "must be a boolean");
                    continue;
                }
                condition.propagate = propagate->get<bool>();
            }
            if (auto settle = GetString(entry, "settle", path, d, false); settle.has_value()) {
                const auto mode = SettleModeFromName(*settle);
                if (!mode) {
                    d.Error(Path(path, "settle"), "unknown settle mode '" + *settle + "' (immediate, exhaustion)");
                    continue;
                }
                condition.settle = *mode;
            }
            auto clauses = entry.find("clauses");
            if (clauses == entry.end() || !clauses->is_array() || clauses->empty()) {
                d.Error(Path(path, "clauses"), "must be a non-empty array of clauses");
                continue;
            }
            bool ok = true;
            for (size_t c = 0; c < clauses->size(); c++) {
                auto clause = ReadClause((*clauses)[c], Path(Path(path, "clauses"), c), spec, d);
                if (!clause) {
                    ok = false;
                    continue;
                }
                condition.clauses.push_back(*clause);
            }
            if (!ok)
                continue;
            bool hasPresence = false;
            for (const auto& clause : condition.clauses)
                hasPresence |= clause.kind == ClauseKind::Present;
            if (!hasPresence)
                d.Warning(Path(path, "clauses"), "the condition of '" + *outcome + "' has no presence clause: it holds for every subject without evidence");
            interpretation.labels.push_back(std::move(condition));
        }
    }

    // "support": { "profile": "max-min" | "max-product" } - the propagation profile of the support model ((x) = min or *)
    void LoadSupport(const ordered_json& doc, LoadedSpecification& spec, Diagnostics& d)
    {
        auto it = doc.find("support");
        if (it == doc.end())
            return;
        if (!it->is_object()) {
            d.Error("support", "must be an object { \"profile\": \"max-min\" | \"max-product\" }");
            return;
        }
        WarnUnknownKeys(*it, { "profile", "description" }, "support", d);
        if (auto profile = GetString(*it, "profile", "support", d, false); profile.has_value()) {
            const auto p = PropagationProfileFromName(*profile);
            if (p)
                spec.specification.profile = *p;
            else
                d.Error("support.profile", "unknown propagation profile '" + *profile + "' (max-min, max-product)");
        }
    }

    void LoadInterpretation(const ordered_json& doc, LoadedSpecification& spec, Diagnostics& d)
    {
        auto& interpretation = spec.interpretation;
        interpretation.SetDefault();
        interpretation.verdictPredicates = spec.specification.verdictPredicates;
        auto it                          = doc.find("interpretation");
        if (it == doc.end()) {
            if (!spec.specification.verdictPredicates.empty())
                d.Warning("interpretation", "missing: every subject is interpreted as Inconclusive");
            return;
        }
        if (!it->is_object()) {
            d.Error("interpretation", "must be an object");
            return;
        }
        WarnUnknownKeys(
              *it, { "outcomes", "inconclusive_alias", "combination", "labels", "aggregation", "fallback", "verdicts", "description" }, "interpretation", d);
        if (it->contains("fallback"))
            d.Error("interpretation.fallback", "removed: Inconclusive is the fallback (added by the framework)");
        if (it->contains("verdicts"))
            d.Error("interpretation.verdicts", "removed: use \"labels\" (label conditions over the support of the verdict assertions)");
        if (it->contains("combination"))
            d.Error(
                  "interpretation.combination",
                  "removed: the support model aggregates the derivations of a verdict assertion in the core (maximum); a clause reads its support");

        // Omega_c: the conclusive labels; Inconclusive is appended by the framework
        auto outcomes = it->find("outcomes");
        if (outcomes == it->end() || !outcomes->is_array() || outcomes->empty()) {
            d.Error("interpretation.outcomes", "must be a non-empty array of conclusive outcome labels");
            return;
        }
        if (outcomes->size() > 254) {
            d.Error("interpretation.outcomes", "too many outcomes (max 254 conclusive labels)");
            return;
        }
        std::vector<std::string> conclusive;
        for (size_t i = 0; i < outcomes->size(); i++) {
            const auto path = Path("interpretation.outcomes", i);
            if (!(*outcomes)[i].is_string() || (*outcomes)[i].get_ref<const std::string&>().empty()) {
                d.Error(path, "must be a non-empty string");
                continue;
            }
            const auto& label = (*outcomes)[i].get_ref<const std::string&>();
            if (EqualsIgnoreCase(label, INCONCLUSIVE)) {
                d.Error(path, "Inconclusive is added by the framework and cannot be declared");
                continue;
            }
            if (std::find(conclusive.begin(), conclusive.end(), label) != conclusive.end()) {
                d.Error(path, "duplicate outcome '" + label + "'");
                continue;
            }
            conclusive.push_back(label);
        }
        interpretation.outcomes.labels            = conclusive;
        interpretation.outcomes.inconclusiveIndex = static_cast<uint8>(conclusive.size());
        interpretation.outcomes.labels.emplace_back(INCONCLUSIVE);

        if (auto alias = GetString(*it, "inconclusive_alias", "interpretation", d, false); alias.has_value()) {
            bool clash = false;
            for (const auto& label : conclusive)
                clash |= EqualsIgnoreCase(label, *alias);
            if (alias->empty())
                d.Error("interpretation.inconclusive_alias", "must be a non-empty string");
            else if (clash)
                d.Error("interpretation.inconclusive_alias", "'" + *alias + "' is a conclusive outcome (the alias only renames Inconclusive)");
            else
                interpretation.outcomes.inconclusiveAlias = *alias;
        }

        LoadLabels(*it, spec, d);
        for (uint8 o = 0; o < interpretation.outcomes.inconclusiveIndex; o++)
            if (!interpretation.ConditionOf(o))
                d.Warning("interpretation.labels", "outcome '" + interpretation.outcomes.labels[o] + "' has no condition: it is never produced");

        if (auto aggregation = GetString(*it, "aggregation", "interpretation", d, false); aggregation.has_value()) {
            const auto kind = SubjectAggregationKindFromName(*aggregation);
            if (kind)
                interpretation.aggregation = *kind;
            else
                d.Error("interpretation.aggregation", "unknown aggregation '" + *aggregation + "' (default, strict)");
        }
    }

    void LoadStopping(const ordered_json& doc, LoadedSpecification& spec, Diagnostics& d)
    {
        auto it = doc.find("stopping");
        if (it == doc.end())
            return;
        if (!it->is_object()) {
            d.Error("stopping", "must be an object");
            return;
        }
        WarnUnknownKeys(*it, { "policy", "max_steps", "on_verdict", "description" }, "stopping", d);
        if (it->contains("on_verdict"))
            d.Error("stopping.on_verdict", "removed: use stopping.policy (conclusive, manual, exhaustive)");
        if (auto policy = GetString(*it, "policy", "stopping", d, false); policy.has_value()) {
            const auto kind = StoppingPolicyKindFromName(*policy);
            if (kind)
                spec.stopping.kind = *kind;
            else
                d.Error("stopping.policy", "unknown stopping policy '" + *policy + "' (conclusive, manual, exhaustive)");
        }
        if (auto v = it->find("max_steps"); v != it->end()) {
            if (v->is_number_unsigned() && v->get<uint64>() <= 0xFFFFFFFFu)
                spec.stopping.maxSteps = static_cast<uint32>(v->get<uint64>());
            else if (v->is_number_integer() && v->get<int64>() == 0)
                spec.stopping.maxSteps = 0;
            else
                d.Error("stopping.max_steps", "must be a non-negative 32-bit integer");
        }
    }
} // namespace

uint32 Diagnostics::ErrorCount() const
{
    uint32 count = 0;
    for (const auto& item : items)
        if (item.severity == Diagnostic::Severity::Error)
            count++;
    return count;
}

uint32 Diagnostics::WarningCount() const
{
    return static_cast<uint32>(items.size()) - ErrorCount();
}

bool Diagnostics::Contains(std::string_view fragment, Diagnostic::Severity severity) const
{
    for (const auto& item : items)
        if (item.severity == severity && (item.message.find(fragment) != std::string::npos || item.path.find(fragment) != std::string::npos))
            return true;
    return false;
}

std::string Diagnostics::ToText() const
{
    std::string text;
    for (const auto& item : items) {
        text += item.severity == Diagnostic::Severity::Error ? "error: " : "warning: ";
        if (!item.path.empty())
            text += item.path + ": ";
        text += item.message + "\n";
    }
    return text;
}

bool IsIdentifier(std::string_view name)
{
    if (name.empty() || name.size() > 256)
        return false;
    for (size_t i = 0; i < name.size(); i++) {
        const char c  = name[i];
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || (i > 0 && c >= '0' && c <= '9');
        if (!ok)
            return false;
    }
    return true;
}

LoadedSpecification::LoadedSpecification() : pool(signature.sorts)
{
    signature.AddBuiltins();
    interpretation.SetDefault();
}

std::unique_ptr<LoadedSpecification> MakeBuiltinSpecification()
{
    auto spec = std::make_unique<LoadedSpecification>();
    spec->specification.AddBuiltinRules(spec->signature, spec->pool);
    spec->specification.Compile(spec->signature);
    return spec;
}

std::unique_ptr<LoadedSpecification> LoadSpecification(const ordered_json& doc, Diagnostics& d, const LoaderOptions& options)
{
    auto spec = std::make_unique<LoadedSpecification>();
    if (!doc.is_object()) {
        d.Error("", "the specification must be a JSON object");
        spec->specification.AddBuiltinRules(spec->signature, spec->pool);
        spec->specification.Compile(spec->signature);
        return spec;
    }
    WarnUnknownKeys(
          doc,
          { "$schema",
            "description",
            "sorts",
            "predicates",
            "actions",
            "verdicts",
            "assertion_rules",
            "action_rules",
            "support",
            "interpretation",
            "stopping" },
          "",
          d);
    LoadSorts(doc, *spec, d);
    LoadActions(doc, *spec, d, options); // creates Done_a, which "predicates" may list
    LoadPredicates(doc, *spec, d, options);
    LoadVerdicts(doc, *spec, d);
    LoadRules(doc, *spec, d, false);
    LoadRules(doc, *spec, d, true);
    spec->specification.AddBuiltinRules(spec->signature, spec->pool);
    LoadSupport(doc, *spec, d);
    LoadInterpretation(doc, *spec, d);
    LoadStopping(doc, *spec, d);
    spec->specification.Compile(spec->signature);
    return spec;
}

std::unique_ptr<LoadedSpecification> LoadSpecificationText(std::string_view text, Diagnostics& d, const LoaderOptions& options)
{
    auto doc = ordered_json::parse(text.begin(), text.end(), nullptr, false);
    if (doc.is_discarded()) {
        d.Error("", "not a valid JSON document");
        return nullptr;
    }
    return LoadSpecification(doc, d, options);
}

std::unique_ptr<LoadedSpecification> LoadSpecificationFile(const std::filesystem::path& path, Diagnostics& d, const LoaderOptions& options)
{
    std::ifstream file(path, std::ios::binary);
    if (!file.is_open()) {
        d.Error("", "cannot open " + path.string());
        return nullptr;
    }
    std::string text;
    char buffer[16384];
    while (file.read(buffer, sizeof(buffer)) || file.gcount() > 0) {
        text.append(buffer, static_cast<size_t>(file.gcount()));
        if (text.size() > MAX_SPECIFICATION_FILE) {
            d.Error("", "the specification file is larger than 16 MiB");
            return nullptr;
        }
    }
    return LoadSpecificationText(text, d, options);
}

} // namespace GView::HDF
