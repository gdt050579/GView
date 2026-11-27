#pragma once

// The annotated knowledge state K = (Gamma, mu). Gamma is an append-only set of ground assertions p(c1..ck): set
// semantics (a duplicate insert returns the existing id), structure-of-arrays storage, a 64-bit hash index, per-predicate
// posting lists and a (predicate, first argument) index. mu is the certainty side table (one value in [0, 1] per
// assertion); certainty only grows, and every raise is appended to a certainty log so that an earlier state is still readable.
// A knowledge state K_i is a prefix of this log: Gamma_i = [0, assertionCount), mu_i = the certainties with the raises of the
// certainty log entries >= certaintyLogCount undone (Gamma_i subset Gamma_i+1 and mu_i <= mu_i+1 by construction).
// The base certainty b (what the tools reported: the largest report per disclosed assertion) is a second side table; an
// assertion that was only derived is not in dom b. mu = Fix(b) is computed by AssertionEntailment::Close.

#include "Term.hpp"

#include <span>

namespace GView::HDF
{
class AssertionBase
{
  public:
    using HashFunction = uint64 (*)(PredicateId p, const ConstantId* args, uint32 count);
    struct InsertResult {
        AssertionId id;
        bool inserted; // a new assertion
        bool raised;   // an existing assertion whose certainty was raised by this insert (base certainty = max of the reports)
    };
    // one raise of the certainty of an assertion (the value before the raise)
    struct CertaintyChange {
        AssertionId assertion;
        double previous;
    };

  private:
    std::vector<PredicateId> pred;     // per AssertionId
    std::vector<uint32> argOffset;     // per AssertionId + 1 sentinel (arity = argOffset[i+1] - argOffset[i])
    std::vector<ConstantId> args;      // flat
    std::vector<uint64> hash;          // per AssertionId
    std::vector<StringId> explanation; // expl(gamma) side table (EMPTY_STRING_ID = none)
    std::vector<double> certainty;     // mu(gamma) per AssertionId
    std::vector<double> base;          // b(gamma) per AssertionId (NOT_DISCLOSED: gamma is not in dom b)
    std::vector<CertaintyChange> certaintyLog;
    HashIndex byHash;
    std::vector<std::vector<AssertionId>> byPredicate; // posting lists, ascending ids
    std::unordered_map<uint64, std::vector<AssertionId>> byPredicateArg0;
    HashFunction hashFunction;

    static inline uint64 Arg0Key(PredicateId p, ConstantId c)
    {
        return (static_cast<uint64>(p) << 32) | c;
    }
    uint32 FindId(PredicateId p, std::span<const ConstantId> values, uint64 h) const;

  public:
    static constexpr double NOT_DISCLOSED = -1.0;

    AssertionBase();
    explicit AssertionBase(HashFunction function); // tests: force hash collisions

    // predicateCount pre-sizes the posting lists (more predicates are accepted, the vector grows)
    void Reserve(uint32 predicateCount, uint32 assertionCount = 0);

    // inserts p(values) with the given certainty (a value in [0, 1], validated by the caller); an existing assertion keeps
    // its id and gets max(current, certainty) (raised == true when that is a raise; a non-empty expl then replaces the old one).
    // disclosed: the certainty is a report of a tool (b(gamma) := max(b(gamma), certainty)); false for a derived head
    InsertResult Insert(PredicateId p, std::span<const ConstantId> values, StringId expl = EMPTY_STRING_ID, double certainty = 1.0, bool disclosed = true);
    bool Contains(PredicateId p, std::span<const ConstantId> values) const;
    AssertionId Find(PredicateId p, std::span<const ConstantId> values) const; // INVALID_ASSERTION_ID when absent

    // --- certainty mu ------------------------------------------------------------------------------------------------
    inline double Certainty(AssertionId id) const
    {
        return certainty[id];
    }
    // mu(id) := value when value > mu(id) (the previous value is appended to the certainty log); false otherwise
    bool RaiseCertainty(AssertionId id, double value);
    inline uint32 CertaintyLogSize() const
    {
        return static_cast<uint32>(certaintyLog.size());
    }
    inline std::span<const CertaintyChange> CertaintyLog() const
    {
        return certaintyLog;
    }
    // mu_i(id): the certainty of id in the knowledge state whose certainty log had certaintyLogCount entries
    double CertaintyAt(AssertionId id, uint32 certaintyLogCount) const;
    // b(id): the largest certainty a tool reported for id (NOT_DISCLOSED when id was only derived)
    inline double BaseCertainty(AssertionId id) const
    {
        return base[id];
    }
    inline bool IsDisclosed(AssertionId id) const
    {
        return base[id] >= 0.0;
    }

    inline uint32 Size() const
    {
        return static_cast<uint32>(pred.size());
    }
    inline PredicateId Predicate(AssertionId id) const
    {
        return pred[id];
    }
    inline std::span<const ConstantId> Args(AssertionId id) const
    {
        return { args.data() + argOffset[id], argOffset[id + 1] - argOffset[id] };
    }
    inline uint32 Arity(AssertionId id) const
    {
        return argOffset[id + 1] - argOffset[id];
    }
    inline StringId Explanation(AssertionId id) const
    {
        return explanation[id];
    }
    // all assertions of p (ascending ids)
    inline std::span<const AssertionId> WithPredicate(PredicateId p) const
    {
        return p < byPredicate.size() ? std::span<const AssertionId>(byPredicate[p]) : std::span<const AssertionId>();
    }
    // all assertions p(c, ...) (ascending ids)
    std::span<const AssertionId> WithPredicateAndFirst(PredicateId p, ConstantId first) const;

    // approximate heap usage (bytes) for the benchmarks / thesis document
    size_t MemoryBytes() const;
};

} // namespace GView::HDF
