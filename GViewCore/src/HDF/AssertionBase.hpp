#pragma once

// The annotated knowledge state K = (Gamma, mu). Gamma is an append-only set of ground assertions p(c1..ck): set
// semantics (a duplicate insert returns the existing id), structure-of-arrays storage, a 64-bit hash index, per-predicate
// posting lists and a (predicate, first argument) index. mu is the support side table (one value in [0, 1] per
// assertion); support only grows, and every raise is appended to a support log so that an earlier state is still readable.
// A knowledge state K_i is a prefix of this log: Gamma_i = [0, assertionCount), mu_i = the supports with the raises of the
// support log entries >= supportLogCount undone (Gamma_i subset Gamma_i+1 and mu_i <= mu_i+1 by construction).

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
        bool raised;   // an existing assertion whose support was raised by this insert (direct support = max of the reports)
    };
    // one raise of the support of an assertion (the value before the raise)
    struct SupportChange {
        AssertionId assertion;
        double previous;
    };

  private:
    std::vector<PredicateId> pred;     // per AssertionId
    std::vector<uint32> argOffset;     // per AssertionId + 1 sentinel (arity = argOffset[i+1] - argOffset[i])
    std::vector<ConstantId> args;      // flat
    std::vector<uint64> hash;          // per AssertionId
    std::vector<StringId> explanation; // expl(gamma) side table (EMPTY_STRING_ID = none)
    std::vector<double> support;       // mu(gamma) per AssertionId
    std::vector<SupportChange> supportLog;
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
    AssertionBase();
    explicit AssertionBase(HashFunction function); // tests: force hash collisions

    // predicateCount pre-sizes the posting lists (more predicates are accepted, the vector grows)
    void Reserve(uint32 predicateCount, uint32 assertionCount = 0);

    // inserts p(values) with the given support (a value in [0, 1], validated by the caller); an existing assertion keeps
    // its id and gets max(current, support) (raised == true when that is a raise; a non-empty expl then replaces the old one)
    InsertResult Insert(PredicateId p, std::span<const ConstantId> values, StringId expl = EMPTY_STRING_ID, double directSupport = 1.0);
    bool Contains(PredicateId p, std::span<const ConstantId> values) const;
    AssertionId Find(PredicateId p, std::span<const ConstantId> values) const; // INVALID_ASSERTION_ID when absent

    // --- support mu ------------------------------------------------------------------------------------------------
    inline double Support(AssertionId id) const
    {
        return support[id];
    }
    // mu(id) := value when value > mu(id) (the previous value is appended to the support log); false otherwise
    bool RaiseSupport(AssertionId id, double value);
    inline uint32 SupportLogSize() const
    {
        return static_cast<uint32>(supportLog.size());
    }
    inline std::span<const SupportChange> SupportLog() const
    {
        return supportLog;
    }
    // mu_i(id): the support of id in the knowledge state whose support log had supportLogCount entries
    double SupportAt(AssertionId id, uint32 supportLogCount) const;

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
