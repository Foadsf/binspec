// The decompiler keeps all variables and operations of a function in sorted trees, and walks through
// them again and again. A very large function has hundreds of thousands of them, and with one tree
// node for each, nearly all the time is spent waiting for memory. The containers below take the place
// of these three trees (see compat.h). They have the same order and the same rules for iterators, but
// keep the pointers next to each other in blocks, together with what they are sorted by, so that
// neither a walk nor a search has to look at the objects themselves.
#ifndef BINSPEC_ORDERED_H
#define BINSPEC_ORDERED_H
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iterator>
#include <utility>
#include <vector>
#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#endif

namespace binspec {

inline void prefetch(const void *p)
{
#if defined(__GNUC__) || defined(__clang__)
  __builtin_prefetch(p);
#elif defined(_M_X64) || defined(_M_IX86)
  _mm_prefetch((const char *)p, _MM_HINT_T0);
#elif defined(_M_ARM64)
  __prefetch(p);
#endif
}

/// What an element is sorted by: numbers, the most important first.
template<int N> struct Key {
  uint64_t part[N];
  bool operator<(const Key &o) const
  {
    for (int i = 0; i < N; ++i)
      if (part[i] != o.part[i]) return part[i] < o.part[i];
    return false;
  }
  bool operator==(const Key &o) const { return std::equal(part, part + N, o.part); }
};

/// The rank of an address space, as Address::operator< has it: none, the real ones, the maximum.
template<class S> uint64_t rank(const S *space)
{
  if (space == nullptr) return 0;
  if (space == (const S *)~(uintptr_t)0) return 0xffffffff;
  return (uint64_t)(uint32_t)space->getIndex() + 1;
}

inline uint64_t join(uint64_t high, uint64_t low) { return high << 32 | (low & 0xffffffff); }

struct AddressHash {
  template<class A> std::size_t operator()(const A &a) const
  {
    uint64_t h = (a.getOffset() + rank(a.getSpace()) * 0x9e3779b97f4a7c15u) * 0xff51afd7ed558ccdu;
    return (std::size_t)(h ^ h >> 32);
  }
};

/// The order of VarnodeCompareLocDef.
struct ByLocation {
  typedef Key<5> key;
  template<class V> static key of(const V *v)
  {
    uint32_t kind = v->getFlags() & (V::input | V::written);
    const auto &at = v->getAddr();
    key k = {{rank(at.getSpace()), at.getOffset(), join((uint32_t)v->getSize() ^ 0x80000000u, kind - 1), 0, 0}};
    if (kind == V::written) {
      const auto &when = v->getDef()->getSeqNum();
      k.part[3] = join(rank(when.getAddr().getSpace()), when.getAddr().getOffset() >> 32);
      k.part[4] = join(when.getAddr().getOffset(), when.getTime());
    }
    else if (kind == 0)
      k.part[4] = v->getCreateIndex();
    return k;
  }
  template<class V> static void fetch(const V *v)
  {
    prefetch(v);
    prefetch((const char *)v + 128);
  }
  template<class V> static void fetch_next(const V *) {}
};

/// The order of VarnodeCompareDefLoc.
struct ByDefinition {
  typedef Key<5> key;
  template<class V> static key of(const V *v)
  {
    uint32_t kind = v->getFlags() & (V::input | V::written);
    const auto &at = v->getAddr();
    key k = {{join(kind - 1, 0), 0, rank(at.getSpace()), at.getOffset(), join((uint32_t)v->getSize() ^ 0x80000000u, 0)}};
    if (kind == V::written) {
      const auto &when = v->getDef()->getSeqNum();
      k.part[0] |= rank(when.getAddr().getSpace());
      k.part[1] = when.getAddr().getOffset();
      k.part[2] |= join(when.getTime(), 0);
    }
    else if (kind == 0)
      k.part[4] |= v->getCreateIndex();
    return k;
  }
  template<class V> static void fetch(const V *v) { ByLocation::fetch(v); }
  template<class V> static void fetch_next(const V *) {}
};

/// The order of SeqNum::operator<, for operations.
struct ByTime {
  typedef Key<3> key;
  template<class S> static key at(const S &when) { return key{{rank(when.getAddr().getSpace()), when.getAddr().getOffset(), when.getTime()}}; }
  template<class V> static key of(const V *op) { return at(op->getSeqNum()); }
  template<class V> static void fetch(const V *op)
  {
    prefetch(op);
    prefetch((const char *)op + 64);
  }
  /// The rules look at the result of an operation first.
  template<class V> static void fetch_next(const V *op) { prefetch(op->getOut()); }
};

/// Pointers to V in the order that By gives them, each once.
template<class V, class By> class Ordered {
public:
  typedef typename By::key key;
  typedef std::size_t size_type;

private:
  enum { SIZE = 128 };
  struct Link {
    Link *prev, *next;
    Ordered *owner;
    int n;
  };
  struct Block : Link {
    V *item[SIZE];
    key by[SIZE];
  };
  static Block *block(Link *l) { return static_cast<Block *>(l); }

public:
  /// Stays valid until its own element is removed, whatever happens to others. It remembers where the
  /// element was, and looks for it again when it is not there any more.
  class iterator {
    friend class Ordered;
    mutable Link *at;
    mutable int i;
    V *v;
    iterator(Link *at, int i) : at(at), i(i), v(at->n > i ? block(at)->item[i] : nullptr) {}

  public:
    /// Find the element again if it was moved. Whoever changes what the element is sorted by before
    /// removing it has to call this first.
    void settle() const
    {
      if (i >= at->n || block(at)->item[i] != v) at->owner->again(*this);
    }
    typedef std::bidirectional_iterator_tag iterator_category;
    typedef V *value_type;
    typedef std::ptrdiff_t difference_type;
    typedef V *const *pointer;
    typedef V *reference;
    iterator() : at(nullptr), i(0), v(nullptr) {}
    reference operator*() const { return v; }
    pointer operator->() const { return &v; }
    iterator &operator++()
    {
      settle();
      if (++i >= at->n) {
        at = at->next;
        i = 0;
      }
      v = at->n > 0 ? block(at)->item[i] : nullptr;
      ahead(16, [](V *p) { By::fetch(p); });
      ahead(6, [](V *p) { By::fetch_next(p); });
      return *this;
    }
    iterator &operator--()
    {
      if (v != nullptr) settle();
      if (i == 0) {
        at = at->prev;
        i = at->n;
      }
      v = --i >= 0 ? block(at)->item[i] : nullptr;
      return *this;
    }
    iterator operator++(int)
    {
      iterator old = *this;
      ++*this;
      return old;
    }
    iterator operator--(int)
    {
      iterator old = *this;
      --*this;
      return old;
    }
    bool operator==(const iterator &o) const { return v == o.v; }
    bool operator!=(const iterator &o) const { return v != o.v; }

  private:
    template<class F> void ahead(int by, F f) const
    {
      if (i + by < at->n) f(block(at)->item[i + by]);
      else if (i + by - at->n < at->next->n) f(block(at->next)->item[i + by - at->n]);
    }
  };
  typedef iterator const_iterator;

  Ordered() : hint(0), count(0), spare(nullptr) { reset(); }
  ~Ordered() { clear(); }
  Ordered(const Ordered &) = delete;
  Ordered &operator=(const Ordered &) = delete;

  iterator begin() const { return iterator(ends.next, 0); }
  iterator end() const { return iterator(const_cast<Link *>(&ends), 0); }
  size_type size() const { return count; }
  bool empty() const { return count == 0; }

  void clear()
  {
    for (auto &t : top) delete t.second;
    top.clear();
    while (spare != nullptr) {
      Link *next = spare->next;
      delete block(spare);
      spare = next;
    }
    hint = count = 0;
    reset();
  }

  std::pair<iterator, bool> insert(V *v) { return put(By::of(v), v); }
  iterator find(V *v) const { return exactly(By::of(v)); }
  iterator lower_bound(const V *v) const { return first(By::of(v), false); }
  iterator upper_bound(const V *v) const { return first(By::of(v), true); }

  void erase(const iterator &where)
  {
    where.settle();
    Block *b = block(where.at);
    int i = where.i;
    key k = b->by[i];
    std::copy(b->item + i + 1, b->item + b->n, b->item + i);
    std::copy(b->by + i + 1, b->by + b->n, b->by + i);
    b->n -= 1;
    count -= 1;
    if (b->n < SIZE / 4 && b->n % 8 == 0) {
      std::size_t t = holder(k);
      if (b->n != 0) {
        if (t == 0) return;
        Block *p = top[t - 1].second;
        if (p->n + b->n > SIZE / 2) return;
        std::copy(b->item, b->item + b->n, p->item + p->n);
        std::copy(b->by, b->by + b->n, p->by + p->n);
        p->n += b->n;
      }
      top.erase(top.begin() + t);
      // Iterators may still point here, so the block has to stay readable.
      b->prev->next = b->next;
      b->next->prev = b->prev;
      b->n = 0;
      b->next = spare;
      spare = b;
    }
  }

protected:
  std::pair<iterator, bool> put(const key &k, V *v)
  {
    if (top.empty()) {
      Block *b = fresh(&ends);
      top.push_back(std::make_pair(k, b));
    }
    std::size_t t = hint < top.size() && !(k < top[hint].first) && (hint + 1 == top.size() || k < top[hint + 1].first) ? hint : holder(k);
    Block *b = top[t].second;
    int i = (int)(std::lower_bound(b->by, b->by + b->n, k) - b->by);
    if (i < b->n && b->by[i] == k) return std::make_pair(iterator(b, i), false);
    if (b->n == SIZE) {
      Block *c = fresh(b);
      // Elements that arrive in order leave full blocks behind.
      int keep = i == SIZE ? SIZE : SIZE / 2;
      std::copy(b->item + keep, b->item + SIZE, c->item);
      std::copy(b->by + keep, b->by + SIZE, c->by);
      c->n = SIZE - keep;
      b->n = keep;
      top.insert(top.begin() + t + 1, std::make_pair(keep == SIZE ? k : c->by[0], c));
      if (i > keep || keep == SIZE) {
        b = c;
        i -= keep;
        t += 1;
      }
    }
    std::copy_backward(b->item + i, b->item + b->n, b->item + b->n + 1);
    std::copy_backward(b->by + i, b->by + b->n, b->by + b->n + 1);
    b->item[i] = v;
    b->by[i] = k;
    b->n += 1;
    if (k < top[t].first) top[t].first = k;
    hint = t;
    count += 1;
    return std::make_pair(iterator(b, i), true);
  }

  void assign(const key &k, V *v)
  {
    iterator i = put(k, v).first;
    block(i.at)->item[i.i] = v;
  }

  iterator first(const key &k, bool after) const
  {
    if (top.empty()) return end();
    Block *b = top[holder(k)].second;
    const key *p = after ? std::upper_bound(b->by, b->by + b->n, k) : std::lower_bound(b->by, b->by + b->n, k);
    int i = (int)(p - b->by);
    return i < b->n ? iterator(b, i) : iterator(b->next, 0);
  }

  iterator exactly(const key &k) const
  {
    iterator f = first(k, false);
    return f.v != nullptr && block(f.at)->by[f.i] == k ? f : end();
  }

private:
  Link ends;                                   ///< closes the ring of blocks
  std::vector<std::pair<key, Block *>> top;    ///< no element of a block is smaller than its key here
  std::size_t hint, count;
  Link *spare;

  void reset()
  {
    ends.prev = ends.next = &ends;
    ends.owner = this;
    ends.n = 0;
  }

  /// The block that has the key, or would get it.
  std::size_t holder(const key &k) const
  {
    auto t = std::upper_bound(top.begin(), top.end(), k, [](const key &a, const std::pair<key, Block *> &b) { return a < b.first; });
    return t == top.begin() ? 0 : t - top.begin() - 1;
  }

  Block *fresh(Link *after)
  {
    Block *b;
    if (spare != nullptr) {
      b = block(spare);
      spare = spare->next;
    }
    else {
      b = new Block;
      std::fill(b->item, b->item + SIZE, (V *)nullptr);
    }
    b->owner = this;
    b->n = 0;
    b->prev = after;
    b->next = after->next;
    after->next->prev = b;
    after->next = b;
    return b;
  }

  void again(const iterator &w) const
  {
    // Moved by one when its neighbour was removed, or somewhere else within the block.
    if (w.i > 0 && w.i <= w.at->n && block(w.at)->item[w.i - 1] == w.v) {
      w.i -= 1;
      return;
    }
    V *const *item = w.at->n > 0 ? block(w.at)->item : nullptr;
    V *const *p = std::find(item, item + w.at->n, w.v);
    if (p != item + w.at->n) {
      w.i = (int)(p - item);
      return;
    }
    iterator f = exactly(By::of(w.v));
    if (f.v != w.v || f.v == nullptr) std::abort(); // the element is gone
    w.at = f.at;
    w.i = f.i;
  }
};

/// The operations by their sequence numbers: as much of std::map as the decompiler uses.
template<class K, class V, class By> class OrderedMap : private Ordered<V, By> {
  typedef Ordered<V, By> Base;

public:
  struct value_type {
    V *second;
  };
  class iterator {
    friend class OrderedMap;
    typename Base::iterator i;
    explicit iterator(const typename Base::iterator &i) : i(i) {}
    struct Arrow {
      value_type v;
      const value_type *operator->() const { return &v; }
    };

  public:
    iterator() {}
    value_type operator*() const { return value_type{*i}; }
    Arrow operator->() const { return Arrow{{*i}}; }
    iterator &operator++()
    {
      ++i;
      return *this;
    }
    iterator &operator--()
    {
      --i;
      return *this;
    }
    iterator operator++(int) { return iterator(i++); }
    iterator operator--(int) { return iterator(i--); }
    bool operator==(const iterator &o) const { return i == o.i; }
    bool operator!=(const iterator &o) const { return i != o.i; }
  };
  typedef iterator const_iterator;
  /// What stands on the left of an assignment to an element.
  struct Slot {
    OrderedMap &map;
    typename Base::key key;
    void operator=(V *v) { map.assign(key, v); }
  };

  using Base::clear;
  using Base::empty;
  using Base::size;
  Slot operator[](const K &k) { return Slot{*this, By::at(k)}; }
  void erase(const K &k)
  {
    typename Base::iterator i = Base::exactly(By::at(k));
    if (i != Base::end()) Base::erase(i);
  }
  iterator begin() const { return iterator(Base::begin()); }
  iterator end() const { return iterator(Base::end()); }
  iterator find(const K &k) const { return iterator(Base::exactly(By::at(k))); }
  iterator lower_bound(const K &k) const { return iterator(Base::first(By::at(k), false)); }
  iterator upper_bound(const K &k) const { return iterator(Base::first(By::at(k), true)); }
};

} // namespace binspec
#endif
