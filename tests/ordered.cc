// Compares cpp/ordered.h with the containers it replaces, in random use:
//   g++ -std=c++14 -g -O1 -fsanitize=address,undefined -Icpp tests/ordered.cc -o ordered && ./ordered
#include "ordered.h"
#include <cstdio>
#include <iterator>
#include <map>
#include <random>
#include <set>

struct Space {
  int index;
  int getIndex() const { return index; }
};
struct Address {
  Space *base;
  uint64_t offset;
  Space *getSpace() const { return base; }
  uint64_t getOffset() const { return offset; }
  bool operator==(const Address &o) const { return base == o.base && offset == o.offset; }
  bool operator<(const Address &o) const
  {
    if (base != o.base) {
      Space *most = (Space *)~(uintptr_t)0;
      if (base == nullptr) return true;
      if (base == most || o.base == nullptr) return false;
      if (o.base == most) return true;
      return base->index < o.base->index;
    }
    return offset < o.offset;
  }
};
struct SeqNum {
  Address pc;
  uint32_t uniq;
  const Address &getAddr() const { return pc; }
  uint32_t getTime() const { return uniq; }
  bool operator<(const SeqNum &o) const { return pc == o.pc ? uniq < o.uniq : pc < o.pc; }
};
struct Var;
struct Op {
  SeqNum start;
  Var *out;
  const SeqNum &getSeqNum() const { return start; }
  Var *getOut() const { return out; }
};
struct Var {
  enum { input = 8, written = 16 };
  uint32_t flags;
  int size;
  uint32_t index;
  Address loc;
  Op *def;
  uint32_t getFlags() const { return flags; }
  int getSize() const { return size; }
  uint32_t getCreateIndex() const { return index; }
  const Address &getAddr() const { return loc; }
  const Op *getDef() const { return def; }
};

// As in varnode.cc.
struct LocDef {
  bool operator()(const Var *a, const Var *b) const
  {
    if (!(a->loc == b->loc)) return a->loc < b->loc;
    if (a->size != b->size) return a->size < b->size;
    uint32_t f = a->flags & 24, g = b->flags & 24;
    if (f != g) return f - 1 < g - 1;
    if (f == Var::written) return a->def->start.uniq != b->def->start.uniq && a->def->start < b->def->start;
    return f == 0 && a->index < b->index;
  }
};
struct DefLoc {
  bool operator()(const Var *a, const Var *b) const
  {
    uint32_t f = a->flags & 24, g = b->flags & 24;
    if (f != g) return f - 1 < g - 1;
    if (f == Var::written && a->def->start.uniq != b->def->start.uniq) return a->def->start < b->def->start;
    if (!(a->loc == b->loc)) return a->loc < b->loc;
    if (a->size != b->size) return a->size < b->size;
    return f == 0 && a->index < b->index;
  }
};

static void check(bool ok, const char *what)
{
  if (!ok) {
    printf("wrong: %s\n", what);
    exit(1);
  }
}

template<class S, class T> void same(const S &s, const T &t)
{
  check(s.size() == t.size() && s.empty() == t.empty(), "size");
  auto j = t.begin();
  for (auto i = s.begin(); i != s.end(); ++i, ++j) check(*i == *j, "order");
  auto i = s.end();
  for (j = t.end(); j != t.begin();) check(*--i == *--j, "order from the end");
  check(i == s.begin(), "beginning");
}

template<class By, class Cmp> void sets(unsigned seed, int steps)
{
  std::mt19937 r(seed);
  Space spaces[4] = {{0}, {3}, {4}, {9}};
  binspec::Ordered<Var, By> s;
  std::set<Var *, Cmp> t;
  std::vector<Var *> all;
  std::vector<std::pair<typename binspec::Ordered<Var, By>::iterator, typename std::set<Var *, Cmp>::iterator>> held;
  uint32_t count = 0;
  auto make = [&] {
    Var *v = new Var();
    v->flags = 0x100 | (r() % 3) * 8;
    v->size = 1 << r() % 4;
    v->index = count++;
    unsigned k = r() % 50;
    v->loc = Address{k == 0 ? nullptr : k == 1 ? (Space *)~(uintptr_t)0 : &spaces[r() % 4], r() % 9 == 0 ? ~(uint64_t)0 - r() % 3 : r() % 300};
    if ((v->flags & 24) == Var::written) v->def = new Op{{{&spaces[1], ((uint64_t)(r() % 3) << 32) + r() % 2000}, count++}, v};
    return v;
  };
  auto drop = [&](Var *v) {
    delete v->def;
    delete v;
  };
  bool grow = true;
  for (int step = 0; step < steps; ++step) {
    if (t.size() > 6000) grow = false;
    if (t.size() < 20) grow = true;
    if (r() % 10 < (grow ? 7u : 3u)) {
      Var *v = make();
      auto a = s.insert(v);
      auto b = t.insert(v);
      check(a.second == b.second && *a.first == *b.first, "insert");
      if (!b.second) drop(v);
      else if (r() % 20 == 0) held.push_back({a.first, b.first});
    }
    else if (!t.empty()) {
      // Remove some neighbours while an iterator walks on, as the decompiler does.
      Var *probe = make();
      auto a = s.lower_bound(probe);
      auto b = t.lower_bound(probe);
      for (int n = r() % 12; n > 0 && b != t.end(); --n) {
        check(a != s.end() && *a == *b, "walk");
        Var *v = *b;
        auto c = a++;
        auto d = b++;
        if (r() % 3 != 0) {
          for (std::size_t h = held.size(); h-- > 0;)
            if (*held[h].second == v) {
              held[h] = held.back();
              held.pop_back();
            }
          t.erase(d);
          // Its operation may be gone already when a variable is removed.
          c.settle();
          delete v->def;
          v->def = nullptr;
          s.erase(c);
          delete v;
        }
      }
      check((a == s.end()) == (b == t.end()), "end");
      drop(probe);
    }
    if (step % 16 == 0) {
      Var *probe = make();
      auto a = s.upper_bound(probe);
      auto b = t.upper_bound(probe);
      check(b == t.end() ? a == s.end() : *a == *b, "upper_bound");
      check((s.find(probe) == s.end()) == (t.find(probe) == t.end()), "find");
      drop(probe);
    }
    if (step % 64 == 0 && !held.empty()) {
      auto &h = held[r() % held.size()];
      check(*h.first == *h.second && s.find(*h.second) == h.first, "held");
      if (h.second != t.begin()) check(*std::prev(h.first) == *std::prev(h.second), "before held");
      ++h.first;
      if (++h.second == t.end()) {
        check(h.first == s.end(), "held at the end");
        h = held.back();
        held.pop_back();
      }
    }
    if (step % 5000 == 0) same(s, t);
  }
  same(s, t);
  for (Var *v : t) drop(v);
  s.clear();
  check(s.empty() && s.begin() == s.end(), "clear");
}

static void maps(unsigned seed, int steps)
{
  std::mt19937 r(seed);
  Space space = {2};
  binspec::OrderedMap<SeqNum, Op, binspec::ByTime> s;
  std::map<SeqNum, Op *> t;
  for (int step = 0; step < steps; ++step) {
    SeqNum k = {{&space, r() % 900}, r() % 8};
    if (r() % 5 < 3) {
      Op *o = new Op{k, nullptr};
      auto old = t.find(k);
      Op *before = old == t.end() ? nullptr : old->second;
      s[k] = o;
      t[k] = o;
      delete before;
    }
    else {
      auto i = t.find(k);
      check((s.find(k) == s.end()) == (i == t.end()), "find in map");
      Op *o = i == t.end() ? nullptr : i->second;
      s.erase(k);
      t.erase(k);
      delete o;
    }
    auto a = s.lower_bound(k), c = s.upper_bound(k);
    auto b = t.lower_bound(k), d = t.upper_bound(k);
    check(b == t.end() ? a == s.end() : (*a).second == b->second, "lower_bound in map");
    check(d == t.end() ? c == s.end() : c->second == d->second, "upper_bound in map");
    if (step % 1000 == 0) {
      check(s.size() == t.size(), "size of map");
      auto x = s.begin();
      for (auto &e : t) check((*x++).second == e.second, "order of map");
      check(x == s.end(), "end of map");
    }
  }
  for (auto &e : t) delete e.second;
}

int main()
{
  for (unsigned seed = 1; seed <= 6; ++seed) {
    sets<binspec::ByLocation, LocDef>(seed, 60000);
    sets<binspec::ByDefinition, DefLoc>(seed, 60000);
    maps(seed, 60000);
  }
  puts("the same as std::set and std::map");
}
