// Included before every vendored Ghidra source, and first in bridge.cc.
//
// `unsigned long` is 32 bits wide on Windows and on 32-bit Unix, where std::stoul and strtoul
// cannot represent the 64-bit constants that SLEIGH specifications contain.
#ifndef BINSPEC_COMPAT_H
#define BINSPEC_COMPAT_H
#include <cstdlib>
#include <string>
#define stoul stoull
#define strtoul strtoull

// The sorted trees of variables and operations, see ordered.h. The standard allows a specialisation
// for types of the program, and with it the vendored files can stay as they are.
#include <map>
#include <set>
#include <unordered_map>
#include <vector>
#include "ordered.h"
namespace ghidra {
class Varnode;
class PcodeOp;
class SeqNum;
class Address;
struct VarnodeCompareLocDef;
struct VarnodeCompareDefLoc;
}
namespace std {
template<class A> class set<ghidra::Varnode *, ghidra::VarnodeCompareLocDef, A> : public binspec::Ordered<ghidra::Varnode, binspec::ByLocation> {};
template<class A> class set<ghidra::Varnode *, ghidra::VarnodeCompareDefLoc, A> : public binspec::Ordered<ghidra::Varnode, binspec::ByDefinition> {};
template<class A> class map<ghidra::SeqNum, ghidra::PcodeOp *, less<ghidra::SeqNum>, A> : public binspec::OrderedMap<ghidra::SeqNum, ghidra::PcodeOp, binspec::ByTime> {};
// The variables of each address while they are given their versions. Nobody walks through this one.
template<class A> class map<ghidra::Address, vector<ghidra::Varnode *>, less<ghidra::Address>, A> : public unordered_map<ghidra::Address, vector<ghidra::Varnode *>, binspec::AddressHash> {};
}
#endif
