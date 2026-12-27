#!/usr/bin/env python3
"""Sampling profiler for binspec's worker processes on Windows (x86-64), without administrator rights.

    python scripts/sample.py SECONDS -- target/fast/binspec.exe FILE --function 0x1234 -j 1 -q -o out.json

Starts binspec, stops the busiest thread of its workers a hundred times a second, and names the
routines found on its stack from the .pdb next to the executable (the `fast` profile keeps it).
"""
import collections
import ctypes as C
import ctypes.wintypes as W
import os
import subprocess
import sys
import time

k32 = C.WinDLL("kernel32", use_last_error=True)
dbg = C.WinDLL("dbghelp", use_last_error=True)


class ProcessEntry(C.Structure):
    _fields_ = [("size", W.DWORD), ("usage", W.DWORD), ("pid", W.DWORD), ("heap", C.c_size_t), ("module", W.DWORD),
                ("threads", W.DWORD), ("parent", W.DWORD), ("pri", C.c_long), ("flags", W.DWORD), ("exe", C.c_char * 260)]


class ThreadEntry(C.Structure):
    _fields_ = [("size", W.DWORD), ("usage", W.DWORD), ("tid", W.DWORD), ("pid", W.DWORD), ("pri", C.c_long),
                ("delta", C.c_long), ("flags", W.DWORD)]


class Address(C.Structure):
    _fields_ = [("offset", C.c_uint64), ("segment", W.WORD), ("mode", C.c_int)]


class Frame(C.Structure):
    _fields_ = [("pc", Address), ("ret", Address), ("frame", Address), ("stack", Address), ("bstore", Address),
                ("table", C.c_void_p), ("params", C.c_uint64 * 4), ("far", W.BOOL), ("virt", W.BOOL),
                ("reserved", C.c_uint64 * 3), ("help", C.c_uint64 * 32)]


class Symbol(C.Structure):
    _fields_ = [("size", W.ULONG), ("type", W.ULONG), ("reserved", C.c_uint64 * 2), ("index", W.ULONG), ("len", W.ULONG),
                ("base", C.c_uint64), ("flags", W.ULONG), ("value", C.c_uint64), ("address", C.c_uint64),
                ("register", W.ULONG), ("scope", W.ULONG), ("tag", W.ULONG), ("namelen", W.ULONG), ("maxlen", W.ULONG),
                ("name", C.c_char * 1024)]


for f, args, res in [
    (k32.CreateToolhelp32Snapshot, [W.DWORD, W.DWORD], W.HANDLE),
    (k32.Process32First, [W.HANDLE, C.c_void_p], W.BOOL), (k32.Process32Next, [W.HANDLE, C.c_void_p], W.BOOL),
    (k32.Thread32First, [W.HANDLE, C.c_void_p], W.BOOL), (k32.Thread32Next, [W.HANDLE, C.c_void_p], W.BOOL),
    (k32.OpenProcess, [W.DWORD, W.BOOL, W.DWORD], W.HANDLE), (k32.OpenThread, [W.DWORD, W.BOOL, W.DWORD], W.HANDLE),
    (k32.SuspendThread, [W.HANDLE], W.DWORD), (k32.ResumeThread, [W.HANDLE], W.DWORD), (k32.CloseHandle, [W.HANDLE], W.BOOL),
    (k32.GetThreadContext, [W.HANDLE, C.c_void_p], W.BOOL), (k32.GetThreadTimes, [W.HANDLE] + [C.c_void_p] * 4, W.BOOL),
    (k32.TerminateProcess, [W.HANDLE, W.UINT], W.BOOL),
    (dbg.SymInitialize, [W.HANDLE, C.c_char_p, W.BOOL], W.BOOL), (dbg.SymSetOptions, [W.DWORD], W.DWORD),
    (dbg.SymFromAddr, [W.HANDLE, C.c_uint64, C.c_void_p, C.c_void_p], W.BOOL),
    (dbg.StackWalk64, [W.DWORD, W.HANDLE, W.HANDLE, C.c_void_p, C.c_void_p] + [C.c_void_p] * 4, W.BOOL),
]:
    f.argtypes, f.restype = args, res


def listing(kind, entry, first, step, pid=0):
    snap = k32.CreateToolhelp32Snapshot(kind, pid)
    e = entry()
    e.size = C.sizeof(e)
    ok = first(snap, C.byref(e))
    while ok:
        yield e
        ok = step(snap, C.byref(e))
    k32.CloseHandle(snap)


def cpu(thread):
    t = [C.c_uint64() for _ in range(4)]
    k32.GetThreadTimes(thread, *[C.byref(x) for x in t])
    return t[2].value + t[3].value


def busiest(parent):
    """The thread with the most processor time among all workers."""
    pids = {e.pid for e in listing(2, ProcessEntry, k32.Process32First, k32.Process32Next) if e.parent == parent}
    best = (0, None, None)
    for e in listing(4, ThreadEntry, k32.Thread32First, k32.Thread32Next):
        if e.pid in pids:
            h = k32.OpenThread(0x4A, False, e.tid)
            if h:
                best = max(best, (cpu(h), e.pid, e.tid), key=lambda b: b[0])
                k32.CloseHandle(h)
    return best[1:]


def main():
    seconds, command = float(sys.argv[1]), sys.argv[sys.argv.index("--") + 1:]
    child = subprocess.Popen(command)
    leaf, inclusive, samples = collections.Counter(), collections.Counter(), 0
    raw = (C.c_char * (1232 + 16))()
    context = C.c_void_p((C.addressof(raw) + 15) & ~15)
    end = time.time() + seconds
    names, opened = {}, {}
    pid = tid = None
    dbg.SymSetOptions(0x2 | 0x4)
    look = 0
    while time.time() < end and child.poll() is None:
        if time.time() > look:
            look = time.time() + 0.3
            pid, tid = busiest(child.pid)
            if pid and pid not in opened:
                h = k32.OpenProcess(0x1F0FFF, False, pid)
                dbg.SymInitialize(h, os.path.dirname(os.path.abspath(command[0])).encode(), True)
                opened[pid] = h
        thread = k32.OpenThread(0x5A, False, tid) if tid else None
        if not thread:
            time.sleep(0.05)
            continue
        process, stack = opened[pid], []
        if k32.SuspendThread(thread) != 0xFFFFFFFF:
            C.c_uint32.from_address(context.value + 0x30).value = 0x10000B
            if k32.GetThreadContext(thread, context):
                reg = lambda o: C.c_uint64.from_address(context.value + o).value
                f = Frame()
                f.pc.offset, f.stack.offset, f.frame.offset = reg(0xF8), reg(0x98), reg(0xA0)
                f.pc.mode = f.stack.mode = f.frame.mode = 3
                while len(stack) < 48 and dbg.StackWalk64(0x8664, process, thread, C.byref(f), context, None,
                                                          C.cast(dbg.SymFunctionTableAccess64, C.c_void_p),
                                                          C.cast(dbg.SymGetModuleBase64, C.c_void_p), None) and f.pc.offset:
                    stack.append(f.pc.offset)
            k32.ResumeThread(thread)
        k32.CloseHandle(thread)
        found = []
        for a in stack:
            if (pid, a) not in names:
                s = Symbol(size=88, maxlen=1000)
                names[pid, a] = s.name.decode() if dbg.SymFromAddr(process, a, None, C.byref(s)) else "?"
            found.append(names[pid, a])
        if found:
            samples += 1
            leaf[found[0]] += 1
            inclusive.update(set(found))
        time.sleep(0.01)
    if child.poll() is None:
        child.kill()
        for h in opened.values():  # its workers
            k32.TerminateProcess(h, 1)
    print(f"{samples} samples\n-- in the routine itself")
    for n, c in leaf.most_common(22):
        print(f"{c / max(samples, 1):6.1%}  {n[:130]}")
    print("-- in the routine and what it calls")
    for n, c in inclusive.most_common(45):
        print(f"{c / max(samples, 1):6.1%}  {n[:130]}")


if __name__ == "__main__":
    main()
