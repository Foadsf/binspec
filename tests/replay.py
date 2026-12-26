"""Runs the algorithm recovered from a compiled tests/programs/sample.c and prints what it does.

    binspec sample -f json | python replay.py - ARG...

The model is interpreted with C semantics: nothing of the original program is executed. The
output has to equal that of the program itself. (Floating-point arguments of printf are printed
as `?`: compilers pass them in registers that the calling code does not name.)
"""
import json
import re
import struct
import sys

sys.setrecursionlimit(20000)


# The formats of sample.c.
FORMATS = ("crc %08x\n", "%s at %d, mean %f\n")


class Exit(Exception):
    pass


class Jump(Exception):
    def __init__(self, label):
        self.label = label


class Break(Exception):
    pass


class Continue(Exception):
    pass


class Return(Exception):
    def __init__(self, value):
        self.value = value


def norm_type(ty):
    t = ty.strip()
    while True:
        for p in ("const ", "volatile ", "restrict ", "struct ", "union ", "enum "):
            if t.startswith(p):
                t = t[len(p):].strip()
                break
        else:
            return t


def size_of(ty, ptr, type_sizes=None):
    ty = ty.strip()
    if ty.endswith("*") or "(*" in ty:
        return ptr
    m = re.match(r"(.*?)\[(\d+)\](.*)", ty)
    if m:
        return int(m[2]) * size_of((m[1] + m[3]).strip(), ptr, type_sizes)
    t = norm_type(ty)
    if type_sizes and t in type_sizes:
        return type_sizes[t]
    if t in ("bool", "char", "signed char", "unsigned char", "void", "code", "undefined"):
        return 1
    if t in ("short", "signed short", "unsigned short", "short int", "unsigned short int"):
        return 2
    if t in ("int", "signed int", "unsigned int", "unsigned", "signed"):
        return 4
    if t in ("long", "signed long", "unsigned long", "long int", "unsigned long int"):
        return ptr
    if t in ("long long", "signed long long", "unsigned long long"):
        return 8
    if t in ("float", "double"):
        return 4 if t == "float" else 8
    if t == "unknown":
        return ptr
    n = int(re.search(r"\d+", t)[0])
    return n // 8 if t.endswith("_t") else n


def pointee(ty):
    m = re.match(r"(.*?)\[\d+\](.*)", ty)
    if m:
        return (m[1] + m[2]).strip()
    return ty[:-1].strip() if ty.endswith("*") else None


class Machine:
    def __init__(self, model):
        self.model = model
        self.ptr = model["bits"] // 8
        self.big = model["endianness"] == "big"
        self.memory = {}
        self.top = 0x7000_0000
        self.functions = {f["name"]: f for f in model["functions"]}
        self.at = {int(f["address"], 16): f["name"] for f in model["functions"]}
        self.type_sizes = {t["name"]: t["size"] for t in model.get("types", []) if t.get("size")}
        self.type_fields = {
            t["name"]: {fld["name"]: (fld["offset"], fld["type"]) for fld in t.get("fields", [])}
            for t in model.get("types", [])
            if t.get("fields")
        }
        self.by_address = {}
        self.names = {}
        self.output = []
        for t in model.get("constants", []):
            for i, b in enumerate(bytes.fromhex(t["bytes"])):
                self.memory[int(t["address"], 16) + i] = b
        for t in model.get("strings", []):
            for i, b in enumerate(t["value"].encode() + b"\0"):
                self.memory[int(t["address"], 16) + i] = b
        self.globals = {}
        for g in model["globals"]:
            a = self.globals[g["name"]] = int(g["address"], 16)
            for i, b in enumerate(bytes.fromhex(g.get("initial", ""))):
                self.memory[a + i] = b

    def alloc(self, n):
        a = self.top
        self.top += (n + 31) & ~15
        return a

    def symbol(self, name):
        if name not in self.names:
            self.names[name] = self.alloc(16)
            self.by_address[self.names[name]] = name
        return self.names[name]

    def text(self, s):
        key = "\0text" + s
        if key not in self.names:
            data = s.encode() + b"\0"
            self.names[key] = self.alloc(len(data))
            for i, b in enumerate(data):
                self.memory[self.names[key] + i] = b
        return self.names[key]

    def string(self, a):
        out = bytearray()
        while self.memory.get(a, 0):
            out.append(self.memory[a])
            a += 1
        return out.decode("latin-1")

    # Memory and conversions.
    def is_float(self, ty):
        return ty in ("float", "double")

    def sz(self, ty):
        return size_of(ty, self.ptr, self.type_sizes)

    def field_info(self, ty, name):
        rec = norm_type(ty)
        if rec in self.type_fields and name in self.type_fields[rec]:
            return self.type_fields[rec][name]
        for fields in self.type_fields.values():
            if name in fields:
                return fields[name]
        raise KeyError(f"{ty}.{name}")

    def is_signed(self, ty):
        t = norm_type(ty)
        return t.startswith("int") or t in ("char", "signed char", "short", "int", "long", "long long")

    def convert(self, v, ty):
        if self.is_float(ty):
            return struct.unpack("f", struct.pack("f", v))[0] if ty == "float" else float(v)
        if ty == "bool":
            return int(bool(v))
        bits = 8 * self.sz(ty)
        v = int(v) & ((1 << bits) - 1)
        return v - (1 << bits) if self.is_signed(ty) and v >> (bits - 1) else v

    def load(self, a, ty):
        n = self.sz(ty)
        raw = bytes(self.memory.get(a + i, 0) for i in range(n))
        if self.is_float(ty):
            return struct.unpack((">" if self.big else "<") + ("f" if n == 4 else "d"), raw)[0]
        return self.convert(int.from_bytes(raw, "big" if self.big else "little"), ty)

    def store(self, a, v, ty):
        n = self.sz(ty)
        if self.is_float(ty):
            raw = struct.pack((">" if self.big else "<") + ("f" if n == 4 else "d"), v)
        else:
            raw = (int(v) & ((1 << 8 * n) - 1)).to_bytes(n, "big" if self.big else "little")
        for i, b in enumerate(raw):
            self.memory[a + i] = b

    # Expressions. Each gives (value, type).
    def place(self, e, frame):
        (kind, x), = e.items()
        if kind in ("var", "global"):
            if x in frame:
                return frame[x]
            if x in self.globals:
                return self.globals[x], frame["\0globals"].get(x, "unknown")
            raise KeyError(x)
        if kind == "deref":
            v, ty = self.eval(x, frame)
            return self.address(v), pointee(ty) or "unknown"
        if kind == "index":
            base, ty = self.eval(x["base"], frame)
            to = pointee(ty)
            return self.address(base + self.eval(x["index"], frame)[0] * self.sz(to)), to
        if kind == "field":
            if x.get("arrow"):
                base, ty = self.eval(x["base"], frame)
                a = self.address(base)
                rec = pointee(ty) or ty
            else:
                a, rec = self.place(x["base"], frame)
            off, fty = self.field_info(rec, x["field"])
            return self.address(a + off), fty
        if kind == "part":
            a, _ = self.place(x["base"], frame)
            return a + x["offset"], "undefined%d" % x["size"]
        if kind == "cast":
            return self.place(x["value"], frame)
        raise NotImplementedError(kind)

    def address(self, v):
        return v & ((1 << 8 * self.ptr) - 1)

    def promote(self, ty):
        return ty if self.is_float(ty) or pointee(ty) or self.sz(ty) >= 4 else "int32_t"

    def eval(self, e, frame):
        (kind, x), = e.items()
        if kind in ("var", "global", "deref", "index", "part", "field"):
            a, ty = self.place(e, frame)
            return (a, pointee(ty) + " *") if "[" in ty else (self.load(a, ty), ty)
        if kind == "function":
            return self.symbol(x), "code *"
        if kind == "int":
            v = int(x)
            for ty in ("int32_t", "uint32_t", "int64_t"):
                if self.convert(v, ty) == v and (ty != "uint32_t" or v >> 31):
                    return v, ty
            return v, "uint64_t"
        if kind == "real":
            return float(x), "double"
        if kind == "text":
            return self.text(x), "char *"
        if kind == "bool":
            return int(x), "bool"
        if kind == "address_of":
            a, ty = self.place(x, frame)
            return a, ty + " *" if "[" not in ty else pointee(ty) + " *"
        if kind == "cast":
            v, _ = self.eval(x["value"], frame)
            return self.convert(v, x["to"]), x["to"]
        if kind == "unary":
            v, ty = self.eval(x["value"], frame)
            if x["op"] == "!":
                return int(not v), "bool"
            ty = self.promote(ty)
            return self.convert(-v if x["op"] == "-" else ~v, ty), ty
        if kind == "choose":
            return self.eval(x["then"] if self.eval(x["condition"], frame)[0] else x["otherwise"], frame)
        if kind == "after":
            self.run(x["first"], frame)
            return self.eval(x["value"], frame)
        if kind == "call":
            return self.call(x, frame)
        if kind == "binary":
            return self.binary(x, frame)
        raise NotImplementedError(kind)

    def binary(self, x, frame):
        op = x["op"]
        if op in ("&&", "||"):
            l = bool(self.eval(x["left"], frame)[0])
            return (int(l and bool(self.eval(x["right"], frame)[0])) if op == "&&" else int(l or bool(self.eval(x["right"], frame)[0]))), "bool"
        (l, lt), (r, rt) = self.eval(x["left"], frame), self.eval(x["right"], frame)
        lp, rp = pointee(lt), pointee(rt)
        if op in "+-" and (lp or rp):
            if lp and rp:
                return (l - r) // self.sz(lp), "int64_t"
            return (l + (r if op == "+" else -r) * self.sz(lp), lt) if lp else (r + l * self.sz(rp), rt)
        lt, rt = self.promote(lt), self.promote(rt)
        if op in ("<<", ">>"):
            return self.convert(l << r if op == "<<" else l >> r, lt), lt
        if self.is_float(lt) or self.is_float(rt):
            ty = "double"
        else:
            a, b = self.sz(lt), self.sz(rt)
            wide = lt if a > b else rt if b > a else rt if self.is_signed(lt) else lt
            ty = wide
        l, r = self.convert(l, ty), self.convert(r, ty)
        if op in ("==", "!=", "<", "<=", ">", ">="):
            return int({"==": l == r, "!=": l != r, "<": l < r, "<=": l <= r, ">": l > r, ">=": l >= r}[op]), "bool"
        if op == "/" and ty != "double":
            v = abs(l) // abs(r) * (1 if (l < 0) == (r < 0) else -1)
        elif op == "%":
            v = abs(l) % abs(r) * (-1 if l < 0 else 1)
        else:
            v = {"+": lambda: l + r, "-": lambda: l - r, "*": lambda: l * r, "/": lambda: l / r, "&": lambda: l & r, "|": lambda: l | r, "^": lambda: l ^ r}[op]()
        return self.convert(v, ty), ty

    # Calls.
    def call(self, c, frame):
        (kind, name), = c["target"].items()
        args = [self.eval(a, frame) for a in c["arguments"]]
        if kind == "pointer":
            at = self.eval(name, frame)[0]
            name = self.by_address.get(at) or self.at[at & ~1 if self.model["architecture"] == "arm" else at]
        if kind == "primitive":
            return self.primitive(name, args)
        return self.invoke(name, args)

    def primitive(self, name, args):
        v = [a[0] if isinstance(a[0], int) else struct.unpack(">Q", struct.pack(">d", a[0]))[0] for a in args]
        if name == "LZCOUNT":
            bits = 8 * size_of(args[0][1], self.ptr)
            return bits - (v[0] & (1 << bits) - 1).bit_length(), "int32_t"
        if name in ("VectorSignedToFloat", "VectorUnsignedToFloat"):  # VCVT on ARM
            return float(self.convert(v[0], "uint32_t" if "Unsigned" in name else "int32_t")), "double"
        if name in ("LOCK", "UNLOCK"):
            return 0, "int32_t"
        if name.startswith("xs"):  # floating-point vector instructions of PowerPC, not modelled
            return 0.0, "double"
        m = re.fullmatch(r"(CONCAT|SUB|SEXT|ZEXT|CARRY)(\d+)", name)
        if not m:
            raise NotImplementedError(name)
        half = len(m[2]) // 2
        a, b = int(m[2][:half]), int(m[2][half:])
        if m[1] == "CONCAT":
            return (v[0] & (1 << 8 * a) - 1) << 8 * b | v[1] & (1 << 8 * b) - 1, "undefined%d" % (a + b)
        if m[1] == "SUB":
            return (v[0] & (1 << 8 * a) - 1) >> 8 * v[1] & (1 << 8 * b) - 1, "undefined%d" % b
        if m[1] == "ZEXT":
            return v[0] & (1 << 8 * a) - 1, "undefined%d" % b
        raise NotImplementedError(name)

    def invoke(self, name, args):
        v = [a[0] for a in args]
        bare = name.split("@")[0].strip("_").replace("ieee128", "")
        if name in self.functions and v and self.string(v[0]) in FORMATS:
            bare = "printf"  # a runtime library that is part of the program
        elif name in self.functions:
            return self.enter(self.functions[name], args)
        if bare == "malloc":
            return self.alloc(v[0]), "void *"
        if bare == "strlen":
            return len(self.string(v[0])), "uint64_t"
        if bare in ("strncpy", "strncpy_chk"):
            s = self.string(v[1]).encode("latin-1")[: v[2]].ljust(v[2], b"\0")
            for i, b in enumerate(s):
                self.memory[v[0] + i] = b
            return v[0], "char *"
        if bare == "qsort":
            import functools

            base, n, size, compare = v[:4]
            f = self.by_address[compare]
            items = [[self.memory.get(base + i * size + k, 0) for k in range(size)] for i in range(n)]
            a, b = self.alloc(size), self.alloc(size)

            def order(x, y):
                for k in range(size):
                    self.memory[a + k], self.memory[b + k] = x[k], y[k]
                return self.convert(self.invoke(f, [(a, "void *"), (b, "void *")])[0], "int32_t")

            for i, x in enumerate(sorted(items, key=functools.cmp_to_key(order))):
                for k in range(size):
                    self.memory[base + i * size + k] = x[k]
            return 0, "int32_t"
        if bare == "printf":
            self.output.append(self.format(self.string(v[0]), args[1:]))
            return 0, "int32_t"
        if bare in ("fprintf", "crt_atexit", "main"):
            return 0, "int32_t"
        if bare in ("exit", "abort"):
            raise Exit()
        raise NotImplementedError(name)

    def format(self, f, args):
        it = iter(args)

        def one(m):
            if m[2] == "%":
                return "%"
            if m[2] in "feg":
                next(it, None)
                return "?"
            v = next(it, (0, "int32_t"))[0]
            if m[2] == "s":
                return self.string(v)
            return ("%" + m[1] + m[2]) % self.convert(v, "int32_t" if m[2] == "d" else "uint32_t")

        return re.sub(r"%([-0-9.]*)l*([a-z%])", one, f)

    def enter(self, f, args):
        frame = {"\0globals": {g["name"]: g["type"] for g in f.get("globals", [])}}
        base = self.alloc(0x10000) + 0x10000
        for v in f["parameters"] + f.get("locals", []):
            # Names like iStack_48 tell the place in the stack frame; neighbours can form an array.
            m = re.search(r"Stack_([0-9a-f]+)$", v["name"])
            frame[v["name"]] = base - int(m[1], 16) if m else self.alloc(self.sz(v["type"])), v["type"]
        for p, (v, _) in zip(f["parameters"], args):
            self.store(*(frame[p["name"]][0], self.convert(v, p["type"]), p["type"]))
        try:
            self.sequence(f["body"], frame)
        except Return as r:
            v = r.value
            ty = f["returns"]
            return (self.convert(v[0], ty), ty) if v and ty != "void" else (v or (0, "int32_t"))
        return 0, "int32_t"

    # Statements.
    def labels(self, body):
        for s in body:
            if isinstance(s, dict):
                (kind, x), = s.items()
                if kind == "label":
                    yield x
                elif kind == "if":
                    yield from self.labels(x["then"])
                    yield from self.labels(x["otherwise"])
                elif kind in ("while", "do_while"):
                    yield from self.labels(x["body"])
                elif kind == "switch":
                    for c in x["cases"]:
                        yield from self.labels(c["body"])

    def sequence(self, body, frame, seek=None):
        """Runs a list of statements, starting at label `seek` if given."""
        i = 0
        while i < len(body) or seek:
            try:
                while i < len(body):
                    s = body[i]
                    if seek and s == {"label": seek}:
                        seek = None
                    elif not seek or seek in self.labels([s]):
                        target, seek = seek, None
                        self.step(s, frame, target)
                    i += 1
                return
            except Jump as j:
                if j.label not in self.labels(body):
                    raise
                seek, i = j.label, 0

    run = sequence

    def step(self, s, frame, seek):
        if s == "break":
            raise Break()
        if s == "continue":
            raise Continue()
        (kind, x), = s.items()
        if kind == "assign":
            a, ty = self.place(x["target"], frame)
            v, _ = self.eval(x["value"], frame)
            self.store(a, self.convert(v, ty), ty)
        elif kind == "call":
            self.call(x, frame)
        elif kind == "return":
            raise Return(self.eval(x, frame) if x else None)
        elif kind == "goto":
            raise Jump(x)
        elif kind == "label":
            pass
        elif kind == "if":
            if seek:
                first = seek in self.labels(x["then"])
            else:
                first = self.eval(x["condition"], frame)[0]
            self.sequence(x["then"] if first else x["otherwise"], frame, seek)
        elif kind in ("while", "do_while"):
            check = kind == "while"
            while True:
                if check and not seek and not self.eval(x["condition"], frame)[0]:
                    break
                try:
                    self.sequence(x["body"], frame, seek)
                except Break:
                    break
                except Continue:
                    pass
                seek = None
                if kind == "do_while" and not self.eval(x["condition"], frame)[0]:
                    break
        elif kind == "switch":
            v = self.eval(x["value"], frame)[0]
            cases = x["cases"]
            at = next((i for i, c in enumerate(cases) if any(self.eval(k, frame)[0] == v for k in c["values"])), None)
            if at is None:
                at = next((i for i, c in enumerate(cases) if not c["values"]), len(cases))
            if seek:
                at = next(i for i, c in enumerate(cases) if seek in self.labels(c["body"]))
            try:
                while at < len(cases):
                    self.sequence(cases[at]["body"], frame, seek)
                    seek = None
                    if not cases[at].get("falls_through"):
                        break
                    at += 1
            except Break:
                pass
        else:
            raise NotImplementedError(kind)


def main():
    source = sys.stdin.buffer if sys.argv[1] == "-" else open(sys.argv[1], "rb")
    m = Machine(json.loads(source.read()))
    argv = sys.argv[2:]
    table = m.alloc(m.ptr * (len(argv) + 1))
    for i, a in enumerate(argv):
        m.store(table + i * m.ptr, m.text(a), "void *")
    f = m.functions.get("main") or next(f for f in m.functions.values() if FORMATS[0] in f.get("strings", []))
    r = m.enter(f, [(len(argv), "int32_t"), (table, "void *")])
    sys.stdout.write("".join(m.output))
    print("returns", m.convert(r[0], "int32_t"))


if __name__ == "__main__":
    main()
