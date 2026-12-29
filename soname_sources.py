import os
import re
from collections import defaultdict
from pathlib import Path

_NUM = re.compile(r"[0-9]+(?:\.[0-9]+)*")
_SKIP_DIRS = {"test", "tests", "testing", "unittest", "unittests", "unit_tests", "example", "examples", "doc",
              "docs", "sample", "samples", "benchmark", "benchmarks", "win32", "windows", "msvc", "contrib", ".git"}
_FOREIGN_DIRS = {"3rdparty", "3rd_party", "third_party", "thirdparty", "third-party", "third_parties", "external",
                 "externals", "extern", "deps", "vendor", "vendored", "subprojects", "bundled", "ext", "contrib"}
_PROPS = ("SOVERSION", "VERSION", "OUTPUT_NAME", "PREFIX")
_FALSE = {"", "0", "off", "no", "false", "n", "ignore", "notfound"}
_TRUE = {"1", "on", "yes", "true", "y"}
_CMP = {"STREQUAL", "EQUAL", "LESS", "GREATER", "LESS_EQUAL", "GREATER_EQUAL", "VERSION_EQUAL", "VERSION_LESS",
        "VERSION_GREATER", "VERSION_LESS_EQUAL", "VERSION_GREATER_EQUAL", "MATCHES", "STRLESS", "STRGREATER"}
_OTHER_PLATFORMS = {"WIN32", "MSVC", "MSVC_IDE", "CYGWIN", "MINGW", "MSYS", "ANDROID", "APPLE", "IOS", "EMSCRIPTEN",
                    "BORLAND", "WINCE", "WIN64", "QNXNTO", "HAIKU", "CMAKE_CROSSCOMPILING", "WATCOM"}


def _read(path):
    try:
        if Path(path).stat().st_size > 8 * 1024 * 1024:
            return ""
        return Path(path).read_bytes().decode("utf-8", "replace")
    except OSError:
        return ""


def build_files(root, accept, depth=7):
    found = []
    root = Path(root)
    for folder, dirs, files in os.walk(root):
        level = len(Path(folder).relative_to(root).parts)
        dirs[:] = [] if level >= depth else sorted(d for d in dirs if d.lower() not in _SKIP_DIRS)
        found += [Path(folder) / name for name in sorted(files) if accept(name)]
    return found


def _foreign(path, root):
    return any(part.lower() in _FOREIGN_DIRS for part in Path(path).relative_to(root).parts[:-1])


_HEAD = re.compile(r"#[^\n]*|([A-Za-z_][A-Za-z0-9_]*)[ \t]*\(")


def _calls(text):
    if "#[" in text:
        text = re.sub(r"#\[(=*)\[.*?\]\1\]", "", text, flags=re.S)
    out, i, n = [], 0, len(text)
    while i < n:
        m = _HEAD.search(text, i)
        if not m:
            break
        if m[1] is None:
            i = m.end()
            continue
        j, args, depth, cur, quoted, have = m.end(), [], 1, [], False, False
        while j < n and depth:
            ch = text[j]
            j += 1
            if ch == "\\" and j < n:
                nxt = text[j]
                j += 1
                cur.append({"n": "\n", "t": "\t", ")": ")", "(": "("}.get(nxt, nxt))
                have = True
                continue
            if ch == '"':
                quoted, have = not quoted, True
                continue
            if quoted:
                cur.append(ch)
                continue
            if ch == "#":
                end = text.find("\n", j)
                j = n if end < 0 else end
                continue
            if ch in "() \t\r\n":
                if have:
                    args.append("".join(cur))
                    cur, have = [], False
                if ch == "(":
                    depth += 1
                    args.append("(")
                elif ch == ")":
                    depth -= 1
                    if depth:
                        args.append(")")
                continue
            cur.append(ch)
            have = True
        out.append((m[1].lower(), args))
        i = j
    return out


def _vt(v):
    parts = [int(x) for x in re.findall(r"\d+", (v or "").split("-")[0])[:6]]
    while parts and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def _on(v):
    low = v.lower()
    return not (low in _FALSE or low.endswith("-notfound"))


def _block(calls, i):
    cmd, end, depth, cuts = calls[i][0], i + 1, 0, [i]
    while end < len(calls):
        c = calls[end][0]
        if c == cmd:
            depth += 1
        elif c == "end" + cmd:
            if not depth:
                break
            depth -= 1
        elif cmd == "if" and not depth and c in ("else", "elseif"):
            cuts.append(end)
        end += 1
    cuts.append(end)
    return end, cuts


class CMakeReader:
    def __init__(self, root, forced=()):
        self.root = Path(os.path.abspath(root))
        self.forced = dict(forced)
        self.vars = {k: "" for k in _OTHER_PLATFORMS}
        self.vars.update({"UNIX": "1", "LINUX": "1", "CMAKE_SYSTEM_NAME": "Linux", "CMAKE_SYSTEM": "Linux",
                          "CMAKE_HOST_SYSTEM_NAME": "Linux", "BUILD_SHARED_LIBS": "ON"})
        for k in ("CMAKE_SOURCE_DIR", "PROJECT_SOURCE_DIR", "CMAKE_HOME_DIRECTORY"):
            self.vars[k] = str(self.root)
        self.vars.update(self.forced)
        self.targets = defaultdict(lambda: defaultdict(set))
        self.macros, self.visited, self.cache, self.outer = {}, {}, {}, []
        self.modules = defaultdict(list)
        self.shared = set()
        self.steps = self.nesting = self.frames = 0
        self.used = defaultdict(int)

    def expand(self, text):
        for _ in range(10):
            if "$" not in text:
                return text
            missing = []

            def sub(m):
                v = self.vars.get(m[1])
                if v is None:
                    missing.append(m[1])
                    return m[0]
                return v
            new = re.sub(r"\$\{([^${}]*)\}", sub, text)
            if missing:
                return None
            if new == text:
                return None if re.search(r"\$(?:ENV|CACHE|\w*)[<{]", text) else text
            text = new
        return None

    def put(self, key, value, sure):
        if not key or key in self.forced:
            return
        if sure or self.vars.get(key) == value:
            self.vars[key] = value
        else:
            self.vars[key] = None

    def cond(self, args):
        pos = 0

        def peek():
            return args[pos] if pos < len(args) else None

        def take():
            nonlocal pos
            pos += 1
            return args[pos - 1]

        def operand(tok, bare=False):
            if "$" in tok:
                return self.expand(tok)
            if tok in self.vars:
                return self.vars[tok]
            if bare or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]*", tok):
                return tok
            return None

        def atom():
            tok = take()
            if tok == "(":
                v = either()
                take()
                return v
            if tok == "NOT":
                v = atom()
                return None if v is None else not v
            if tok in ("DEFINED", "EXISTS", "COMMAND", "TARGET", "IS_DIRECTORY", "POLICY", "IS_ABSOLUTE", "TEST",
                       "IS_SYMLINK"):
                arg = self.expand(take())
                if tok == "DEFINED" and arg is not None and self.vars.get(arg) is not None:
                    return True
                if tok == "DEFINED" and arg is not None and arg not in self.vars and self.nesting \
                        and not arg.startswith("CMAKE"):
                    return False
                return None
            if peek() in _CMP:
                op, right = take(), take()
                a = operand(tok)
                b = operand(right, op in ("STREQUAL", "MATCHES"))
                if a is None or b is None:
                    return None
                if op == "STREQUAL":
                    return a == b
                if op == "MATCHES":
                    m = re.search(b, a)
                    for g, v in enumerate(m.groups() if m else (), 1):
                        self.vars["CMAKE_MATCH_%d" % g] = v or ""
                    return m is not None
                x, y = _vt(a), _vt(b)
                return {"EQUAL": x == y, "LESS": x < y, "GREATER": x > y, "LESS_EQUAL": x <= y,
                        "GREATER_EQUAL": x >= y}.get(op.replace("VERSION_", ""))
            if peek() == "IN_LIST":
                take()
                take()
                return None
            if "$" in tok:
                v = self.expand(tok)
                if v is None:
                    return None
                return v.lower() in _TRUE or (v.isdigit() and int(v) != 0)
            if tok.lower() in _TRUE or (tok.isdigit() and int(tok) != 0):
                return True
            if not _on(tok):
                return False
            v = self.vars.get(tok)
            return None if v is None else _on(v)

        def both():
            v = atom()
            while peek() == "AND":
                take()
                w = atom()
                v = all_of([v, w])
            return v

        def either():
            v = both()
            while peek() == "OR":
                take()
                w = both()
                v = True if v is True or w is True else (None if v is None or w is None else False)
            return v
        if not args:
            return False
        try:
            return either()
        except (IndexError, RecursionError, re.error, ValueError):
            return None

    def version(self, prefixes, v):
        parts = (v or "").split(".")
        for p in prefixes:
            self.vars[p + "_VERSION"] = v
            for i, part in enumerate(("MAJOR", "MINOR", "PATCH", "TWEAK")):
                self.vars["%s_VERSION_%s" % (p, part)] = None if v is None else (parts[i] if i < len(parts) else "")

    def prop(self, target, key, raw, sure):
        name = self.expand(target)
        value = self.expand(raw)
        if name is None:
            if key == "SOVERSION":
                self.shared.add(value)
            return
        slot = self.targets[name][key]
        if sure:
            slot.clear()
        elif key in ("OUTPUT_NAME", "PREFIX") and not slot:
            slot.add(name if key == "OUTPUT_NAME" else "lib")
        slot.add(value)

    def string(self, args, sure):
        op = args[0] if args else ""
        key, val = None, None
        try:
            if op == "REGEX" and len(args) >= 5 and args[1] == "REPLACE":
                pat, rep, key = self.expand(args[2]), self.expand(args[3]), self.expand(args[4])
                src = self.expand("".join(args[5:]))
                if None not in (pat, rep, src) and src.strip():
                    val = re.sub(pat, rep, src, flags=re.M) if re.search(pat, src) else src
            elif op == "REGEX" and len(args) >= 4 and args[1] in ("MATCH", "MATCHALL"):
                pat, key, src = self.expand(args[2]), self.expand(args[3]), self.expand("".join(args[4:]))
                if None not in (pat, src):
                    found = list(re.finditer(pat, src))
                    hits = [m[0] for m in found]
                    if args[1] == "MATCH" and found:
                        for g, v in enumerate(found[0].groups(), 1):
                            self.put("CMAKE_MATCH_%d" % g, v or "", sure)
                    val = ";".join(hits if args[1] == "MATCHALL" else hits[:1])
            elif op == "REPLACE" and len(args) >= 4:
                a, b, key, src = self.expand(args[1]), self.expand(args[2]), self.expand(args[3]), self.expand("".join(args[4:]))
                if None not in (a, b, src) and a:
                    val = src.replace(a, b)
            elif op in ("TOLOWER", "TOUPPER") and len(args) == 3:
                src, key = self.expand(args[1]), self.expand(args[2])
                if src is not None:
                    val = src.lower() if op == "TOLOWER" else src.upper()
            elif op == "CONCAT" and len(args) >= 2:
                key, val = self.expand(args[1]), self.expand("".join(args[2:]))
            elif op == "SUBSTRING" and len(args) == 5:
                key = self.expand(args[4])
        except (re.error, IndexError):
            val = None
        self.put(key, val, sure)

    def file(self, args, here, sure):
        if len(args) < 3 or args[0] not in ("READ", "STRINGS"):
            return
        rel, key = self.expand(args[1]), self.expand(args[2])
        val = None
        if rel and len(rel) < 1000:
            path = Path(os.path.normpath(here / rel))
            if str(path).startswith(str(self.root) + "/") and path.is_file():
                text = _read(path)
                if args[0] == "READ" and len(args) == 3:
                    val = text
                elif args[0] == "STRINGS":
                    k = args.index("REGEX") if "REGEX" in args else -1
                    pat = self.expand(args[k + 1]) if 0 < k < len(args) - 1 else ("" if k < 0 else None)
                    if pat is not None:
                        try:
                            val = ";".join(x for x in text.splitlines() if x and re.search(pat, x))
                        except re.error:
                            val = None
        self.put(key, val, sure)

    def parse(self, path):
        if path not in self.cache:
            self.cache[path] = _calls(_read(path))
        return self.cache[path]

    def run_file(self, path, here, sure):
        if self.frames > 30:
            return
        self.visited[path] = True
        saved = self.vars.get("CMAKE_CURRENT_LIST_DIR")
        self.vars["CMAKE_CURRENT_LIST_DIR"] = str(path.parent)
        self.frames += 1
        self.run(self.parse(path), here, sure)
        self.frames -= 1
        self.vars["CMAKE_CURRENT_LIST_DIR"] = saved

    def enter(self, folder, sure):
        saved = dict(self.vars)
        self.outer.append({})
        self.vars["CMAKE_CURRENT_SOURCE_DIR"] = str(folder)
        self.run_file(folder / "CMakeLists.txt", folder, sure)
        saved.update(self.outer.pop())
        self.vars = saved

    def run(self, calls, here, sure):
        i = 0
        while i < len(calls):
            self.steps += 1
            if self.steps > 300000:
                return True
            cmd, args = calls[i]
            if cmd == "if":
                end, cuts = _block(calls, i)
                vague = False
                for a, b in zip(cuts, cuts[1:]):
                    kind, cargs = calls[a]
                    v = True if kind == "else" else self.cond(cargs)
                    if v is False:
                        continue
                    vague = vague or v is None
                    if self.run(calls[a + 1:b], here, sure and not vague):
                        return True
                    if v is True:
                        break
                i = end + 1
                continue
            if cmd in ("function", "macro"):
                end, _ = _block(calls, i)
                if args:
                    self.macros[args[0].lower()] = (cmd, args[1:], calls[i + 1:end])
                i = end + 1
                continue
            if cmd in ("foreach", "while"):
                end, _ = _block(calls, i)
                body = calls[i + 1:end]
                items = self.loop(args) if cmd == "foreach" and len(args) >= 2 else None
                if items is None:
                    if args and cmd == "foreach":
                        self.vars[args[0]] = None
                    self.run(body, here, False)
                else:
                    for item in items:
                        self.vars[args[0]] = item
                        if self.run(body, here, sure):
                            return True
                if args and cmd == "foreach":
                    self.vars.pop(args[0], None)
                i = end + 1
                continue
            i += 1
            if cmd == "return" and sure and self.nesting:
                return True
            try:
                self.step(cmd, args, here, sure)
            except (IndexError, ValueError, TypeError, re.error, OSError):
                continue
        return False

    def loop(self, args):
        rest, vals, mode = args[1:], [], "ITEMS"
        if rest[0] == "RANGE" or "ZIP_LISTS" in rest:
            return None
        for t in rest[1:] if rest[0] == "IN" else rest:
            if t in ("LISTS", "ITEMS"):
                mode = t
            elif mode == "LISTS":
                k = self.expand(t)
                vals.append(self.vars.get(k) if k else None)
            else:
                vals.append(self.expand(t))
        if None in vals:
            return None
        flat = [x for v in vals for x in v.split(";") if x]
        return flat if len(flat) <= 300 else None

    def step(self, cmd, args, here, sure):
        if cmd == "set" and args:
            key, rest = self.expand(args[0]), args[1:]
            if not key:
                return
            if "CACHE" in rest:
                if "FORCE" not in rest and self.vars.get(key) is not None:
                    return
                rest = rest[:rest.index("CACHE")]
            parent = rest[-1:] == ["PARENT_SCOPE"]
            vals = [self.expand(a) for a in (rest[:-1] if parent else rest)]
            val = None if None in vals else ";".join(vals)
            if parent:
                if self.outer and key not in self.forced:
                    self.outer[-1][key] = val if sure else None
                return
            self.put(key, val, sure)
        elif cmd == "option" and len(args) >= 2:
            key = self.expand(args[0])
            if key and key not in self.vars:
                self.put(key, self.expand(args[2]) if len(args) > 2 else "OFF", sure)
        elif cmd == "cmake_dependent_option" and len(args) >= 5:
            key = self.expand(args[0])
            if key and key not in self.vars:
                gate = self.expand(args[3])
                v = None if gate is None else all_of([self.cond(g.split()) for g in gate.split(";")])
                self.put(key, None if v is None else self.expand(args[2] if v else args[4]), sure)
        elif cmd == "project" and args:
            name = self.expand(args[0])
            if not name:
                return
            self.vars["PROJECT_NAME"] = name
            self.vars["%s_SOURCE_DIR" % name] = str(here)
            first = "CMAKE_PROJECT_NAME" not in self.vars
            self.vars.setdefault("CMAKE_PROJECT_NAME", name)
            if "VERSION" in args:
                v = self.expand(args[args.index("VERSION") + 1])
                self.version(["PROJECT", name] + (["CMAKE_PROJECT"] if first else []), v)
        elif cmd == "string":
            self.string(args, sure)
        elif cmd == "file":
            self.file(args, here, sure)
        elif cmd == "math" and len(args) >= 3 and args[0] == "EXPR":
            key, expr, val = self.expand(args[1]), self.expand(args[2]), None
            if expr is not None and len(expr) < 120 and re.fullmatch(r"[0-9+\-*/%() ]+", expr) and "**" not in expr:
                try:
                    val = str(int(eval(re.sub(r"\b0+(\d)", r"\1", expr).replace("/", "//"), {"__builtins__": {}})))
                except Exception:
                    val = None
            self.put(key, val, sure)
        elif cmd == "list" and len(args) >= 2:
            op, key = args[0], self.expand(args[1])
            if op in ("APPEND", "PREPEND") and key:
                vals = [self.expand(a) for a in args[2:]]
                old = self.vars.get(key, "")
                seq = [old] + vals if op == "APPEND" else vals + [old]
                self.put(key, None if None in seq else ";".join(x for x in seq if x), sure)
            elif op == "GET" and len(args) == 4:
                src = self.vars.get(key) if key else None
                items = src.split(";") if src else []
                idx = self.expand(args[2])
                good = idx and re.fullmatch(r"-?\d+", idx) and -len(items) <= int(idx) < len(items)
                self.put(self.expand(args[3]), items[int(idx)] if good else None, sure)
        elif cmd == "add_subdirectory" and args:
            rel = self.expand(args[0])
            if rel and len(rel) < 1000:
                folder = Path(os.path.normpath(here / rel))
                f = folder / "CMakeLists.txt"
                if f not in self.visited and str(folder).startswith(str(self.root)) and f.is_file():
                    self.enter(folder, sure)
        elif cmd == "include" and args:
            self.include(self.expand(args[0]), here, sure)
        elif cmd == "add_library" and len(args) >= 2 and args[1] not in ("ALIAS", "INTERFACE") and "IMPORTED" not in args:
            t = self.expand(args[0])
            if t:
                self.targets[t]["_kind"].add(args[1] if args[1] in ("STATIC", "SHARED", "MODULE", "OBJECT") else "ANY")
        elif cmd == "set_target_properties" and "PROPERTIES" in args:
            k = args.index("PROPERTIES")
            props, targets = [], []
            for a in args[k + 1:]:
                e = self.expand(a) if "${ARG" in a else None
                props += e.split(";") if e else [a]
            for t in args[:k]:
                e = self.expand(t)
                targets += [x for x in e.split(";") if x] if e else [t]
            for t in targets[:500]:
                for key, val in zip(props[::2], props[1::2]):
                    if key in _PROPS:
                        self.prop(t, key, val, sure)
        elif cmd == "set_property" and args[:1] == ["TARGET"] and "PROPERTY" in args:
            k = args.index("PROPERTY")
            if k + 2 < len(args) and args[k + 1] in _PROPS:
                for t in args[1:k]:
                    self.prop(t, args[k + 1], args[k + 2], sure)
        elif cmd == "ecm_setup_version" and args:
            prefix = (self.expand(args[args.index("VARIABLE_PREFIX") + 1]) if "VARIABLE_PREFIX" in args
                      else (self.vars.get("PROJECT_NAME") or "").upper())
            v = self.vars.get("PROJECT_VERSION") if args[0] == "PROJECT" else self.expand(args[0])
            if prefix:
                so = (self.expand(args[args.index("SOVERSION") + 1]) if "SOVERSION" in args
                      else (v.split(".")[0] if v else None))
                self.version([prefix], v)
                self.put(prefix + "_SOVERSION", so, sure)
        elif cmd == "ecm_add_library" and "SOVERSION" in args:
            self.prop(args[0], "SOVERSION", args[args.index("SOVERSION") + 1], sure)
        elif cmd in self.macros:
            self.call(cmd, args, here, sure)

    def include(self, rel, here, sure):
        if not rel or len(rel) > 1000:
            return
        if rel.endswith(".cmake") or "/" in rel:
            cands = [here / rel, self.root / rel]
        else:
            mods = [Path(m) for m in (self.vars.get("CMAKE_MODULE_PATH") or "").split(";") if m.startswith("/")]
            hits = self.modules.get(rel + ".cmake", [])
            cands = [m / (rel + ".cmake") for m in mods] + (hits if len(hits) == 1 else [])
        for c in cands:
            c = Path(os.path.normpath(c))
            if str(c).startswith(str(self.root) + "/") and c.is_file():
                self.used[c] += 1
                if self.used[c] <= 4:
                    self.run_file(c, here, sure)
                return

    def call(self, cmd, args, here, sure):
        kind, params, body = self.macros[cmd]
        if self.nesting > 3:
            return
        if cmd not in self.relevant:
            if params and args and cmd in self.writers:
                key = self.expand(args[0])
                if key and key not in self.forced:
                    self.vars[key] = None
            return
        vals = [self.expand(a) for a in args]
        before = dict(self.vars)
        self.outer.append({})
        for n, p in enumerate(params):
            self.vars[p] = vals[n] if n < len(vals) else ""
        rest = vals[len(params):]
        self.vars["ARGN"] = None if None in rest else ";".join(rest)
        self.vars["ARGV"] = None if None in vals else ";".join(vals)
        self.nesting += 1
        self.run(body, here, sure)
        self.nesting -= 1
        after, lifted = self.vars, self.outer.pop()
        if kind == "macro":
            for p in list(params) + ["ARGN", "ARGV"]:
                if p in before:
                    after[p] = before[p]
                else:
                    after.pop(p, None)
            self.vars = after
        else:
            self.vars = before
        self.vars.update(lifted)

    def collect(self):
        files = build_files(self.root, lambda n: n == "CMakeLists.txt" or n.endswith(".cmake"))
        for f in files:
            if f.name.endswith(".cmake"):
                self.modules[f.name].append(f)
            if re.search(r"(?i)\b(?:macro|function)\s*\(", _read(f)):
                calls, i = self.parse(f), 0
                while i < len(calls):
                    c, a = calls[i]
                    if c in ("macro", "function") and a:
                        end, _ = _block(calls, i)
                        self.macros.setdefault(a[0].lower(), (c, a[1:], calls[i + 1:end]))
                        i = end
                    i += 1
        self.writers = {n for n, (_c, p, b) in self.macros.items()
                        if p and any(c == "set" and a[:1] == ["${%s}" % p[0]] for c, a in b)}
        rel = {n for n, (_c, _p, b) in self.macros.items()
               if any(c in ("set_target_properties", "set_property") and any(x in _PROPS for x in a) for c, a in b)}
        for _ in range(3):
            rel |= {n for n, (_c, _p, b) in self.macros.items() if any(c in rel for c, _a in b)}
        self.relevant = rel | {n for n in self.writers if len(self.macros[n][2]) <= 12 and all(
            c in ("if", "else", "elseif", "endif", "set", "return") or "message" in c for c, _a in self.macros[n][2])}
        return files

    def analyze(self):
        files = self.collect()
        self.vars["CMAKE_CURRENT_SOURCE_DIR"] = str(self.root)
        self.run_file(self.root / "CMakeLists.txt", self.root, True)
        for f in files:
            if f not in self.visited and f.name == "CMakeLists.txt" and not _foreign(f, self.root) \
                    and re.search(r"\b(?:SO)?VERSION\s", _read(f)):
                self.enter(f.parent, False)
        exact = defaultdict(set)
        shared = set(self.shared)
        for t, props in self.targets.items():
            kinds = props.get("_kind", set())
            if kinds and not kinds & {"SHARED", "ANY"}:
                continue
            vals = props.get("SOVERSION") or props.get("VERSION")
            if not vals:
                continue
            vals = {v if v is not None and _NUM.fullmatch(v) else None for v in vals}
            prefixes = props.get("PREFIX") or {self.vars.get("CMAKE_SHARED_LIBRARY_PREFIX", "lib")}
            outs = props.get("OUTPUT_NAME") or {t}
            if None in prefixes or None in outs:
                if "SOVERSION" in props:
                    shared |= vals
                continue
            one = len(outs) == 1 and len(prefixes) == 1
            for p in prefixes:
                for o in outs:
                    exact[p + o] |= vals if one else vals | {None}
        return dict(exact), {v if v is not None and _NUM.fullmatch(v) else None for v in shared}


def all_of(vals):
    if False in vals:
        return False
    return None if None in vals else True


def _split_args(text):
    out, cur, depth, quote, i = [], [], 0, None, 0
    while i < len(text):
        ch = text[i]
        if quote:
            cur.append(ch)
            if ch == "\\" and i + 1 < len(text):
                i += 1
                cur.append(text[i])
            elif ch == quote:
                quote = None
        elif ch == "#":
            while i < len(text) and text[i] != "\n":
                i += 1
            continue
        elif ch in "'\"":
            quote = ch
            cur.append(ch)
        elif ch in "([{":
            depth += 1
            cur.append(ch)
        elif ch in ")]}":
            if not depth:
                out.append("".join(cur).strip())
                return [x for x in out if x], True
            depth -= 1
            cur.append(ch)
        elif ch == "," and not depth:
            out.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
        i += 1
    out.append("".join(cur).strip())
    return [x for x in out if x], False


_MTOK = re.compile(r"\s*(?:(f?'(?:\\.|[^'\\])*')|(\d+)|([A-Za-z_]\w*)|(\?|:|==|!=|>=|<=|\.|\[|\]|\(|\)|,|\+|-|\*|/|%|<|>))")


def _meson_tokens(text):
    text, out, i = text.strip(), [], 0
    while i < len(text):
        m = _MTOK.match(text, i)
        if not m or m.end() == i:
            raise ValueError(text)
        i = m.end()
        if m[1]:
            out.append(("s", m[1]))
        elif m[2]:
            out.append(("n", int(m[2])))
        elif m[3]:
            out.append(("i", m[3]))
        else:
            out.append(("o", m[4]))
    return out


def _compare_meson(a, op, b):
    x, y = _vt(a), _vt(b)
    return {">=": x >= y, "<=": x <= y, ">": x > y, "<": x < y, "==": x == y, "!=": x != y, "=": x == y}[op]


class MesonReader:
    def __init__(self, root, forced=()):
        self.root = Path(os.path.abspath(root))
        self.forced = dict(forced)
        self.vars = {}
        self.project = None
        self.exact = defaultdict(set)
        self.shared = set()
        self.seen = set()

    def value(self, text):
        try:
            toks = _meson_tokens(text)
            if not toks or len(toks) > 200:
                return None
            v, k = self.expr(toks, 0)
            return v if k == len(toks) else None
        except (ValueError, IndexError, TypeError, KeyError, ZeroDivisionError, AttributeError, RecursionError):
            return None

    def expr(self, t, k):
        v, k = self.logic(t, k)
        if k < len(t) and t[k] == ("o", "?"):
            a, k = self._maybe(t, k + 1) if v is not True else (self.expr(t, k + 1))
            if t[k] != ("o", ":"):
                raise ValueError
            b, k = self._maybe(t, k + 1) if v is True else self.expr(t, k + 1)
            return (a if v else b), k
        return v, k

    def _maybe(self, t, k):
        try:
            return self.expr(t, k)
        except (ValueError, IndexError, TypeError, KeyError, ZeroDivisionError, AttributeError):
            depth = 0
            while k < len(t):
                kind, x = t[k]
                if kind == "o":
                    if x in "([":
                        depth += 1
                    elif x in ")]":
                        if not depth:
                            break
                        depth -= 1
                    elif x in ":," and not depth:
                        break
                k += 1
            return None, k

    def logic(self, t, k):
        v, k = self.unary(t, k)
        while k < len(t) and t[k] in (("i", "and"), ("i", "or"), ("i", "in"), ("i", "not")):
            op = t[k][1]
            k += 1
            if op == "not":
                if t[k] != ("i", "in"):
                    raise ValueError
                k += 1
                op = "notin"
            w, k = self.unary(t, k)
            v = {"and": lambda: v and w, "or": lambda: v or w, "in": lambda: v in w, "notin": lambda: v not in w}[op]()
        return v, k

    def unary(self, t, k):
        if t[k] == ("i", "not"):
            v, k = self.unary(t, k + 1)
            return not v, k
        v, k = self.arith(t, k)
        if k < len(t) and t[k][0] == "o" and t[k][1] in ("==", "!=", "<", ">", "<=", ">="):
            op = t[k][1]
            w, k = self.arith(t, k + 1)
            v = {"==": v == w, "!=": v != w}[op] if op in ("==", "!=") else \
                {"<": v < w, ">": v > w, "<=": v <= w, ">=": v >= w}[op]
        return v, k

    def arith(self, t, k):
        v, k = self.term(t, k)
        while k < len(t) and t[k] in (("o", "+"), ("o", "-")):
            op = t[k][1]
            w, k = self.term(t, k + 1)
            v = v + w if op == "+" else v - w
        return v, k

    def term(self, t, k):
        v, k = self.postfix(t, k)
        while k < len(t) and t[k] in (("o", "*"), ("o", "/"), ("o", "%")):
            op = t[k][1]
            w, k = self.postfix(t, k + 1)
            v = v * w if op == "*" else (v // w if op == "/" else v % w)
        return v, k

    def arglist(self, t, k):
        out = []
        while t[k] != ("o", ")"):
            v, k = self.expr(t, k)
            out.append(v)
            if t[k] == ("o", ","):
                k += 1
        return out, k + 1

    def postfix(self, t, k):
        kind, x = t[k]
        k += 1
        if kind == "s":
            v = x[2:-1] if x[0] == "f" else x[1:-1]
            if x[0] == "f":
                v = re.sub(r"@(\w+)@", lambda m: str(self.need(m[1])), v)
        elif kind == "n":
            v = x
        elif (kind, x) == ("o", "("):
            v, k = self.expr(t, k)
            k += 1
        elif (kind, x) == ("o", "["):
            v = []
            while t[k] != ("o", "]"):
                w, k = self.expr(t, k)
                v.append(w)
                if t[k] == ("o", ","):
                    k += 1
            k += 1
        elif kind == "i":
            if k < len(t) and t[k] == ("o", "("):
                a, k = self.arglist(t, k + 1)
                if x == "get_option":
                    v = self.forced[a[0]]
                    v = {"true": True, "false": False}.get(v, v)
                elif x == "get_variable":
                    v = self.vars.get(a[0]) if self.vars.get(a[0]) is not None else (a[1] if len(a) > 1 and a[0] not in self.vars else self.need(a[0]))
                elif x == "is_variable":
                    v = a[0] in self.vars
                else:
                    raise ValueError
            elif x in ("true", "false"):
                v = x == "true"
            elif x in ("meson", "host_machine", "build_machine", "target_machine"):
                v = ("obj", x)
            else:
                v = self.need(x)
        else:
            raise ValueError
        while k < len(t):
            if t[k] == ("o", "["):
                idx, k = self.expr(t, k + 1)
                k += 1
                v = v[idx]
            elif t[k] == ("o", "."):
                name = t[k + 1][1]
                a, k = self.arglist(t, k + 3)
                v = self.method(v, name, a)
            else:
                break
        return v, k

    def need(self, name):
        v = self.vars.get(name)
        if v is None:
            raise ValueError
        return v

    def method(self, v, name, a):
        if v == ("obj", "meson"):
            if name == "project_version" and self.project:
                return self.project
            raise ValueError
        if isinstance(v, tuple):
            return {"system": "linux", "subsystem": "linux", "endian": "little"}[name]
        if name == "split":
            return v.split(a[0]) if a else v.split()
        if name == "to_int":
            return int(v)
        if name == "to_string":
            return str(v)
        if name == "format":
            return re.sub(r"@(\d+)@", lambda m: str(a[int(m[1])]), v)
        if name == "join":
            return v.join(a[0])
        if name == "strip":
            return v.strip()
        if name == "replace":
            return v.replace(a[0], a[1])
        if name == "startswith":
            return v.startswith(a[0])
        if name == "version_compare":
            return all(_compare_meson(v, *re.fullmatch(r"\s*(>=|<=|==|!=|<|>|=?)\s*(\S+)", c).groups() if c[0] in "<>=!"
                                      else ("==", c)) for c in a)
        raise ValueError

    def statements(self, text):
        buf = ""
        for line in text.splitlines():
            if not buf:
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
            buf = buf + "\n" + line if buf else line
            if buf.rstrip().endswith("\\"):
                buf = buf.rstrip()[:-1]
                continue
            clean = re.sub(r"'(?:\\.|[^'\\])*'", "''", buf)
            clean = re.sub(r"#[^\n]*", "", clean)
            if clean.count("(") + clean.count("[") + clean.count("{") <= clean.count(")") + clean.count("]") + clean.count("}") \
                    or len(buf) > 60000:
                yield buf.strip()
                buf = ""

    def library(self, m, sure):
        args, _ = _split_args(m[1])
        if not args:
            return
        kw = {}
        for a in args[1:]:
            f = re.match(r"(\w+)\s*:\s*(.*)", a, re.S)
            if f:
                kw[f[1]] = f[2]
        if "soversion" not in kw and "version" not in kw:
            return
        if "kwargs" in kw:
            return
        if "install" in kw and self.value(kw["install"]) is False:
            return
        if "soversion" in kw:
            v = self.value(kw["soversion"])
        else:
            v = self.value(kw["version"])
            v = None if v is None else str(v).split(".")[0]
        v = str(v) if v is not None and _NUM.fullmatch(str(v)) else None
        prefix = self.value(kw["name_prefix"]) if "name_prefix" in kw else "lib"
        name = self.value(args[0])
        if not isinstance(name, str) or not isinstance(prefix, str):
            if "soversion" in kw:
                self.shared.add(v)
            return
        self.exact[prefix + name].add(v)

    def assign(self, var, v, sure):
        if sure or self.vars.get(var) == v:
            self.vars[var] = v
        else:
            self.vars[var] = None

    def run_file(self, folder, sure=True):
        f = Path(os.path.normpath(folder)) / "meson.build"
        if f in self.seen or not f.is_file():
            return
        self.seen.add(f)
        stack = []
        now = sure
        for s in self.statements(_read(f)):
            s = re.sub(r'''\'\'\'.*?\'\'\'''', "''", s, flags=re.S)
            head = re.match(r"(\w+)\b\s*(.*)", s, re.S)
            word, rest = (head[1], head[2]) if head else ("", "")
            if word == "if":
                v = self.value(rest)
                v = v if isinstance(v, bool) else None
                stack.append([now, v, v is True])
                now = now and v is True
                continue
            if word in ("elif", "else") and stack:
                outer, _prev, taken = stack[-1]
                v = True if word == "else" else self.value(rest)
                v = v if isinstance(v, bool) else None
                if taken:
                    stack[-1][1] = False
                elif _prev is None and not taken:
                    stack[-1][1] = None
                else:
                    stack[-1][1] = v
                    stack[-1][2] = v is True
                now = outer and stack[-1][1] is True
                continue
            if word == "foreach":
                stack.append([now, None, False])
                for var in re.findall(r"\w+", rest.split(":")[0]):
                    self.vars[var] = None
                now = False
                continue
            if word in ("endif", "endforeach"):
                if stack:
                    now = stack.pop()[0]
                continue
            if stack and stack[-1][1] is False or any(fr[1] is False for fr in stack):
                continue
            if word == "project":
                args, _ = _split_args(s[s.find("(") + 1:])
                for a in args:
                    f2 = re.match(r"version\s*:\s*(.*)", a, re.S)
                    if f2:
                        fl = re.fullmatch(r"files\(\s*'([^']+)'\s*\)", f2[1].strip())
                        self.project = _read(f.parent / fl[1]).strip() if fl else self.value(f2[1])
                continue
            if word == "subdir":
                args, _ = _split_args(s[s.find("(") + 1:])
                d = self.value(args[0]) if args else None
                if isinstance(d, str) and ".." not in d and (f.parent / d) != f.parent:
                    self.run_file(f.parent / d, now)
                continue
            lib = re.search(r"(?<![\w.])(?:library|shared_library|both_libraries)\s*\(", s)
            am = re.match(r"(\w+)\s*(\+?=)(?!=)\s*(.*)", s, re.S)
            if lib:
                self.library(re.search(r"\((.*)", s[lib.start():], re.S), now)
                if am:
                    self.vars[am[1]] = None
                continue
            if am:
                body = re.sub(r"(?m)^\s*#.*$", "", am[3])
                v = self.value(re.sub(r"\s+#[^'\n]*$", "", body.rstrip())) if len(body) < 400 else None
                if am[2] == "+=":
                    old = self.vars.get(am[1])
                    v = old + v if old is not None and v is not None and type(old) is type(v) else None
                self.assign(am[1], v, now)

    def analyze(self):
        self.run_file(self.root)
        return dict(self.exact), self.shared


_MAKE_ASSIGN = re.compile(r"(?m)^[ \t]*(?:export[ \t]+)?([A-Za-z_][\w.]*)[ \t]*(\+|:|\?)?=[ \t]*([^\n]*)")


class MakeReader:
    def __init__(self, root):
        self.root = Path(os.path.abspath(root))
        self.ac = defaultdict(set)
        self.cache = {}

    def text(self, f):
        if f not in self.cache:
            t = _read(f).replace("\\\r\n", " ").replace("\\\n", " ")
            self.cache[f] = re.sub(r"(?m)^[ \t]*(?:#|dnl\b).*$", "", t)
        return self.cache[f]

    def one(self, vals):
        return next(iter(vals)) if len(vals) == 1 else None

    def ac_value(self, key, depth=0):
        vals = {v for v in self.ac.get(key, ()) if v != ""}
        if len(vals) != 1 or depth > 8:
            return None
        return self.shell(next(iter(vals)), depth + 1)

    def shell(self, v, depth=0):
        v = v.strip().strip("\"'")
        bad = []

        def sub(m):
            r = self.ac_value(m[1] or m[2], depth)
            if r is None:
                bad.append(1)
                return ""
            return r
        v = re.sub(r"\$\{(\w+)\}|\$([A-Za-z_]\w*)", sub, v)
        return None if bad or "$" in v or "`" in v else v

    def load_ac(self):
        files = [self.root / n for n in ("configure.ac", "configure.in", "acinclude.m4")]
        files += [f for f in build_files(self.root, lambda n: n.endswith(".m4") and n not in ("aclocal.m4", "libtool.m4"), 3)]
        files += [f for f in build_files(self.root, lambda n: n.upper().endswith("VERSION"), 1)]
        for f in files:
            if not f.is_file():
                continue
            t = self.text(f)
            gen = _read(f).replace("\\\n", " ")
            for m in re.finditer(r"m4_define\(\s*\[?\s*(\w+)\s*\]?\s*,\s*\[*([^\[\]()\n,]*?)\]*\s*\)", gen):
                self.ac.setdefault(m[1], set()).add(m[2])
            for m in re.finditer(r"AC_SUBST\(\s*\[?(\w+)\]?\s*,\s*\[?([^\[\](),]*)\]?\s*\)", t):
                self.ac[m[1]].add(m[2].strip())
            for m in re.finditer(r"(?:^|[\s\[;(])([A-Za-z_]\w*)=(\$\(\([^)]*\)\)|\"[^\"\n]*\"|'[^'\n]*'|[^\s;\]\)&|]*)", t):
                self.ac[m[1]].add(m[2].strip("\"'"))
            init = re.search(r"AC_INIT\(\s*(\S+?)\s*,\s*(\S+?)\s*[,)]", t)
            if init and "AC_INIT_VERSION" not in self.ac:
                v = init[2].strip("[]'\"").removeprefix("m4_esyscmd").strip("[]")
                if not _NUM.fullmatch(v):
                    v = self.ac_value(v) or ""
                self.ac["AC_INIT_VERSION"] = {v}
        v = self.ac_value("AC_INIT_VERSION")
        if v and _NUM.fullmatch(v):
            for k in ("PACKAGE_VERSION", "VERSION"):
                self.ac.setdefault(k, {v})

    def collect(self, f, into, depth=0):
        if depth > 4 or not f.is_file():
            return
        gates = []
        for line in self.text(f).splitlines():
            word = line.split() if f.suffix == ".am" else []
            if word[:1] == ["if"] and len(word) >= 2:
                gates.append(bool(re.fullmatch(r"(?:OS_|HAVE_|ON_|IS_|BUILD_|TARGET_)?(?:WIN32|WINDOWS|MINGW|MINGW32|CYGWIN|DARWIN|OSX|MACOS|MACOSX|MSW)(?:_HOST)?", word[1], re.I)))
                continue
            if word[:1] == ["else"] and gates:
                gates[-1] = False
                continue
            if word[:1] == ["endif"] and gates:
                gates.pop()
                continue
            if any(gates):
                continue
            inc = re.match(r"\s*-?include\s+(\S+)", line)
            if inc:
                p = inc[1].replace("$(top_srcdir)", str(self.root)).replace("$(srcdir)", str(f.parent))
                p = Path(os.path.normpath(f.parent / p))
                if "$" not in str(p) and str(p).startswith(str(self.root)):
                    self.collect(p, into, depth + 1)
                continue
            if line.startswith("\t") and not re.match(r"\s*[\w.]+\s*\+?:?=", line):
                continue
            m = _MAKE_ASSIGN.match(line)
            if not m:
                continue
            key, op, val = m[1], m[2], re.sub(r"\s*#.*", "", m[3]).strip()
            if op == "+":
                into[key] = {(old + " " + val).strip() for old in into.get(key) or {""}}
            elif op == "?" and key in into:
                continue
            else:
                into.setdefault(key, set()).add(val)

    def expand(self, v, env, depth=0):
        if v is None or depth > 10:
            return None

        def look(k):
            if k in env:
                vals = env[k]
                if len(vals) == 1:
                    return self.expand(next(iter(vals)), env, depth + 1)
                got = {self.expand(x, env, depth + 1) for x in vals}
                return self.one(got)
            return self.ac_value(k)
        bad = []

        def sub(m):
            k = m[1] or m[2] or m[3]
            r = self.ac_value(k) if m[3] else look(k)
            if r is None:
                bad.append(k)
                return "\x00"
            return r
        return re.sub(r"\$\(([\w.]+)\)|\$\{([\w.]+)\}|@(\w+)@", sub, v)

    def analyze(self):
        self.load_ac()
        exact, shared = defaultdict(set), set()
        for f in build_files(self.root, lambda n: n == "Makefile.am"):
            raw = self.text(f)
            if "LTLIBRARIES" not in raw and "amfragments" not in raw and ".am" not in raw:
                continue
            if "LTLIBRARIES" not in raw and not re.search(r"(?m)^\s*include\s", raw):
                continue
            if _foreign(f, self.root):
                continue
            env = {}
            self.collect(f, env)
            for key, vals in list(env.items()):
                for val in vals:
                    flags_for = key.removesuffix("_LDFLAGS") if key.endswith("_la_LDFLAGS") else None
                    if "version-" not in val and not (flags_for and "$" in val):
                        continue
                    if flags_for is None and key not in ("AM_LDFLAGS", "LDFLAGS"):
                        continue
                    flat = self.expand(val, env)
                    so = self.soname(flat, env)
                    if so is False:
                        continue
                    if flags_for:
                        exact[flags_for.removesuffix("_la")].add(so)
                    else:
                        if any(k.endswith("LTLIBRARIES") and not k.startswith("noinst") for k in env):
                            shared.add(so)
        return dict(exact), shared

    def soname(self, flat, env):
        if not flat:
            return False
        if re.search(r"(?:^|\s)-(?:a.oid-version|module)\b", flat):
            return False
        m = re.findall(r"-version-(info|number)[\s=]+(\S+)", flat)
        if not m:
            return False
        if len(set(m)) != 1:
            return None
        kind, val = m[0]
        if not re.fullmatch(r"\d+(?::\d+){0,2}", val):
            return None
        c, _r, a = ([int(x) for x in val.split(":")] + [0, 0])[:3]
        major = c if kind == "number" else c - a
        if major < 0:
            return None
        rel = re.search(r"-release[\s=]+(\S+)", flat)
        if rel:
            return None if "\x00" in rel[1] else "release:%s:%d" % (rel[1], major)
        return str(major)

    def direct(self):
        exact = defaultdict(set)
        files = build_files(self.root, lambda n: n in ("Makefile", "GNUmakefile", "Makefile.in", "makefile")
                            or n.endswith((".mk", ".mak")), 5)
        for f in files:
            raw = self.text(f)
            if ("soname" not in raw and "LIBMAJOR" not in raw) or _foreign(f, self.root):
                continue
            env = {}
            self.collect(f, env)
            if "LIBBASE" in env and "LIBMAJOR" in env and "liblinks" in raw:
                base, major = self.one(env["LIBBASE"]), self.one(env["LIBMAJOR"])
                if base and major and re.fullmatch(r"\w+", base) and _NUM.fullmatch(major):
                    exact["lib" + base].add(major)
            rule = ""
            for line in raw.splitlines():
                r = re.match(r"([^\s#:=][^:=\n]*):(?!=)", line)
                if r and not line.startswith(" "):
                    rule = r[1].strip()
                if "soname" not in line:
                    continue
                for m in re.finditer(r"-?-soname(?:,| +|,?-Wl,|=)(?:-Wl,)?([^\s,;\"']+)", line):
                    arg = rule if m[1] == "$" else m[1]
                    got = re.fullmatch(r"(?:.*/)?(lib[\w+.-]+?)\.so\.(\d+(?:\.\d+)*)", self.expand(arg, env) or "")
                    if got:
                        exact[got[1]].add(got[2])
        return dict(exact)


def conventions(root, version, forced=None):
    root = Path(root)
    exact = {}
    for base in (root, root / "icu4c/source"):
        m = re.search(r'#\s*define\s+U_ICU_VERSION\s+"(\d+)\.', _read(base / "common/unicode/uvernum.h"))
        if m:
            ac = _read(base / "configure.ac")
            rules = _read(base / "icudefs.mk.in") + _read(base / "config/Makefile.inc.in")
            if re.search(r"(?m)^LIB_VERSION=\$VERSION\s*$", ac) and "SO_TARGET_VERSION_MAJOR = @LIB_VERSION_MAJOR@" in rules:
                exact["libicu*"] = {m[1]}
    if (root / "ffbuild").is_dir():
        for d in root.glob("lib*"):
            for n in ("version_major.h", "version.h"):
                m = re.search(r"#define\s+%s_VERSION_MAJOR\s+(\d+)" % d.name.upper(), _read(d / n))
                if m:
                    exact[d.name] = {m[1]}
                    break
    if "result = $(result).$(BOOST_VERSION)" in _read(root / "boostcpp.jam") and re.fullmatch(r"\d+\.\d+\.\d+", version or ""):
        exact["libboost_*"] = {version}
    cv = _read(root / "cmake/OpenCVVersion.cmake")
    head = _read(root / "modules/core/include/opencv2/core/version.hpp")
    a, b = (re.search(r"#define\s+CV_VERSION_%s\s+(\d+)" % k, head) for k in ("MAJOR", "MINOR"))
    if a and b and re.search(r'ocv_update\(OPENCV_SOVERSION "\$\{OPENCV_VERSION_MAJOR\}\$\{OPENCV_VERSION_MINOR_2DIGITS\}"\)', cv) \
            and "SOVERSION ${OPENCV_SOVERSION}" in _read(root / "cmake/OpenCVModule.cmake") \
            and "OPENCV_SOVERSION" not in (forced or {}):
        exact["libopencv_*"] = {"%s%02d" % (a[1], int(b[1]))}
    return exact


def _mark(vals):
    return sorted({"" if x is None or x.startswith("release:") else x for x in vals})


def read_tree(root, system, forced=None, version=""):
    root = Path(root)
    forced = dict(forced or {})
    exact, shared = conventions(root, version, forced), set()
    if not exact:
        if system == "cmake" and (root / "CMakeLists.txt").is_file():
            exact, shared = CMakeReader(root, forced).analyze()
        elif system == "meson" and (root / "meson.build").is_file():
            exact, shared = MesonReader(root, forced).analyze()
        elif system in ("autotools", "make"):
            reader = MakeReader(root)
            exact, shared = reader.analyze()
            if not exact:
                exact, shared = reader.direct(), set()
    return {"system": system, "libs": {k: _mark(v) for k, v in exact.items()}, "shared": _mark(shared)}


def _canon(name):
    return re.sub(r"[^A-Za-z0-9]", "_", name)


def entries(table, lib):
    libs = table.get("libs", {})
    if lib in libs:
        return libs[lib]
    if table.get("system") in ("autotools", "make"):
        want = _canon(lib)
        found = [k for k in libs if k == want] or [k for k in libs if k.endswith("_" + want)]
        if len(found) == 1:
            return libs[found[0]]
    found = [k for k in libs if k.endswith("*") and lib.startswith(k[:-1])]
    return libs[found[0]] if len(found) == 1 else None


def single(vals):
    return vals[0] if vals and len(vals) == 1 and vals[0] else None
