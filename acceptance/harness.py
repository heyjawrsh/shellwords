#!/usr/bin/env python3
"""Acceptance harness for the Blood package `shellwords`. See README.md. Run through run.sh."""
import argparse, hashlib, json, os, random, re, shlex, shutil, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.realpath(__file__))
BLOOD = os.path.abspath(os.environ.get("BLOOD") or shutil.which("blood") or os.path.expanduser("~/.blood/bin/blood"))
SEED = 20261229
# Kept from the caller: which compiler, C compiler and std to use, and whether Blood may use the network.
KEEP = re.compile(r"BLOOD_(CC|STD_STORE|OFFLINE|TOOLCHAIN\w*)$")
SHELLS = ("/bin/sh", "/bin/dash")
RULE6 = "$`*?[]~#|&;<>(){}!="
FLOOR = {"split-vs-sh": 600, "feature": 40, "literals": 200, "table": 20, "errors": 20,
         "quote": 500, "join": 500, "round-trip": 2000, "install": 100}
SPLIT_LINES, LITERAL_LINES, WORDS, LISTS, ROUND_LISTS = 900, 300, 800, 700, 2100

def clean_environment(work):
    """Drops inherited settings that would move Blood's store or package cache, or point Git at another repo."""
    for name in list(os.environ):
        if (name.startswith("BLOOD") and not KEEP.match(name)) or name == "CDPATH" or (
                name.startswith("GIT_") and not name.startswith(("GIT_CONFIG_GLOBAL", "GIT_SSH", "GIT_ASKPASS"))):
            del os.environ[name]
    os.environ["XDG_CACHE_HOME"] = os.path.join(work, "cache")

# ---- running a line in a real shell ---------------------------------------------------------------

def guard(line, bare=""):
    """Refuses any line that is not inert. Independent of the generator: it re-reads the line itself.
    A rule 6 character must be single-quoted, escaped outside quotes, or an escaped $ or ` in double
    quotes. `bare` names the ones allowed unquoted (`=` for shlex output, which follows a command name)."""
    i, state = 0, None
    while i < len(line):
        c = line[i]
        if c == "\0":
            raise ValueError("NUL in shell line")
        if state == "'":
            state = None if c == "'" else state
        elif c == "\\":
            i += 1
            if i == len(line) or (state == '"' and line[i] in RULE6 and line[i] not in "$`"):
                raise ValueError(f"unsafe escape in {line!r}")
        elif c == state:
            state = None
        elif c in RULE6 and c not in bare:
            raise ValueError(f"unquoted {c!r} in {line!r}")
        elif state is None and c in "'\"":
            state = c
        elif state is None and c == "\n":
            raise ValueError(f"unquoted newline in {line!r}")
        i += 1
    if state:
        raise ValueError(f"open quote in {line!r}")

def guard_selfcheck():
    for bad in ("$(id)", "a|b", "a\nid", '"$(id)"', '"`id`"', "`id`", "a;b", "a>b", "'a", '"a', "a\\", "~", "a&", "#x", "\\'$x'"):
        try:
            guard(bad)
        except ValueError:
            continue
        sys.exit(f"harness bug: the shell guard let {bad!r} through")

def shell_words(shell, line, cwd, bare):
    guard(line, bare)
    script = "set -f\nemit() { printf '%s\\0' \"$#\" \"$@\"; }\nemit " + line + "\n"
    r = subprocess.run([shell, "-c", script.encode()], cwd=cwd, capture_output=True, timeout=20,
                       stdin=subprocess.DEVNULL, env={"LC_ALL": "C", "PATH": "/nonexistent"})
    parts = r.stdout.decode().split("\0")
    if r.returncode or r.stderr or parts.pop() != "" or int(parts[0]) != len(parts) - 1:
        raise RuntimeError(f"{shell} failed on {line!r}: {r.stdout!r} {r.stderr!r}")
    return parts[1:]

def ask_shells(lines, bare=""):
    """Each line's words from both shells. The shells run in an empty folder that must stay empty."""
    with tempfile.TemporaryDirectory() as cwd, ThreadPoolExecutor(8) as pool:
        got = [list(pool.map(lambda l: shell_words(s, l, cwd, bare), lines)) for s in SHELLS]
        if os.listdir(cwd):
            sys.exit(f"harness bug: a shell line wrote {os.listdir(cwd)}")
    return list(zip(*got))

# ---- generators -----------------------------------------------------------------------------------

LETTERS = "abcdefgxyzABCXYZ0189_@%+:,./-^"
WIDE = ["é", "ß", "\u00a0", "\u3000", "日", "本", "😀", "\u0085", "e\u0301"]   # two of these are Unicode blanks
ODD = ["\r", "\v", "\f", "\x01", "\x7f"]                                      # ordinary: not blanks here

def pick(r, *weighted):
    pools, weights = zip(*weighted)
    return r.choice(r.choices(pools, weights)[0])

def plain(r):
    return "".join(pick(r, (LETTERS, 8), (WIDE, 2), (ODD, 0.5)) for _ in range(r.randint(1, 4)))

def single(r):
    n = r.choice([0, 1, 2, 3, 5])
    return "'" + "".join(pick(r, (LETTERS, 4), (RULE6, 4), (" \t\n", 2), ('"\\', 2), (WIDE, 1)) for _ in range(n)) + "'"

def double(r, tags):
    out = ""
    for _ in range(r.choice([0, 1, 2, 3, 5])):
        kind = r.choices(["text", "special", "newline", "ordinary"], [4, 3, 1, 3])[0]
        if kind == "text":
            out += pick(r, (LETTERS, 5), (" \t\n", 2), ("'", 1), (WIDE, 1))
        elif kind == "special":
            out += "\\" + r.choice('\\"$`')
            tags.add("dq-escape")
        elif kind == "newline":
            out += "\\\n"
            tags.add("dq-continuation")
        else:
            out += "\\" + pick(r, ("ntrabx0'/", 6), (" \t", 1), (WIDE, 1))
            tags.add("dq-kept-backslash")
    return '"' + out + '"'

def word(r, tags):
    out, n = "", r.choices([1, 2, 3, 4], [4, 3, 2, 1])[0]
    if n > 1:
        tags.add("adjacent")
    for _ in range(n):
        kind = r.choices("psdec", [3, 3, 4, 3, 1])[0]
        if kind == "p":
            piece = plain(r)
        elif kind == "s":
            piece = single(r)
        elif kind == "d":
            piece = double(r, tags)
        elif kind == "e":
            piece = "\\" + pick(r, (RULE6, 4), (" \t", 2), ("'\"\\", 3), ("ntab", 2), (WIDE, 1))
            tags.add("escape")
        else:
            piece = "\\\n"
            tags.add("continuation")
        if piece in ("''", '""'):
            tags.add("empty-quotes")
        out += piece
    return out

def blank(r, tags):
    out = "".join(r.choice(["  ", " ", "\t", "\\\n"]) for _ in range(r.randint(0, 2)))
    if "\\" in out:
        tags.add("continuation")
    out += r.choice(" \t")
    if "\t" in out:
        tags.add("tab")
    return out

def shell_lines(r):
    fixed = ["", " ", "\t \t", "a\\\nb", "a \\\n b", "\\\n", " \\\n ", "\\\n\\\n", "a\\\n", "''", '""', "a ''", "'' a",
             "''''", "''\"\"", "'' ''", "''\\\n", "\\\n''", '"\\\n"', "a\"b\"'c'", "'a'\\''b'", "'\\'", "'a\\\nb'", '"a\nb"',
             '"\\$HOME"', '"\\`id\\`"', '"\\n"', "\\n", "\\\\", "\\\\\\\\n", "\\ ", "a\\ b", "\\\ta", "\\'", '\\"', "\\é", '"\\é"',
             "é 日本 😀", "a\u00a0b", "\\\u00a0", "a\rb", "\\#x", "'#'", "a \\# b", '"a\'b"', "'a\"b'", '"a\\"b"', '"\\\\"', '"\\\\n"',
             "a 'b c'd\\ e\"f g\" h"]
    out = {line: set() for line in fixed}
    while len(out) < SPLIT_LINES:
        tags = set()
        line = blank(r, tags) if r.random() < 0.2 else ""
        for i in range(r.randint(1, 5)):
            line += (blank(r, tags) if i else "") + word(r, tags)
        line += blank(r, tags) if r.random() < 0.2 else ""
        if any(ord(c) > 127 for c in line):
            tags.add("multi-byte")
        out.setdefault(line, tags)
    return out

def literal_lines(r):
    out = {}
    while len(out) < LITERAL_LINES:
        line = ""
        for _ in range(r.randint(1, 7)):
            line += "".join(r.choice(" \t\n") for _ in range(r.choice([0, 1, 1, 2, 3])))
            line += "".join(pick(r, (RULE6, 6), (LETTERS, 3), (WIDE, 1), (ODD, 0.3)) for _ in range(r.randint(1, 5)))
        line += r.choice(["", "", " ", "\n", "\t\n"])
        if set(line) & set(RULE6):
            out[line] = [w for w in re.split("[ \t\n]+", line) if w]
    return out

def any_word(r):
    if r.random() < 0.08:
        return ""
    if r.random() < 0.25:
        return "".join(r.choice("azAZ09_@%+=:,./-") for _ in range(r.randint(1, 8)))
    return "".join(pick(r, (LETTERS, 5), (RULE6, 3), ("'", 1.5), ('"\\', 2), (" \t\n", 2), (WIDE, 1.5), (ODD, 0.3))
                   for _ in range(r.randint(1, 8)))

def words_and_lists(r):
    words = dict.fromkeys([""] + [chr(c) for c in range(1, 128)] + ["a" + chr(c) + "b" for c in range(1, 128)] + WIDE)
    while len(words) < WORDS:
        words[any_word(r)] = None
    return list(words), word_lists(r, LISTS)

def word_lists(r, count):
    out = dict.fromkeys([(), ("",), ("", ""), ("a", "")])
    while len(out) < count:
        out[tuple(any_word(r) for _ in range(r.choices(range(7), [1, 6, 5, 4, 3, 2, 1])[0]))] = None
    return [list(ws) for ws in out]

# Rule 6 characters and blanks that the shell oracle cannot judge. Worked out by hand from the rules.
LITERAL_TABLE = [
    ("a|b", ["a|b"]), ("#x", ["#x"]), ("a #x y", ["a", "#x", "y"]), ("$HOME", ["$HOME"]), ("${HOME}", ["${HOME}"]),
    ("$(id)", ["$(id)"]), ("`id`", ["`id`"]), ("*", ["*"]), ("a* ?b [c]", ["a*", "?b", "[c]"]), ("~ ~/x a~", ["~", "~/x", "a~"]),
    ("a;b ; c", ["a;b", ";", "c"]), ("a&&b & c", ["a&&b", "&", "c"]), ("a>b >c <d 2>&1", ["a>b", ">c", "<d", "2>&1"]),
    ("(a) {b,c} !d", ["(a)", "{b,c}", "!d"]), ("X=1 =y z=", ["X=1", "=y", "z="]), ("a\nb", ["a", "b"]), ("\n\na\n\tb\n", ["a", "b"]),
    ("\n", []), (" \t\n ", []), ("a\r\nb", ["a\r", "b"]), ("a\vb\fc", ["a\vb\fc"]), ("a\u00a0b\u3000c", ["a\u00a0b\u3000c"]),
    # quotes and backslashes next to an unquoted newline, or around rule 6 characters
    ("'a'\n\"b\"", ["a", "b"]), ("a\\\n\nb", ["a", "b"]), ("a\n\\\n\nb", ["a", "b"]), ("''\n''", ["", ""]), ("a\\\\\nb", ["a\\", "b"]),
    ('"$HOME"', ["$HOME"]), ('"${a}"', ["${a}"]), ('"$(id) `id`"', ["$(id) `id`"]), ('"a|b;c&d"', ["a|b;c&d"]), ('"#x" "*"', ["#x", "*"]),
    ('"\\*"', ["\\*"]), ('"\\!\\#\\~\\|"', ["\\!\\#\\~\\|"]), ('"\\$x$y"', ["$x$y"]), ("$'a\\n'", ["$a\\n"]), ('$"a"', ["$a"]),
    ("a|'b c'|d", ["a|b c|d"]), ("a#'b'", ["a#b"]), ("''#x", ["#x"]), ("\\\n#x", ["#x"]),
]

UQ, TE = "UnterminatedQuote", "TrailingEscape"
ERROR_TABLE = [
    ("'", UQ, 0), ('"', UQ, 0), ("\\", TE, 0), ("a'", UQ, 1), ('a"', UQ, 1), ("a\\", TE, 1), ("a b\\", TE, 3), ("a \\", TE, 2),
    ("'abc", UQ, 0), ('"abc', UQ, 0), ("  'abc def", UQ, 2), ('\t"abc def', UQ, 1), ("'a' 'b", UQ, 4), ("'a''b", UQ, 3),
    ('"a""b', UQ, 3), ("'a'\"b", UQ, 3), ("''\\", TE, 2), ("\\\\\\", TE, 2), ("a\\\\\\", TE, 3), ("\\'\\", TE, 2), ("\\''", UQ, 2),
    ('"a\\"', UQ, 0), ('"a\\', UQ, 0), ('"\\', UQ, 0), ('x "a\\\\\\"', UQ, 2), ("'a\\", UQ, 0), ("'\\", UQ, 0), ("'it\\'s'", UQ, 6),
    ("\"it's", UQ, 0), ("'say \"hi\"", UQ, 0), ("it's", UQ, 2), ("a\\\nb'", UQ, 4), ("a\\\n\\", TE, 3), ("'a\nb' \"c\nd", UQ, 6), ("a\nb\\", TE, 3),
    ("é'", UQ, 2), ("é\\", TE, 2), ("日本 'x", UQ, 7), ("日本\\", TE, 6), ("'é' \"日", UQ, 5), ("😀 \\", TE, 5), ("\\é\"", UQ, 3),
    ("\"é\" \\", TE, 5), ("\"\\é\"'", UQ, 5), ("a\u00a0'b", UQ, 3), ("$( '", UQ, 3), ("# it's", UQ, 4), ("a | b\\", TE, 5),
]

def corpus(work):
    """Lines, words and what the shells said. Cached in the work folder, keyed by this file's text."""
    with open(__file__, "rb") as f:
        path = os.path.join(work, "corpus-" + hashlib.sha256(f.read()).hexdigest()[:16] + ".json")
    if os.path.exists(path):
        with open(path) as f:
            return json.load(f)
    r = random.Random(SEED)
    lines = shell_lines(r)
    c = {"split": [], "features": {}, "disagree": [], "literal": list(literal_lines(r).items())}
    for (line, tags), (sh, dash) in zip(lines.items(), ask_shells(list(lines))):
        if sh != dash:
            c["disagree"].append([line, sh, dash])
            continue
        c["split"].append([line, sh])
        for t in tags:
            c["features"][t] = c["features"].get(t, 0) + 1
    c["words"], c["lists"] = words_and_lists(r)
    c["round"] = word_lists(r, ROUND_LISTS)
    c["round_shell"] = ask_shells([shlex.join(ws) for ws in c["round"]], bare="=")
    with open(path + ".tmp", "w") as f:
        json.dump(c, f)
    os.replace(path + ".tmp", path)
    return c

# ---- the driver -----------------------------------------------------------------------------------

def run(cmd, cwd, timeout=300):
    try:
        r = subprocess.run(cmd, cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
    except subprocess.TimeoutExpired:
        return 124, f"timed out after {timeout}s"
    return r.returncode, r.stdout.decode(errors="replace").strip()

def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)

def lib_sources(lib):
    """The package's own .blood files: no hidden folders, no nested packages, not this harness."""
    out = []
    for root, dirs, files in os.walk(lib):
        dirs[:] = sorted(d for d in dirs if not d.startswith(".") and os.path.join(root, d) != HERE
                         and not os.path.exists(os.path.join(root, d, "package.blood")))
        out += [os.path.join(root, f) for f in sorted(files) if f.endswith(".blood") and f not in ("package.blood", "workspace.blood")]
    return out

def build_driver(lib, tmp):
    """A workspace with a copy of the library as one member and the driver as another."""
    ws = os.path.join(tmp, "ws")
    write(f"{ws}/workspace.blood", 'Workspace { members: ["shellwords", "driver"] }\n')
    write(f"{ws}/driver/package.blood", 'Package {\n    name: "driver"\n    entry: "driver.main"\n    deps: [Dep { name: "shellwords", source: .Path { path: "../shellwords" } }]\n}\n')
    shutil.copy(f"{HERE}/driver.blood.in", f"{ws}/driver/driver.blood")
    with open(f"{lib}/package.blood") as f:   # a workspace member may not pin a toolchain
        write(f"{ws}/shellwords/package.blood", re.sub(r'toolchain:\s*"[^"]*",?', "", f.read()))
    for src in lib_sources(lib):
        dst = os.path.join(ws, "shellwords", os.path.relpath(src, lib))
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copy(src, dst)
    code, out = run([BLOOD, "build", "driver.main", "-o", f"{tmp}/driver"], ws)
    return (f"{tmp}/driver", "") if code == 0 else (None, f"the driver did not build against the library:\n{out}")

def ask_library(exe, cases, tmp):
    """One reply per case, or a string saying how the program died on it. The driver writes each reply
    before the next case, so after a trap we know which case it was and go on from the one after."""
    write(f"{tmp}/cases.json", json.dumps([{"op": o, "line": l, "words": w} for o, l, w in cases], ensure_ascii=False))
    replies = []
    for _ in range(12):
        with open(f"{tmp}/replies.jsonl", "wb+") as f, open(f"{tmp}/stderr", "wb+") as err:
            try:
                code = subprocess.run([exe, f"{tmp}/cases.json", str(len(replies))], stdout=f, stderr=err, timeout=30).returncode
            except subprocess.TimeoutExpired:
                code = "hang"
            f.seek(0), err.seek(0)
            replies += [json.loads(l) for l in f.read().split(b"\n")[:-1]]
            note = " ".join(err.read().decode(errors="replace").split())[:200]
        if len(replies) >= len(cases):
            break
        replies.append(f"the program {'hung' if code == 'hang' else f'stopped with status {code}'}: {note}")
        if code == "hang":
            break
    for (_, line, words), got in zip(cases, replies):
        if isinstance(got, dict) and (got["line"], got["echo"]) != (line, words):
            sys.exit(f"harness bug: the driver changed its input: {line!r} {words!r} -> {got!r}")
    return replies + ["not run: the program kept stopping"] * (len(cases) - len(replies))

def split_result(reply):
    if isinstance(reply, str):
        return reply
    return f"{reply['error']} at {reply['at']}" if reply["error"] else reply["words"]

def text_result(reply):
    return reply if isinstance(reply, str) else reply["text"]

def columns(rows):
    return [a for a, _ in rows], [b for _, b in rows]

# ---- checks ---------------------------------------------------------------------------------------

class Check:
    def __init__(self, name):
        self.name, self.counts, self.bad, self.why = name, [], [], []

    def count(self, what, n, floor):
        self.counts.append(f"{n} {what}")
        if n < floor:
            self.why.append(f"only {n} {what}, floor {floor}")

    def compare(self, what, inputs, expected, got, floor):
        if not len(inputs) == len(expected) == len(got):
            sys.exit(f"harness bug: {self.name} compared lists of different lengths")
        self.count(what, sum(not (isinstance(g, str) and g.startswith("not run")) for g in got), floor)
        self.bad += [(what, i, e, g) for i, e, g in zip(inputs, expected, got) if e != g]

    def report(self, note=""):
        if self.bad:
            self.why.insert(0, f"{len(self.bad)} wrong")
        print(f"CHECK {self.name} {'FAIL' if self.why else 'PASS'} {'; '.join(self.counts + self.why + ([note] if note else []))}")
        for what, i, e, g in self.bad[:10]:
            print(f"  {what}: input {i!r}\n    expected {e!r}\n    got      {g!r}")
        sys.stdout.flush()
        return not self.why

def check_gates(lib):
    c, done = Check("gates"), 0
    for verb in ("check", "lint", "test"):
        code, out = run([BLOOD, "--no-color", "--format=compact", verb], lib)
        passed = re.search(r"\bpassed=(\d+)", out)
        if code == 0 and (verb != "test" or passed and int(passed[1]) > 0):
            done += 1
        else:
            c.bad.append((f"blood {verb}", lib, "exit 0" + (" with at least one test passed" if verb == "test" else ""), f"exit {code}: {out[-1500:]}"))
    c.count("of 3 commands passed", done, 3)
    return c.report()

TOKEN = re.compile(r'''r(#*)".*?"\1|"""[\s\S]*?"""|"(?:\\.|[^"\\\n])*"|'(?:\\.[^'\n]*|[^'\\\n])'|//[^\n]*''')

def code_only(text):
    """Source with comments dropped and string and character literals emptied."""
    return TOKEN.sub(lambda m: "" if m[0].startswith("//") else '""', text)

def check_authority(lib):
    c = Check("no-ffi-no-caps")
    manifests = [p for p in (f"{lib}/package.blood", f"{lib}/workspace.blood") if os.path.exists(p)]
    for path in manifests:
        with open(path) as f:
            text = code_only(f.read())
        for m in re.finditer(r"\b(deps|test_deps|ffi|caps|test_caps|grants|allow_ffi|allow_callbacks|trust)\s*:\s*(\[\s*\]|false\b)?", text):
            if not m[2]:   # an empty list declares nothing
                c.bad.append(("manifest field", os.path.basename(path), "absent or empty", m[1]))
    sources = lib_sources(lib)
    for path in sources:
        with open(path) as f:
            text = code_only(f.read())
        for m in re.finditer(r"\bextern\b|\bstd\s*\.\s*os\s*\.\s*Libc\b", text):
            c.bad.append(("source", os.path.relpath(path, lib), "no extern and no std.os.Libc", m[0]))
    c.count("manifests", len(manifests), 1)
    c.count("source files", len(sources), 1)
    return c.report()

def check_split_vs_sh(ask, data):
    c = Check("split-vs-sh")
    lines, words = columns(data["split"])
    c.compare("lines", lines, words, [split_result(x) for x in ask([("split", l, []) for l in lines])], FLOOR["split-vs-sh"])
    for tag in ("empty-quotes", "adjacent", "tab", "multi-byte", "escape", "continuation", "dq-escape", "dq-continuation", "dq-kept-backslash"):
        if data["features"].get(tag, 0) < FLOOR["feature"]:
            c.why.append(f"only {data['features'].get(tag, 0)} lines with {tag}, floor {FLOOR['feature']}")
    ok = c.report(f"{len(data['disagree'])} dropped because the shells disagree")
    for line, sh, dash in data["disagree"][:10]:
        print(f"  shells disagree: input {line!r}\n    /bin/sh   {sh!r}\n    /bin/dash {dash!r}")
    return ok

def check_literals(ask, data):
    c = Check("split-literals")
    for what, rows, floor in (("generated lines", data["literal"], FLOOR["literals"]), ("table lines", LITERAL_TABLE, FLOOR["table"])):
        lines, words = columns(rows)
        c.compare(what, lines, words, [split_result(x) for x in ask([("split", l, []) for l in lines])], floor)
    missing = set(RULE6) - set("".join(l for l, _ in data["literal"]))
    if missing:
        c.why.append(f"no generated line has {sorted(missing)}")
    return c.report()

def check_errors(ask):
    c = Check("split-errors")
    for line, kind, at in ERROR_TABLE:
        if line.encode()[at:at + 1] not in ((b"'", b'"') if kind == UQ else (b"\\",)):
            sys.exit(f"harness bug: wrong offset in the error table: {line!r}")
    got = [split_result(x) for x in ask([("split", l, []) for l, _, _ in ERROR_TABLE])]
    c.compare("table lines", [l for l, _, _ in ERROR_TABLE], [f"{k} at {a}" for _, k, a in ERROR_TABLE], got, FLOOR["errors"])
    return c.report()

def check_quote_join(ask, data):
    c = Check("quote-join-vs-shlex")
    words, lists = data["words"], data["lists"]
    for w in words:   # the contract's own wording must agree with this Python's shlex
        if shlex.quote(w) != (w if re.fullmatch(r"[A-Za-z0-9_@%+=:,./-]+", w) else "'" + w.replace("'", "'\"'\"'") + "'"):
            sys.exit(f"harness bug: shlex.quote({w!r}) differs from the contract")
    c.compare("quote words", words, [shlex.quote(w) for w in words], [text_result(x) for x in ask([("quote", w, []) for w in words])], FLOOR["quote"])
    c.compare("join lists", lists, [shlex.join(ws) for ws in lists], [text_result(x) for x in ask([("join", "", ws) for ws in lists])], FLOOR["join"])
    return c.report()

def check_round_trip(ask, data):
    c = Check("round-trip")
    lists = data["round"]
    replies = ask([("round", "", ws) for ws in lists])
    c.compare("lists", lists, lists, [split_result(x) for x in replies], FLOOR["round-trip"])
    # The shells ran on Python's shlex.join. Their answer holds for the library only where its line is the same bytes.
    same = [i for i, x in enumerate(replies) if text_result(x) == shlex.join(lists[i])]
    for n, shell in enumerate(SHELLS):
        c.compare(f"{shell} lines", [shlex.join(lists[i]) for i in same], [lists[i] for i in same], [data["round_shell"][i][n] for i in same], FLOOR["round-trip"])
    skipped = len(lists) - len(same)
    return c.report(f"{skipped} lines kept from the shells because join differs from shlex.join" if skipped else "")

def check_install(source, data, tmp):
    if not source:
        print("CHECK install-from-tag SKIPPED 0 cases; no --install-source given (file:///abs/repo@TAG, /abs/repo@TAG or github:owner/name@TAG)")
        return True
    c = Check("install-from-tag")
    url, _, tag = source.rpartition("@")
    spec = [source] if url.startswith("github:") else [("file://" + os.path.realpath(url)) if os.path.isdir(url) else url, "--tag", tag]
    project = f"{tmp}/consumer"
    write(f"{project}/package.blood", 'Package {\n    name: "driver"\n    entry: "driver.main"\n}\n')
    shutil.copy(f"{HERE}/driver.blood.in", f"{project}/driver.blood")
    replies, cases = [], [("split", l, []) for l, _ in data["split"][:100]] + [("round", "", ws) for ws in data["round"][:50]]
    for cmd in (["pkg", "add", *spec, "--name", "shellwords"], ["build", "driver.main", "-o", f"{tmp}/consumer-exe"]):
        code, out = run([BLOOD, *cmd], project)
        if code:
            c.why.append(f"blood {' '.join(cmd[:2])} exited {code}: {out[-1500:]}")
            break
    else:
        replies = ask_library(f"{tmp}/consumer-exe", cases, tmp)
    if replies:
        c.compare("split lines", [l for l, _ in data["split"][:100]], [w for _, w in data["split"][:100]], [split_result(x) for x in replies[:100]], 100)
        lists = data["round"][:50]
        c.compare("join lists", lists, [[shlex.join(ws), ws] for ws in lists], [[text_result(x), split_result(x)] for x in replies[100:]], 50)
    else:
        c.count("cases", 0, FLOOR["install"])
    return c.report(f"from {source}")

def main():
    ap = argparse.ArgumentParser(prog="run.sh")
    ap.add_argument("library")
    ap.add_argument("--install-source", metavar="SRC", help="file:///abs/repo@TAG, /abs/repo@TAG or github:owner/name@TAG")
    args = ap.parse_args()
    lib = os.path.realpath(args.library)
    if not os.path.isfile(f"{lib}/package.blood"):
        sys.exit(f"no package.blood in {lib}")
    guard_selfcheck()
    with tempfile.TemporaryDirectory(prefix="shellwords-acceptance-") as tmp:
        tmp = os.path.realpath(tmp)
        work = os.path.abspath(os.environ.get("SHELLWORDS_ACCEPTANCE_WORK") or tmp)   # share this to reuse the corpus and Blood's cache
        os.makedirs(work, exist_ok=True)
        clean_environment(work)
        data = corpus(work)
        ok = [check_gates(lib), check_authority(lib)]
        exe, why = build_driver(lib, tmp)
        ask = lambda cases: ask_library(exe, cases, tmp)
        for name, check in (("split-vs-sh", lambda: check_split_vs_sh(ask, data)), ("split-literals", lambda: check_literals(ask, data)),
                            ("split-errors", lambda: check_errors(ask)), ("quote-join-vs-shlex", lambda: check_quote_join(ask, data)),
                            ("round-trip", lambda: check_round_trip(ask, data))):
            if exe:
                ok.append(check())
            else:
                c = Check(name)
                c.why.append("0 cases; " + why)
                ok.append(c.report())
        ok.append(check_install(args.install_source, data, tmp))
    sys.exit(0 if all(ok) else 1)

if __name__ == "__main__":
    main()
