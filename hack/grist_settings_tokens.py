"""The tokenizer of hack/grist-settings.py: TypeScript and JavaScript to tokens, comments dropped (WP-0014 T12). Raises TokenizeError when it cannot tell what a character is, so the caller fails closed."""
import re

KEYWORDS_BEFORE_REGEX = {"return", "typeof", "case", "do", "else", "in", "of", "instanceof", "new", "delete", "void", "throw", "yield", "await"}
LINE_ENDS = "\n\r\u2028\u2029"
_ESC = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v", "0": "\0"}


class TokenizeError(Exception):
    pass


class Tok:
    __slots__ = ("kind", "val", "line", "static")

    def __init__(self, kind, val, line, static=""):
        self.kind, self.val, self.line, self.static = kind, val, line, static

    def __repr__(self):
        return f"{self.kind}:{self.val!r}@{self.line}"


def unescape(raw):
    """The value of a JavaScript string literal body: \\n, \\xHH, \\uHHHH, \\u{H+}, a line continuation, any other escaped character as itself."""
    out, i, n = [], 0, len(raw)
    while i < n:
        c = raw[i]
        if c != "\\" or i + 1 >= n:
            out.append(c)
            i += 1
            continue
        d = raw[i + 1]
        if d == "x" and re.fullmatch(r"[0-9a-fA-F]{2}", raw[i + 2:i + 4]):
            out.append(chr(int(raw[i + 2:i + 4], 16)))
            i += 4
        elif d == "u" and re.fullmatch(r"[0-9a-fA-F]{4}", raw[i + 2:i + 6]):
            out.append(chr(int(raw[i + 2:i + 6], 16)))
            i += 6
        elif d == "u" and raw[i + 2:i + 3] == "{" and "}" in raw[i + 3:i + 12] and re.fullmatch(r"[0-9a-fA-F]{1,6}", raw[i + 3:raw.index("}", i + 3)]):
            j = raw.index("}", i + 3)
            cp = int(raw[i + 3:j], 16)
            out.append(chr(cp) if cp <= 0x10FFFF else "�")
            i = j + 1
        elif d in LINE_ENDS:
            i += 3 if raw[i + 1:i + 3] == "\r\n" else 2
        else:
            out.append(_ESC.get(d, d))
            i += 2
    return "".join(out)


def tokenize(text):
    """Tokens of TypeScript or JavaScript, with comments dropped. kinds: id, str, tpl, num, p (punctuation), re (regex literal).
    A template literal with no ${...} is a `str`. With expressions it is one `tpl` token (val = its static text with ${} in place of every expression) followed by the tokens of every ${...}
    expression, read by the same loop as the rest of the code. Strings are unescaped. Raises TokenizeError when it cannot tell what a character is (a backslash outside a literal,
    an unterminated literal, a character that is not part of the language): the caller fails closed."""
    toks, i, n, line = [], 0, len(text), 1
    stack = []  # open template expressions: {"tok", "buf", "base", "line"}
    brace_depth = 0
    pending = None  # a template whose text is being read

    def prev_allows_regex():
        if not toks:
            return True
        t = toks[-1]
        if t.kind in ("num", "str", "tpl", "re"):
            return False
        if t.kind == "id":
            return t.val in KEYWORDS_BEFORE_REGEX
        return t.val not in (")", "]", "}", "++", "--")

    def read_template(j, st):
        """Reads the text of a template from j: up to the closing backtick (returns the index after it, st done) or up to ${ (opens the expression, returns the index after it)."""
        nonlocal line
        while True:
            if j >= n:
                raise TokenizeError(f"unterminated template at line {st['line']}")
            ch = text[j]
            if ch == "\\":
                st["buf"].append(text[j:j + 2])
                if text[j + 1:j + 2] == "\n":
                    line += 1
                j += 2
            elif ch == "`":
                return j + 1, True
            elif ch == "$" and text.startswith("${", j):
                st["buf"].append("${}")
                st["base"] = brace_depth
                return j + 2, False
            else:
                if ch == "\n":
                    line += 1
                st["buf"].append(ch)
                j += 1

    def finish(st):
        raw = "".join(st["buf"])
        if st["tok"].kind == "tpl" and "${}" not in raw:
            st["tok"].kind = "str"
        st["tok"].val = unescape(raw) if st["tok"].kind == "str" else raw

    while i < n:
        c = text[i]
        if c == "\n":
            line += 1
            i += 1
        elif c in "\r\u2028\u2029\ufeff" or c.isspace():
            i += 1
        elif text.startswith("//", i):
            j = i
            while j < n and text[j] not in LINE_ENDS:
                j += 1
            i = j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            if j < 0:
                raise TokenizeError(f"unterminated comment at line {line}")
            line += text.count("\n", i, j)
            i = j + 2
        elif c in "'\"":
            j, buf = i + 1, []
            while j < n and text[j] != c:
                if text[j] == "\\":
                    buf.append(text[j:j + 2])
                    if text[j + 1:j + 2] == "\n":
                        line += 1
                    j += 2
                    continue
                if text[j] == "\n":
                    raise TokenizeError(f"unterminated string at line {line}")
                buf.append(text[j])
                j += 1
            if j >= n:
                raise TokenizeError(f"unterminated string at line {line}")
            toks.append(Tok("str", unescape("".join(buf)), line))
            i = j + 1
        elif c == "`":
            st = {"tok": Tok("tpl", "", line), "buf": [], "base": 0, "line": line}
            toks.append(st["tok"])
            i, done = read_template(i + 1, st)
            if done:
                finish(st)
            else:
                stack.append(st)
        elif c == "}" and stack and stack[-1]["base"] == brace_depth:
            st = stack[-1]
            i, done = read_template(i + 1, st)
            if done:
                stack.pop()
                finish(st)
        elif c.isdigit() or (c == "." and i + 1 < n and text[i + 1].isdigit()):
            m = re.compile(r"[0-9][0-9a-zA-Z_.]*|\.[0-9][0-9a-zA-Z_]*").match(text, i)
            toks.append(Tok("num", m.group(), line))
            i = m.end()
        elif c.isalpha() or c in "_$#":
            m = re.compile(r"[A-Za-z_$#][A-Za-z0-9_$]*").match(text, i)
            if not m:
                raise TokenizeError(f"unexpected character {c!r} at line {line}")
            toks.append(Tok("id", m.group(), line))
            i = m.end()
        elif c == "\\":
            raise TokenizeError(f"a backslash outside a literal at line {line}")
        elif c == "/" and prev_allows_regex():
            j, in_class = i + 1, False
            while j < n:
                ch = text[j]
                if ch == "\\":
                    j += 2
                    continue
                if ch in LINE_ENDS:
                    raise TokenizeError(f"unterminated regular expression at line {line}")
                if ch == "[":
                    in_class = True
                elif ch == "]":
                    in_class = False
                elif ch == "/" and not in_class:
                    break
                j += 1
            if j >= n:
                raise TokenizeError(f"unterminated regular expression at line {line}")
            j += 1
            while j < n and text[j].isalpha():
                j += 1
            toks.append(Tok("re", text[i:j], line))
            i = j
        else:
            for op in ("...", "?.", "=>", "===", "!==", "==", "!=", "<=", ">=", "&&", "||", "??", "++", "--", "+=", "-=", "*=", "/=", "**"):
                if text.startswith(op, i):
                    toks.append(Tok("p", op, line))
                    i += len(op)
                    break
            else:
                if c == "{":
                    brace_depth += 1
                elif c == "}":
                    brace_depth -= 1
                toks.append(Tok("p", c, line))
                i += 1
    if stack:
        raise TokenizeError(f"unterminated template expression at line {stack[-1]['line']}")
    return toks
