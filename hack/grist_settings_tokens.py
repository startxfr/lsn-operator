"""The tokenizer of hack/grist-settings.py: TypeScript and JavaScript to tokens, comments dropped (WP-0014 T12). Raises TokenizeError when it cannot tell what a character is, so the caller fails closed."""
import re

KEYWORDS_BEFORE_REGEX = {"return", "typeof", "case", "do", "else", "in", "of", "instanceof", "new", "delete", "void", "throw", "yield", "await"}


class TokenizeError(Exception):
    pass


class Tok:
    __slots__ = ("kind", "val", "line", "static")

    def __init__(self, kind, val, line, static=""):
        self.kind, self.val, self.line, self.static = kind, val, line, static

    def __repr__(self):
        return f"{self.kind}:{self.val!r}@{self.line}"


def tokenize(text):
    """Tokens of TypeScript or JavaScript, with comments dropped. kinds: id, str, tpl, num, p (punctuation), re (regex literal).
    A template literal gives one `tpl` token (val = its static text) followed by the tokens of every ${...} expression.
    Raises TokenizeError when it cannot tell what a character is: the caller fails closed."""
    toks, i, n, line = [], 0, len(text), 1
    stack = []  # for template expressions: depth of braces to close
    brace_depth = 0

    def prev_allows_regex():
        if not toks:
            return True
        t = toks[-1]
        if t.kind in ("num", "str", "tpl", "re"):
            return False
        if t.kind == "id":
            return t.val in KEYWORDS_BEFORE_REGEX
        return t.val not in (")", "]", "}")

    while i < n:
        c = text[i]
        if c == "\n":
            line += 1
            i += 1
        elif c in " \t\r\f\v﻿":
            i += 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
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
                    j += 2
                    continue
                if text[j] == "\n":
                    raise TokenizeError(f"unterminated string at line {line}")
                buf.append(text[j])
                j += 1
            if j >= n:
                raise TokenizeError(f"unterminated string at line {line}")
            toks.append(Tok("str", "".join(buf), line))
            i = j + 1
        elif c == "`":
            j, buf, start_line = i + 1, [], line
            exprs = []
            while True:
                if j >= n:
                    raise TokenizeError(f"unterminated template at line {start_line}")
                ch = text[j]
                if ch == "\\":
                    buf.append(text[j:j + 2])
                    j += 2
                elif ch == "`":
                    j += 1
                    break
                elif ch == "$" and text.startswith("${", j):
                    depth, k = 1, j + 2
                    while k < n and depth:
                        if text[k] == "{":
                            depth += 1
                        elif text[k] == "}":
                            depth -= 1
                        elif text[k] in "'\"`":
                            q = text[k]
                            k += 1
                            while k < n and text[k] != q:
                                k += 2 if text[k] == "\\" else 1
                        k += 1
                    if depth:
                        raise TokenizeError(f"unterminated template expression at line {line}")
                    exprs.append((text[j + 2:k - 1], line + text.count("\n", i, j)))
                    buf.append("${}")
                    j = k
                else:
                    if ch == "\n":
                        line += 1
                    buf.append(ch)
                    j += 1
            toks.append(Tok("tpl", "".join(buf), start_line))
            for sub, ln in exprs:
                for t in tokenize(sub):
                    t.line += ln - 1
                    toks.append(t)
            i = j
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
        elif c == "/" and prev_allows_regex():
            j, in_class = i + 1, False
            while j < n:
                ch = text[j]
                if ch == "\\":
                    j += 2
                    continue
                if ch == "\n":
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
                toks.append(Tok("p", c, line))
                i += 1
    return toks
