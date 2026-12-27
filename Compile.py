# Qunorene Native Compiler 0.25.12
# 将 Q 源码直接编译为独立 Windows x64 PE32+ 控制台程序。

import ast
import re
import struct
import sys
from dataclasses import dataclass

VERSION = "0.25.12"

# ================== PE 常量 ==================
IMAGE_BASE     = 0x140000000
SECTION_ALIGN  = 0x1000
FILE_ALIGN     = 0x200

# .text 节内三段布局（RVA）
TEXT_RVA       = 0x1000   # 代码
DATA_RVA       = 0x2000   # 数据
IMPORT_RVA     = 0x3000   # 导入表

SECTION_SIZE   = 0x3000

# 数据区内部偏移
DATA_HANDLE_OFF  = 0x00   # stdout 句柄（8 字节）
DATA_WRITTEN_OFF = 0x08   # WriteFile 输出字节数（8 字节）
DATA_STRINGS_OFF = 0x10   # 字符串字面量区
DATA_PRINTBUF_OFF = 0x100 # main() 整数输出临时缓冲区（34 字节）

# 导入表相关 RVA
IMPORT_DIR_RVA     = 0x3000
ILT_GetStdHandle   = 0x3040
ILT_WriteFile      = 0x3048
ILT_ExitProcess    = 0x3050
ILT_ReadFile       = 0x3058
ILT_VirtualAlloc   = 0x3060
ILT_LoadLibraryA   = 0x3068
ILT_GetProcAddress = 0x3070
ILT_GetProcessHeap = 0x3078
ILT_HeapAlloc      = 0x3080
IAT_GetStdHandle   = 0x3090
IAT_WriteFile      = 0x3098
IAT_ExitProcess    = 0x30A0
IAT_ReadFile       = 0x30A8
IAT_VirtualAlloc   = 0x30B0
IAT_LoadLibraryA   = 0x30B8
IAT_GetProcAddress = 0x30C0
IAT_GetProcessHeap = 0x30C8
IAT_HeapAlloc      = 0x30D0
HINT_GetStdHandle  = 0x30E0
HINT_WriteFile     = 0x30F0
HINT_ExitProcess   = 0x30FC
HINT_ReadFile      = 0x310A
HINT_VirtualAlloc  = 0x3116
HINT_LoadLibraryA  = 0x3126
HINT_GetProcAddress= 0x3136
HINT_GetProcessHeap= 0x3148
HINT_HeapAlloc     = 0x315A
DLL_KERNEL32       = 0x3180

# PE layout is computed per compilation. The first pass determines code/data
# sizes; the second pass regenerates RIP-relative displacements with final RVAs.
_IMPORT_RVA_FIELDS = (
    "IMPORT_DIR_RVA", "ILT_GetStdHandle", "ILT_WriteFile", "ILT_ExitProcess",
    "ILT_ReadFile", "ILT_VirtualAlloc", "ILT_LoadLibraryA", "ILT_GetProcAddress",
    "ILT_GetProcessHeap", "ILT_HeapAlloc",
    "IAT_GetStdHandle", "IAT_WriteFile", "IAT_ExitProcess", "IAT_ReadFile",
    "IAT_VirtualAlloc", "IAT_LoadLibraryA", "IAT_GetProcAddress", "IAT_GetProcessHeap", "IAT_HeapAlloc",
    "HINT_GetStdHandle", "HINT_WriteFile", "HINT_ExitProcess", "HINT_ReadFile",
    "HINT_VirtualAlloc", "HINT_LoadLibraryA", "HINT_GetProcAddress", "HINT_GetProcessHeap", "HINT_HeapAlloc", "DLL_KERNEL32",
)
_IMPORT_OFFSETS = {name: globals()[name] - 0x3000 for name in _IMPORT_RVA_FIELDS}


def _set_pe_layout(code_size, data_size, has_resources=False):
    """Set aligned, non-overlapping RVAs for code, data, imports and resources."""
    global DATA_RVA, IMPORT_RVA, SECTION_SIZE, RESOURCE_RVA
    global IMPORT_DIR_RVA, ILT_GetStdHandle, ILT_WriteFile, ILT_ExitProcess
    global ILT_ReadFile, ILT_VirtualAlloc, ILT_LoadLibraryA, ILT_GetProcAddress, ILT_GetProcessHeap, ILT_HeapAlloc
    global IAT_GetStdHandle, IAT_WriteFile, IAT_ExitProcess, IAT_ReadFile
    global IAT_VirtualAlloc, IAT_LoadLibraryA, IAT_GetProcAddress, IAT_GetProcessHeap, IAT_HeapAlloc
    global HINT_GetStdHandle, HINT_WriteFile, HINT_ExitProcess, HINT_ReadFile
    global HINT_VirtualAlloc, HINT_LoadLibraryA, HINT_GetProcAddress, HINT_GetProcessHeap, HINT_HeapAlloc, DLL_KERNEL32
    code_span = align(max(1, code_size), SECTION_ALIGN)
    data_span = align(max(1, data_size), SECTION_ALIGN)
    import_span = SECTION_ALIGN
    DATA_RVA = TEXT_RVA + code_span
    IMPORT_RVA = DATA_RVA + data_span
    for name, offset in _IMPORT_OFFSETS.items():
        globals()[name] = IMPORT_RVA + offset
    SECTION_SIZE = code_span + data_span + import_span
    RESOURCE_RVA = TEXT_RVA + SECTION_SIZE
    return code_span, data_span, import_span



def u16(x): return struct.pack("<H", x)
def u32(x): return struct.pack("<I", x)
def u64(x): return struct.pack("<Q", x)
def i32(x): return struct.pack("<i", x)
def align(x, a): return (x + a - 1) // a * a



# ================== 词法与语法分析 ==================
import ast
import re

class QSyntaxError(SyntaxError):
    pass

@dataclass
class QToken:
    kind: str
    value: str
    line: int
    column: int

@dataclass
class QNode:
    kind: str
    value: object = None
    children: list = None
    line: int = 0
    list_types: tuple = None

def lex(source):
    """把完整源码转换为带行号、缩进信息的 token。"""
    result = []
    indent_stack = [0]
    lines = source.splitlines()
    multi_ops = ("**", "//", "==", "!=", "<=", ">=", "+=", "-=", "*=", "/=", "->")
    single = set("+-*/%=<>!(){}[],:.&")
    for line_no, raw in enumerate(lines, 1):
        # 注释只在字符串外生效
        stripped = raw.lstrip(" \t")
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(stripped)
        if result and result[-1].kind not in ("NEWLINE", "INDENT", "DEDENT"):
            result.append(QToken("NEWLINE", "\n", line_no, len(raw)))
        if indent > indent_stack[-1]:
            indent_stack.append(indent)
            result.append(QToken("INDENT", "", line_no, 1))
        else:
            while indent < indent_stack[-1]:
                indent_stack.pop()
                result.append(QToken("DEDENT", "", line_no, 1))
            if indent != indent_stack[-1]:
                raise QSyntaxError(f"第 {line_no} 行：缩进层级不匹配")
        i = indent
        while i < len(raw):
            c = raw[i]
            if c in " \t\r":
                i += 1
                continue
            if c == "#":
                break
            if c in ("'", '"'):
                quote, j = c, i + 1
                escaped = False
                while j < len(raw):
                    if raw[j] == quote and not escaped:
                        j += 1
                        break
                    if raw[j] == "\\" and not escaped:
                        escaped = True
                    else:
                        escaped = False
                    j += 1
                else:
                    raise QSyntaxError(f"第 {line_no} 行：字符串没有结束")
                raw_string = raw[i:j]
                try:
                    value = ast.literal_eval(raw_string)
                except Exception as exc:
                    raise QSyntaxError(f"第 {line_no} 行：字符串格式错误：{exc}")
                result.append(QToken("STRING", value, line_no, i + 1))
                i = j
                continue
            if c.isdigit():
                m = re.match(r"(?:0[xX][0-9a-fA-F]+|(?:\d+\.\d*|\.\d+|\d+)(?:[eE][+-]?\d+)?)", raw[i:])
                value = m.group(0)
                result.append(QToken("NUMBER", value, line_no, i + 1))
                i += len(value)
                continue
            if c.isalpha() or c == "_":
                j = i + 1
                while j < len(raw) and (raw[j].isalnum() or raw[j] == "_"):
                    j += 1
                result.append(QToken("IDENT", raw[i:j], line_no, i + 1))
                i = j
                continue
            op = next((op for op in multi_ops if raw.startswith(op, i)), None)
            if op:
                result.append(QToken("OP", op, line_no, i + 1))
                i += len(op)
            elif c in single:
                result.append(QToken("PUNC", c, line_no, i + 1))
                i += 1
            else:
                raise QSyntaxError(f"第 {line_no} 行第 {i+1} 列：无法识别字符 {c!r}")
        result.append(QToken("NEWLINE", "\n", line_no, len(raw) + 1))
    last_line = len(lines) or 1
    while len(indent_stack) > 1:
        indent_stack.pop()
        result.append(QToken("DEDENT", "", last_line, 1))
    result.append(QToken("EOF", "", last_line + 1, 1))
    return result

class QParser:
    PRECEDENCE = {
        "or": 1, "and": 2,
        "==": 3, "!=": 3, "<": 3, ">": 3, "<=": 3, ">=": 3, "in": 3,
        "+": 4, "-": 4, "*": 5, "/": 5, "//": 5, "%": 5, "**": 6,
    }

    def __init__(self, source):
        self.tokens = lex(source)
        self.pos = 0

    def cur(self):
        return self.tokens[self.pos]

    def at(self, value):
        return self.cur().value == value

    def take(self):
        t = self.cur()
        self.pos += 1
        return t

    def expect(self, value):
        if not self.at(value):
            t = self.cur()
            raise QSyntaxError(f"第 {t.line} 行第 {t.column} 列：期望 {value!r}，得到 {t.value!r}")
        return self.take()

    def skip_lines(self):
        while self.cur().kind in ("NEWLINE",):
            self.take()

    def parse(self):
        nodes = self.parse_statements({"EOF"})
        self.expect_kind("EOF")
        def reject_nested_resources(items, top_level=True):
            for node in items:
                if node.kind == "resource" and not top_level:
                    raise QSyntaxError(f"第 {node.line} 行：&resource 只能声明在文件顶层")
                if node.kind == "function":
                    reject_nested_resources(node.children[0], False)
                elif node.kind == "class":
                    reject_nested_resources(node.children[0], False)
                elif node.kind in ("if", "while", "for"):
                    reject_nested_resources(node.children[0], False)
                    if node.kind == "if" and len(node.children) > 1:
                        other = node.children[1]
                        reject_nested_resources(other if isinstance(other, list) else [other], False)
        reject_nested_resources(nodes)
        def validate_loop_control(items, depth=0, function_boundary=False):
            if function_boundary:
                depth = 0
            for item in items:
                if item.kind in ("break", "continue") and depth <= 0:
                    raise QSyntaxError(f"第 {item.line} 行：{item.kind} 只能用于循环内部")
                if item.kind == "function":
                    validate_loop_control(item.children[0], 0, True)
                elif item.kind == "class":
                    for member in item.children[0]:
                        if member.kind == "function":
                            validate_loop_control(member.children[0], 0, True)
                elif item.kind in ("while", "for"):
                    validate_loop_control(item.children[0], depth + 1)
                elif item.kind == "if":
                    validate_loop_control(item.children[0], depth)
                    if len(item.children) > 1:
                        other = item.children[1]
                        validate_loop_control(other if isinstance(other, list) else [other], depth)
        validate_loop_control(nodes)
        return nodes

    def expect_kind(self, kind):
        if self.cur().kind != kind:
            t = self.cur()
            raise QSyntaxError(f"第 {t.line} 行：期望 {kind}，得到 {t.kind}({t.value})")
        return self.take()

    def parse_statements(self, stop_kinds):
        out = []
        self.skip_lines()
        while self.cur().kind not in stop_kinds and self.cur().value not in stop_kinds:
            if self.cur().kind in ("INDENT", "DEDENT"):
                self.take()
                continue
            before = self.pos
            out.append(self.statement())
            if self.pos == before:
                raise QSyntaxError(f"第 {self.cur().line} 行：解析器没有前进")
            self.skip_lines()
        return out

    def statement(self):
        t = self.cur()
        line = t.line
        if t.value == "class":
            self.take()
            name = self.expect_kind("IDENT").value
            parent = None
            if self.at("extends"):
                self.take()
                parent = self.expect_kind("IDENT").value
            body = self.suite()
            return QNode("class", (name, parent), [body], line)
        if t.value == "static":
            self.take()
            if self.at("func"):
                self.take()
                return self.function(line, static=True)
            return self.declaration(line, static=True)
        if t.value == "override":
            self.take()
            self.expect("func")
            return self.function(line, override=True)
        if t.value == "func":
            self.take()
            return self.function(line)
        if t.value in ("if", "elif", "while"):
            keyword = self.take().value
            cond = self.expression()
            body = self.suite()
            other = []
            self.skip_lines()
            if keyword in ("if", "elif") and self.at("elif"):
                other = [self.statement()]
            elif keyword in ("if", "elif") and self.at("else"):
                self.take()
                other = self.suite()
            return QNode("while" if keyword == "while" else "if", cond, [body, other] if keyword != "while" else [body], line)
        if t.value == "for":
            self.take()
            variable = self.expect_kind("IDENT").value
            self.expect("in")
            iterable = self.expression()
            body = self.suite()
            return QNode("for", (variable, iterable), [body], line)
        if t.value in ("break", "continue"):
            keyword = self.take().value
            return QNode(keyword, line=line)
        if t.value == "&":
            self.take()
            directive = self.expect_kind("IDENT").value
            if directive != "resource":
                raise QSyntaxError(f"第 {line} 行：未知编译指令 &{directive}")
            name = self.expect_kind("IDENT").value
            number = self.expect_kind("NUMBER")
            resource_id = int(number.value, 0) if number.value.lower().startswith("0x") else int(number.value, 10)
            if not 1 <= resource_id <= 65535:
                raise QSyntaxError(f"第 {line} 行：资源编号必须在 1..65535 范围内")
            return QNode("resource", (name, resource_id), line=line)
        if t.value == "import":
            self.take()
            module = self.expect_kind("IDENT").value
            return QNode("import", module, line=line)
        if t.value == "wdimport":
            self.take()
            dll = self.expect_kind("STRING").value
            if not isinstance(dll, str) or not dll:
                raise QSyntaxError(f"第 {line} 行：wdimport DLL 名称必须是非空字符串")
            self.expect("{")
            while self.cur().kind in ("NEWLINE", "INDENT", "DEDENT"):
                self.take()
            declarations = []
            while not self.at("}"):
                while self.cur().kind in ("NEWLINE", "INDENT", "DEDENT"):
                    self.take()
                if self.at("}"):
                    break
                if self.cur().kind == "EOF":
                    raise QSyntaxError(f"第 {line} 行：wdimport 声明块缺少 '}}'")
                self.expect("func")
                fname = self.expect_kind("IDENT").value
                params = self.arguments_names()
                symbol_name = fname
                if self.at("as"):
                    self.take()
                    symbol_name = self.expect_kind("IDENT").value
                if any(typ is None for typ, _ in params):
                    raise QSyntaxError(f"第 {self.cur().line} 行：wdimport 函数的每个参数都必须显式标注类型")
                return_type = "void"
                if self.at("->"):
                    self.take()
                    return_type = self.expect_kind("IDENT").value
                declaration = QNode("wdfunction", (fname, params, return_type), line=line)
                declaration.original_name = symbol_name
                declarations.append(declaration)
                while self.cur().kind in ("NEWLINE", "INDENT", "DEDENT"):
                    self.take()
            self.expect("}")
            return QNode("wdimport", dll, declarations, line)
        if t.value == "global":
            self.take()
            names = [self.expect_kind("IDENT").value]
            while self.at(","):
                self.take()
                names.append(self.expect_kind("IDENT").value)
            return QNode("global", names, line=line)
        is_builtin_type = t.value in ("str", "int", "float", "bool")
        is_named_type = (t.kind == "IDENT" and t.value not in {"return", "exit", "print", "input", "True", "False", "not", "else", "elif", "while", "for", "break", "continue", "if", "import", "global", "override", "static"} and self.tokens[self.pos + 1].kind == "IDENT")
        is_qualified_type = (t.kind == "IDENT" and self.tokens[self.pos + 1].value == "." and self.tokens[self.pos + 2].kind == "IDENT" and self.tokens[self.pos + 3].kind == "IDENT")
        if is_builtin_type or is_named_type or is_qualified_type:
            return self.declaration(line)
        if t.value == "print":
            self.take()
            return QNode("expr", QNode("call", ("print", self.arguments()), line=line), line=line)
        if t.value == "return":
            self.take()
            if self.cur().kind in ("NEWLINE", "DEDENT", "EOF") or self.at("}"):
                return QNode("return", None, line=line)
            return QNode("return", self.expression(), line=line)
        if t.value == "exit":
            self.take()
            code = self.expression() if self.cur().kind not in ("NEWLINE", "DEDENT", "EOF") and not self.at("}") else None
            return QNode("exit", code, line=line)
        expr = self.expression()
        if self.cur().value in ("=", "+=", "-=", "*=", "/="):
            op = self.take().value
            rhs = self.expression()
            if op != "=":
                rhs = QNode("binary", op[0], [expr, rhs], line=line)
            return QNode("assign", (expr, rhs), line=line)
        return QNode("expr", expr, line=line)

    def declaration(self, line, static=False):
        typ = self.take().value
        while self.at("."):
            self.take()
            typ += "." + self.expect_kind("IDENT").value
        name_token = self.expect_kind("IDENT")
        if name_token.value in ("if", "elif", "else", "while", "for", "break", "continue", "func", "static", "override", "return", "import", "global", "exit"):
            raise QSyntaxError(f"第 {name_token.line} 行：{name_token.value!r} 是保留字，不能用作变量名")
        self.expect("=")
        value = self.expression()
        node = QNode("static_declare" if static else "declare", (typ, name_token.value, value), line=line)
        if typ == "list" and self.at("->"):
            self.take()
            allowed = []
            parenthesized = self.at("(")
            if parenthesized:
                self.take()
            while True:
                allowed.append(self.expect_kind("IDENT").value)
                if not self.at(","):
                    break
                if not parenthesized:
                    raise QSyntaxError(f"第 {line} 行：多个列表元素类型必须使用括号，例如 -> (int, str)")
                self.take()
            if parenthesized:
                self.expect(")")
            valid = {"int", "float", "bool", "str"}
            if not allowed or any(t not in valid for t in allowed) or len(set(allowed)) != len(allowed):
                raise QSyntaxError(f"第 {line} 行：list 元素类型必须是 int/float/bool/str，且不能重复")
            node.list_types = tuple(allowed)
        return node

    def function(self, line, static=False, override=False):
        name = self.expect_kind("IDENT").value
        params = self.arguments_names()
        return_type = None
        if self.at("->"):
            self.take()
            return_type = self.expect_kind("IDENT").value
        body = self.suite()
        return QNode("function", (name, params, static, override, return_type), [body], line)

    def skip_parenthesized_lines(self):
        # Newlines and indentation inside a parenthesized argument/parameter
        # list are continuation whitespace, not statement boundaries.
        while self.cur().kind in ("NEWLINE", "INDENT", "DEDENT"):
            self.take()

    def arguments_names(self):
        self.expect("(")
        self.skip_parenthesized_lines()
        params = []
        if not self.at(")"):
            while True:
                self.skip_parenthesized_lines()
                first = self.expect_kind("IDENT").value
                if self.cur().kind == "IDENT":
                    # Explicit parameter type: func f(int value)
                    param_type = first
                    param_name = self.take().value
                else:
                    # Backward-compatible inferred parameter: func f(value)
                    param_type = None
                    param_name = first
                params.append((param_type, param_name))
                self.skip_parenthesized_lines()
                if not self.at(","):
                    break
                self.take()
                self.skip_parenthesized_lines()
                if self.at(")"):
                    break
        self.skip_parenthesized_lines()
        self.expect(")")
        return params

    def arguments(self):
        self.expect("(")
        self.skip_parenthesized_lines()
        args = []
        if not self.at(")"):
            while True:
                self.skip_parenthesized_lines()
                args.append(self.expression())
                self.skip_parenthesized_lines()
                if not self.at(","):
                    break
                self.take()
                self.skip_parenthesized_lines()
                if self.at(")"):
                    break
        self.skip_parenthesized_lines()
        self.expect(")")
        return args

    def suite(self):
        if self.at("{"):
            self.take()
            self.skip_lines()
            if self.cur().kind == "INDENT":
                self.take()
            body = self.parse_statements({"EOF", "}"})
            self.expect("}")
            return body
        self.expect(":")
        self.skip_lines()
        self.expect_kind("INDENT")
        body = self.parse_statements({"DEDENT", "EOF"})
        if self.cur().kind == "DEDENT":
            self.take()
        return body

    def expression(self, min_prec=0):
        t = self.take()
        if t.kind == "NUMBER":
            number = int(t.value, 16) if t.value.lower().startswith("0x") else (int(t.value) if not any(c in t.value for c in ".eE") else float(t.value))
            if isinstance(number, int) and not -(1 << 63) <= number <= (1 << 63) - 1:
                raise QSyntaxError(f"第 {t.line} 行：整数常量超出 signed int64 范围")
            if isinstance(number, float) and (not __import__("math").isfinite(number) or abs(number) > (1 << 63) - 1):
                raise QSyntaxError(f"第 {t.line} 行：浮点数常量超出允许范围")
            left = QNode("literal", number, line=t.line)
        elif t.kind == "STRING":
            left = QNode("literal", t.value, line=t.line)
        elif t.kind == "IDENT" and t.value in ("True", "False"):
            left = QNode("literal", t.value == "True", line=t.line)
        elif t.kind == "IDENT" and t.value == "not":
            left = QNode("unary", "not", [self.expression(6)], t.line)
        elif t.value in ("-", "+", "!"):
            if t.value == "-" and self.cur().kind == "NUMBER" and self.cur().value == "9223372036854775808":
                self.take()
                left = QNode("literal", -(1 << 63), line=t.line)
            else:
                left = QNode("unary", t.value, [self.expression(6)], t.line)
        elif t.value == "(":
            left = self.expression()
            self.expect(")")
        elif t.value == "[":
            elements = []
            self.skip_parenthesized_lines()
            if not self.at("]"):
                while True:
                    elements.append(self.expression())
                    self.skip_parenthesized_lines()
                    if not self.at(","):
                        break
                    self.take()
                    self.skip_parenthesized_lines()
                    if self.at("]"):
                        break
            self.expect("]")
            left = QNode("list", None, elements, t.line)
        elif t.kind == "IDENT":
            if self.at("("):
                left = QNode("call", (t.value, self.arguments()), line=t.line)
            else:
                left = QNode("name", t.value, line=t.line)
        else:
            raise QSyntaxError(f"第 {t.line} 行：无法开始表达式：{t.value!r}")

        # Postfix attribute/method/index operations may be chained.
        while True:
            if self.at("."):
                self.take()
                attr = self.expect_kind("IDENT")
                left = QNode("attribute", attr.value, [left], line=attr.line)
                if self.at("("):
                    args = self.arguments()
                    left = QNode("method_call", args, [left], line=attr.line)
            elif self.at("["):
                self.take()
                index = self.expression()
                self.expect("]")
                left = QNode("index", None, [left, index], line=t.line)
            else:
                break

        while True:
            op = self.cur().value
            prec = self.PRECEDENCE.get(op, -1)
            if prec < min_prec:
                break
            self.take()
            self.skip_parenthesized_lines()
            right = self.expression(prec if op == "**" else prec + 1)
            left = QNode("binary", op, [left, right], line=t.line)
        return left

def parse_program(source):
    """返回完整 Q AST；参数可为源码字符串或行列表。"""
    if not isinstance(source, str):
        source = "".join(source)
    return QParser(source).parse()


# ================== x86_64 机器码生成 ==================
def generate_code(stmts, var_strings, string_rvas):
    code = bytearray()

    def emit_call_iat(iat_rva):
        # call [rip + disp] -> IAT 项
        next_rva = TEXT_RVA + len(code) + 6
        code.extend(b"\xFF\x15" + i32(iat_rva - next_rva))

    # -------- 栈帧 --------
    # sub rsp, 0x28
    # 入口时 RSP = 16n+8，减去 40 后 16 对齐
    # [rsp+0x00..0x1F] shadow space, [rsp+0x20..0x27] 第5参数
    code.extend(b"\x48\x83\xEC\x28")

    # -------- 获取 stdout 句柄 --------
    # mov ecx, -11 (STD_OUTPUT_HANDLE)
    code.extend(b"\xB9" + i32(-11))
    # call [GetStdHandle]
    emit_call_iat(IAT_GetStdHandle)
    # mov [rip + disp], rax   保存到 DATA_HANDLE_OFF
    next_rva = TEXT_RVA + len(code) + 7
    code.extend(b"\x48\x89\x05" + i32(DATA_RVA + DATA_HANDLE_OFF - next_rva))

    # -------- 每条 print 生成一段 --------
    for stmt in stmts:
        if stmt[0] != 'print':
            continue
        arg = stmt[1]
        if arg.startswith("'") and arg.endswith("'"):
            content = arg[1:-1]
        else:
            if arg not in var_strings:
                print(f"  [codegen] 警告: 未定义变量 {arg!r}，跳过")
                continue
            content = var_strings[arg]

        str_rva = string_rvas[content]
        str_len = len(content.encode('utf-8'))

        # lea rdx, [rip + str_rva]   第2参数 lpBuffer
        next_rva = TEXT_RVA + len(code) + 7
        code.extend(b"\x48\x8D\x15" + i32(str_rva - next_rva))

        # mov r8d, str_len            第3参数 nNumberOfBytesToWrite
        code.extend(b"\x41\xB8" + u32(str_len))

        # lea r9, [rip + written]     第4参数 lpNumberOfBytesWritten
        next_rva = TEXT_RVA + len(code) + 7
        code.extend(b"\x4C\x8D\x0D" + i32(DATA_RVA + DATA_WRITTEN_OFF - next_rva))

        # mov rcx, [rip + handle]     第1参数 hFile
        next_rva = TEXT_RVA + len(code) + 7
        code.extend(b"\x48\x8B\x0D" + i32(DATA_RVA + DATA_HANDLE_OFF - next_rva))

        # mov qword [rsp+0x20], 0     第5参数 lpOverlapped = NULL
        code.extend(b"\x48\xC7\x44\x24\x20\x00\x00\x00\x00")

        # call [WriteFile]
        emit_call_iat(IAT_WriteFile)

    # -------- 退出 --------
    # xor ecx, ecx
    code.extend(b"\x31\xC9")
    # call [ExitProcess]
    emit_call_iat(IAT_ExitProcess)

    return bytes(code)


# ================== 导入表 ==================
def build_import_tables():
    hint = bytearray()
    def add_hint(name, entry_rva):
        start = entry_rva
        entry = u16(0) + name + b"\x00"
        if len(entry) % 2: entry += b"\x00"
        hint.extend(entry)
        return start
    names = [
        (b"GetStdHandle", HINT_GetStdHandle), (b"WriteFile", HINT_WriteFile),
        (b"ExitProcess", HINT_ExitProcess), (b"ReadFile", HINT_ReadFile),
        (b"VirtualAlloc", HINT_VirtualAlloc), (b"LoadLibraryA", HINT_LoadLibraryA),
        (b"GetProcAddress", HINT_GetProcAddress), (b"GetProcessHeap", HINT_GetProcessHeap),
        (b"HeapAlloc", HINT_HeapAlloc),
    ]
    hints = [add_hint(name, rva) for name, rva in names]
    ilt = b"".join(u64(x) for x in hints) + u64(0)
    iat = b"".join(u64(x) for x in hints) + u64(0)
    dll = b"kernel32.dll\x00"
    import_dir = (u32(ILT_GetStdHandle) + u32(0) + u32(0) +
                  u32(DLL_KERNEL32) + u32(IAT_GetStdHandle)) + b"\x00" * 20
    return {'ilt': ilt, 'iat': iat, 'hint': bytes(hint), 'dll': dll, 'import_dir': import_dir}


# ================== Windows .res resources ==================
RT_ICON = 3
RT_RCDATA = 10
RT_GROUP_ICON = 14
RESOURCE_BASE_RVA = 0x4000
RESOURCE_RVA = RESOURCE_BASE_RVA


def parse_rc_file(path):
    """Parse the supported numeric-ID RCDATA subset of an RC script."""
    path = Path(path).resolve()
    records = []
    seen_ids = set()
    pattern = re.compile(r'^\s*(\d+)\s+RCDATA\s+"((?:[^"\\]|\\.)*)"\s*(?://.*)?$', re.I)
    for line_no, line in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("//") or stripped.startswith("/*"):
            continue
        match = pattern.match(line)
        if not match:
            raise QCompileError(f"{path}:{line_no}: 内置 RC 解析器仅支持 `数字 RCDATA \"文件\"` 声明")
        resource_id = int(match.group(1))
        if not 1 <= resource_id <= 65535:
            raise QCompileError(f"{path}:{line_no}: 资源编号必须在 1..65535 范围内")
        if resource_id in seen_ids:
            raise QCompileError(f"{path}:{line_no}: RC 资源编号重复：{resource_id}")
        seen_ids.add(resource_id)
        filename = ast.literal_eval('"' + match.group(2) + '"')
        file_path = (path.parent / filename).resolve()
        if not file_path.is_file():
            raise QCompileError(f"{path}:{line_no}: 找不到资源文件：{file_path}")
        records.append((resource_id, file_path))
    if not records:
        raise QCompileError(f"RC 文件没有受支持的 RCDATA 资源：{path}")
    return records


def _write_res_identifier(value):
    return b"\xff\xff" + struct.pack("<H", value)


def build_rcdata_res(rc_path, output_path):
    """Build a minimal valid .res containing numeric RT_RCDATA records."""
    entries = parse_rc_file(rc_path)
    out = bytearray()
    # The mandatory null resource entry.
    out.extend(struct.pack("<II", 0, 32))
    out.extend(_write_res_identifier(0))
    out.extend(_write_res_identifier(0))
    out.extend(struct.pack("<IHHII", 0, 0, 0, 0, 0))
    for resource_id, file_path in entries:
        payload = file_path.read_bytes()
        header = bytearray()
        header.extend(_write_res_identifier(RT_RCDATA))
        header.extend(_write_res_identifier(resource_id))
        while (8 + len(header)) % 4:
            header.append(0)
        header.extend(struct.pack("<IHHII", 0, 0, 0, 0, 0))
        out.extend(struct.pack("<II", len(payload), 8 + len(header)))
        out.extend(header)
        out.extend(payload)
        while len(out) % 4:
            out.append(0)
    Path(output_path).write_bytes(out)
    return output_path


def compile_rc_to_res(rc_path, output_path):
    """Prefer Microsoft's rc.exe or GNU windres; use the RCDATA subset fallback."""
    import shutil, subprocess
    rc = shutil.which("rc.exe") or shutil.which("rc")
    windres = shutil.which("x86_64-w64-mingw32-windres") or shutil.which("windres")
    if rc:
        result = subprocess.run([rc, "/nologo", "/fo", str(output_path), str(rc_path)], capture_output=True, text=True)
    elif windres:
        result = subprocess.run([windres, str(rc_path), "-O", "res", "-o", str(output_path)], capture_output=True, text=True)
    else:
        return build_rcdata_res(rc_path, output_path)
    if result.returncode:
        detail = (result.stderr or result.stdout or "").strip()
        raise QCompileError(f"RC 资源编译失败：{detail}")
    return output_path


def lower_resource_declarations(program):
    """Lower resource symbols and dispatch audio.play(resource) to memory playback.

    The source-level API remains audio.play(...).  In the interpreter a QResource
    is coerced to its RC filename by the audio module's str parameter; in native
    code the resource symbol becomes its numeric PE resource ID and this pass
    redirects only that call to the in-memory resource backend.
    """
    resources = {}
    for node in program:
        if node.kind == "resource":
            name, resource_id = node.value
            if name in resources:
                raise QCompileError(f"第 {node.line} 行：资源名称重复：{name}")
            if resource_id in resources.values():
                raise QCompileError(f"第 {node.line} 行：资源编号重复：{resource_id}")
            resources[name] = resource_id
    declared_names = set()
    def collect_declared(value):
        if isinstance(value, QNode):
            if value.kind == "declare": declared_names.add(value.value[1])
            elif value.kind == "function":
                declared_names.add(value.value[0])
                declared_names.update(name for _typ, name in value.value[1])
            elif value.kind == "class": declared_names.add(value.value[0])
            elif value.kind == "import": declared_names.add(value.value)
            collect_declared(value.value); collect_declared(value.children)
        elif isinstance(value, (list, tuple)):
            for item in value: collect_declared(item)
    collect_declared(program)
    conflicts = sorted(set(resources) & declared_names)
    if conflicts:
        raise QCompileError(f"资源名称与变量、函数、类或模块名称冲突：{conflicts}")
    def visit(value):
        if isinstance(value, QNode):
            # Keep one public spelling across interpreter and native builds:
            # audio.play(MUSIC) resolves to the RC filename in the interpreter,
            # but to an embedded PE resource stream in a compiled executable.
            if value.kind == "method_call" and value.children:
                callee = value.children[0]
                if (callee.kind == "attribute" and callee.value == "play"
                        and callee.children and callee.children[0].kind == "name"
                        and callee.children[0].value == "audio"):
                    if any(arg.kind == "name" and arg.value in resources for arg in value.value):
                        callee.value = "play_resource"
            if value.kind == "name" and value.value in resources:
                value.kind = "literal"; value.value = resources[value.value]; value.children = None
            else:
                visit(value.value); visit(value.children)
        elif isinstance(value, list):
            for item in value: visit(item)
        elif isinstance(value, tuple):
            for item in value: visit(item)
    for node in program:
        if node.kind != "resource":
            visit(node.value); visit(node.children)
    return [node for node in program if node.kind != "resource"], resources


def parse_res_file(path):
    """Read numeric-ID resource records from a Windows .res file."""
    raw = Path(path).read_bytes()
    pos = 0
    records = []
    while pos < len(raw):
        if len(raw) - pos < 8:
            if raw[pos:].strip(b"\x00"):
                raise QCompileError(f".res 文件尾部数据不完整：{path}")
            break
        data_size, header_size = struct.unpack_from('<II', raw, pos)
        if header_size < 8 or pos + header_size > len(raw):
            raise QCompileError(f".res 文件头无效：{path}")
        cur = pos + 8
        def read_id(cursor):
            if cursor + 2 > pos + header_size:
                raise QCompileError(f".res 标识符越界：{path}")
            first = struct.unpack_from('<H', raw, cursor)[0]
            if first == 0xFFFF:
                if cursor + 4 > pos + header_size:
                    raise QCompileError(f".res 序号标识符不完整：{path}")
                return struct.unpack_from('<H', raw, cursor + 2)[0], cursor + 4
            # Named resource identifiers are not supported by this linker.
            end = cursor
            while end + 2 <= pos + header_size and struct.unpack_from('<H', raw, end)[0] != 0:
                end += 2
            if end + 2 > pos + header_size:
                raise QCompileError(f".res 名称标识符不完整：{path}")
            name = raw[cursor:end].decode('utf-16le', errors='strict')
            return name, end + 2
        typ, cur = read_id(cur)
        name, cur = read_id(cur)
        cur = (cur + 3) & ~3
        if cur > pos + header_size or pos + header_size - cur < 16:
            raise QCompileError(f".res 资源头字段不完整：{path}")
        data_version, memory_flags, language, version, characteristics = struct.unpack_from('<IHHII', raw, cur)
        payload_start = pos + header_size
        payload_end = payload_start + data_size
        if payload_end > len(raw):
            raise QCompileError(f".res 资源数据越界：{path}")
        # The leading null resource record has type/name 0 and no data.
        if data_size:
            if not isinstance(typ, int):
                raise QCompileError("目前只支持数字资源类型")
            if not isinstance(name, int):
                raise QCompileError("目前只支持数字资源 ID")
            records.append((typ, name, language, raw[payload_start:payload_end]))
        pos = (payload_end + 3) & ~3
    if not records:
        raise QCompileError(f".res 文件中没有资源：{path}")
    # Ensure every group-icon directory refers to icon image resources.
    icon_ids = {(name, lang) for typ, name, lang, _ in records if typ == RT_ICON}
    for typ, name, lang, payload in records:
        if typ != RT_GROUP_ICON:
            continue
        if len(payload) < 6:
            raise QCompileError(f"组图标资源 {name} 数据无效")
        reserved, kind, count = struct.unpack_from('<HHH', payload, 0)
        if reserved != 0 or kind != 1 or len(payload) < 6 + count * 14:
            raise QCompileError(f"组图标资源 {name} 不是有效的 RT_GROUP_ICON")
        for i in range(count):
            image_id = struct.unpack_from('<H', payload, 6 + i * 14 + 12)[0]
            if (image_id, lang) not in icon_ids and (image_id, 0) not in icon_ids:
                raise QCompileError(f"组图标 {name} 引用了缺失的 RT_ICON ID {image_id}")
    return records


def build_resource_section(records):
    """Build a PE .rsrc section from numeric Windows .res records."""
    root = {}
    seen = set()
    for typ, name, lang, payload in records:
        key = (typ, name, lang)
        if key in seen:
            raise QCompileError(f".res 中存在重复资源：type={typ}, id={name}, language={lang}")
        seen.add(key)
        root.setdefault(typ, {}).setdefault(name, {})[lang] = payload
    buf = bytearray()
    dirs = {}
    leaves = []

    def alloc_dir(node, path=()):
        off = len(buf)
        dirs[path] = off
        entries = sorted(node.items(), key=lambda item: (isinstance(item[0], str), item[0]))
        buf.extend(b'\x00' * (16 + 8 * len(entries)))
        for key, child in entries:
            if isinstance(child, dict):
                alloc_dir(child, path + (key,))
            else:
                leaves.append((path + (key,), child))
        return off

    alloc_dir(root)
    data_entry_offsets = {}
    for path, payload in leaves:
        data_entry_offsets[path] = len(buf)
        buf.extend(b'\x00' * 16)
    blob_offsets = {}
    for path, payload in leaves:
        while len(buf) % 4:
            buf.append(0)
        blob_offsets[path] = len(buf)
        buf.extend(payload)

    def write_dir(node, path=()):
        off = dirs[path]
        entries = sorted(node.items(), key=lambda item: (isinstance(item[0], str), item[0]))
        named = sum(isinstance(k, str) for k, _ in entries)
        ids = len(entries) - named
        struct.pack_into('<IIHHHH', buf, off, 0, 0, 0, 0, named, ids)
        for i, (key, child) in enumerate(entries):
            # Icon resources use numeric IDs. Named keys are rejected above.
            if not isinstance(key, int):
                raise QCompileError('.res 暂不支持字符串资源名称')
            target_path = path + (key,)
            target = dirs[target_path] | 0x80000000 if isinstance(child, dict) else data_entry_offsets[target_path]
            struct.pack_into('<II', buf, off + 16 + i * 8, key & 0xFFFF, target)
            if isinstance(child, dict):
                write_dir(child, target_path)
    write_dir(root)
    for path, payload in leaves:
        entry = data_entry_offsets[path]
        struct.pack_into('<IIII', buf, entry, RESOURCE_BASE_RVA + blob_offsets[path], len(payload), 0, 0)
    return bytes(buf)


# ================== PE 头 ==================
def build_pe(code, data, import_tables, *, windows_gui=False, resources=None):
    # The three logical regions share one PE section, but their offsets and
    # virtual addresses are sized from actual content rather than fixed 4 KiB slots.
    code_span, data_span, import_span = _set_pe_layout(len(code), len(data), bool(resources))
    text_size = code_span + data_span + import_span
    if len(import_tables.get("import_dir", b"")) > import_span:
        raise QCompileError("导入表超过当前导入区容量")
    if len(code) > code_span or len(data) > data_span:
        raise QCompileError("内部错误：PE 动态区域尺寸计算不一致")

    if resources:
        resources = _relocate_resource_section(resources, RESOURCE_RVA)
    dos = bytearray(64)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    pe_sig = b"PE\x00\x00"
    has_resources = bool(resources)
    resource_raw = align(len(resources), FILE_ALIGN) if has_resources else 0
    resource_raw_ptr = FILE_ALIGN + text_size
    coff = (u16(0x8664) + u16(2 if has_resources else 1) + u32(0) + u32(0) + u32(0) +
            u16(240) + u16(0x0022))
    opt  = u16(0x20B) + bytes([14, 0])
    opt += u32(code_span) + u32(data_span + import_span + resource_raw) + u32(0)
    opt += u32(TEXT_RVA) + u32(TEXT_RVA) + u64(IMAGE_BASE)
    opt += u32(SECTION_ALIGN) + u32(FILE_ALIGN)
    opt += u16(6) + u16(0) + u16(0) + u16(0) + u16(6) + u16(0)
    opt += u32(0)
    image_end = RESOURCE_RVA + len(resources) if has_resources else TEXT_RVA + text_size
    opt += u32(align(image_end, SECTION_ALIGN)) + u32(FILE_ALIGN) + u32(0)
    opt += u16(2 if windows_gui else 3) + u16(0)
    opt += u64(0x100000) + u64(0x1000) + u64(0x100000) + u64(0x1000)
    opt += u32(0) + u32(16)
    dirs = bytearray(16 * 8)
    struct.pack_into("<II", dirs, 1 * 8, IMPORT_DIR_RVA, len(import_tables['import_dir']))
    if has_resources:
        struct.pack_into("<II", dirs, 2 * 8, RESOURCE_RVA, len(resources))
    struct.pack_into("<II", dirs, 12 * 8, IAT_GetStdHandle, len(import_tables['iat']))
    opt += bytes(dirs)

    sec  = b".text\x00\x00\x00" + u32(text_size) + u32(TEXT_RVA)
    sec += u32(align(text_size, FILE_ALIGN)) + u32(FILE_ALIGN)
    sec += u32(0) + u32(0) + u16(0) + u16(0) + u32(0xE0000060)
    headers = bytearray(dos + pe_sig + coff + opt + sec)
    if has_resources:
        rsec = b".rsrc\x00\x00\x00" + u32(len(resources)) + u32(RESOURCE_RVA)
        rsec += u32(resource_raw) + u32(resource_raw_ptr)
        rsec += u32(0) + u32(0) + u16(0) + u16(0) + u32(0x40000040)
        headers.extend(rsec)
    if len(headers) < FILE_ALIGN:
        headers.extend(b"\x00" * (FILE_ALIGN - len(headers)))

    section = bytearray(text_size)
    section[0:len(code)] = code
    data_off = code_span
    section[data_off:data_off + len(data)] = data
    import_off = code_span + data_span
    section[import_off:import_off + len(import_tables['import_dir'])] = import_tables['import_dir']
    section[import_off + 0x40:import_off + 0x40 + len(import_tables['ilt'])] = import_tables['ilt']
    section[import_off + 0x90:import_off + 0x90 + len(import_tables['iat'])] = import_tables['iat']
    section[import_off + 0xE0:import_off + 0xE0 + len(import_tables['hint'])] = import_tables['hint']
    section[import_off + 0x180:import_off + 0x180 + len(import_tables['dll'])] = import_tables['dll']
    image = bytes(headers) + bytes(section)
    if has_resources:
        image += bytes(resources) + b"\x00" * (resource_raw - len(resources))
    return image


def _relocate_resource_section(blob, new_rva):
    """Adjust IMAGE_RESOURCE_DATA_ENTRY RVAs when .rsrc moves."""
    if not blob:
        return blob
    out = bytearray(blob)
    visited = set()
    def walk(directory_off):
        if directory_off in visited or directory_off + 16 > len(out):
            return
        visited.add(directory_off)
        named, ids = struct.unpack_from('<HH', out, directory_off + 12)
        count = named + ids
        for i in range(count):
            entry = directory_off + 16 + i * 8
            if entry + 8 > len(out):
                continue
            target = struct.unpack_from('<I', out, entry + 4)[0]
            off = target & 0x7fffffff
            if target & 0x80000000:
                walk(off)
            elif off + 16 <= len(out):
                old = struct.unpack_from('<I', out, off)[0]
                struct.pack_into('<I', out, off, new_rva + (old - RESOURCE_BASE_RVA))
    walk(0)
    return bytes(out)



# ================== Q Native Compiler API (0.19.0) ==================
# Public API is intentionally stable: compile_q_file(filename, output) remains
# available. New integrations should prefer compile_source/compile_ast.
from pathlib import Path

@dataclass(frozen=True)
class CompileResult:
    output: str
    target: str = "windows-x86_64-pe"
    bytes_written: int = 0
    entry: str = "main"
    features: tuple = ("int", "locals", "arithmetic", "return")

class QCompileError(NotImplementedError):
    """A source-level error raised by the native compiler."""


def _patch_rel32(code, displacement_offset, target_offset):
    struct.pack_into("<i", code, displacement_offset, target_offset - (displacement_offset + 4))


def _emit_jcc(code, opcode):
    code.extend(b"\x0F" + bytes([opcode]) + b"\x00\x00\x00\x00")
    return len(code) - 4


def _emit_jmp(code):
    code.extend(b"\xE9\x00\x00\x00\x00")
    return len(code) - 4


def _emit_expr(node, code, slots, stack_depth=0):
    """Emit an int/bool expression; result is normalized to 0 or 1 for bool."""
    if node.kind == "literal" and isinstance(node.value, bool):
        code.extend(b"\x48\xB8" + u64(int(node.value)))
        return
    if node.kind == "literal" and isinstance(node.value, int):
        if not -(1 << 63) <= node.value < (1 << 63):
            raise QCompileError(f"第 {node.line} 行：整数常量超出 signed int64 范围")
        code.extend(b"\x48\xB8" + u64(node.value & 0xFFFFFFFFFFFFFFFF))
        return
    if node.kind == "name":
        if node.value not in slots:
            raise QCompileError(f"第 {node.line} 行：未声明的变量 {node.value!r}")
        disp = slots[node.value] + stack_depth * 8
        code.extend(b"\x48\x8B\x84\x24" + i32(disp))
        return
    if node.kind == "unary" and node.value in ("-", "+", "!", "not"):
        _emit_expr(node.children[0], code, slots, stack_depth)
        if node.value == "-":
            code.extend(b"\x48\xF7\xD8")
        elif node.value in ("!", "not"):
            code.extend(b"\x48\x85\xC0\x0F\x94\xC0\x48\x0F\xB6\xC0")
        return
    if node.kind == "binary" and node.value in ("+", "-", "*", "/", "%", "==", "!=", "<", ">", "<=", ">="):
        _emit_expr(node.children[0], code, slots, stack_depth)
        code.append(0x50)
        _emit_expr(node.children[1], code, slots, stack_depth + 1)
        code.append(0x59)  # rcx = left, rax = right
        op = node.value
        if op == "+":
            code.extend(b"\x48\x01\xC8")
        elif op == "-":
            code.extend(b"\x48\x29\xC1\x48\x89\xC8")
        elif op == "*":
            code.extend(b"\x48\x0F\xAF\xC1")
        elif op in ("/", "%"):
            # Signed division: RDX:RAX / RCX. RAX quotient, RDX remainder.
            code.extend(b"\x49\x89\xC0\x48\x89\xC8\x48\x99\x49\xF7\xF8")
            if op == "%":
                code.extend(b"\x48\x89\xD0")
        else:
            code.extend(b"\x48\x39\xC1")  # cmp rcx,rax
            cc = {"==":0x94, "!=":0x95, "<":0x9C, ">":0x9F, "<=":0x9E, ">=":0x9D}[op]
            code.extend(b"\x0F" + bytes([cc, 0xC0]) + b"\x48\x0F\xB6\xC0")
        return
    if node.kind == "binary" and node.value in ("and", "or"):
        _emit_expr(node.children[0], code, slots, stack_depth)
        code.extend(b"\x48\x85\xC0")
        is_and = node.value in ("and",)
        branch = _emit_jcc(code, 0x84 if is_and else 0x85)  # false for AND, true for OR
        _emit_expr(node.children[1], code, slots, stack_depth)
        code.extend(b"\x48\x85\xC0\x0F\x95\xC0\x48\x0F\xB6\xC0")
        done = _emit_jmp(code)
        short_value = len(code)
        code.extend(b"\x48\xB8" + u64(0 if is_and else 1))
        end = len(code)
        _patch_rel32(code, branch, short_value)
        _patch_rel32(code, done, end)
        return
    raise QCompileError(f"第 {node.line} 行：原生后端暂不支持此表达式（{node.kind}: {node.value!r}）")


def _emit_i32_expr(node, code, slots, stack_depth=0):
    # Kept as a compatibility alias for integrations using the old private helper.
    return _emit_expr(node, code, slots, stack_depth)


def _infer_expr_type(node, types):
    if node.kind == "literal":
        if isinstance(node.value, bool): return "bool"
        if isinstance(node.value, int): return "int"
    if node.kind == "name":
        if node.value not in types:
            raise QCompileError(f"第 {node.line} 行：使用了未声明变量 {node.value!r}")
        return types[node.value]
    if node.kind == "unary":
        inner = _infer_expr_type(node.children[0], types)
        if node.value in ("!", "not") and inner == "bool": return "bool"
        if node.value in ("+", "-") and inner == "int": return "int"
        raise QCompileError(f"第 {node.line} 行：一元运算符 {node.value} 与类型 {inner} 不兼容")
    if node.kind == "binary":
        left = _infer_expr_type(node.children[0], types)
        right = _infer_expr_type(node.children[1], types)
        if node.value in ("+", "-", "*", "/", "%") and left == right == "int": return "int"
        if node.value in ("<", ">", "<=", ">=") and left == right == "int": return "bool"
        if node.value in ("==", "!=") and left == right: return "bool"
        if node.value in ("and", "or") and left == right == "bool": return "bool"
        raise QCompileError(f"第 {node.line} 行：运算符 {node.value} 不支持类型组合 {left}/{right}")
    raise QCompileError(f"第 {node.line} 行：不支持的表达式类型 {node.kind}")

def _emit_print_i64(code):
    """Emit decimal signed-int64 output through kernel32!WriteFile.

    Input: RAX = value. Uses a static per-process scratch buffer in .data.
    The emitted output ends with CRLF, matching console print semantics.
    """
    def emit_rip_lea(reg_opcode, target_rva):
        next_rva = TEXT_RVA + len(code) + 7
        code.extend(reg_opcode + i32(target_rva - next_rva))

    def emit_call_iat(iat_rva):
        next_rva = TEXT_RVA + len(code) + 6
        code.extend(b"\xFF\x15" + i32(iat_rva - next_rva))

    # RDI points to the last digit position; R10 counts digits.
    emit_rip_lea(b"\x48\x8D\x3D", DATA_RVA + DATA_PRINTBUF_OFF + 31)
    code.extend(b"\x45\x31\xD2")             # xor r10d,r10d (digit count)
    code.extend(b"\x45\x31\xDB")             # xor r11d,r11d (negative flag)
    code.extend(b"\x48\x85\xC0")             # test rax,rax
    jns_disp = len(code) + 2
    code.extend(b"\x0F\x89\x00\x00\x00\x00") # jns positive
    code.extend(b"\x41\xBB\x01\x00\x00\x00") # mov r11d,1
    code.extend(b"\x48\xF7\xD8")             # neg rax (unsigned div handles INT64_MIN)
    positive = len(code)
    struct.pack_into("<i", code, jns_disp, positive - (jns_disp + 4))

    loop = len(code)
    code.extend(b"\x31\xD2")                 # xor edx,edx
    code.extend(b"\xB9\x0A\x00\x00\x00") # mov ecx,10
    code.extend(b"\x48\xF7\xF1")             # div rcx
    code.extend(b"\x80\xC2\x30")             # add dl,'0'
    code.extend(b"\x88\x17")                 # mov [rdi],dl
    code.extend(b"\x48\xFF\xCF")             # dec rdi
    code.extend(b"\x49\xFF\xC2")             # inc r10
    code.extend(b"\x48\x85\xC0")             # test rax,rax
    jnz_disp = len(code) + 2
    code.extend(b"\x0F\x85\x00\x00\x00\x00")
    struct.pack_into("<i", code, jnz_disp, loop - (jnz_disp + 4))

    code.extend(b"\x45\x85\xDB")             # test r11d,r11d
    jz_disp = len(code) + 2
    code.extend(b"\x0F\x84\x00\x00\x00\x00")
    code.extend(b"\xC6\x07\x2D")             # mov byte [rdi],'-'
    code.extend(b"\x48\xFF\xCF")             # dec rdi
    code.extend(b"\x49\xFF\xC2")             # inc r10
    after_sign = len(code)
    struct.pack_into("<i", code, jz_disp, after_sign - (jz_disp + 4))

    # Append CRLF after the last digit. Buffer is large enough for 20 digits,
    # a sign, and the two newline bytes.
    for offset, value in ((32, 13), (33, 10)):
        next_rva = TEXT_RVA + len(code) + 7
        code.extend(b"\xC6\x05" + i32(DATA_RVA + DATA_PRINTBUF_OFF + offset - next_rva) + bytes([value]))
    code.extend(b"\x48\x8D\x57\x01")         # lea rdx,[rdi+1]
    code.extend(b"\x45\x89\xD0")             # mov r8d,r10d
    code.extend(b"\x41\x83\xC0\x02")       # add r8d,2
    next_rva = TEXT_RVA + len(code) + 7
    code.extend(b"\x48\x8B\x0D" + i32(DATA_RVA + DATA_HANDLE_OFF - next_rva))
    next_rva = TEXT_RVA + len(code) + 7
    code.extend(b"\x4C\x8D\x0D" + i32(DATA_RVA + DATA_WRITTEN_OFF - next_rva))
    code.extend(b"\x48\xC7\x44\x24\x20\x00\x00\x00\x00")
    emit_call_iat(IAT_WriteFile)


def _compile_main_int(program):
    mains = [n for n in program if n.kind == "function" and n.value[0] == "main"]
    if len(mains) != 1:
        raise QCompileError("原生编译要求恰好定义一个 func main() 入口函数")
    main = mains[0]
    for top in program:
        if top is not main:
            raise QCompileError(f"第 {top.line} 行：当前原生后端只允许入口函数 main；其他顶层定义尚未实现")
    _name, params, _static, _override, return_type = main.value
    if params:
        raise QCompileError("原生入口 func main() 暂不接受参数")
    if return_type not in (None, "int", "void"):
        raise QCompileError("func main() 的返回类型必须是 int、void 或省略")

    body = main.children[0]
    slots, types = {}, {}
    has_print = False

    # Declarations are collected before codegen, but initializers and reads are
    # still checked in source order in the emitter to prevent use-before-init.
    def collect_names(nodes):
        for node in nodes:
            if node.kind == "declare":
                typ, name, _ = node.value
                if name in slots: raise QCompileError(f"第 {node.line} 行：变量 {name!r} 重复声明")
                slots[name] = 0x30 + len(slots) * 8
                types[name] = typ
            elif node.kind in ("if", "while", "for"):
                collect_names(node.children[0])
                if node.kind == "if" and len(node.children)>1:
                    other=node.children[1]
                    collect_names(other if isinstance(other,list) else [other])
    collect_names(body)
    if any(t not in ("int", "bool") for t in types.values()):
        bad = next(k for k,v in types.items() if v not in ("int","bool"))
        raise QCompileError(f"原生局部变量 {bad!r} 的类型暂不支持")

    # Detect print calls before emitting the prologue. The stdout handle must
    # be initialized with GetStdHandle before any generated WriteFile call.
    def contains_print(nodes):
        for item in nodes:
            if item.kind == "expr" and item.value.kind == "call":
                callee, args = item.value.value
                if callee == "print" and len(args) == 1:
                    return True
            if item.kind in ("if", "while", "for"):
                if contains_print(item.children[0]):
                    return True
                if item.kind == "if" and len(item.children) > 1:
                    other = item.children[1]
                    if contains_print(other if isinstance(other, list) else [other]):
                        return True
        return False

    has_print = contains_print(body)

    initialized = set()
    def validate(nodes):
        for node in nodes:
            if node.kind == "declare":
                typ, name, init = node.value
                actual = _infer_expr_type(init, {k:v for k,v in types.items() if k in initialized})
                if actual != typ: raise QCompileError(f"第 {node.line} 行：{name} 初始化类型应为 {typ}，实际为 {actual}")
                initialized.add(name)
            elif node.kind == "assign":
                target, value = node.value
                actual = _infer_expr_type(value, {k:v for k,v in types.items() if k in initialized})
                if target.value not in initialized: raise QCompileError(f"第 {node.line} 行：变量 {target.value!r} 尚未初始化")
                if actual != types[target.value]: raise QCompileError(f"第 {node.line} 行：赋值类型不匹配")
            elif node.kind == "expr":
                _infer_expr_type(node.value.value[1][0], {k:v for k,v in types.items() if k in initialized})
            elif node.kind in ("if", "while"):
                if _infer_expr_type(node.value, {k:v for k,v in types.items() if k in initialized}) != "bool":
                    raise QCompileError(f"第 {node.line} 行：条件必须是 bool")
                before=set(initialized)
                validate(node.children[0])
                # Conservative definite-assignment: branch/loop assignments
                # do not establish initialization after the construct.
                initialized.clear(); initialized.update(before)
                if node.kind == "if" and len(node.children)>1:
                    other=node.children[1]
                    validate(other if isinstance(other,list) else [other])
                    initialized.clear(); initialized.update(before)
            elif node.kind == "return" and node.value is not None:
                if _infer_expr_type(node.value, {k:v for k,v in types.items() if k in initialized}) != "int":
                    raise QCompileError(f"第 {node.line} 行：main return 必须是 int")
    validate(body)

    stack_size = 0x38 + align(len(slots) * 8, 16)
    code = bytearray(b"\x48\x81\xEC" + u32(stack_size))
    if has_print:
        code.extend(b"\xB9" + i32(-11))
        next_rva = TEXT_RVA + len(code) + 6
        code.extend(b"\xFF\x15" + i32(IAT_GetStdHandle - next_rva))
        next_rva = TEXT_RVA + len(code) + 7
        code.extend(b"\x48\x89\x05" + i32(DATA_RVA + DATA_HANDLE_OFF - next_rva))

    features = {"int", "return"}
    if slots:
        features.add("locals")

    def scan_features(nodes):
        def scan_expr(expr):
            if expr is None:
                return
            if expr.kind == "literal" and isinstance(expr.value, bool):
                features.add("bool")
            elif expr.kind == "unary":
                if expr.value in ("not", "!"):
                    features.add("bool")
                scan_expr(expr.children[0])
            elif expr.kind == "binary":
                if expr.value in ("+", "-", "*", "/", "%"):
                    features.add("arithmetic")
                if expr.value in ("==", "!=", "<", ">", "<=", ">=", "and", "or"):
                    features.add("comparisons" if expr.value not in ("and", "or") else "bool")
                scan_expr(expr.children[0]); scan_expr(expr.children[1])
        for item in nodes:
            if item.kind == "declare":
                scan_expr(item.value[2])
                if item.value[0] == "bool": features.add("bool")
            elif item.kind == "assign":
                scan_expr(item.value[1])
            elif item.kind == "expr":
                scan_expr(item.value.value[1][0])
            elif item.kind == "return":
                scan_expr(item.value)
            elif item.kind in ("if", "while"):
                scan_expr(item.value)
                features.add(item.kind)
                scan_features(item.children[0])
                if item.kind == "if" and len(item.children) > 1:
                    other = item.children[1]
                    scan_features(other if isinstance(other, list) else [other])
    scan_features(body)

    def emit_exit(value_node=None):
        if value_node is None: code.extend(b"\x31\xC9")
        else:
            _emit_expr(value_node, code, slots)
            code.extend(b"\x89\xC1")
        next_rva = TEXT_RVA + len(code) + 6
        code.extend(b"\xFF\x15" + i32(IAT_ExitProcess - next_rva))

    def emit_nodes(nodes):
        for node in nodes:
            if node.kind == "declare":
                _typ, name, init = node.value
                _emit_expr(init, code, slots)
                code.extend(b"\x48\x89\x84\x24" + i32(slots[name]))
            elif node.kind == "assign":
                target, value = node.value
                _emit_expr(value, code, slots)
                code.extend(b"\x48\x89\x84\x24" + i32(slots[target.value]))
            elif node.kind == "expr":
                _emit_expr(node.value.value[1][0], code, slots)
                _emit_print_i64(code)
                features.add("print-int")
            elif node.kind == "return":
                emit_exit(node.value)
            elif node.kind == "if":
                _emit_expr(node.value, code, slots)
                code.extend(b"\x48\x85\xC0")
                to_else = _emit_jcc(code, 0x84)
                emit_nodes(node.children[0])
                if len(node.children) > 1:
                    to_end = _emit_jmp(code)
                    _patch_rel32(code, to_else, len(code))
                    other = node.children[1]
                    emit_nodes(other if isinstance(other, list) else [other])
                    _patch_rel32(code, to_end, len(code))
                else:
                    _patch_rel32(code, to_else, len(code))
                features.add("if")
            elif node.kind == "while":
                loop_start = len(code)
                _emit_expr(node.value, code, slots)
                code.extend(b"\x48\x85\xC0")
                to_end = _emit_jcc(code, 0x84)
                emit_nodes(node.children[0])
                back = _emit_jmp(code)
                _patch_rel32(code, back, loop_start)
                _patch_rel32(code, to_end, len(code))
                features.add("while")
    emit_nodes(body)
    emit_exit()
    return bytes(code), tuple(sorted(features))

def _compile_ast_016(program, output="output.exe", *, target="windows-x86_64-pe", windows_gui=False, resources=None):
    """Legacy compatibility backend for the original single-main integer
    subset and top-level string-printing form. New multi-function, string,
    and class programs are handled by the 0.19 native backend.
    """
    if target != "windows-x86_64-pe":
        raise ValueError(f"不支持的编译目标：{target}")
    mains = [n for n in program if n.kind == "function" and n.value[0] == "main"]
    if mains:
        code, features = _compile_main_int(program)
        data = bytes(0x1000)
    else:
        # Compatibility path retained for the original public compiler API:
        # top-level immutable string declarations and print(string/name).
        strings = {}
        simple = []
        for node in program:
            if node.kind == "declare" and node.value[0] == "str":
                typ, var_name, value = node.value
                if value.kind != "literal" or not isinstance(value.value, str):
                    raise QCompileError(f"第 {node.line} 行：字符串变量必须使用字符串字面量初始化")
                strings[var_name] = value.value
                simple.append(("var_str", var_name, value.value))
            elif node.kind == "expr" and node.value.kind == "call" and node.value.value[0] == "print" and len(node.value.value[1]) == 1:
                arg = node.value.value[1][0]
                if arg.kind == "literal" and isinstance(arg.value, str):
                    simple.append(("print", repr(arg.value)))
                elif arg.kind == "name" and arg.value in strings:
                    simple.append(("print", arg.value))
                else:
                    raise QCompileError(f"第 {node.line} 行：旧式原生输出仅支持字符串字面量或已声明字符串变量")
            else:
                raise QCompileError(f"第 {node.line} 行：原生后端暂不支持 {node.kind}；请使用受支持的 func main() 子集")
        all_strings = set(strings.values())
        for item in simple:
            if item[0] == "print" and item[1] not in strings:
                import ast as _ast
                all_strings.add(_ast.literal_eval(item[1]))
        data_buf = bytearray(0x1000)
        rvas = {}
        cursor = DATA_RVA + DATA_STRINGS_OFF
        for value in sorted(all_strings):
            raw = value.encode("utf-8") + b"\x00"
            size = align(len(raw), 8)
            if cursor - DATA_RVA + size > len(data_buf):
                data_buf.extend(b"\x00" * (align(cursor - DATA_RVA + size, 0x1000) - len(data_buf)))
            rvas[value] = cursor
            off = cursor - DATA_RVA
            data_buf[off:off+len(raw)] = raw
            cursor += size
        code = generate_code(simple, strings, rvas)
        features = ("string", "print")
        data = bytes(data_buf)
    _set_pe_layout(len(code), len(data), bool(resources))
    if mains:
        code, features = _compile_main_int(program)
    elif not mains:
        rvas = {value: DATA_RVA + (old_rva - 0x2000) for value, old_rva in rvas.items()}
        code = generate_code(simple, strings, rvas)
    tables = build_import_tables()
    pe = build_pe(code, data, tables, windows_gui=windows_gui, resources=resources)
    output_path = str(Path(output))
    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    Path(output_path).write_bytes(pe)
    return CompileResult(output_path, target, len(pe), "main", features)



# ================== 0.17 multi-function native backend ==================

def _compile_native_functions(program, class_nodes=(), ffi_modules=(), wd_specs=None):
    """Compile typed int/bool/float functions to direct x64 code.

    Internal Q ABI: RCX/RDX/R8/R9 argument slots, RAX return, 32-byte shadow
    space. Float values travel as IEEE-754 bit patterns in the same GPR slots;
    SSE2 is used for arithmetic. Each function owns an RBP-based frame.
    """
    class_meta = {}
    ffi_modules = set(ffi_modules)
    wd_specs = wd_specs or {}
    class_nodes = list(class_nodes)
    class_node_map = {n.value[0]: n for n in class_nodes}
    if len(class_node_map) != len(class_nodes): raise QCompileError("类重复定义")
    class_order = []
    def build_class(name, visiting=()):
        if name in class_meta: return class_meta[name]
        if name in visiting: raise QCompileError(f"类继承循环：{name}")
        node = class_node_map[name]
        cname, parent = node.value
        if parent and parent not in class_node_map: raise QCompileError(f"类 {cname} 的父类 {parent!r} 不存在")
        base = build_class(parent, visiting+(name,)) if parent else None
        fields = list(base["fields"]) if base else []
        static_fields = dict(base["static_fields"]) if base else {}
        methods = dict(base["methods"]) if base else {}
        declared = {}
        for member in node.children[0]:
            if member.kind in ("declare", "static_declare"):
                typ, fname, init = member.value
                if typ not in ("int", "bool", "str"):
                    raise QCompileError(f"第 {member.line} 行：原生类字段仅支持 int/bool/str")
                if init.kind != "literal" or not isinstance(init.value, (int, bool, str)):
                    raise QCompileError(f"第 {member.line} 行：类字段默认值必须是常量字面量")
                init_type = "bool" if isinstance(init.value,bool) else "int" if isinstance(init.value,int) else "str"
                if init_type != typ:
                    raise QCompileError(f"第 {member.line} 行：字段 {fname} 的默认值类型应为 {typ}，实际为 {init_type}")
                if init_type == "int" and not -(1 << 63) <= init.value < (1 << 63):
                    raise QCompileError(f"第 {member.line} 行：字段 {fname} 的整数默认值超出 signed int64 范围")
                if member.kind == "static_declare":
                    if fname in static_fields or fname in methods or any(f["name"] == fname for f in fields):
                        raise QCompileError(f"类 {cname} 静态字段名称冲突：{fname}")
                    static_fields[fname] = {"type":typ,"init":init.value,"owner":cname}
                else:
                    if any(f["name"] == fname for f in fields) or fname in static_fields or fname in methods:
                        raise QCompileError(f"类 {cname} 实例字段名称冲突：{fname}")
                    fields.append({"name":fname,"type":typ,"init":init.value,"owner":cname,"offset":8+8*len(fields)})
            elif member.kind == "function":
                mname, params, is_static, override, mret = member.value
                if mname in declared: raise QCompileError(f"类 {cname} 方法重复定义：{mname}")
                if any(f["name"] == mname for f in fields) or mname in static_fields:
                    raise QCompileError(f"类 {cname} 成员名称冲突：{mname}")
                inherited = methods.get(mname)
                if override and inherited is None: raise QCompileError(f"{cname}.{mname} 标记 override，但父类没有该方法")
                if inherited and not override and mname != "init": raise QCompileError(f"{cname}.{mname} 覆盖父类方法时必须写 override")
                if inherited and mname != "init" and (inherited["static"] != is_static or [x for x,y in inherited["params"]] != [x for x,y in params] or (inherited["return"] or "void") != (mret or ("void" if mname=="init" else None))):
                    raise QCompileError(f"{cname}.{mname} 与父类方法签名不一致")
                if mname == "init" and is_static: raise QCompileError("构造函数 init 不能是 static")
                ret = "void" if mname == "init" and mret is None else mret
                if any(pt == "float" for pt, _pn in params) or ret == "float":
                    raise QCompileError(f"方法 {cname}.{mname} 的原生 float 参数/返回值将在后续阶段接入；当前请使用顶层函数")
                if ret is None: raise QCompileError(f"方法 {cname}.{mname} 必须标注返回类型")
                if mname == "init" and ret != "void": raise QCompileError(f"构造函数 {cname}.init 只能返回 void")
                if ret not in ("int","bool","str","void") and ret not in class_node_map:
                    raise QCompileError(f"方法 {cname}.{mname} 返回类型不支持：{ret}")
                info={"owner":cname,"name":mname,"params":params,"return":ret,"static":is_static,"node":member}
                declared[mname]=info; methods[mname]=info
            else:
                raise QCompileError(f"第 {member.line} 行：类中不支持 {member.kind}")
        info={"name":cname,"parent":parent,"id":len(class_order)+1,"fields":fields,"static_fields":static_fields,"methods":methods,"declared":declared,"node":node}
        class_meta[cname]=info; class_order.append(cname)
        return info
    # Build in source order while recursively placing parents first.
    for cn in class_nodes: build_class(cn.value[0])
    top_funcs = [n for n in program if n.kind == "function"]
    top_names = [n.value[0] for n in top_funcs]
    if len(set(top_names)) != len(top_names): raise QCompileError("顶层函数重复定义")
    if set(top_names) & set(class_meta): raise QCompileError("函数名与类名不能冲突")
    reserved_native_names = {
        "__Q_str_concat", "__Q_str_cmp", "__Q_int_pow", "__Q_pow", "__Q_floor",
        "__Q_list_new", "__Q_list_add", "__Q_list_get", "__Q_list_set", "__Q_list_remove",
    }
    reserved_conflicts = sorted(reserved_native_names.intersection(top_names))
    if reserved_conflicts:
        raise QCompileError("函数名属于编译器保留名称：" + ", ".join(reserved_conflicts))
    funcs = list(top_funcs)
    method_owner_map = {}
    for cname in class_order:
        ci=class_meta[cname]
        for mname, mi in ci["declared"].items():
            hidden=f"__Q_{cname}_{mname}"
            params=list(mi["params"])
            if not mi["static"]: params=[(cname,"self")]+params
            fn=QNode("function",(hidden,params,False,False,mi["return"]),[mi["node"].children[0]],mi["node"].line)
            if hidden in top_names: raise QCompileError(f"顶层函数名 {hidden!r} 与保留的类方法符号冲突")
            funcs.append(fn); method_owner_map[hidden]=cname
            mi["symbol"]=hidden
    if len(funcs) != len(top_funcs)+len(method_owner_map):
        raise QCompileError("内部函数表构建失败")
    mains = [f for f in funcs if f.value[0] == "main"]
    if len(mains) != 1:
        raise QCompileError("原生编译要求恰好定义一个 func main() 入口函数")
    funcs = mains + [f for f in funcs if f is not mains[0]]
    signatures = {}
    for fn in funcs:
        name, params, is_static, override, ret = fn.value
        if name in signatures:
            raise QCompileError(f"函数 {name!r} 重复定义")
        if is_static or override:
            raise QCompileError(f"顶层函数 {name!r} 不能使用 static/override")
        if name == "main" and params:
            raise QCompileError("func main() 不接受参数")
        if len(params) > 4:
            raise QCompileError(f"函数 {name} 最多支持 4 个参数")
        norm_params = []
        for typ, pname in params:
            if typ not in ("int", "bool", "str", "float", "list") and typ not in class_meta:
                raise QCompileError(f"函数 {name} 的参数 {pname!r} 类型暂不支持：{typ}")
            norm_params.append((typ, pname))
        if ret is None and name != "main":
            raise QCompileError(f"函数 {name!r} 必须显式标注返回类型 -> int、-> bool 或 -> void")
        if ret not in (None, "int", "bool", "str", "float", "list", "void") and ret not in class_meta:
            raise QCompileError(f"函数 {name!r} 的返回类型 {ret!r} 暂不支持")
        if name == "main" and ret not in (None, "int", "void"):
            raise QCompileError("main 的返回类型只能是 int 或 void")
        signatures[name] = (norm_params, "int" if name == "main" and ret is None else (ret or "void"))

    code = bytearray()
    patches = []
    function_offsets = {}
    string_values = set()
    def scan_strings_expr(e):
        if e is None: return
        if e.kind == "literal" and isinstance(e.value, str): string_values.add(e.value)
        if e.kind == "call":
            for a in e.value[1]: scan_strings_expr(a)
        if e.kind == "method_call":
            for a in e.value: scan_strings_expr(a)
        for c in (e.children or []): scan_strings_expr(c)
    def scan_strings(nodes):
        for n in nodes:
            if n.kind == "declare": scan_strings_expr(n.value[2])
            elif n.kind == "assign": scan_strings_expr(n.value[1])
            elif n.kind == "return": scan_strings_expr(n.value)
            elif n.kind == "expr": scan_strings_expr(n.value)
            elif n.kind in ("if", "while", "for"):
                scan_strings_expr(n.value[1] if n.kind == "for" else n.value); scan_strings(n.children[0])
                if n.kind == "if" and len(n.children)>1:
                    o=n.children[1]; scan_strings(o if isinstance(o,list) else [o])
    for f in funcs: scan_strings(f.children[0])
    # Boolean values have language-level textual forms, matching the interpreter.
    # Keep these in the ordinary immutable UTF-8 string pool for native print.
    string_values.update(("True", "False", "msvcrt.dll", "pow", "floor"))
    # DLL names and exported symbols are collected solely from wdimport
    # declarations. Standard-library modules have no compiler-specific path.
    for function_name, spec in wd_specs.items():
        string_values.update((spec["dll"], spec["symbol"], "kernel32.dll", "MultiByteToWideChar", "WideCharToMultiByte"))
        if spec["return"] == "wstr_alloc":
            string_values.update(("msvcrt.dll", "free"))
    for ci in class_meta.values():
        for fld in ci["fields"]:
            if isinstance(fld["init"], str): string_values.add(fld["init"])
        for sf in ci["static_fields"].values():
            if isinstance(sf["init"], str): string_values.add(sf["init"])
    data_buf = bytearray(0x1000)
    string_rvas = {}
    data_cursor = 0x600  # 0x500..0x5FF is reserved for input()'s reusable buffer.
    for value in sorted(string_values):
        raw = value.encode("utf-8") + b"\x00"
        data_cursor = align(data_cursor, 8)
        if data_cursor + len(raw) > len(data_buf):
            data_buf.extend(b"\x00" * (align(data_cursor + len(raw), 0x1000) - len(data_buf)))
        string_rvas[value] = DATA_RVA + data_cursor
        data_buf[data_cursor:data_cursor+len(raw)] = raw
        data_cursor += len(raw)
    # Win32 wide APIs consume UTF-16LE. Keep the language's regular string
    # representation UTF-8 and emit a second immutable pool for literal API args.
    wide_string_rvas = {}
    if wd_specs:
        for value in sorted(string_values):
            raw = value.encode("utf-16le") + b"\x00\x00"
            data_cursor = align(data_cursor, 2)
            if data_cursor + len(raw) > len(data_buf):
                data_buf.extend(b"\x00" * (align(data_cursor + len(raw), 0x1000) - len(data_buf)))
            wide_string_rvas[value] = DATA_RVA + data_cursor
            data_buf[data_cursor:data_cursor+len(raw)] = raw
            data_cursor += len(raw)
    static_cursor = 0x40
    seen_static = set()
    for cname in class_order:
        for sname, sf in class_meta[cname]["static_fields"].items():
            key = (sf["owner"], sname)
            if key in seen_static: continue
            seen_static.add(key)
            sf["offset"] = static_cursor
            if static_cursor + 8 > 0x100:
                raise QCompileError("静态字段过多：静态存储区最多容纳 24 个 qword 字段")
            if sf["type"] != "str":
                struct.pack_into("<Q", data_buf, static_cursor, int(sf["init"]) & 0xFFFFFFFFFFFFFFFF)
            static_cursor += 8
    features = {"functions", "calls", "int", "return"}
    if class_meta: features.add("classes")
    if any(ci["parent"] for ci in class_meta.values()): features.add("inheritance")
    if any(mi["node"].value[3] for ci in class_meta.values() for mi in ci["declared"].values()): features.add("override")
    if any(ci["static_fields"] for ci in class_meta.values()): features.add("static-fields")
    if any(mi["static"] for ci in class_meta.values() for mi in ci["declared"].values()): features.add("static-methods")
    if any(not mi["static"] for ci in class_meta.values() for mi in ci["declared"].values()): features.add("instance-methods")
    if any(p[0] == "bool" for sig in signatures.values() for p in sig[0]) or any(sig[1] == "bool" for sig in signatures.values()):
        features.add("bool")
    if string_values or any(p[0] == "str" for sig in signatures.values() for p in sig[0]) or any(sig[1] == "str" for sig in signatures.values()):
        features.add("string")
    if any(p[0] == "float" for sig in signatures.values() for p in sig[0]) or any(sig[1] == "float" for sig in signatures.values()):
        features.add("float")
    if any("input" in str(f.children) for f in funcs): features.add("input")
    if any(p[0] == "list" for sig in signatures.values() for p in sig[0]) or any(sig[1] == "list" for sig in signatures.values()): features.add("list")
    def scan_bool_expr(e):
        if e is None: return
        if e.kind == "binary" and e.value in ("and", "or"): features.add("bool")
        if e.kind == "unary" and e.value in ("not", "!"): features.add("bool")
        for child in (e.children or []): scan_bool_expr(child)
        if e.kind == "call":
            for arg in e.value[1]: scan_bool_expr(arg)
        if e.kind == "method_call":
            for arg in e.value: scan_bool_expr(arg)
    def scan_bool(nodes):
        for n in nodes:
            if n.kind == "declare":
                if n.value[0] == "bool": features.add("bool")
                scan_bool_expr(n.value[2])
            elif n.kind == "assign": scan_bool_expr(n.value[1])
            elif n.kind == "return": scan_bool_expr(n.value)
            elif n.kind == "if":
                scan_bool_expr(n.value)
                scan_bool(n.children[0])
                if len(n.children) > 1:
                    other=n.children[1]; scan_bool(other if isinstance(other,list) else [other])
            elif n.kind == "while":
                scan_bool_expr(n.value); scan_bool(n.children[0])
            elif n.kind == "for":
                scan_bool_expr(n.value[1]); scan_bool(n.children[0])
            elif n.kind == "expr": scan_bool_expr(n.value)
    for f in funcs: scan_bool(f.children[0])

    def emit_call_iat(iat_rva):
        next_rva = TEXT_RVA + len(code) + 6
        code.extend(b"\xFF\x15" + i32(iat_rva - next_rva))

    def emit_rel_call(name):
        code.append(0xE8)
        patches.append((len(code), name))
        code.extend(b"\x00\x00\x00\x00")

    def class_is_subclass(child, parent):
        cur = child
        while cur:
            if cur == parent: return True
            cur = class_meta[cur]["parent"]
        return False

    def find_method(cname, mname):
        return class_meta[cname]["methods"].get(mname)

    def find_field(cname, fname):
        for fld in class_meta[cname]["fields"]:
            if fld["name"] == fname: return fld
        return None

    def find_static(cname, fname):
        cur = cname
        while cur:
            sf = class_meta[cur]["static_fields"].get(fname)
            if sf is not None: return sf
            cur = class_meta[cur]["parent"]
        return None

    def method_symbol(mi):
        return mi["symbol"]

    def type_assignable(actual, expected):
        if actual == expected: return True
        if actual == "int" and expected == "float": return True
        return actual in class_meta and expected in class_meta and class_is_subclass(actual, expected)

    def _constant_int(expr):
        if expr is None: return None
        if expr.kind == "literal" and type(expr.value) is int: return expr.value
        if expr.kind == "unary" and expr.value in ("+", "-"):
            value = _constant_int(expr.children[0])
            if value is not None: return value if expr.value == "+" else -value
        if expr.kind == "binary" and expr.value in ("+", "-", "*", "/", "//", "%", "**"):
            left = _constant_int(expr.children[0]); right = _constant_int(expr.children[1])
            if left is None or right is None: return None
            try:
                if expr.value == "+": return left + right
                if expr.value == "-": return left - right
                if expr.value == "*": return left * right
                if expr.value == "/":
                    if right == 0: return None
                    q = abs(left) // abs(right)
                    return -q if (left < 0) != (right < 0) else q
                if expr.value == "//": return left // right
                if expr.value == "%": return left % right
                if expr.value == "**" and right >= 0: return left ** right
            except Exception:
                return None
        return None

    def infer(expr, env):
        if expr.kind == "list":
            for item in expr.children or []:
                item_type = infer(item, env)
                if item_type not in ("int", "float", "bool", "str"):
                    raise QCompileError(f"第 {item.line} 行：原生 list 元素目前只支持 int/float/bool/str")
            return "list"
        if expr.kind == "index":
            recv_type = infer(expr.children[0], env)
            index_type = infer(expr.children[1], env)
            if recv_type != "list":
                raise QCompileError(f"第 {expr.line} 行：原生索引目前只支持 list")
            if index_type != "int":
                raise QCompileError(f"第 {expr.line} 行：列表索引必须是 int")
            recv = expr.children[0]
            declared = env.get("@list:" + recv.value) if recv.kind == "name" else None
            if declared and len(declared) == 1:
                return declared[0]
            return "any"
        if expr.kind == "literal":
            if isinstance(expr.value, bool): return "bool"
            if isinstance(expr.value, int): return "int"
            if isinstance(expr.value, float): return "float"
            if isinstance(expr.value, str): return "str"
            raise QCompileError(f"第 {expr.line} 行：不支持的字面量类型")
        if expr.kind == "name":
            if expr.value not in env: raise QCompileError(f"第 {expr.line} 行：未声明变量 {expr.value!r}")
            return env[expr.value]
        if expr.kind == "attribute":
            recv = expr.children[0]
            if recv.kind == "name" and recv.value in class_meta:
                sf = find_static(recv.value, expr.value)
                if sf is None: raise QCompileError(f"第 {expr.line} 行：类 {recv.value} 没有静态字段 {expr.value}")
                return sf["type"]
            owner_type = info_owner = env.get(recv.value) if recv.kind == "name" else None
            if recv.kind == "name" and recv.value == "self": owner_type = env.get("self")
            if owner_type not in class_meta:
                raise QCompileError(f"第 {expr.line} 行：无法确定字段接收者类型")
            fld = find_field(owner_type, expr.value)
            if fld is None: raise QCompileError(f"第 {expr.line} 行：类 {owner_type} 没有字段 {expr.value}")
            return fld["type"]
        if expr.kind == "method_call":
            callee = expr.children[0]
            attr = callee.value
            recv = callee.children[0]
            args = expr.value
            recv_type = env.get(recv.value) if recv.kind == "name" else infer(recv, env)
            if recv_type == "list":
                if attr == "add" and len(args) == 1:
                    value_type = infer(args[0], env)
                    if value_type not in ("int", "float", "bool", "str"):
                        raise QCompileError(f"第 {expr.line} 行：原生 list.add 目前只支持 int/float/bool/str")
                    declared = env.get("@list:" + recv.value) if recv.kind == "name" else None
                    if declared and not any(value_type == t or value_type in ("int", "float") and t in ("int", "float") for t in declared):
                        raise QCompileError(f"第 {expr.line} 行：列表不允许加入 {value_type}，允许类型为 {', '.join(declared)}")
                    if declared == ("int",) and value_type == "float":
                        raise QCompileError(f"第 {expr.line} 行：原生后端暂不支持向 int 列表加入 float；请先显式转换或将列表声明为 float")
                    return "void"
                if attr == "remove" and len(args) == 1:
                    value_type = infer(args[0], env)
                    if value_type not in ("int", "float", "bool", "str"):
                        raise QCompileError(f"第 {expr.line} 行：list.remove 目前只支持 int/float/bool/str")
                    declared = env.get("@list:" + recv.value) if recv.kind == "name" else None
                    if declared and not any(value_type == t or value_type in ("int", "float") and t in ("int", "float") for t in declared):
                        raise QCompileError(f"第 {expr.line} 行：列表不允许移除类型 {value_type}")
                    return "bool"
                if attr == "clear" and len(args) == 0:
                    return "void"
                raise QCompileError(f"第 {expr.line} 行：list 支持 add(值)、remove(值) 和 clear()")
            if recv.kind == "name" and recv.value in ffi_modules:
                mod, fn = recv.value, attr
                if mod == "wdthread":
                    if fn != "address" or len(args) != 1 or args[0].kind != "literal" or not isinstance(args[0].value, str):
                        raise QCompileError("wdthread.address 需要一个函数名字符串字面量")
                    target = args[0].value
                    if target not in signatures:
                        raise QCompileError(f"wdthread.address 找不到函数 {target!r}")
                    params, result = signatures[target]
                    if len(params) not in (1, 4) or any(p[0] != "int" for p in params) or result != "int":
                        raise QCompileError("回调函数必须具有签名 func callback(int) -> int，或 func callback(int, int, int, int) -> int")
                    return "int"
                if mod == "wdmem":
                    if fn == "wide_string":
                        if len(args) != 1 or args[0].kind != "literal" or not isinstance(args[0].value, str):
                            raise QCompileError("wdmem.wide_string 需要一个字符串字面量")
                        return "int"
                    shapes = {"read_i32": (1, "int"), "write_i32": (2, "int"),
                              "read_i64": (1, "int"), "write_i64": (2, "int"),
                              "read_ptr": (1, "int"), "write_ptr": (2, "int"),
                              "read_cstr": (1, "str"), "write_cstr": (2, "int")}
                    if fn not in shapes: raise QCompileError(f"未知 wdmem 原语：{fn}")
                    count, result = shapes[fn]
                    if len(args) != count: raise QCompileError(f"wdmem.{fn} 需要 {count} 个参数")
                    for i, arg in enumerate(args):
                        actual = infer(arg, env)
                        expected = "str" if fn == "write_cstr" and i == 1 else "int"
                        if actual != expected: raise QCompileError(f"wdmem.{fn} 参数 {i+1} 应为 {expected}，实际为 {actual}")
                    return result
                if mod == "wdcom":
                    import re as _re
                    match = _re.fullmatch(r"(call|call_hresult)([0-8])", fn)
                    if not match: raise QCompileError(f"未知 wdcom 原语：{fn}")
                    argc = int(match.group(2)) + 2
                    if len(args) != argc: raise QCompileError(f"wdcom.{fn} 需要 {argc} 个参数（this、vtable 槽位和方法参数）")
                    for i, arg in enumerate(args):
                        if infer(arg, env) != "int": raise QCompileError(f"wdcom.{fn} 的参数必须是 int/ptr（以 int 承载）")
                    return "int"
                if mod == "wdimport":
                    spec = wd_specs.get(fn)
                    if spec is None: raise QCompileError(f"未声明的 wdimport 函数：{fn}")
                    expected, result_type = spec["args"], spec["return"]
                    if len(args) != len(expected): raise QCompileError(f"wdimport {fn} 需要 {len(expected)} 个参数，实际收到 {len(args)} 个")
                    for i, (arg, want) in enumerate(zip(args, expected)):
                        actual = infer(arg, env)
                        if want in ("ptr", "handle"):
                            if actual != "int": raise QCompileError(f"wdimport {fn} 第 {i+1} 个参数应为 {want}（当前以 int 承载），实际为 {actual}")
                        elif want == "cstr":
                            if actual != "str": raise QCompileError(f"wdimport {fn} 第 {i+1} 个参数应为 cstr（Q str），实际为 {actual}")
                        elif actual != want: raise QCompileError(f"wdimport {fn} 第 {i+1} 个参数应为 {want}，实际为 {actual}")
                    return "int" if result_type in ("ptr", "handle", "hresult") else ("str" if result_type in ("cstr", "wstr", "wstr_alloc") else result_type)
                raise QCompileError(f"未知的 FFI 模块调用：{mod}.{fn}")
            if recv.kind == "name" and recv.value == "super":
                owner = env.get("__q_parent_class__")
                if owner is None: raise QCompileError("super 只能在有父类的实例方法中使用")
                mi = find_method(owner, attr)
                if mi is None or mi["static"]: raise QCompileError(f"父类 {owner} 没有可供 super 调用的实例方法 {attr}")
                expected = mi["params"]
            elif recv.kind == "name" and recv.value in class_meta:
                mi = find_method(recv.value, attr)
                if mi is None or not mi["static"]: raise QCompileError(f"{recv.value}.{attr} 不是静态方法")
                expected = mi["params"]
            else:
                rt = infer(recv, env)
                if rt not in class_meta: raise QCompileError("方法接收者必须是类实例")
                mi = find_method(rt, attr)
                if mi is None or mi["static"]: raise QCompileError(f"{rt}.{attr} 不是实例方法")
                expected = mi["params"]
            if len(args) != len(expected): raise QCompileError(f"方法 {attr} 参数数量错误")
            for a,(pt,pn) in zip(args,expected):
                at=infer(a,env)
                if not type_assignable(at,pt): raise QCompileError(f"方法 {attr} 参数 {pn} 类型应为 {pt}，实际为 {at}")
            return mi["return"]
        if expr.kind == "unary":
            t = infer(expr.children[0], env)
            if expr.value in ("+", "-") and t in ("int", "float"): return t
            if expr.value in ("!", "not") and t == "bool": return "bool"
            raise QCompileError(f"第 {expr.line} 行：一元运算符类型不匹配")
        if expr.kind == "binary":
            a, b = infer(expr.children[0], env), infer(expr.children[1], env)
            if expr.value == "+" and a == b == "str": return "str"
            if expr.value in ("+", "-", "*", "/", "//", "%") and a in ("int", "float") and b in ("int", "float"):
                return "float" if "float" in (a, b) else "int"
            if expr.value == "**" and a in ("int", "float") and b in ("int", "float"):
                constant_exponent = _constant_int(expr.children[1]) if b == "int" else None
                if a == b == "int" and constant_exponent is not None and constant_exponent >= 0:
                    return "int"
                return "float"
            if expr.value in ("<", ">", "<=", ">=") and ((a in ("int", "float") and b in ("int", "float")) or (a == b == "str")): return "bool"
            if expr.value in ("==", "!=") and (a == b or (a in ("int", "float") and b in ("int", "float"))): return "bool"
            if expr.value in ("and", "or") and a == b == "bool": return "bool"
            raise QCompileError(f"第 {expr.line} 行：运算符 {expr.value!r} 不支持 {a}/{b}")
        if expr.kind == "call":
            name, args = expr.value
            if name == "print": raise QCompileError(f"第 {expr.line} 行：print 只能作为语句使用")
            if name == "len":
                if len(args) != 1 or infer(args[0], env) != "list":
                    raise QCompileError(f"第 {expr.line} 行：原生 len() 目前要求一个 list 参数")
                return "int"
            if name == "input":
                if args: raise QCompileError(f"第 {expr.line} 行：input() 不接受参数")
                return "str"
            if name in class_meta:
                mi = find_method(name, "init")
                expected = mi["params"] if mi else []
                if len(args) != len(expected): raise QCompileError(f"构造 {name} 参数数量错误")
                for a,(pt,pn) in zip(args,expected):
                    at=infer(a,env)
                    if not type_assignable(at,pt): raise QCompileError(f"构造 {name} 参数 {pn} 类型应为 {pt}，实际为 {at}")
                return name
            if name not in signatures: raise QCompileError(f"第 {expr.line} 行：未知函数 {name!r}")
            params, ret = signatures[name]
            if len(args) != len(params): raise QCompileError(f"第 {expr.line} 行：函数 {name} 参数数量错误")
            for arg, (pt, _) in zip(args, params):
                at = infer(arg, env)
                if not type_assignable(at,pt): raise QCompileError(f"第 {arg.line} 行：函数 {name} 参数类型应为 {pt}，实际为 {at}")
            if ret == "void": raise QCompileError(f"第 {expr.line} 行：void 函数不能作为表达式")
            return ret
        raise QCompileError(f"第 {expr.line} 行：暂不支持表达式 {expr.kind}")

    # Validate each function and allocate stable RBP-relative local slots.
    fn_info = {}
    for fn in funcs:
        name, params, _, _, ret = fn.value
        ret = signatures[name][1]
        env, slots = {}, {}
        next_slot = 16  # [rbp-8] is saved RDI; keep locals below it.
        for typ, pname in signatures[name][0]:
            if pname in env: raise QCompileError(f"函数 {name} 参数 {pname!r} 重复")
            env[pname] = typ; slots[pname] = next_slot; next_slot += 8
        loop_variable_names = set()
        active_loop_variables = set()
        loop_variable_tag_names = {}
        def collect(nodes):
            nonlocal next_slot
            for node in nodes:
                if node.kind == "declare":
                    typ, var, _ = node.value
                    if typ == "list": features.add("list")
                    if typ not in ("int", "bool", "str", "float", "list") and typ not in class_meta: raise QCompileError(f"第 {node.line} 行：局部变量类型不支持：{typ}")
                    if typ == "str": features.add("string")
                    if typ == "float": features.add("float")
                    if var in slots: raise QCompileError(f"第 {node.line} 行：变量 {var!r} 重复声明")
                    slots[var] = next_slot; next_slot += 8; env[var] = typ
                    if typ == "list":
                        declared = node.list_types
                        if declared is None:
                            # Legacy declarations infer a homogeneous element type when possible.
                            init = node.value[2]
                            element_types = [infer(x, env) for x in (init.children or [])] if init.kind == "list" else []
                            if element_types and all(t == element_types[0] or t in ("int", "float") and element_types[0] in ("int", "float") for t in element_types):
                                declared = ("float" if "float" in element_types else element_types[0],)
                        if declared is not None:
                            env["@list:" + var] = tuple(declared)
                            init = node.value[2]
                            if init.kind == "list":
                                for item in init.children or []:
                                    it = infer(item, env)
                                    if not any(it == t or it in ("int", "float") and t in ("int", "float") for t in declared):
                                        raise QCompileError(f"第 {item.line} 行：列表元素类型 {it} 不符合声明类型 {', '.join(declared)}")
                                    if declared == ("int",) and it == "float":
                                        raise QCompileError(f"第 {item.line} 行：原生后端暂不支持 float 元素写入 int 列表；请将列表声明为 float")
                elif node.kind in ("if", "while"):
                    collect(node.children[0])
                    if node.kind == "if" and len(node.children) > 1:
                        other = node.children[1]
                        collect(other if isinstance(other, list) else [other])
                elif node.kind == "for":
                    variable, iterable = node.value
                    if variable in active_loop_variables:
                        raise QCompileError(f"第 {node.line} 行：嵌套 for 循环暂不允许重复使用循环变量 {variable!r}")
                    if infer(iterable, env) != "list":
                        raise QCompileError(f"第 {node.line} 行：原生 for in 目前只支持遍历 list")
                    node._native_list_slot = f"__q_for_list_{node.line}_{len(slots)}"
                    node._native_index_slot = f"__q_for_index_{node.line}_{len(slots)}"
                    slots[node._native_list_slot] = next_slot; next_slot += 8; env[node._native_list_slot] = "list"
                    slots[node._native_index_slot] = next_slot; next_slot += 8; env[node._native_index_slot] = "int"
                    iterable_name = iterable.value if iterable.kind == "name" else None
                    declared_elements = env.get("@list:" + iterable_name) if iterable_name else None
                    inferred_loop_type = declared_elements[0] if declared_elements and len(declared_elements) == 1 else "any"
                    if variable not in loop_variable_names:
                        if variable in slots:
                            raise QCompileError(f"第 {node.line} 行：for 循环变量 {variable!r} 与已有变量冲突")
                        slots[variable] = next_slot; next_slot += 8; env[variable] = inferred_loop_type
                        tag_name = f"__q_for_tag_{node.line}_{len(slots)}"
                        slots[tag_name] = next_slot; next_slot += 8; env[tag_name] = "int"
                        loop_variable_names.add(variable)
                        loop_variable_tag_names[variable] = tag_name
                    node._native_tag_slot = loop_variable_tag_names[variable]
                    active_loop_variables.add(variable)
                    collect(node.children[0])
                    active_loop_variables.remove(variable)
                elif node.kind in ("break", "continue"):
                    pass
                elif node.kind not in ("assign", "expr", "return"):
                    raise QCompileError(f"第 {node.line} 行：函数中不支持 {node.kind} 语句")
        body = fn.children[0]
        owner_class = method_owner_map.get(name)
        if owner_class:
            parent_class = class_meta[owner_class]["parent"]
            owner_method = next((m for m in class_meta[owner_class]["declared"].values() if m["symbol"] == name), None)
            if parent_class and owner_method and not owner_method["static"]:
                env["__q_parent_class__"] = parent_class
        collect(body)
        tag_slots = {}
        def collect_tag_slots(nodes):
            for item in nodes:
                if item.kind == "for":
                    tag_slots[item.value[0]] = slots[item._native_tag_slot]
                    collect_tag_slots(item.children[0])
                elif item.kind in ("if", "while", "for"):
                    collect_tag_slots(item.children[0])
                    if item.kind == "if" and len(item.children) > 1:
                        other = item.children[1]
                        collect_tag_slots(other if isinstance(other, list) else [other])
        collect_tag_slots(body)
        initialized = set(pname for _, pname in signatures[name][0])
        def validate(nodes, loop_depth=0):
            for node in nodes:
                if node.kind == "declare":
                    typ, var, val = node.value
                    actual = infer(val, {k:v for k,v in env.items() if k in initialized or k.startswith("__q_") or k.startswith("@list:")})
                    if not type_assignable(actual, typ): raise QCompileError(f"第 {node.line} 行：{var} 初始化类型应为 {typ}，实际为 {actual}")
                    initialized.add(var)
                elif node.kind == "assign":
                    target, val = node.value
                    visible = {k:v for k,v in env.items() if k in initialized or k.startswith("__q_") or k.startswith("@list:")}
                    if target.kind == "name":
                        if target.value not in initialized: raise QCompileError(f"第 {node.line} 行：赋值目标必须是已初始化的局部变量")
                        expected = env[target.value]
                    elif target.kind == "attribute":
                        expected = infer(target, visible)
                    elif target.kind == "index":
                        if infer(target.children[0], visible) != "list" or infer(target.children[1], visible) != "int":
                            raise QCompileError(f"第 {node.line} 行：列表索引赋值要求 list[int]")
                        list_expr = target.children[0]
                        declared = visible.get("@list:" + list_expr.value) if list_expr.kind == "name" else None
                        expected = declared[0] if declared and len(declared) == 1 else "any"
                    else:
                        raise QCompileError(f"第 {node.line} 行：不支持的赋值目标")
                    actual = infer(val, visible)
                    if expected == "any" and actual == "any":
                        raise QCompileError(f"第 {node.line} 行：暂不支持把动态 list 索引值直接复制到另一个索引位置")
                    if expected == "any" and target.kind == "index":
                        list_expr = target.children[0]
                        declared = visible.get("@list:" + list_expr.value) if list_expr.kind == "name" else None
                        if declared and not any(actual == t or actual in ("int", "float") and t in ("int", "float") for t in declared):
                            raise QCompileError(f"第 {node.line} 行：列表不允许写入 {actual}，允许类型为 {', '.join(declared)}")
                        if declared == ("int",) and actual == "float":
                            raise QCompileError(f"第 {node.line} 行：原生后端暂不支持向 int 列表写入 float；请将列表声明为 float")
                    if expected != "any" and not type_assignable(actual, expected): raise QCompileError(f"第 {node.line} 行：赋值类型不匹配")
                elif node.kind == "expr":
                    expr = node.value
                    if expr.kind == "call" and expr.value[0] == "print":
                        if len(expr.value[1]) != 1: raise QCompileError(f"第 {node.line} 行：print 需要一个参数")
                        if infer(expr.value[1][0], {k:v for k,v in env.items() if k in initialized}) not in ("int", "bool", "str", "float", "any"):
                            raise QCompileError(f"第 {node.line} 行：当前 print 仅支持 int/bool/str/float 或 list 索引值")
                    elif expr.kind == "method_call":
                        infer(expr, {k:v for k,v in env.items() if k in initialized or k.startswith("__q_") or k.startswith("@list:")})
                    elif expr.kind == "call":
                        fname, args = expr.value
                        if fname not in signatures: raise QCompileError(f"第 {node.line} 行：未知函数 {fname!r}")
                        params, _rt = signatures[fname]
                        if len(args) != len(params): raise QCompileError(f"第 {node.line} 行：函数 {fname} 参数数量错误")
                        for arg, (pt, _pn) in zip(args, params):
                            at = infer(arg, {k:v for k,v in env.items() if k in initialized})
                            if not type_assignable(at,pt): raise QCompileError(f"第 {arg.line} 行：函数 {fname} 参数类型应为 {pt}，实际为 {at}")
                    else: raise QCompileError(f"第 {node.line} 行：暂不支持表达式语句")
                elif node.kind in ("if", "while"):
                    if infer(node.value, {k:v for k,v in env.items() if k in initialized or k.startswith("__q_") or k.startswith("@list:")}) != "bool":
                        raise QCompileError(f"第 {node.line} 行：条件必须为 bool")
                    before = set(initialized)
                    validate(node.children[0], loop_depth + (1 if node.kind == "while" else 0)); initialized.clear(); initialized.update(before)
                    if node.kind == "if" and len(node.children) > 1:
                        other = node.children[1]
                        validate(other if isinstance(other, list) else [other], loop_depth)
                        initialized.clear(); initialized.update(before)
                elif node.kind == "for":
                    variable, iterable = node.value
                    visible = {k:v for k,v in env.items() if k in initialized or k.startswith("__q_") or k.startswith("@list:")}
                    if infer(iterable, visible) != "list":
                        raise QCompileError(f"第 {node.line} 行：for in 目前只支持遍历 list")
                    before = set(initialized)
                    initialized.add(variable)
                    validate(node.children[0], loop_depth + 1)
                    initialized.clear(); initialized.update(before)
                elif node.kind in ("break", "continue"):
                    if loop_depth <= 0:
                        raise QCompileError(f"第 {node.line} 行：{node.kind} 只能用于循环内部")
                elif node.kind == "return":
                    actual = "void" if node.value is None else infer(node.value, {k:v for k,v in env.items() if k in initialized or k.startswith("__q_") or k.startswith("@list:")})
                    if not (name == "main" and node.value is None) and not type_assignable(actual, ret):
                        raise QCompileError(f"第 {node.line} 行：函数 {name} 返回类型应为 {ret}，实际为 {actual}")
        validate(body)
        def always_returns(nodes):
            if not nodes: return False
            last = nodes[-1]
            if last.kind == "return": return True
            if last.kind == "if" and len(last.children) > 1:
                other = last.children[1]
                other_nodes = other if isinstance(other, list) else [other]
                return bool(other_nodes) and always_returns(last.children[0]) and always_returns(other_nodes)
            return False
        if ret != "void" and name != "main" and not always_returns(body):
            raise QCompileError(f"函数 {name!r} 可能执行到末尾；必须保证所有路径返回值")
        fn_info[name] = {"fn":fn, "env":env, "slots":slots, "tag_slots":tag_slots, "body":body,
                         "frame":8 + align(8 + max(0, next_slot - 16) + 0x28, 16), "return":ret,
                         "param_names":[p[1] for p in signatures[name][0]],
                         "owner_class":method_owner_map.get(name)}

    def contains_super_init(nodes):
        def in_expr(e):
            if e is None: return False
            if e.kind == "method_call":
                callee=e.children[0]
                if callee.kind == "attribute" and callee.value == "init" and callee.children[0].kind == "name" and callee.children[0].value == "super":
                    return True
                if any(in_expr(a) for a in e.value): return True
            if e.kind == "call" and any(in_expr(a) for a in e.value[1]): return True
            return any(in_expr(c) for c in (e.children or []))
        for n in nodes:
            if n.kind in ("assign",):
                if in_expr(n.value[0]) or in_expr(n.value[1]): return True
            elif n.kind == "declare" and in_expr(n.value[2]): return True
            elif n.kind == "return" and in_expr(n.value): return True
            elif n.kind == "expr" and in_expr(n.value): return True
            elif n.kind in ("if","while","for"):
                test_expr = n.value[1] if n.kind == "for" else n.value
                if in_expr(test_expr) or contains_super_init(n.children[0]): return True
                if n.kind == "if" and len(n.children)>1:
                    o=n.children[1]
                    if contains_super_init(o if isinstance(o,list) else [o]): return True
        return False

    def emit_as_type(expr, info, expected, stack_depth=0):
        """Emit a value in the representation required by its declared type.

        Native float values are IEEE-754 binary64 bit patterns in GPRs. This
        keeps the compiler's private function ABI uniform while SSE2 performs
        the actual floating-point operations.
        """
        actual = infer(expr, info["env"])
        emit_expr(expr, info, stack_depth)
        if expected == "float" and actual == "int":
            code.extend(b"\xF2\x48\x0F\x2A\xC0")  # cvtsi2sd xmm0,rax
            code.extend(b"\x66\x48\x0F\x7E\xC0")  # movq rax,xmm0
        elif expected == "float" and actual == "float":
            tagged = False
            if expr.kind == "name" and expr.value in info.get("tag_slots", {}):
                tagged = True
            elif expr.kind == "index" and expr.children[0].kind == "name":
                allowed = info["env"].get("@list:" + expr.children[0].value, ())
                tagged = "float" in allowed
            if tagged:
                # A float-typed list may also contain int values. The list
                # runtime tag decides whether the payload needs promotion.
                code.extend(b"\x48\x83\xFA\x01")
                skip = _emit_jcc(code, 0x85)
                code.extend(b"\xF2\x48\x0F\x2A\xC0\x66\x48\x0F\x7E\xC0")
                _patch_rel32(code, skip, len(code))

    def emit_call_values(target, args, info, stack_depth=0, receiver=None):
        all_args = ([receiver] if receiver is not None else []) + list(args)
        reserve=32+align(len(all_args)*8,16)+(8 if stack_depth%2 else 0)
        tempbase=32+(8 if stack_depth%2 else 0)
        code.extend(b"\x48\x81\xEC"+u32(reserve))
        for i,arg in enumerate(all_args):
            emit_expr(arg,info,stack_depth+reserve//8)
            code.extend(b"\x48\x89\x84\x24"+i32(tempbase+i*8))
        regs=(b"\x48\x8B\x8C\x24",b"\x48\x8B\x94\x24",b"\x4C\x8B\x84\x24",b"\x4C\x8B\x8C\x24")
        for i in range(len(all_args)): code.extend(regs[i]+i32(tempbase+i*8))
        emit_rel_call(target)
        code.extend(b"\x48\x81\xC4"+u32(reserve))

    def _list_tag(expr, info):
        typ = infer(expr, info["env"])
        return {"int": 1, "float": 2, "bool": 3, "str": 4}.get(typ, 0)

    def emit_expr(expr, info, stack_depth=0):
        slots = info["slots"]
        if expr.kind == "list":
            emit_call_values("__Q_list_new", [], info, stack_depth)
            code.append(0x50)  # keep list handle on the evaluation stack
            for item in (expr.children or []):
                emit_expr(item, info, stack_depth + 1)
                code.append(0x50)  # preserve item payload
                current_depth = stack_depth + 2
                reserve = 64 + (8 if current_depth % 2 else 0)
                code.extend(b"\x48\x81\xEC" + u32(reserve))
                code.extend(b"\x48\x8B\x8C\x24" + i32(reserve + 8))
                code.extend(b"\xBA" + u32(_list_tag(item, info)))
                code.extend(b"\x4C\x8B\x84\x24" + i32(reserve))
                emit_rel_call("__Q_list_add")
                code.extend(b"\x48\x81\xC4" + u32(reserve))
                code.append(0x58)  # discard item payload; list handle remains
            code.append(0x58)  # return list handle in RAX
            return
        if expr.kind == "index":
            emit_call_values("__Q_list_get", [expr.children[1]], info, stack_depth, receiver=expr.children[0])
            return
        if expr.kind == "literal" and isinstance(expr.value, (int, bool)):
            code.extend(b"\x48\xB8" + u64(int(expr.value) & 0xFFFFFFFFFFFFFFFF)); return
        if expr.kind == "literal" and isinstance(expr.value, float):
            features.add("float")
            bits = struct.unpack("<Q", struct.pack("<d", expr.value))[0]
            code.extend(b"\x48\xB8" + u64(bits)); return
        if expr.kind == "literal" and isinstance(expr.value, str):
            next_rva = TEXT_RVA + len(code) + 7
            code.extend(b"\x48\x8D\x05" + i32(string_rvas[expr.value] - next_rva)); return
        if expr.kind == "name":
            code.extend(b"\x48\x8B\x85" + i32(-slots[expr.value]))
            if expr.value in info.get("tag_slots", {}):
                code.extend(b"\x48\x8B\x95" + i32(-info["tag_slots"][expr.value]))
            return
        if expr.kind == "unary":
            inner_type = infer(expr.children[0], info["env"])
            emit_expr(expr.children[0], info, stack_depth)
            if expr.value == "-":
                if inner_type == "float":
                    code.extend(b"\x48\xB9" + u64(0x8000000000000000))
                    code.extend(b"\x48\x31\xC8")  # flip IEEE-754 sign bit
                else:
                    code.extend(b"\x48\xF7\xD8")
            elif expr.value in ("!", "not"):
                code.extend(b"\x48\x85\xC0\x0F\x94\xC0\x48\x0F\xB6\xC0")
            return
        if expr.kind == "binary":
            left_type = infer(expr.children[0], info["env"])
            right_type = infer(expr.children[1], info["env"])
            if left_type in ("int", "float") and right_type in ("int", "float") and ("float" in (left_type, right_type) or expr.value == "**" and infer(expr, info["env"]) == "float"):
                op = expr.value
                if op == "**":
                    reserve = 48 + (8 if stack_depth % 2 else 0)
                    code.extend(b"\x48\x81\xEC" + u32(reserve))
                    emit_as_type(expr.children[0], info, "float", stack_depth + reserve // 8)
                    code.extend(b"\x48\x89\x84\x24" + i32(32))
                    emit_as_type(expr.children[1], info, "float", stack_depth + reserve // 8)
                    code.extend(b"\x48\x89\x84\x24" + i32(40))
                    code.extend(b"\x48\x8B\x8C\x24\x20\x00\x00\x00\x48\x8B\x94\x24\x28\x00\x00\x00")
                    emit_rel_call("__Q_pow")
                    code.extend(b"\x48\x81\xC4" + u32(reserve))
                    return
                if op not in ("+", "-", "*", "/", "//", "%", "==", "!=", "<", ">", "<=", ">="):
                    raise QCompileError(f"第 {expr.line} 行：原生 float 不支持运算符 {op!r}")
                emit_as_type(expr.children[0], info, "float", stack_depth)
                code.append(0x50)  # preserve left IEEE-754 bits
                emit_as_type(expr.children[1], info, "float", stack_depth + 1)
                code.extend(b"\x66\x48\x0F\x6E\xC8")  # movq xmm1,rax
                code.extend(b"\x59")  # pop rcx
                code.extend(b"\x66\x48\x0F\x6E\xC1")  # movq xmm0,rcx
                if op == "+": code.extend(b"\xF2\x0F\x58\xC1")
                elif op == "-": code.extend(b"\xF2\x0F\x5C\xC1")
                elif op == "*": code.extend(b"\xF2\x0F\x59\xC1")
                elif op == "/": code.extend(b"\xF2\x0F\x5E\xC1")
                elif op in ("//", "%"):
                    # Use the Windows CRT floor(double), avoiding the signed
                    # int64 conversion range limit for large finite quotients.
                    # Keep original a/b on the evaluation stack for modulo.
                    code.append(0x51)  # push a (RCX still contains a bits)
                    # xmm1 currently holds b; preserve its bits too.
                    code.extend(b"\x66\x48\x0F\x7E\xC9")  # movq rcx,xmm1
                    code.append(0x51)  # push b
                    code.extend(b"\x48\x8B\x4C\x24\x08")  # rcx = a
                    code.extend(b"\x66\x48\x0F\x6E\xC1")  # xmm0 = a
                    code.extend(b"\x66\x48\x0F\x6E\x0C\x24")  # xmm1 = b
                    code.extend(b"\xF2\x0F\x5E\xC1")  # xmm0 = a/b
                    code.extend(b"\x66\x48\x0F\x7E\xC1")  # rcx = quotient bits
                    current_depth = stack_depth + 2
                    reserve = 48 + (8 if current_depth % 2 else 0)
                    code.extend(b"\x48\x81\xEC" + u32(reserve))
                    emit_rel_call("__Q_floor")
                    code.extend(b"\x48\x81\xC4" + u32(reserve))
                    code.extend(b"\x66\x48\x0F\x6E\xD0")  # xmm2 = floor quotient
                    if op == "//":
                        code.extend(b"\x48\x83\xC4\x10")  # discard a/b
                        code.extend(b"\x66\x48\x0F\x7E\xD0")
                        return
                    code.extend(b"\x48\x8B\x04\x24\x66\x48\x0F\x6E\xC8")  # xmm1 = b
                    code.extend(b"\x48\x8B\x44\x24\x08\x66\x48\x0F\x6E\xD8")  # xmm3 = a
                    code.extend(b"\xF2\x0F\x59\xD1\xF2\x0F\x5C\xDA")
                    code.extend(b"\x66\x48\x0F\x7E\xD8\x48\x83\xC4\x10")
                    return
                else:
                    code.extend(b"\x66\x0F\x2E\xC1")  # ucomisd xmm0,xmm1
                    setop = {"==":b"\x0F\x94\xC0", "!=":b"\x0F\x95\xC0", "<":b"\x0F\x92\xC0", ">":b"\x0F\x97\xC0", "<=":b"\x0F\x96\xC0", ">=":b"\x0F\x93\xC0"}[op]
                    code.extend(setop)
                    if op in ("==", "<", "<="):
                        code.extend(b"\x0F\x9B\xC1\x20\xC8")
                    elif op == "!=":
                        code.extend(b"\x0F\x9A\xC1\x08\xC8")
                    elif op == ">=":
                        code.extend(b"\x0F\x9B\xC1\x20\xC8")
                    code.extend(b"\x48\x0F\xB6\xC0")
                    return
                code.extend(b"\x66\x48\x0F\x7E\xC0")
                return
        if expr.kind == "binary" and expr.value == "+" and infer(expr.children[0],info["env"]) == "str":
            emit_call_values("__Q_str_concat", [expr.children[0],expr.children[1]], info, stack_depth)
            return
        if expr.kind == "binary" and expr.value in ("==", "!=", "<", ">", "<=", ">=") and infer(expr.children[0], info["env"]) == "str" and infer(expr.children[1], info["env"]) == "str":
            emit_call_values("__Q_str_cmp", [expr.children[0], expr.children[1]], info, stack_depth)
            code.extend(b"\x48\x85\xC0")
            cc = {"==":0x94, "!=":0x95, "<":0x9C, ">":0x9F, "<=":0x9E, ">=":0x9D}[expr.value]
            code.extend(b"\x0F" + bytes([cc, 0xC0]) + b"\x48\x0F\xB6\xC0")
            return
        if expr.kind == "binary" and expr.value == "+" and infer(expr.children[0],info["env"]) == "str":
            emit_call_values("__Q_str_concat", [expr.children[0],expr.children[1]], info, stack_depth)
            return
        if expr.kind == "binary" and expr.value not in ("and", "or"):
            emit_expr(expr.children[0], info, stack_depth); code.append(0x50)
            emit_expr(expr.children[1], info, stack_depth+1); code.extend(b"\x59")
            op=expr.value
            if op=="+": code.extend(b"\x48\x01\xC8")
            elif op=="-": code.extend(b"\x48\x29\xC1\x48\x89\xC8")
            elif op=="*": code.extend(b"\x48\x0F\xAF\xC1")
            elif op == "**":
                # Integer exponent is statically known to be non-negative.
                # Reorder operands into the helper ABI (base, exponent).
                code.extend(b"\x48\x89\xC2")  # RCX=base, RDX=exponent
                emit_rel_call("__Q_int_pow")
            elif op in ("/", "//", "%"):
                code.extend(b"\x49\x89\xC0\x48\x89\xC8\x48\x99\x49\xF7\xF8")
                if op in ("//", "%"):
                    code.extend(b"\x48\x85\xD2")
                    rem_zero = _emit_jcc(code, 0x84)
                    code.extend(b"\x48\x85\xC9")  # test dividend sign
                    dividend_negative = _emit_jcc(code, 0x88)
                    code.extend(b"\x4D\x85\xC0")  # positive dividend: divisor >= 0 means same sign
                    same_sign_positive = _emit_jcc(code, 0x89)
                    adjust = len(code)
                    if op == "//": code.extend(b"\x48\xFF\xC8")
                    else: code.extend(b"\x4C\x01\xC2")
                    adjusted_done = _emit_jmp(code)
                    negative_dividend = len(code)
                    _patch_rel32(code, dividend_negative, negative_dividend)
                    code.extend(b"\x4D\x85\xC0")
                    same_sign_negative = _emit_jcc(code, 0x88)
                    adjust_negative = _emit_jmp(code)
                    done_adjust = len(code)
                    _patch_rel32(code, same_sign_positive, done_adjust)
                    _patch_rel32(code, same_sign_negative, done_adjust)
                    _patch_rel32(code, rem_zero, done_adjust)
                    _patch_rel32(code, adjusted_done, done_adjust)
                    _patch_rel32(code, adjust_negative, adjust)
                if op == "%": code.extend(b"\x48\x89\xD0")
            else:
                code.extend(b"\x48\x39\xC1")
                cc={"==":0x94,"!=":0x95,"<":0x9C,">":0x9F,"<=":0x9E,">=":0x9D}[op]
                code.extend(b"\x0F"+bytes([cc,0xC0])+b"\x48\x0F\xB6\xC0")
            return
        if expr.kind == "binary" and expr.value in ("and", "or"):
            emit_expr(expr.children[0], info, stack_depth); code.extend(b"\x48\x85\xC0")
            is_and=expr.value in ("and",); branch=_emit_jcc(code,0x84 if is_and else 0x85)
            emit_expr(expr.children[1], info, stack_depth); code.extend(b"\x48\x85\xC0\x0F\x95\xC0\x48\x0F\xB6\xC0")
            done=_emit_jmp(code); short=len(code); code.extend(b"\x48\xB8"+u64(0 if is_and else 1)); end=len(code)
            _patch_rel32(code,branch,short); _patch_rel32(code,done,end); return
        if expr.kind == "attribute":
            recv=expr.children[0]
            if recv.kind == "name" and recv.value in class_meta:
                sf=find_static(recv.value,expr.value)
                if sf is None: raise QCompileError(f"未知静态字段 {recv.value}.{expr.value}")
                next_rva=TEXT_RVA+len(code)+7
                code.extend(b"\x48\x8B\x05"+i32(DATA_RVA+sf["offset"]-next_rva))
                return
            rt=infer(recv,info["env"])
            fld=find_field(rt,expr.value)
            if fld is None: raise QCompileError(f"类 {rt} 没有字段 {expr.value}")
            emit_expr(recv,info,stack_depth)
            code.extend(b"\x48\x8B\x80"+i32(fld["offset"]))
            return
        if expr.kind == "method_call":
            callee=expr.children[0]; mname=callee.value; recv=callee.children[0]; args=expr.value
            recv_type = info["env"].get(recv.value) if recv.kind == "name" else infer(recv, info["env"])
            if recv_type == "list":
                if mname == "add" and len(args) == 1:
                    tag_node = QNode("literal", _list_tag(args[0], info), line=expr.line)
                    emit_call_values("__Q_list_add", [tag_node, args[0]], info, stack_depth, receiver=recv)
                    return
                if mname == "remove" and len(args) == 1:
                    tag_node = QNode("literal", _list_tag(args[0], info), line=expr.line)
                    emit_call_values("__Q_list_remove", [tag_node, args[0]], info, stack_depth, receiver=recv)
                    return
                if mname == "clear" and len(args) == 0:
                    emit_call_values("__Q_list_clear", [], info, stack_depth, receiver=recv)
                    return
                raise QCompileError(f"第 {expr.line} 行：list 支持 add(值)、remove(值) 和 clear()")
            if recv.kind == "name" and recv.value in ffi_modules:
                mod = recv.value
                if mod == "wdthread":
                    if mname != "address" or len(args) != 1 or args[0].kind != "literal" or not isinstance(args[0].value, str):
                        raise QCompileError("wdthread.address 需要一个函数名字符串字面量")
                    target = args[0].value
                    if target not in signatures:
                        raise QCompileError(f"wdthread.address 找不到函数 {target!r}")
                    params, result = signatures[target]
                    if len(params) not in (1, 4) or any(p[0] != "int" for p in params) or result != "int":
                        raise QCompileError("回调函数必须具有签名 func callback(int) -> int，或 func callback(int, int, int, int) -> int")
                    code.extend(b"\x48\x8D\x05")
                    disp_pos = len(code)
                    code.extend(b"\x00\x00\x00\x00")
                    patches.append((disp_pos, target))
                    return
                if mod == "wdmem":
                    if mname == "wide_string":
                        if len(args) != 1 or args[0].kind != "literal" or not isinstance(args[0].value, str):
                            raise QCompileError("wdmem.wide_string 需要一个字符串字面量")
                        next_rva = TEXT_RVA + len(code) + 7
                        code.extend(b"\x48\x8D\x05" + i32(wide_string_rvas[args[0].value] - next_rva))
                        return
                    if mname not in {"read_i32", "write_i32", "read_i64", "write_i64", "read_ptr", "write_ptr", "read_cstr", "write_cstr"}:
                        raise QCompileError(f"未知 wdmem 原语：{mname}")
                    expected_count = 1 if mname.startswith("read_") else 2
                    if len(args) != expected_count: raise QCompileError(f"wdmem.{mname} 参数数量错误")
                    reserve = 0x40 + (8 if stack_depth % 2 else 0)
                    code.extend(b"\x48\x83\xEC" + bytes([reserve]))
                    for i, arg in enumerate(args):
                        emit_expr(arg, info, stack_depth + reserve // 8)
                        code.extend(b"\x48\x89\x84\x24" + i32(0x20 + i * 8))
                    code.extend(b"\x48\x8B\x84\x24" + i32(0x20))
                    if mname in ("read_i32",): code.extend(b"\x48\x63\x00")
                    elif mname in ("read_i64", "read_ptr", "read_cstr"): code.extend(b"\x48\x8B\x00")
                    else:
                        code.extend(b"\x48\x8B\x94\x24" + i32(0x28))
                        if mname == "write_i32": code.extend(b"\x89\x10")
                        else: code.extend(b"\x48\x89\x10")
                        code.extend(b"\x48\x89\xD0")
                    code.extend(b"\x48\x83\xC4" + bytes([reserve]))
                    return
                if mod == "wdcom":
                    import re as _re
                    match = _re.fullmatch(r"(call|call_hresult)([0-8])", mname)
                    if not match: raise QCompileError(f"未知 wdcom 原语：{mname}")
                    method_argc = int(match.group(2)); count = method_argc + 2
                    if len(args) != count: raise QCompileError(f"wdcom.{mname} 参数数量错误")
                    scratch = 0x40
                    stack_args = max(0, method_argc - 3)
                    reserve = align(scratch + count * 8 + 32 + stack_args * 8, 16) + (8 if stack_depth % 2 else 0)
                    code.extend(b"\x48\x81\xEC" + u32(reserve))
                    for i, arg in enumerate(args):
                        emit_expr(arg, info, stack_depth + reserve // 8)
                        code.extend(b"\x48\x89\x84\x24" + i32(scratch + i * 8))
                    # RCX = this; resolve vtable[slot] into R10.
                    code.extend(b"\x48\x8B\x8C\x24" + i32(scratch))
                    code.extend(b"\x48\x8B\x84\x24" + i32(scratch + 8))
                    code.extend(b"\x48\xC1\xE0\x03")
                    code.extend(b"\x4C\x8B\x11\x49\x01\xC2\x4D\x8B\x12")
                    regs = (b"\x48\x8B\x94\x24", b"\x4C\x8B\x84\x24", b"\x4C\x8B\x8C\x24")
                    for i in range(min(method_argc, 3)):
                        code.extend(regs[i] + i32(scratch + (i + 2) * 8))
                    for i in range(3, method_argc):
                        code.extend(b"\x48\x8B\x84\x24" + i32(scratch + (i + 2) * 8))
                        code.extend(b"\x48\x89\x84\x24" + i32(0x20 + (i - 3) * 8))
                    code.extend(b"\x41\xFF\xD2")
                    if match.group(1) == "call_hresult": code.extend(b"\x48\x63\xC0")
                    code.extend(b"\x48\x81\xC4" + u32(reserve))
                    return
                if mod == "wdimport":
                    spec = wd_specs.get(mname)
                    if spec is None: raise QCompileError(f"未声明的 wdimport 函数：{mname}")
                    if len(args) != len(spec["args"]): raise QCompileError(f"wdimport {mname} 参数数量错误")
                    count = len(args)
                    # Win64 ABI: 32-byte shadow space, first four arguments in
                    # RCX/RDX/R8/R9, remaining arguments at [RSP+0x20...].
                    # Keep a separate scratch area at [RSP+0x40...] because
                    # LoadLibraryA/GetProcAddress overwrite volatile registers.
                    string_args = [i for i, typ in enumerate(spec["args"]) if typ == "str" and not (args[i].kind == "literal" and isinstance(args[i].value, str))]
                    scratch = 0x40 + count * 8
                    buffer_offsets = {arg_index: scratch + j * 4096 for j, arg_index in enumerate(string_args)}
                    reserve = align(scratch + len(string_args) * 4096 + 32, 16) + (8 if stack_depth % 2 else 0)
                    code.extend(b"\x48\x81\xEC" + u32(reserve))
                    for i, arg in enumerate(args):
                        arg_type = spec["args"][i]
                        if arg_type == "str" and arg.kind == "literal" and isinstance(arg.value, str):
                            next_rva = TEXT_RVA + len(code) + 7
                            code.extend(b"\x48\x8D\x05" + i32(wide_string_rvas[arg.value] - next_rva))
                        else:
                            emit_expr(arg, info, stack_depth + reserve // 8)
                        code.extend(b"\x48\x89\x84\x24" + i32(0x40 + i * 8))
                    # Qunorene str values are UTF-8. Convert non-literal str
                    # arguments to UTF-16 before calling a Windows wide API.
                    for arg_index in string_args:
                        source_slot = 0x40 + arg_index * 8
                        dest_offset = buffer_offsets[arg_index]
                        code.extend(b"\x48\x8D\x0D" + i32(string_rvas["kernel32.dll"] - (TEXT_RVA + len(code) + 7)))
                        emit_call_iat(IAT_LoadLibraryA)
                        code.extend(b"\x48\x89\xC1")
                        code.extend(b"\x48\x8D\x15" + i32(string_rvas["MultiByteToWideChar"] - (TEXT_RVA + len(code) + 7)))
                        emit_call_iat(IAT_GetProcAddress)
                        code.extend(b"\x48\x89\xC7")
                        code.extend(b"\xB9" + u32(65001) + b"\x31\xD2")
                        code.extend(b"\x4C\x8B\x84\x24" + i32(source_slot))
                        code.extend(b"\x41\xB9\xFF\xFF\xFF\xFF")
                        code.extend(b"\x48\x8D\x84\x24" + i32(dest_offset))
                        code.extend(b"\x48\x89\x44\x24\x20")
                        code.extend(b"\xC7\x44\x24\x28\x00\x08\x00\x00")
                        code.extend(b"\xFF\xD7")
                        code.extend(b"\x48\x8D\x84\x24" + i32(dest_offset))
                        code.extend(b"\x48\x89\x84\x24" + i32(source_slot))
                    dll_name = spec["dll"]
                    next_rva = TEXT_RVA + len(code) + 7
                    code.extend(b"\x48\x8D\x0D" + i32(string_rvas[dll_name] - next_rva))
                    emit_call_iat(IAT_LoadLibraryA)
                    code.extend(b"\x48\x89\xC1")
                    next_rva = TEXT_RVA + len(code) + 7
                    code.extend(b"\x48\x8D\x15" + i32(string_rvas[spec.get("symbol", mname)] - next_rva))
                    emit_call_iat(IAT_GetProcAddress)
                    code.extend(b"\x48\x89\xC7")
                    arg_loads = (b"\x48\x8B\x8C\x24", b"\x48\x8B\x94\x24", b"\x4C\x8B\x84\x24", b"\x4C\x8B\x8C\x24")
                    for i in range(min(count, 4)):
                        code.extend(arg_loads[i] + i32(0x40 + i * 8))
                    for i in range(4, count):
                        code.extend(b"\x48\x8B\x84\x24" + i32(0x40 + i * 8))
                        code.extend(b"\x48\x89\x84\x24" + i32(0x20 + (i - 4) * 8))
                    code.extend(b"\xFF\xD7")
                    if spec["return"] == "hresult":
                        # HRESULT is a signed 32-bit value returned in EAX.
                        code.extend(b"\x48\x63\xC0")
                    if spec["return"] in ("wstr", "wstr_alloc"):
                        # Convert a returned UTF-16 pointer into Qunorene's UTF-8
                        # string representation. A per-process scratch area keeps
                        # the returned pointer valid after this FFI call returns.
                        saved_wide = 0x40 + count * 8
                        saved_utf8 = saved_wide + 8
                        saved_size = saved_wide + 16
                        code.extend(b"\x48\x89\x84\x24" + i32(saved_wide))
                        code.extend(b"\x48\x8D\x0D" + i32(string_rvas["kernel32.dll"] - (TEXT_RVA + len(code) + 7)))
                        emit_call_iat(IAT_LoadLibraryA)
                        code.extend(b"\x48\x89\xC1")
                        code.extend(b"\x48\x8D\x15" + i32(string_rvas["WideCharToMultiByte"] - (TEXT_RVA + len(code) + 7)))
                        emit_call_iat(IAT_GetProcAddress)
                        code.extend(b"\x48\x89\xC7")
                        # First ask Windows for the exact UTF-8 byte count.
                        code.extend(b"\xB9" + u32(65001) + b"\x31\xD2")
                        code.extend(b"\x4C\x8B\x84\x24" + i32(saved_wide))
                        code.extend(b"\x41\xB9\xFF\xFF\xFF\xFF")
                        code.extend(b"\x48\xC7\x44\x24\x20" + u32(0))
                        code.extend(b"\x48\xC7\x44\x24\x28" + u32(0))
                        code.extend(b"\x48\xC7\x44\x24\x30" + u32(0))
                        code.extend(b"\x48\xC7\x44\x24\x38" + u32(0))
                        code.extend(b"\xFF\xD7")
                        code.extend(b"\x83\xC8\x01")
                        code.extend(b"\x48\x89\x84\x24" + i32(saved_size))
                        # Allocate an independent UTF-8 result, sized for the
                        # actual value (including its terminating NUL).
                        code.extend(b"\x31\xC9\x8B\x94\x24" + i32(saved_size))
                        code.extend(b"\x41\xB8" + u32(0x3000) + b"\x41\xB9" + u32(4))
                        emit_call_iat(IAT_VirtualAlloc)
                        code.extend(b"\x48\x89\x84\x24" + i32(saved_utf8))
                        code.extend(b"\xB9" + u32(65001) + b"\x31\xD2")
                        code.extend(b"\x4C\x8B\x84\x24" + i32(saved_wide))
                        code.extend(b"\x41\xB9\xFF\xFF\xFF\xFF")
                        code.extend(b"\x48\x8B\x84\x24" + i32(saved_utf8))
                        code.extend(b"\x48\x89\x44\x24\x20")
                        code.extend(b"\x48\x8B\x84\x24" + i32(saved_size))
                        code.extend(b"\x48\x89\x44\x24\x28")
                        code.extend(b"\x48\xC7\x44\x24\x30" + u32(0))
                        code.extend(b"\x48\xC7\x44\x24\x38" + u32(0))
                        code.extend(b"\xFF\xD7")
                        if spec["return"] == "wstr_alloc":
                            # CRT functions such as _wgetcwd(NULL, 0) and
                            # _wfullpath(NULL, ...) return malloc-owned memory.
                            # Release that source after converting it.
                            code.extend(b"\x48\x8D\x0D" + i32(string_rvas["msvcrt.dll"] - (TEXT_RVA + len(code) + 7)))
                            emit_call_iat(IAT_LoadLibraryA)
                            code.extend(b"\x48\x89\xC1")
                            code.extend(b"\x48\x8D\x15" + i32(string_rvas["free"] - (TEXT_RVA + len(code) + 7)))
                            emit_call_iat(IAT_GetProcAddress)
                            code.extend(b"\x48\x89\xC7")
                            code.extend(b"\x48\x8B\x8C\x24" + i32(saved_wide))
                            code.extend(b"\xFF\xD7")
                        code.extend(b"\x48\x8B\x84\x24" + i32(saved_utf8))
                    code.extend(b"\x48\x81\xC4" + u32(reserve))
                    return
                raise QCompileError(f"未知的 FFI 模块调用：{mod}.{mname}")
            if recv.kind == "name" and recv.value in class_meta:
                mi=find_method(recv.value,mname)
                if mi is None or not mi["static"]: raise QCompileError(f"{recv.value}.{mname} 不是静态方法")
                emit_call_values(method_symbol(mi),args,info,stack_depth)
                return
            if recv.kind == "name" and recv.value == "super":
                parent=info["env"].get("__q_parent_class__")
                if parent is None: raise QCompileError("super 只能在子类方法中使用")
                mi=find_method(parent,mname)
                if mi is None: raise QCompileError(f"父类 {parent} 没有方法 {mname}")
                emit_call_values(method_symbol(mi),args,info,stack_depth,QNode("name","self",line=expr.line))
                return
            recv_type=infer(recv,info["env"])
            if recv_type not in class_meta: raise QCompileError("方法接收者不是类实例")
            reserve=32+align((len(args)+1)*8,16)+(8 if stack_depth%2 else 0)
            tempbase=32+(8 if stack_depth%2 else 0)
            code.extend(b"\x48\x81\xEC"+u32(reserve))
            emit_expr(recv,info,stack_depth+reserve//8)
            code.extend(b"\x48\x89\x84\x24"+i32(tempbase))
            for i,a in enumerate(args):
                emit_expr(a,info,stack_depth+reserve//8)
                code.extend(b"\x48\x89\x84\x24"+i32(tempbase+8+i*8))
            done_jumps=[]
            for cname in class_order:
                if not class_is_subclass(cname,recv_type): continue
                actual_mi=find_method(cname,mname)
                if actual_mi is None or actual_mi["static"]: continue
                code.extend(b"\x4C\x8B\x94\x24"+i32(tempbase))
                code.extend(b"\x49\x8B\x02")
                code.extend(b"\x48\x3D"+u32(class_meta[cname]["id"]))
                skip=_emit_jcc(code,0x85)
                code.extend(b"\x48\x8B\x8C\x24"+i32(tempbase))
                regs=(b"\x48\x8B\x94\x24",b"\x4C\x8B\x84\x24",b"\x4C\x8B\x8C\x24")
                for i in range(len(args)): code.extend(regs[i]+i32(tempbase+8+i*8))
                emit_rel_call(method_symbol(actual_mi))
                code.extend(b"\x48\x81\xC4"+u32(reserve))
                done_jumps.append(_emit_jmp(code))
                _patch_rel32(code,skip,len(code))
            base_mi=find_method(recv_type,mname)
            code.extend(b"\x48\x8B\x8C\x24"+i32(tempbase))
            regs=(b"\x48\x8B\x94\x24",b"\x4C\x8B\x84\x24",b"\x4C\x8B\x8C\x24")
            for i in range(len(args)): code.extend(regs[i]+i32(tempbase+8+i*8))
            emit_rel_call(method_symbol(base_mi))
            code.extend(b"\x48\x81\xC4"+u32(reserve))
            end=len(code)
            for j in done_jumps: _patch_rel32(code,j,end)
            return
        if expr.kind == "call":
            fname,args=expr.value
            if fname == "len":
                if len(args) != 1 or infer(args[0], info["env"]) != "list":
                    raise QCompileError(f"第 {expr.line} 行：原生 len() 目前要求一个 list 参数")
                emit_call_values("__Q_list_len", [], info, stack_depth, receiver=args[0])
                return
            if fname in class_meta:
                ci=class_meta[fname]; init_mi=find_method(fname,"init")
                reserve=32+align((len(args)+1)*8,16)+(8 if stack_depth%2 else 0)
                tempbase=32+(8 if stack_depth%2 else 0)
                code.extend(b"\x48\x81\xEC"+u32(reserve))
                # VirtualAlloc(NULL, object_size, MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE)
                code.extend(b"\x31\xC9")
                code.extend(b"\xBA"+u32(8+8*len(ci["fields"])))
                code.extend(b"\x41\xB8"+u32(0x3000))
                code.extend(b"\x41\xB9"+u32(4))
                next_rva=TEXT_RVA+len(code)+6
                code.extend(b"\xFF\x15"+i32(IAT_VirtualAlloc-next_rva))
                code.extend(b"\x48\x89\x84\x24"+i32(tempbase))
                code.extend(b"\x4C\x8B\x94\x24"+i32(tempbase))
                code.extend(b"\x49\xC7\x02"+u32(ci["id"]))
                for fld in ci["fields"]:
                    if fld["type"] == "str":
                        next_rva=TEXT_RVA+len(code)+7
                        code.extend(b"\x48\x8D\x05"+i32(string_rvas[fld["init"]]-next_rva))
                    else:
                        code.extend(b"\x48\xB8"+u64(int(fld["init"])&0xFFFFFFFFFFFFFFFF))
                    code.extend(b"\x49\x89\x82"+i32(fld["offset"]))
                for i,a in enumerate(args):
                    emit_expr(a,info,stack_depth+reserve//8)
                    code.extend(b"\x48\x89\x84\x24"+i32(tempbase+8+i*8))
                if init_mi:
                    code.extend(b"\x48\x8B\x8C\x24"+i32(tempbase))
                    regs=(b"\x48\x8B\x94\x24",b"\x4C\x8B\x84\x24",b"\x4C\x8B\x8C\x24")
                    for i in range(len(args)): code.extend(regs[i]+i32(tempbase+8+i*8))
                    emit_rel_call(method_symbol(init_mi))
                elif args:
                    raise QCompileError(f"类 {fname} 没有 init，不能接收构造参数")
                code.extend(b"\x48\x8B\x84\x24"+i32(tempbase))
                code.extend(b"\x48\x81\xC4"+u32(reserve))
                return
            if fname == "input":
                reserve = 0x28 + (8 if stack_depth % 2 == 0 else 0)
                code.extend(b"\x48\x81\xEC"+u32(reserve))
                code.extend(b"\xB9"+i32(-10))
                next_rva = TEXT_RVA + len(code) + 6
                code.extend(b"\xFF\x15"+i32(IAT_GetStdHandle-next_rva))
                next_rva = TEXT_RVA + len(code) + 7
                code.extend(b"\x48\x89\x05"+i32(DATA_RVA+0x10-next_rva))
                next_rva = TEXT_RVA + len(code) + 7
                code.extend(b"\x48\x8D\x15"+i32(DATA_RVA+0x500-next_rva))
                code.extend(b"\x48\x8B\x0D")
                next_rva = TEXT_RVA + len(code) + 4
                code.extend(i32(DATA_RVA+0x10-next_rva))
                next_rva = TEXT_RVA + len(code) + 11
                code.extend(b"\x48\xC7\x05"+i32(DATA_RVA+0x18-next_rva)+b"\x00\x00\x00\x00")
                code.extend(b"\x41\xB8\xFF\x00\x00\x00")
                next_rva = TEXT_RVA + len(code) + 7
                code.extend(b"\x4C\x8D\x0D"+i32(DATA_RVA+0x18-next_rva))
                code.extend(b"\x48\xC7\x44\x24\x20\x00\x00\x00\x00")
                next_rva = TEXT_RVA + len(code) + 6
                code.extend(b"\xFF\x15"+i32(IAT_ReadFile-next_rva))
                # NUL-terminate the bytes actually read. The static buffer is
                # reused, so explicitly overwrite its terminator every call.
                next_rva = TEXT_RVA + len(code) + 7
                code.extend(b"\x48\x8B\x0D"+i32(DATA_RVA+0x18-next_rva))
                next_rva = TEXT_RVA + len(code) + 7
                code.extend(b"\x48\x8D\x15"+i32(DATA_RVA+0x500-next_rva))
                code.extend(b"\xC6\x04\x0A\x00")
                # Strip a trailing LF and optional CR from console input.
                next_rva = TEXT_RVA + len(code) + 7
                code.extend(b"\x48\x8B\x0D"+i32(DATA_RVA+0x18-next_rva))
                next_rva = TEXT_RVA + len(code) + 7
                code.extend(b"\x48\x8D\x15"+i32(DATA_RVA+0x500-next_rva))
                code.extend(b"\x48\x85\xC9")
                empty_jump=_emit_jcc(code,0x84)
                code.extend(b"\x48\xFF\xC9")
                code.extend(b"\x80\x3C\x0A\x0A")
                no_lf=_emit_jcc(code,0x85)
                code.extend(b"\xC6\x04\x0A\x00\x48\xFF\xC9")
                no_cr_check=len(code)
                code.extend(b"\x48\x85\xC9")
                zero_jump=_emit_jcc(code,0x84)
                code.extend(b"\x80\x3C\x0A\x0D")
                no_cr=_emit_jcc(code,0x85)
                code.extend(b"\xC6\x04\x0A\x00")
                trim_end=len(code)
                _patch_rel32(code,empty_jump,trim_end)
                _patch_rel32(code,no_lf,no_cr_check)
                _patch_rel32(code,zero_jump,trim_end)
                _patch_rel32(code,no_cr,trim_end)
                next_rva = TEXT_RVA + len(code) + 7
                code.extend(b"\x48\x8D\x05"+i32(DATA_RVA+0x500-next_rva))
                code.extend(b"\x48\x81\xC4"+u32(reserve))
                return
            reserve=32+align(len(args)*8,16)+(8 if stack_depth%2 else 0)
            tempbase=32+(8 if stack_depth%2 else 0)
            code.extend(b"\x48\x81\xEC"+u32(reserve))
            expected_params = signatures[fname][0]
            for i,arg in enumerate(args):
                emit_as_type(arg,info,expected_params[i][0],stack_depth+reserve//8)
                code.extend(b"\x48\x89\x84\x24"+i32(tempbase+i*8))
            regs=(b"\x48\x8B\x8C\x24",b"\x48\x8B\x94\x24",b"\x4C\x8B\x84\x24",b"\x4C\x8B\x8C\x24")
            for i in range(len(args)): code.extend(regs[i]+i32(tempbase+i*8))
            emit_rel_call(fname)
            code.extend(b"\x48\x81\xC4"+u32(reserve)); return
        raise QCompileError(f"第 {expr.line} 行：暂不支持表达式 {expr.kind}")

    def emit_print_any():
        # RDX is the runtime element tag returned by __Q_list_get.
        code.extend(b"\x48\x83\xFA\x04")
        is_string = _emit_jcc(code, 0x84)
        code.extend(b"\x48\x83\xFA\x02")
        is_float = _emit_jcc(code, 0x84)
        code.extend(b"\x48\x83\xFA\x03")
        is_bool = _emit_jcc(code, 0x84)
        _emit_print_i64(code)
        done_int = _emit_jmp(code)
        string_offset = len(code)
        _patch_rel32(code, is_string, string_offset)
        emit_print_str()
        done_string = _emit_jmp(code)
        float_offset = len(code)
        _patch_rel32(code, is_float, float_offset)
        emit_print_float()
        done_float = _emit_jmp(code)
        bool_offset = len(code)
        _patch_rel32(code, is_bool, bool_offset)
        emit_print_bool()
        done_bool = _emit_jmp(code)
        end = len(code)
        _patch_rel32(code, done_int, end)
        _patch_rel32(code, done_string, end)
        _patch_rel32(code, done_float, end)
        _patch_rel32(code, done_bool, end)

    def emit_print_bool():
        # RAX is normalized to 0/1. Select the language spelling and reuse
        # the UTF-8 string writer so interpreter/native print agree.
        code.extend(b"\x48\x85\xC0")
        to_false = _emit_jcc(code, 0x84)
        next_rva = TEXT_RVA + len(code) + 7
        code.extend(b"\x48\x8D\x05" + i32(string_rvas["True"] - next_rva))
        to_done = _emit_jmp(code)
        false_offset = len(code)
        _patch_rel32(code, to_false, false_offset)
        next_rva = TEXT_RVA + len(code) + 7
        code.extend(b"\x48\x8D\x05" + i32(string_rvas["False"] - next_rva))
        _patch_rel32(code, to_done, len(code))
        emit_print_str()

    def emit_print_str():
        # RAX points to a NUL-terminated UTF-8 string.
        code.extend(b"\x48\x89\xC7\x45\x31\xD2")  # rdi=ptr, r10d=len
        loop = len(code)
        code.extend(b"\x42\x80\x3C\x17\x00")  # cmp byte [rdi+r10],0
        done = _emit_jcc(code, 0x84)
        code.extend(b"\x49\xFF\xC2")
        back = _emit_jmp(code); _patch_rel32(code, back, loop)
        _patch_rel32(code, done, len(code))
        code.extend(b"\x48\x89\xFA")  # rdx=rdi
        code.extend(b"\x45\x89\xD0")  # r8d=r10d
        next_rva = TEXT_RVA + len(code) + 7
        code.extend(b"\x48\x8B\x0D"+i32(DATA_RVA+DATA_HANDLE_OFF-next_rva))
        next_rva = TEXT_RVA + len(code) + 7
        code.extend(b"\x4C\x8D\x0D"+i32(DATA_RVA+DATA_WRITTEN_OFF-next_rva))
        code.extend(b"\x48\xC7\x44\x24\x20\x00\x00\x00\x00")
        next_rva = TEXT_RVA + len(code) + 6
        code.extend(b"\xFF\x15"+i32(IAT_WriteFile-next_rva))
        next_rva = TEXT_RVA + len(code) + 7
        code.extend(b"\x48\x8D\x15"+i32(DATA_RVA+0x20-next_rva))
        code.extend(b"\x41\xB8\x02\x00\x00\x00")
        code.extend(b"\x48\xC7\x44\x24\x20\x00\x00\x00\x00")
        next_rva = TEXT_RVA + len(code) + 6
        code.extend(b"\xFF\x15"+i32(IAT_WriteFile-next_rva))

    def emit_print_float():
        """Print binary64 with up to six fractional decimal digits.

        The standalone runtime has no CRT dependency. Values are converted to
        fixed-point micro-units, trailing fractional zeroes are removed, and
        the output is written through kernel32!WriteFile.
        """
        # Keep the sign separately (including negative zero), then abs(value).
        code.extend(b"\x45\x31\xDB\x48\x89\xC1\x48\x0F\xBA\xE1\x3F\x41\x0F\x92\xC3")
        code.extend(b"\x48\xB9" + u64(0x7FFFFFFFFFFFFFFF) + b"\x48\x21\xC8")
        code.extend(b"\x66\x48\x0F\x6E\xC0")  # movq xmm0,rax
        code.extend(b"\x48\xB9" + u64(struct.unpack("<Q", struct.pack("<d", 1000000.0))[0]))
        code.extend(b"\x66\x48\x0F\x6E\xC9")  # movq xmm1,rcx
        code.extend(b"\xF2\x0F\x59\xC1")  # mulsd xmm0,xmm1
        # cvttsd2si returns INT64_MIN for NaN or out-of-range values. Guard
        # those cases explicitly before the unsigned decimal conversion.
        max_scaled = float((1 << 63) - 1024)
        code.extend(b"\x48\xB9" + u64(struct.unpack("<Q", struct.pack("<d", max_scaled))[0]))
        code.extend(b"\x66\x48\x0F\x6E\xC9")  # movq xmm1,rcx
        code.extend(b"\x66\x0F\x2E\xC1")  # ucomisd xmm0,xmm1
        too_large = _emit_jcc(code, 0x87)  # ja
        unordered = _emit_jcc(code, 0x8A)  # jp (NaN)
        skip_error = _emit_jmp(code)
        error_offset = len(code)
        code.extend(b"\xB9\x01\x00\x00\x00")  # mov ecx,1
        next_rva = TEXT_RVA + len(code) + 6
        code.extend(b"\xFF\x15" + i32(IAT_ExitProcess - next_rva))
        continue_offset = len(code)
        _patch_rel32(code, too_large, error_offset)
        _patch_rel32(code, unordered, error_offset)
        _patch_rel32(code, skip_error, continue_offset)
        code.extend(b"\xF2\x48\x0F\x2C\xC0")  # cvttsd2si rax,xmm0
        next_rva = TEXT_RVA + len(code) + 7
        code.extend(b"\x48\x8D\x3D" + i32(DATA_RVA + 0x1FF - next_rva))
        # Extract six fractional digits, least-significant first.
        for _ in range(6):
            code.extend(b"\x31\xD2\xB9\x0A\x00\x00\x00\x48\xF7\xF1\x80\xC2\x30\x88\x17\x48\xFF\xCF")
        next_rva = TEXT_RVA + len(code) + 7
        code.extend(b"\x4C\x8D\x15" + i32(DATA_RVA + 0x1FF - next_rva))  # lea r10,[rip+buffer_end]
        code.extend(b"\x49\x89\xF9")  # r9 = gap between integer/fraction
        code.extend(b"\x48\xFF\xCF")  # leave one byte for decimal point
        code.extend(b"\x49\x8D\x49\x01")  # rcx = first fractional digit
        code.extend(b"\x45\x31\xC0")  # r8d = fraction-present flag
        trim_loop = len(code)
        code.extend(b"\x49\x39\xCA")  # cmp r10,rcx
        all_zero = _emit_jcc(code, 0x82)
        code.extend(b"\x41\x80\x3A\x30")
        fraction_ready = _emit_jcc(code, 0x85)
        code.extend(b"\x49\xFF\xCA")
        trim_back = _emit_jmp(code); _patch_rel32(code, trim_back, trim_loop)
        ready_offset = len(code)
        _patch_rel32(code, fraction_ready, ready_offset)
        code.extend(b"\x41\xB8\x01\x00\x00\x00")  # fraction exists
        skip_allzero = _emit_jmp(code)
        allzero_offset = len(code)
        _patch_rel32(code, all_zero, allzero_offset)
        code.extend(b"\x45\x31\xC0")  # no fractional digits remain
        trim_done = len(code)
        _patch_rel32(code, skip_allzero, trim_done)
        # Integer digits are written before the reserved decimal-point byte.
        int_loop = len(code)
        code.extend(b"\x31\xD2\xB9\x0A\x00\x00\x00\x48\xF7\xF1\x80\xC2\x30\x88\x17\x48\xFF\xCF\x48\x85\xC0")
        int_more = _emit_jcc(code, 0x85)
        _patch_rel32(code, int_more, int_loop)
        # Insert the decimal point at the reserved gap, or set end to the
        # integer's final digit when the fractional part is exactly zero.
        code.extend(b"\x45\x85\xC0")
        no_fraction = _emit_jcc(code, 0x84)
        code.extend(b"\x41\xC6\x01\x2E")  # mov byte [r9],'.'
        after_decimal = _emit_jmp(code)
        no_fraction_offset = len(code)
        _patch_rel32(code, no_fraction, no_fraction_offset)
        code.extend(b"\x41\xC6\x01\x2E\x41\xC6\x41\x01\x30")  # '.0' for integral floats
        code.extend(b"\x4D\x8D\x51\x01")  # lea r10,[r9+1]
        _patch_rel32(code, after_decimal, len(code))
        # Add the sign before the first digit.
        code.extend(b"\x45\x85\xDB")
        no_sign = _emit_jcc(code, 0x84)
        code.extend(b"\xC6\x07\x2D\x48\xFF\xCF")
        _patch_rel32(code, no_sign, len(code))
        # Write digits plus CRLF.
        code.extend(b"\x41\xC6\x42\x01\x0D\x41\xC6\x42\x02\x0A")
        code.extend(b"\x48\x8D\x57\x01")  # rdx = first output byte
        code.extend(b"\x4D\x89\xD0\x49\x29\xF8\x49\x83\xC0\x02")
        next_rva = TEXT_RVA + len(code) + 7
        code.extend(b"\x48\x8B\x0D" + i32(DATA_RVA + DATA_HANDLE_OFF - next_rva))
        next_rva = TEXT_RVA + len(code) + 7
        code.extend(b"\x4C\x8D\x0D" + i32(DATA_RVA + DATA_WRITTEN_OFF - next_rva))
        code.extend(b"\x48\xC7\x44\x24\x20\x00\x00\x00\x00")
        next_rva = TEXT_RVA + len(code) + 6
        code.extend(b"\xFF\x15" + i32(IAT_WriteFile - next_rva))

    def emit_return(info, expr=None):
        if expr is None: code.extend(b"\x31\xC0")
        else: emit_as_type(expr, info, info["return"])
        if info["fn"].value[0] == "main":
            code.extend(b"\x89\xC1"); emit_call_iat(IAT_ExitProcess)
        else:
            # restore saved RDI and RBP; RAX carries the result
            code.extend(b"\x48\x8D\x65\xF8\x5F\x5D\xC3")

    def emit_nodes(nodes, info):
        if "loop_stack" not in info:
            info["loop_stack"] = []
        for node in nodes:
            if node.kind == "declare":
                typ,name,expr=node.value; emit_as_type(expr,info,typ)
                code.extend(b"\x48\x89\x85"+i32(-info["slots"][name]))
            elif node.kind == "assign":
                target,expr=node.value
                if target.kind == "name":
                    emit_as_type(expr,info,info["env"][target.value])
                    code.extend(b"\x48\x89\x85"+i32(-info["slots"][target.value]))
                elif target.kind == "index":
                    tag_node = QNode("literal", _list_tag(expr, info), line=node.line)
                    emit_call_values("__Q_list_set", [target.children[1], tag_node, expr], info, receiver=target.children[0])
                elif target.kind == "attribute":
                    recv=target.children[0]
                    if recv.kind == "name" and recv.value in class_meta:
                        sf=find_static(recv.value,target.value)
                        emit_expr(expr,info)
                        next_rva=TEXT_RVA+len(code)+7
                        code.extend(b"\x48\x89\x05"+i32(DATA_RVA+sf["offset"]-next_rva))
                    else:
                        rt=infer(recv,info["env"]); fld=find_field(rt,target.value)
                        emit_expr(recv,info); code.append(0x50)
                        emit_expr(expr,info,1); code.extend(b"\x59")
                        code.extend(b"\x48\x89\x81"+i32(fld["offset"]))
            elif node.kind == "expr":
                expr=node.value
                if expr.kind == "call" and expr.value[0] == "print":
                    ptype = infer(expr.value[1][0], info["env"])
                    if ptype == "any":
                        emit_expr(expr.value[1][0], info)
                    else:
                        emit_as_type(expr.value[1][0], info, ptype)
                    if ptype == "str": emit_print_str(); features.add("print-str")
                    elif ptype == "bool": emit_print_bool(); features.add("print-bool")
                    elif ptype == "float": emit_print_float(); features.add("print-float")
                    elif ptype == "any": emit_print_any(); features.add("print-any")
                    else: _emit_print_i64(code); features.add("print-int")
                elif expr.kind in ("call", "method_call"):
                    emit_expr(expr,info)
            elif node.kind == "return": emit_return(info,node.value)
            elif node.kind == "if":
                emit_expr(node.value,info); code.extend(b"\x48\x85\xC0"); to_else=_emit_jcc(code,0x84)
                emit_nodes(node.children[0],info)
                if len(node.children)>1:
                    to_end=_emit_jmp(code); _patch_rel32(code,to_else,len(code))
                    other=node.children[1]; emit_nodes(other if isinstance(other,list) else [other],info)
                    _patch_rel32(code,to_end,len(code))
                else: _patch_rel32(code,to_else,len(code))
                features.add("if")
            elif node.kind == "while":
                start=len(code); emit_expr(node.value,info); code.extend(b"\x48\x85\xC0")
                end=_emit_jcc(code,0x84)
                ctx={"breaks":[],"continues":[],"continue_target":start}
                info["loop_stack"].append(ctx)
                emit_nodes(node.children[0],info)
                info["loop_stack"].pop()
                for patch in ctx["continues"]: _patch_rel32(code,patch,start)
                back=_emit_jmp(code); _patch_rel32(code,back,start)
                loop_end=len(code); _patch_rel32(code,end,loop_end)
                for patch in ctx["breaks"]: _patch_rel32(code,patch,loop_end)
                features.add("while")
            elif node.kind == "for":
                variable, iterable = node.value
                list_name=node._native_list_slot; index_name=node._native_index_slot; tag_name=node._native_tag_slot
                emit_as_type(iterable,info,"list")
                code.extend(b"\x48\x89\x85"+i32(-info["slots"][list_name]))
                code.extend(b"\x48\xC7\x85"+i32(-info["slots"][index_name])+b"\x00\x00\x00\x00")
                start=len(code)
                list_ref=QNode("name",list_name,line=node.line)
                index_ref=QNode("name",index_name,line=node.line)
                emit_call_values("__Q_list_len",[],info,receiver=list_ref)
                code.extend(b"\x48\x8B\x8D"+i32(-info["slots"][index_name]))
                code.extend(b"\x48\x39\xC1")  # cmp rcx, rax
                end=_emit_jcc(code,0x8D)  # jge end
                emit_call_values("__Q_list_get",[index_ref],info,receiver=list_ref)
                code.extend(b"\x48\x89\x85"+i32(-info["slots"][variable]))
                code.extend(b"\x48\x89\x95"+i32(-info["slots"][tag_name]))
                ctx={"breaks":[],"continues":[],"continue_target":None}
                info["loop_stack"].append(ctx)
                emit_nodes(node.children[0],info)
                info["loop_stack"].pop()
                increment=len(code)
                for patch in ctx["continues"]: _patch_rel32(code,patch,increment)
                code.extend(b"\x48\xFF\x85"+i32(-info["slots"][index_name]))
                back=_emit_jmp(code); _patch_rel32(code,back,start)
                loop_end=len(code); _patch_rel32(code,end,loop_end)
                for patch in ctx["breaks"]: _patch_rel32(code,patch,loop_end)
                features.update(("for-in","list"))
            elif node.kind in ("break", "continue"):
                if not info.get("loop_stack"):
                    raise QCompileError(f"第 {node.line} 行：{node.kind} 只能用于循环内部")
                patch=_emit_jmp(code)
                info["loop_stack"][-1]["breaks" if node.kind == "break" else "continues"].append(patch)

    def has_print_call(nodes):
        for n in nodes:
            if n.kind == "expr" and n.value.kind == "call" and n.value.value[0] == "print": return True
            if n.kind in ("if", "while", "for"):
                if has_print_call(n.children[0]): return True
                if n.kind == "if" and len(n.children)>1:
                    o=n.children[1]
                    if has_print_call(o if isinstance(o,list) else [o]): return True
        return False
    has_io = any(has_print_call(f.children[0]) for f in funcs)
    data_buf[0x20:0x22] = b"\r\n"
    for name, info in fn_info.items():
        function_offsets[name] = len(code)
        code.extend(b"\x55\x48\x89\xE5\x57")  # push rbp; mov rbp,rsp; push rdi
        code.extend(b"\x48\x81\xEC"+u32(info["frame"]))
        # Copy ABI parameters to stable local slots.
        regs=(b"\x48\x89\x8D",b"\x48\x89\x95",b"\x4C\x89\x85",b"\x4C\x89\x8D")
        for i,pname in enumerate(info["param_names"]):
            code.extend(regs[i]+i32(-info["slots"][pname]))
        owner_class = info.get("owner_class")
        if owner_class and name.endswith("_init") and class_meta[owner_class]["parent"]:
            parent_name = class_meta[owner_class]["parent"]
            parent_init = find_method(parent_name,"init")
            own_init = class_meta[owner_class]["declared"].get("init")
            if parent_init and own_init and not contains_super_init(info["body"]):
                if parent_init["params"]:
                    raise QCompileError(f"{owner_class}.init 必须显式调用 super.init(...)，父类构造函数需要参数")
                emit_call_values(method_symbol(parent_init),[],info,0,QNode("name","self"))
        if name == "main":
            for cname in class_order:
                for sname,sf in class_meta[cname]["static_fields"].items():
                    if sf["type"] == "str" and sf["owner"] == cname:
                        next_rva=TEXT_RVA+len(code)+7
                        code.extend(b"\x48\x8D\x05"+i32(string_rvas[sf["init"]]-next_rva))
                        next_rva=TEXT_RVA+len(code)+7
                        code.extend(b"\x48\x89\x05"+i32(DATA_RVA+sf["offset"]-next_rva))
        if name == "main" and has_io:
            code.extend(b"\xB9"+i32(-11))
            next_rva = TEXT_RVA + len(code) + 6
            code.extend(b"\xFF\x15"+i32(IAT_GetStdHandle-next_rva))
            next_rva = TEXT_RVA + len(code) + 7
            code.extend(b"\x48\x89\x05"+i32(DATA_RVA+DATA_HANDLE_OFF-next_rva))
        emit_nodes(info["body"],info)
        # Fallthrough is allowed for void functions and main; non-void helper
        # functions were checked for a return on every path above.
        if info["return"] == "void": emit_return(info)
        elif name == "main": emit_return(info, None)

    if True:
        function_offsets["__Q_str_concat"] = len(code)
        # Native helper: concatenate two NUL-terminated UTF-8 strings using
        # VirtualAlloc. Preserves all Windows x64 nonvolatile registers.
        code.extend(b"\x55\x48\x89\xE5\x57\x56\x53\x41\x54\x41\x55\x41\x56\x41\x57\x48\x83\xEC\x28")
        code.extend(b"\x49\x89\xCE")  # r14 = left
        code.extend(b"\x49\x89\xD7")  # r15 = right
        code.extend(b"\x45\x31\xE4")  # r12d = left length
        l1=len(code); code.extend(b"\x43\x80\x3C\x26\x00")
        l1done=_emit_jcc(code,0x84); code.extend(b"\x49\xFF\xC4")
        j1=_emit_jmp(code); _patch_rel32(code,j1,l1); _patch_rel32(code,l1done,len(code))
        code.extend(b"\x45\x31\xED")  # r13d = right length
        l2=len(code); code.extend(b"\x43\x80\x3C\x2F\x00")
        l2done=_emit_jcc(code,0x84); code.extend(b"\x49\xFF\xC5")
        j2=_emit_jmp(code); _patch_rel32(code,j2,l2); _patch_rel32(code,l2done,len(code))
        code.extend(b"\x4C\x89\xE2\x4C\x01\xEA\x48\xFF\xC2")
        code.extend(b"\x31\xC9\x41\xB8"+u32(0x3000)+b"\x41\xB9"+u32(4))
        next_rva=TEXT_RVA+len(code)+6
        code.extend(b"\xFF\x15"+i32(IAT_VirtualAlloc-next_rva))
        code.extend(b"\x48\x89\xC3\x48\x89\xDF\x4C\x89\xF6\x4C\x89\xE1\xF3\xA4")
        code.extend(b"\x4C\x89\xFE\x4C\x89\xE9\xF3\xA4\xC6\x07\x00\x48\x89\xD8")
        code.extend(b"\x48\x83\xC4\x28\x41\x5F\x41\x5E\x41\x5D\x41\x5C\x5B\x5E\x5F\x5D\xC3")

    if True:
        function_offsets["__Q_str_cmp"] = len(code)
        # Native helper: lexicographic compare of two NUL-terminated UTF-8
        # strings. Returns -1, 0, or 1 in RAX and uses only volatile registers.
        loop_start = len(code)
        code.extend(b"\x0F\xB6\x01")             # movzx eax, byte [rcx]
        code.extend(b"\x44\x0F\xB6\x02")         # movzx r8d, byte [rdx]
        code.extend(b"\x44\x39\xC0")             # cmp eax, r8d
        different = _emit_jcc(code, 0x85)        # jne different
        code.extend(b"\x85\xC0")                 # test eax, eax
        equal = _emit_jcc(code, 0x84)            # je equal
        code.extend(b"\x48\xFF\xC1")             # inc rcx
        code.extend(b"\x48\xFF\xC2")             # inc rdx
        repeat = _emit_jmp(code)
        _patch_rel32(code, repeat, loop_start)
        different_offset = len(code)
        _patch_rel32(code, different, different_offset)
        code.extend(b"\xB8\x01\x00\x00\x00")     # mov eax, 1
        greater = _emit_jcc(code, 0x87)          # ja done
        code.extend(b"\x48\xC7\xC0\xFF\xFF\xFF\xFF")  # mov rax, -1
        done_offset = len(code)
        _patch_rel32(code, greater, done_offset)
        code.extend(b"\xC3")                     # ret
        equal_offset = len(code)
        _patch_rel32(code, equal, equal_offset)
        code.extend(b"\x31\xC0\xC3")             # xor eax, eax; ret

    function_offsets["__Q_int_pow"] = len(code)
    code.extend(b"\x48\xB8\x01\x00\x00\x00\x00\x00\x00\x00")
    int_pow_loop = len(code)
    code.extend(b"\x48\x85\xD2")
    int_pow_done = _emit_jcc(code, 0x84)
    code.extend(b"\xF6\xC2\x01")
    int_pow_skip = _emit_jcc(code, 0x84)
    code.extend(b"\x48\x0F\xAF\xC1")
    _patch_rel32(code, int_pow_skip, len(code))
    code.extend(b"\x48\x0F\xAF\xC9\x48\xD1\xEA")
    int_pow_repeat = _emit_jmp(code)
    _patch_rel32(code, int_pow_repeat, int_pow_loop)
    _patch_rel32(code, int_pow_done, len(code))
    code.extend(b"\xC3")

    function_offsets["__Q_pow"] = len(code)
    code.extend(b"\x55\x48\x89\xE5\x48\x83\xEC\x40")
    code.extend(b"\x48\x89\x4D\xF8\x48\x89\x55\xF0")
    next_rva = TEXT_RVA + len(code) + 7
    code.extend(b"\x48\x8D\x0D" + i32(string_rvas["msvcrt.dll"] - next_rva))
    next_rva = TEXT_RVA + len(code) + 6
    code.extend(b"\xFF\x15" + i32(IAT_LoadLibraryA - next_rva))
    code.extend(b"\x48\x89\x45\xE8")
    code.extend(b"\x48\x8B\x4D\xE8")
    next_rva = TEXT_RVA + len(code) + 7
    code.extend(b"\x48\x8D\x15" + i32(string_rvas["pow"] - next_rva))
    next_rva = TEXT_RVA + len(code) + 6
    code.extend(b"\xFF\x15" + i32(IAT_GetProcAddress - next_rva))
    code.extend(b"\x48\x8B\x4D\xF8\x66\x48\x0F\x6E\xC1")
    code.extend(b"\x48\x8B\x4D\xF0\x66\x48\x0F\x6E\xC9")
    code.extend(b"\xFF\xD0\x66\x48\x0F\x7E\xC0")
    code.extend(b"\x48\x83\xC4\x40\x5D\xC3")

    function_offsets["__Q_floor"] = len(code)
    code.extend(b"\x55\x48\x89\xE5\x48\x83\xEC\x40")
    code.extend(b"\x48\x89\x4D\xF8")
    next_rva = TEXT_RVA + len(code) + 7
    code.extend(b"\x48\x8D\x0D" + i32(string_rvas["msvcrt.dll"] - next_rva))
    next_rva = TEXT_RVA + len(code) + 6
    code.extend(b"\xFF\x15" + i32(IAT_LoadLibraryA - next_rva))
    code.extend(b"\x48\x89\x45\xE8\x48\x8B\x4D\xE8")
    next_rva = TEXT_RVA + len(code) + 7
    code.extend(b"\x48\x8D\x15" + i32(string_rvas["floor"] - next_rva))
    next_rva = TEXT_RVA + len(code) + 6
    code.extend(b"\xFF\x15" + i32(IAT_GetProcAddress - next_rva))
    code.extend(b"\x48\x8B\x4D\xF8\x66\x48\x0F\x6E\xC1\xFF\xD0\x66\x48\x0F\x7E\xC0")
    code.extend(b"\x48\x83\xC4\x40\x5D\xC3")

    # Heterogeneous native list runtime. A list header stores count/head/tail;
    # each element is a separately allocated {tag, payload, next} node.
    # This linked representation grows without a fixed element limit.
    function_offsets["__Q_list_new"] = len(code)
    code.extend(b"\x55\x48\x89\xE5\x48\x83\xEC\x20")
    next_rva = TEXT_RVA + len(code) + 6
    code.extend(b"\xFF\x15" + i32(IAT_GetProcessHeap - next_rva))
    code.extend(b"\x48\x89\xC1\xBA\x08\x00\x00\x00\x41\xB8\x18\x00\x00\x00")
    next_rva = TEXT_RVA + len(code) + 6
    code.extend(b"\xFF\x15" + i32(IAT_HeapAlloc - next_rva))
    code.extend(b"\x48\x85\xC0")
    alloc_failed = _emit_jcc(code, 0x84)
    code.extend(b"\x48\xC7\x00\x00\x00\x00\x00")
    code.extend(b"\x48\xC7\x40\x08\x00\x00\x00\x00")
    code.extend(b"\x48\xC7\x40\x10\x00\x00\x00\x00")
    done_new = _emit_jmp(code)
    fail_new = len(code)
    _patch_rel32(code, alloc_failed, fail_new)
    code.extend(b"\x31\xC0")
    _patch_rel32(code, done_new, len(code))
    code.extend(b"\x48\x83\xC4\x20\x5D\xC3")

    function_offsets["__Q_list_add"] = len(code)
    code.extend(b"\x55\x48\x89\xE5\x48\x83\xEC\x40")
    code.extend(b"\x48\x89\x4D\xF8\x48\x89\x55\xF0\x4C\x89\x45\xE8")
    next_rva = TEXT_RVA + len(code) + 6
    code.extend(b"\xFF\x15" + i32(IAT_GetProcessHeap - next_rva))
    code.extend(b"\x48\x89\xC1\xBA\x08\x00\x00\x00\x41\xB8\x18\x00\x00\x00")
    next_rva = TEXT_RVA + len(code) + 6
    code.extend(b"\xFF\x15" + i32(IAT_HeapAlloc - next_rva))
    code.extend(b"\x48\x85\xC0")
    add_failed = _emit_jcc(code, 0x84)
    code.extend(b"\x48\x89\x45\xE0")
    code.extend(b"\x48\x8B\x45\xF0\x48\x8B\x4D\xE0\x48\x89\x01")
    code.extend(b"\x48\x8B\x45\xE8\x48\x89\x41\x08\x48\xC7\x41\x10\x00\x00\x00\x00")
    code.extend(b"\x48\x8B\x4D\xF8\x48\x8B\x01\x48\x85\xC0")
    empty_list = _emit_jcc(code, 0x84)
    code.extend(b"\x48\x8B\x49\x10\x48\x8B\x45\xE0\x48\x89\x41\x10")
    link_done = _emit_jmp(code)
    empty_offset = len(code)
    _patch_rel32(code, empty_list, empty_offset)
    code.extend(b"\x48\x8B\x45\xE0\x48\x8B\x4D\xF8\x48\x89\x41\x08")
    _patch_rel32(code, link_done, len(code))
    code.extend(b"\x48\x8B\x45\xE0\x48\x8B\x4D\xF8\x48\x89\x41\x10\x48\xFF\x01\xB8\x01\x00\x00\x00")
    add_done = _emit_jmp(code)
    add_fail_offset = len(code)
    _patch_rel32(code, add_failed, add_fail_offset)
    code.extend(b"\x31\xC0")
    _patch_rel32(code, add_done, len(code))
    code.extend(b"\x48\x83\xC4\x40\x5D\xC3")

    function_offsets["__Q_list_get"] = len(code)
    code.extend(b"\x55\x48\x89\xE5\x48\x83\xEC\x20")
    code.extend(b"\x48\x8B\x01\x49\x89\xC0\x48\x85\xD2")
    nonnegative_get = _emit_jcc(code, 0x89)
    code.extend(b"\x4C\x01\xC2")
    _patch_rel32(code, nonnegative_get, len(code))
    code.extend(b"\x48\x85\xD2")
    invalid_get_negative = _emit_jcc(code, 0x8C)
    code.extend(b"\x4C\x39\xC2")
    invalid_get_high = _emit_jcc(code, 0x83)
    code.extend(b"\x4C\x8B\x49\x08")
    get_loop = len(code)
    code.extend(b"\x48\x85\xD2")
    get_found = _emit_jcc(code, 0x84)
    code.extend(b"\x4D\x8B\x49\x10\x48\xFF\xCA")
    get_repeat = _emit_jmp(code)
    _patch_rel32(code, get_repeat, get_loop)
    found_get = len(code)
    _patch_rel32(code, get_found, found_get)
    code.extend(b"\x49\x8B\x41\x08\x49\x8B\x11\x48\x83\xC4\x20\x5D\xC3")
    invalid_get = len(code)
    _patch_rel32(code, invalid_get_negative, invalid_get)
    _patch_rel32(code, invalid_get_high, invalid_get)
    code.extend(b"\xB9\x01\x00\x00\x00")
    next_rva = TEXT_RVA + len(code) + 6
    code.extend(b"\xFF\x15" + i32(IAT_ExitProcess - next_rva))
    code.extend(b"\x31\xC0\x31\xD2\x48\x83\xC4\x20\x5D\xC3")

    function_offsets["__Q_list_set"] = len(code)
    code.extend(b"\x55\x48\x89\xE5\x48\x83\xEC\x40")
    code.extend(b"\x4C\x89\x45\xF0\x4C\x89\x4D\xE8")
    code.extend(b"\x48\x8B\x01\x49\x89\xC2\x48\x85\xD2")
    set_nonnegative = _emit_jcc(code, 0x89)
    code.extend(b"\x4C\x01\xD2")
    _patch_rel32(code, set_nonnegative, len(code))
    code.extend(b"\x48\x85\xD2")
    set_invalid_negative = _emit_jcc(code, 0x8C)
    code.extend(b"\x4C\x39\xD2")
    set_invalid_high = _emit_jcc(code, 0x83)
    code.extend(b"\x4C\x8B\x59\x08")
    set_loop = len(code)
    code.extend(b"\x48\x85\xD2")
    set_found = _emit_jcc(code, 0x84)
    code.extend(b"\x4D\x8B\x5B\x10\x48\xFF\xCA")
    set_repeat = _emit_jmp(code)
    _patch_rel32(code, set_repeat, set_loop)
    found_set = len(code)
    _patch_rel32(code, set_found, found_set)
    code.extend(b"\x48\x8B\x45\xF0\x49\x89\x03\x48\x8B\x45\xE8\x49\x89\x43\x08")
    code.extend(b"\xB8\x01\x00\x00\x00")
    set_done = _emit_jmp(code)
    invalid_set = len(code)
    _patch_rel32(code, set_invalid_negative, invalid_set)
    _patch_rel32(code, set_invalid_high, invalid_set)
    code.extend(b"\xB9\x01\x00\x00\x00")
    next_rva = TEXT_RVA + len(code) + 6
    code.extend(b"\xFF\x15" + i32(IAT_ExitProcess - next_rva))
    code.extend(b"\x31\xC0")
    _patch_rel32(code, set_done, len(code))
    code.extend(b"\x48\x83\xC4\x40\x5D\xC3")

    # Remove the first node matching both runtime tag and payload.
    # Signature: rcx=list, rdx=tag, r8=payload; returns bool in rax.
    function_offsets["__Q_list_remove"] = len(code)
    code.extend(b"\x55\x48\x89\xE5\x48\x83\xEC\x30")
    code.extend(b"\x48\x89\x4D\xF8\x48\x89\x55\xF0\x4C\x89\x45\xE8")
    code.extend(b"\x48\x8B\x41\x08\x48\x89\x45\xD8\x48\xC7\x45\xE0\x00\x00\x00\x00")
    remove_loop = len(code)
    code.extend(b"\x48\x8B\x45\xD8\x48\x85\xC0")
    remove_not_found = _emit_jcc(code, 0x84)
    code.extend(b"\x48\x8B\x10\x48\x3B\x55\xF0")
    remove_next_tag = _emit_jcc(code, 0x85)
    # Strings compare by UTF-8 content, not by pointer identity.
    code.extend(b"\x48\x83\x7D\xF0\x04")  # cmp qword [rbp-16], 4 (str tag)
    non_string_value = _emit_jcc(code, 0x85)
    code.extend(b"\x48\x8B\x45\xD8\x48\x8B\x48\x08\x48\x8B\x55\xE8")
    # Use the same deferred rel32 patch mechanism as normal generated calls.
    # The old hand-written displacement mixed a text-relative function offset
    # with an absolute RVA and jumped 0x1000 bytes before the .text section.
    code.append(0xE8)
    patches.append((len(code), "__Q_str_cmp"))
    code.extend(b"\x00\x00\x00\x00")
    code.extend(b"\x48\x85\xC0")
    remove_string_mismatch = _emit_jcc(code, 0x85)
    string_matched = _emit_jmp(code)
    non_string_offset = len(code)
    _patch_rel32(code, non_string_value, non_string_offset)
    code.extend(b"\x48\x8B\x48\x08\x48\x3B\x4D\xE8")
    remove_next_value = _emit_jcc(code, 0x85)
    matched_offset = len(code)
    _patch_rel32(code, string_matched, matched_offset)
    # Unlink current from the head or its predecessor.
    code.extend(b"\x48\x8B\x45\xD8\x48\x8B\x40\x10\x48\x8B\x4D\xE0\x48\x85\xC9")
    remove_has_prev = _emit_jcc(code, 0x85)
    code.extend(b"\x48\x8B\x4D\xF8\x48\x89\x41\x08")
    remove_head_done = _emit_jmp(code)
    _patch_rel32(code, remove_has_prev, len(code))
    code.extend(b"\x48\x89\x41\x10")  # prev->next = current->next
    _patch_rel32(code, remove_head_done, len(code))
    # Keep tail consistent when deleting the final node.
    code.extend(b"\x48\x8B\x4D\xF8\x48\x8B\x41\x10\x48\x3B\x45\xD8")
    remove_tail_skip = _emit_jcc(code, 0x85)
    code.extend(b"\x48\x8B\x4D\xF8\x48\x8B\x55\xE0\x48\x89\x51\x10")
    _patch_rel32(code, remove_tail_skip, len(code))
    code.extend(b"\x48\x8B\x4D\xF8\x48\xFF\x09\xB8\x01\x00\x00\x00")
    remove_success = _emit_jmp(code)
    # Not a match: advance to the next node.
    remove_advance = len(code)
    _patch_rel32(code, remove_next_tag, remove_advance)
    _patch_rel32(code, remove_next_value, remove_advance)
    _patch_rel32(code, remove_string_mismatch, remove_advance)
    code.extend(b"\x48\x8B\x45\xD8\x48\x89\x45\xE0\x48\x8B\x40\x10\x48\x89\x45\xD8")
    remove_repeat = _emit_jmp(code)
    _patch_rel32(code, remove_repeat, remove_loop)
    # No matching element.
    _patch_rel32(code, remove_not_found, len(code))
    code.extend(b"\x31\xC0")
    _patch_rel32(code, remove_success, len(code))
    code.extend(b"\x48\x83\xC4\x30\x5D\xC3")

    # list length: header[0] stores the current element count.
    function_offsets["__Q_list_len"] = len(code)
    code.extend(b"\x48\x8B\x01\xC3")

    # Clear the visible list. Element nodes remain process-heap allocations,
    # matching the current process-lifetime allocation policy.
    function_offsets["__Q_list_clear"] = len(code)
    code.extend(b"\x48\xC7\x01\x00\x00\x00\x00")
    code.extend(b"\x48\xC7\x41\x08\x00\x00\x00\x00")
    code.extend(b"\x48\xC7\x41\x10\x00\x00\x00\x00")
    code.extend(b"\x31\xC0\xC3")

    # Pop the final node from the singly-linked list. RAX returns its payload;
    # RDX returns its runtime tag so print(any) can preserve heterogeneous data.
    function_offsets["__Q_list_pop"] = len(code)
    code.extend(b"\x55\x48\x89\xE5\x48\x83\xEC\x20")
    code.extend(b"\x48\x89\x4D\xF8\x48\x8B\x01\x48\x85\xC0")
    pop_empty = _emit_jcc(code, 0x84)
    code.extend(b"\x4C\x8B\x49\x08\x45\x31\xC0")
    pop_loop = len(code)
    code.extend(b"\x49\x8B\x41\x10\x48\x85\xC0")
    pop_last = _emit_jcc(code, 0x84)
    code.extend(b"\x4D\x89\xC8\x49\x89\xC1")
    pop_repeat = _emit_jmp(code)
    _patch_rel32(code, pop_repeat, pop_loop)
    pop_last_offset = len(code)
    _patch_rel32(code, pop_last, pop_last_offset)
    code.extend(b"\x49\x8B\x41\x08\x49\x8B\x11\x4D\x85\xC0")
    pop_has_prev = _emit_jcc(code, 0x85)
    code.extend(b"\x48\x8B\x4D\xF8\x48\xC7\x41\x08\x00\x00\x00\x00")
    pop_update_tail = _emit_jmp(code)
    pop_prev_offset = len(code)
    _patch_rel32(code, pop_has_prev, pop_prev_offset)
    code.extend(b"\x49\xC7\x40\x10\x00\x00\x00\x00")
    pop_tail_done = len(code)
    _patch_rel32(code, pop_update_tail, pop_tail_done)
    code.extend(b"\x48\x8B\x4D\xF8\x4C\x89\x41\x10\x48\xFF\x09")
    pop_epilogue = _emit_jmp(code)
    pop_empty_offset = len(code)
    _patch_rel32(code, pop_empty, pop_empty_offset)
    code.extend(b"\xB9\x01\x00\x00\x00")
    next_rva = TEXT_RVA + len(code) + 6
    code.extend(b"\xFF\x15" + i32(IAT_ExitProcess - next_rva))
    code.extend(b"\x31\xC0\x31\xD2")
    _patch_rel32(code, pop_epilogue, len(code))
    code.extend(b"\x48\x83\xC4\x20\x5D\xC3")

    for disp_pos, name in patches:
        if name not in function_offsets: raise QCompileError(f"未知函数 {name!r}")
        struct.pack_into("<i", code, disp_pos, function_offsets[name] - (disp_pos + 4))
    return bytes(code), tuple(sorted(features)), bytes(data_buf)


def compile_ast(program, output="output.exe", *, target="windows-x86_64-pe", windows_gui=False, resources=None):
    """Compile Qunorene AST to a standalone Windows x64 PE32+ executable.

    Links executable .qu modules and supports generic Windows x64 wdimport.
    All standard-library modules are ordinary linked .qu source modules.
    Windows-specific native primitives are generic wdimport DLL calls plus the compiler intrinsics wdmem (direct memory access), wdcom (COM vtable dispatch), and wdthread (native callback addresses).
    """
    if target != "windows-x86_64-pe": raise ValueError(f"不支持的编译目标：{target}")
    wdimports = [n for n in program if n.kind == "wdimport"]
    wd_symbols = {}
    wd_specs = {}
    for block in wdimports:
        dll = block.value.replace("/", "\\").lower()
        if not dll.lower().endswith(".dll") or "\x00" in dll:
            raise QCompileError(f"无效的 Windows DLL 名称：{block.value!r}")
        for declaration in block.children:
            fname, params, ret = declaration.value
            arg_types = tuple(p[0] for p in params)
            supported = {"int", "bool", "str", "cstr", "ptr", "handle"}
            if len(params) > 16 or any(t not in supported for t in arg_types) or ret not in ("int", "bool", "void", "ptr", "handle", "cstr", "wstr", "wstr_alloc", "hresult"):
                raise QCompileError(f"wdimport {fname} 当前支持 0 至 16 个 int/bool/str/cstr/ptr/handle 参数，返回类型为 int/bool/hresult/ptr/handle/cstr/wstr/wstr_alloc/void")
            if fname in wd_symbols:
                raise QCompileError(f"wdimport 函数重复声明：{fname}")
            wd_symbols[fname] = (block.value, declaration)
            wd_specs[fname] = {"dll": block.value, "symbol": getattr(declaration, "original_name", fname), "args": arg_types, "return": ret}
    _compile_native_functions._wdimport_specs = tuple(
        (spec["dll"], spec["symbol"], spec["args"], spec["return"]) for name, spec in wd_specs.items()
    )

    def rewrite_wd_calls(expr):
        if expr is None: return
        if expr.kind == "call" and expr.value[0] in wd_symbols:
            fname, args = expr.value
            expr.kind = "method_call"
            expr.value = args
            expr.children = [QNode("attribute", fname, [QNode("name", "wdimport", line=expr.line)], expr.line)]
        for child in (expr.children or []): rewrite_wd_calls(child)
        if expr.kind == "call":
            for arg in expr.value[1]: rewrite_wd_calls(arg)
        elif expr.kind == "method_call":
            for arg in expr.value: rewrite_wd_calls(arg)

    if wd_symbols:
        def rewrite_wd_nodes(nodes):
            for stmt in nodes:
                if stmt.kind == "declare": rewrite_wd_calls(stmt.value[2])
                elif stmt.kind == "assign":
                    rewrite_wd_calls(stmt.value[0]); rewrite_wd_calls(stmt.value[1])
                elif stmt.kind in ("expr", "return", "if", "while"):
                    rewrite_wd_calls(stmt.value)
                elif stmt.kind == "for":
                    rewrite_wd_calls(stmt.value[1])
                if stmt.kind in ("if", "while", "for"):
                    rewrite_wd_nodes(stmt.children[0])
                    if stmt.kind == "if" and len(stmt.children) > 1:
                        other = stmt.children[1]
                        rewrite_wd_nodes(other if isinstance(other, list) else [other])
        for node in program:
            if node.kind == "function": rewrite_wd_nodes(node.children[0])
            elif node.kind == "class":
                for member in node.children[0]:
                    if member.kind == "function": rewrite_wd_nodes(member.children[0])
        if not any(n.kind == "import" and n.value == "wdimport" for n in program):
            program = list(program) + [QNode("import", "wdimport")]

    imports = [n.value for n in program if n.kind == "import"]
    ffi_modules = {name for name in ("wdimport", "wdmem", "wdcom", "wdthread") if wd_specs and name == "wdimport" or any(n.kind == "import" and n.value == name for n in program)}
    unresolved = sorted(set(imports) - {"wdimport", "wdmem", "wdcom", "wdthread"})
    if unresolved:
        names = ", ".join(unresolved)
        raise QCompileError(f"原生编译未展开源码模块：{names}；请通过 compile_source/compile_q_file 编译，以启用 .qu 模块链接。")
    native_program = [n for n in program if n.kind not in ("import", "wdimport")]
    # Module-scope scalar declarations are initialized in main's frame for now.
    # This preserves the common global-declaration pattern inside main while
    # keeping the generated executable self-contained. Cross-function globals
    # will be moved to static storage in a later runtime pass.
    entry = next((n for n in native_program if n.kind == "function" and n.value[0] == "main"), None)
    module_decls = [n for n in native_program if n.kind == "declare"]
    unsupported_top = [n for n in native_program if n.kind not in ("function", "class", "declare", "global")]
    if module_decls and entry is not None and not unsupported_top:
        def strip_global_nodes(nodes):
            kept = []
            for item in nodes:
                if item.kind == "global":
                    continue
                if item.kind in ("if", "while", "for"):
                    item.children[0] = strip_global_nodes(item.children[0])
                    if item.kind == "if" and len(item.children) > 1:
                        other = item.children[1]
                        item.children[1] = strip_global_nodes(other if isinstance(other, list) else [other])
                kept.append(item)
            return kept
        for fn in (n for n in native_program if n.kind == "function"):
            fn.children[0] = strip_global_nodes(fn.children[0])
        entry.children[0] = list(module_decls) + entry.children[0]
        native_program = [n for n in native_program if n not in module_decls and n.kind != "global"]
    def expr_uses_string(expr):
        if expr is None: return False
        if expr.kind == "literal" and isinstance(expr.value,str): return True
        if expr.kind == "call":
            if expr.value[0] == "input": return True
            if any(expr_uses_string(a) for a in expr.value[1]): return True
        if expr.kind == "method_call" and any(expr_uses_string(a) for a in expr.value): return True
        return any(expr_uses_string(c) for c in (expr.children or []))
    def uses_string_native(nodes):
        for n in nodes:
            if n.kind == "declare" and n.value[0] == "str": return True
            if n.kind == "declare" and expr_uses_string(n.value[2]): return True
            if n.kind == "assign" and expr_uses_string(n.value[1]): return True
            if n.kind == "expr" and expr_uses_string(n.value): return True
            if n.kind == "return" and expr_uses_string(n.value): return True
            if n.kind in ("if", "while", "for"):
                test_expr = n.value[1] if n.kind == "for" else n.value
                if expr_uses_string(test_expr) or uses_string_native(n.children[0]): return True
                if n.kind == "if" and len(n.children)>1:
                    o=n.children[1]
                    if uses_string_native(o if isinstance(o,list) else [o]): return True
        return False
    native_strings = any(n.kind == "function" and (n.value[4] == "str" or any(p[0] == "str" for p in n.value[1]) or uses_string_native(n.children[0])) for n in native_program)
    class_nodes = [n for n in native_program if n.kind == "class"]
    native_lists = any(pt == "list" for fn in (n for n in native_program if n.kind == "function") for pt, _pn in fn.value[1]) or any(fn.value[4] == "list" for fn in (n for n in native_program if n.kind == "function"))
    native_floats = False
    native_extended_ops = False
    def expr_uses_extended(expr):
        if expr is None: return False
        if expr.kind == "binary" and expr.value in ("**", "//", "%"): return True
        if expr.kind == "call" and any(expr_uses_extended(a) for a in expr.value[1]): return True
        if expr.kind == "method_call" and any(expr_uses_extended(a) for a in expr.value): return True
        return any(expr_uses_extended(c) for c in (expr.children or []))
    def expr_uses_list(expr):
        if expr is None: return False
        if expr.kind == "list": return True
        if expr.kind == "call" and any(expr_uses_list(a) for a in expr.value[1]): return True
        if expr.kind == "method_call" and any(expr_uses_list(a) for a in expr.value): return True
        return any(expr_uses_list(c) for c in (expr.children or []))
    def expr_uses_float(expr):
        if expr is None: return False
        if expr.kind == "literal" and isinstance(expr.value, float): return True
        if expr.kind == "call" and any(expr_uses_float(a) for a in expr.value[1]): return True
        if expr.kind == "method_call" and any(expr_uses_float(a) for a in expr.value): return True
        return any(expr_uses_float(c) for c in (expr.children or []))
    def scan_advanced_types(nodes):
        nonlocal native_lists, native_floats, native_extended_ops
        for stmt in nodes:
            if stmt.kind == "declare":
                native_lists |= stmt.value[0] == "list"
                native_floats |= stmt.value[0] == "float" or expr_uses_float(stmt.value[2])
                native_extended_ops |= expr_uses_extended(stmt.value[2])
                native_lists |= expr_uses_list(stmt.value[2])
            elif stmt.kind == "assign":
                native_floats |= expr_uses_float(stmt.value[1])
                native_extended_ops |= expr_uses_extended(stmt.value[1])
                native_lists |= expr_uses_list(stmt.value[0]) or expr_uses_list(stmt.value[1])
            elif stmt.kind == "return":
                native_floats |= expr_uses_float(stmt.value)
                native_extended_ops |= expr_uses_extended(stmt.value)
                native_lists |= expr_uses_list(stmt.value)
            elif stmt.kind == "expr":
                native_floats |= expr_uses_float(stmt.value)
                native_extended_ops |= expr_uses_extended(stmt.value)
                native_lists |= expr_uses_list(stmt.value)
            if stmt.kind in ("if", "while", "for"):
                test_expr = stmt.value[1] if stmt.kind == "for" else stmt.value
                native_floats |= expr_uses_float(test_expr)
                native_extended_ops |= expr_uses_extended(test_expr)
                native_lists |= expr_uses_list(test_expr) or stmt.kind == "for"
                scan_advanced_types(stmt.children[0])
                if stmt.kind == "if" and len(stmt.children) > 1:
                    other = stmt.children[1]
                    scan_advanced_types(other if isinstance(other, list) else [other])
    for fn in (n for n in native_program if n.kind == "function"):
        native_floats |= fn.value[4] == "float" or any(p[0] == "float" for p in fn.value[1])
        scan_advanced_types(fn.children[0])
    only_native_decls = all(n.kind in ("function", "class", "import", "wdimport") for n in program) or (
        bool(module_decls) and entry is not None and not unsupported_top
        and all(n.kind in ("function", "class", "import", "wdimport", "declare") for n in program)
    )
    if only_native_decls and (len(native_program) > 1 or native_strings or class_nodes or ffi_modules or native_lists or native_floats or native_extended_ops):
        # PE entry point is TEXT_RVA (the first emitted instruction).  Linked
        # standard-library functions are prepended to the user's AST, so without
        # reordering the loader would enter the first library helper instead of
        # main().  Emit main first; all calls remain valid because their relative
        # displacements are patched from the final function-offset table.
        entry_functions = [
            node for node in native_program
            if node.kind == "function" and node.value[0] == "main"
        ]
        if not entry_functions:
            raise QCompileError("原生编译需要定义 func main() 作为程序入口")
        native_program = entry_functions + [
            node for node in native_program
            if not (node.kind == "function" and node.value[0] == "main")
        ]
        code, features, data = _compile_native_functions(native_program, class_nodes=class_nodes, ffi_modules=ffi_modules, wd_specs=wd_specs)
        _set_pe_layout(len(code), len(data), bool(resources))
        code, features, data = _compile_native_functions(native_program, class_nodes=class_nodes, ffi_modules=ffi_modules, wd_specs=wd_specs)
    else:
        return _compile_ast_016(native_program, output, target=target, windows_gui=windows_gui, resources=resources)
    tables = build_import_tables()
    pe = build_pe(code, data, tables, windows_gui=windows_gui, resources=resources)
    output_path = str(Path(output))
    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    Path(output_path).write_bytes(pe)
    return CompileResult(output_path, target, len(pe), "main", features)

def _link_source_modules(program, *, filename="<memory>", library_dirs=None):
    """Expand imported .qu modules into a single native compilation unit.

    Module functions receive private mangled symbols. Calls through module.name
    and calls between functions inside a module are rewritten before type-checking.
    DLL declarations are namespaced as well, so two modules may import identical
    Win32 symbol names without colliding.
    """
    from pathlib import Path
    root_dirs = [Path(d) for d in (library_dirs or ())]
    root_dirs.extend([Path(__file__).resolve().parent / "Libs"])
    if filename and filename != "<memory>":
        root_dirs.insert(0, Path(filename).resolve().parent / "Libs")
    main_nodes = list(program)
    imports = [n.value for n in main_nodes if n.kind == "import" and n.value not in ("wdimport", "wdmem", "wdcom", "wdthread")]
    linked_nodes = []
    intrinsic_imports = set()
    loaded = set()
    module_function_maps = {}
    module_defaults = {}
    module_param_counts = {}

    def find_module(name):
        for directory in root_dirs:
            candidate = directory / (name + ".qu")
            if candidate.is_file():
                return candidate
        raise QCompileError(f"找不到原生源码模块 {name!r}（查找位置：" + ", ".join(str(x) for x in root_dirs) + ")")

    def rewrite_expr(expr, module_name, function_map, ffi_map, defaults=None, dependency_maps=None):
        dependency_maps = dependency_maps or {}
        if expr is None:
            return
        if expr.kind == "call":
            fname, args = expr.value
            for arg in args:
                rewrite_expr(arg, module_name, function_map, ffi_map, defaults, dependency_maps)
            if fname in function_map:
                expr.value = (function_map[fname], args)
            elif fname in ffi_map:
                expr.value = (ffi_map[fname], args)
        elif expr.kind == "method_call":
            callee = expr.children[0]
            recv = callee.children[0] if callee.kind == "attribute" else None
            args = expr.value
            for arg in args:
                rewrite_expr(arg, module_name, function_map, ffi_map, defaults, dependency_maps)
            if recv is not None and recv.kind == "name" and recv.value == "wdthread" and callee.value == "address" and args and args[0].kind == "literal" and isinstance(args[0].value, str):
                if args[0].value in function_map:
                    args[0].value = function_map[args[0].value]
            if recv is not None and recv.kind == "name" and (recv.value == module_name or recv.value in dependency_maps):
                owner = recv.value
                target_map = function_map if owner == module_name else dependency_maps[owner]
                fname = callee.value
                if fname not in target_map:
                    raise QCompileError(f"模块 {owner} 未导出函数 {fname}")
                owner_defaults = defaults if owner == module_name else module_defaults.get(owner, {})
                if fname in (owner_defaults or {}):
                    expected = module_param_counts.get(owner, {}).get(fname, len(args) + len(owner_defaults[fname]))
                    required = expected - len(owner_defaults[fname])
                    if len(args) < required or len(args) > expected:
                        raise QCompileError(f"模块 {owner}.{fname} 参数数量错误：需要 {required} 至 {expected} 个，实际 {len(args)} 个")
                    missing = expected - len(args)
                    if missing:
                        args.extend(QNode("literal", value, line=expr.line) for value in owner_defaults[fname][len(owner_defaults[fname])-missing:])
                expr.kind = "call"
                expr.value = (target_map[fname], args)
                expr.children = None
            else:
                for child in expr.children or []:
                    rewrite_expr(child, module_name, function_map, ffi_map, defaults, dependency_maps)
        else:
            for child in expr.children or []:
                rewrite_expr(child, module_name, function_map, ffi_map, defaults, dependency_maps)

    def rewrite_nodes(nodes, module_name, function_map, ffi_map, defaults=None, dependency_maps=None):
        for stmt in nodes:
            if stmt.kind == "declare":
                rewrite_expr(stmt.value[2], module_name, function_map, ffi_map, defaults, dependency_maps)
            elif stmt.kind == "assign":
                rewrite_expr(stmt.value[0], module_name, function_map, ffi_map, defaults, dependency_maps)
                rewrite_expr(stmt.value[1], module_name, function_map, ffi_map, defaults, dependency_maps)
            elif stmt.kind in ("expr", "return", "if", "while"):
                rewrite_expr(stmt.value, module_name, function_map, ffi_map, defaults, dependency_maps)
            elif stmt.kind == "for":
                rewrite_expr(stmt.value[1], module_name, function_map, ffi_map, defaults, dependency_maps)
            if stmt.kind in ("if", "while", "for"):
                rewrite_nodes(stmt.children[0], module_name, function_map, ffi_map, defaults, dependency_maps)
                if stmt.kind == "if" and len(stmt.children) > 1:
                    other = stmt.children[1]
                    rewrite_nodes(other if isinstance(other, list) else [other], module_name, function_map, ffi_map, defaults, dependency_maps)

    def load(name, requested=None):
        if name in loaded:
            return module_function_maps.get(name, {})
        loaded.add(name)
        path = find_module(name)
        try:
            module_source = path.read_text(encoding="utf-8")
            nodes = parse_program(module_source)
            intrinsic_imports.update(n.value for n in nodes if n.kind == "import" and n.value in ("wdimport", "wdmem", "wdcom", "wdthread"))
            module_defaults[name] = parse_module_defaults(module_source)
            module_param_counts[name] = {n.value[0]: len(n.value[1]) for n in nodes if n.kind == "function"}
        except Exception as exc:
            raise QCompileError(f"解析标准库模块 {name} 失败：{exc}") from exc
        dependencies = [n.value for n in nodes if n.kind == "import" and n.value not in ("wdimport", "wdmem", "wdcom", "wdthread")]
        dependency_roots = {
            dep: set(application_roots.get(dep, ())) | set(global_dependency_roots.get(dep, ()))
            for dep in dependencies
        }
        def scan_dependency_calls(expr):
            if expr is None: return
            if expr.kind == "method_call":
                callee = expr.children[0]
                recv = callee.children[0] if callee.kind == "attribute" else None
                if recv is not None and recv.kind == "name" and recv.value in dependency_roots:
                    dependency_roots[recv.value].add(callee.value)
                for arg in expr.value: scan_dependency_calls(arg)
            elif expr.kind == "call":
                for arg in expr.value[1]: scan_dependency_calls(arg)
            for child in expr.children or []: scan_dependency_calls(child)
        def scan_dependency_statements(statements):
            for statement_node in statements:
                if statement_node.kind == "declare":
                    scan_dependency_calls(statement_node.value[2])
                elif statement_node.kind == "assign":
                    scan_dependency_calls(statement_node.value[0]); scan_dependency_calls(statement_node.value[1])
                elif statement_node.kind in ("expr", "return", "if", "while"):
                    scan_dependency_calls(statement_node.value)
                if statement_node.kind in ("if", "while", "for"):
                    scan_dependency_statements(statement_node.children[0])
                    if statement_node.kind == "if" and len(statement_node.children) > 1:
                        other = statement_node.children[1]
                        scan_dependency_statements(other if isinstance(other, list) else [other])
        for function_node in (n for n in nodes if n.kind == "function"):
            scan_dependency_statements(function_node.children[0])
        dependency_maps = {dep: load(dep, dependency_roots[dep]) for dep in dependencies}
        all_funcs = [n for n in nodes if n.kind == "function"]
        function_map = {n.value[0]: f"__QMOD_{name}_{n.value[0]}" for n in all_funcs}
        # Link only exported functions actually referenced by the application,
        # plus their transitive intra-module calls. This permits a library to
        # contain interpreter-only functions without poisoning native builds.
        by_name = {n.value[0]: n for n in all_funcs}
        reachable = set(requested or ())
        pending = list(reachable)
        while pending:
            current = pending.pop()
            fn_node = by_name.get(current)
            if fn_node is None:
                raise QCompileError(f"模块 {name} 未导出函数 {current}")
            def scan_calls(node):
                if node is None: return
                if node.kind == "call" and node.value[0] in by_name and node.value[0] not in reachable:
                    reachable.add(node.value[0]); pending.append(node.value[0])
                if node.kind == "method_call":
                    callee = node.children[0]
                    recv = callee.children[0] if callee.kind == "attribute" else None
                    if recv is not None and recv.kind == "name" and recv.value == "wdthread" and callee.value == "address" and node.value and node.value[0].kind == "literal":
                        callback_name = node.value[0].value
                        if callback_name in by_name and callback_name not in reachable:
                            reachable.add(callback_name); pending.append(callback_name)
                for child in node.children or []: scan_calls(child)
                if node.kind == "call":
                    for arg in node.value[1]: scan_calls(arg)
                elif node.kind == "method_call":
                    for arg in node.value: scan_calls(arg)
            def scan_stmt(stmt):
                if stmt.kind == "declare": scan_calls(stmt.value[2])
                elif stmt.kind == "assign":
                    scan_calls(stmt.value[0]); scan_calls(stmt.value[1])
                else: scan_calls(stmt.value)
                for child in stmt.children or []:
                    if isinstance(child, list):
                        for nested in child: scan_stmt(nested)
            for stmt in fn_node.children[0]:
                scan_stmt(stmt)
        funcs = [n for n in all_funcs if n.value[0] in reachable]
        ffi_map = {}
        for node in nodes:
            if node.kind == "wdimport":
                for decl in node.children:
                    fname = decl.value[0]
                    ffi_map[fname] = f"__QFFI_{name}_{fname}"
                    # Preserve the exact DLL export alias parsed from `as`.
                    decl.value = (ffi_map[fname], decl.value[1], decl.value[2])
        # Rewrite module-local calls and exported calls before merging symbols.
        for fn in funcs:
            old_name, params, static, override, ret = fn.value
            fn.value = (function_map[old_name], params, static, override, ret)
            rewrite_nodes(fn.children[0], name, function_map, ffi_map, module_defaults.get(name), dependency_maps)
        for node in nodes:
            if node.kind == "wdimport" or (node.kind == "class" and all(member.kind != "function" for member in node.children[0])):
                linked_nodes.append(node)
        linked_nodes.extend(funcs)
        module_function_maps[name] = function_map
        return function_map

    source_imports = []
    for module in imports:
        module_path = find_module(module)
        module_ast = parse_program(module_path.read_text(encoding="utf-8"))
        if any(n.kind == "function" for n in module_ast):
            source_imports.append(module)
    application_roots = {module: set() for module in source_imports}

    # Discover the complete module dependency graph before linking any module.
    # A shared dependency (for example memory.qu imported by both com.qu and
    # sys.qu) must receive the union of every dependent's requested functions;
    # otherwise the first importer can mark it loaded before later importers
    # reveal additional required functions.
    global_dependency_roots = {}
    discovered_modules = set()

    def discover_module_dependencies(module_name):
        if module_name in discovered_modules:
            return
        discovered_modules.add(module_name)
        module_path = find_module(module_name)
        module_nodes = parse_program(module_path.read_text(encoding="utf-8"))
        dependencies = [n.value for n in module_nodes if n.kind == "import" and n.value not in ("wdimport", "wdmem", "wdcom", "wdthread")]
        dependency_roots = {dep: set() for dep in dependencies}

        def scan_expr(expr):
            if expr is None:
                return
            if expr.kind == "method_call":
                callee = expr.children[0]
                recv = callee.children[0] if callee.kind == "attribute" else None
                if recv is not None and recv.kind == "name" and recv.value in dependency_roots:
                    dependency_roots[recv.value].add(callee.value)
                for arg in expr.value:
                    scan_expr(arg)
            elif expr.kind == "call":
                for arg in expr.value[1]:
                    scan_expr(arg)
            for child in expr.children or []:
                scan_expr(child)

        def scan_statements(statements):
            for stmt in statements:
                if stmt.kind == "declare":
                    scan_expr(stmt.value[2])
                elif stmt.kind == "assign":
                    scan_expr(stmt.value[0]); scan_expr(stmt.value[1])
                elif stmt.kind in ("expr", "return", "if", "while"):
                    scan_expr(stmt.value)
                if stmt.kind in ("if", "while"):
                    scan_statements(stmt.children[0])
                    if stmt.kind == "if" and len(stmt.children) > 1:
                        other = stmt.children[1]
                        scan_statements(other if isinstance(other, list) else [other])

        for function_node in (n for n in module_nodes if n.kind == "function"):
            scan_statements(function_node.children[0])
        for dep, names in dependency_roots.items():
            global_dependency_roots.setdefault(dep, set()).update(names)
        for dep in dependencies:
            discover_module_dependencies(dep)

    for module in source_imports:
        discover_module_dependencies(module)

    def find_application_module_calls(node):
        if node is None: return
        if node.kind == "method_call":
            callee = node.children[0]
            recv = callee.children[0] if callee.kind == "attribute" else None
            if recv is not None and recv.kind == "name" and recv.value in application_roots:
                application_roots[recv.value].add(callee.value)
            for arg in node.value: find_application_module_calls(arg)
            for child in node.children or []: find_application_module_calls(child)
        elif node.kind == "call":
            for arg in node.value[1]: find_application_module_calls(arg)
            for child in node.children or []: find_application_module_calls(child)
        else:
            for child in node.children or []: find_application_module_calls(child)
    def scan_application_statements(statements):
        for stmt in statements:
            if stmt.kind == "declare": find_application_module_calls(stmt.value[2])
            elif stmt.kind == "assign":
                find_application_module_calls(stmt.value[0]); find_application_module_calls(stmt.value[1])
            elif stmt.kind in ("expr", "return", "if", "while"):
                find_application_module_calls(stmt.value)
            elif stmt.kind == "for":
                find_application_module_calls(stmt.value[1])
            # global carries a list of names, not an expression AST.
            if stmt.kind in ("if", "while", "for"):
                scan_application_statements(stmt.children[0])
                if stmt.kind == "if" and len(stmt.children) > 1:
                    other = stmt.children[1]
                    scan_application_statements(other if isinstance(other, list) else [other])
    for stmt in main_nodes:
        if stmt.kind == "function": scan_application_statements(stmt.children[0])
    for module in source_imports:
        load(module, application_roots[module])

    # Rewrite application calls such as math.factorial(...) to mangled symbols.
    for module in source_imports:
        path = find_module(module)
        module_nodes = parse_program(path.read_text(encoding="utf-8"))
        fmap = {n.value[0]: f"__QMOD_{module}_{n.value[0]}" for n in module_nodes if n.kind == "function"}
        for stmt in main_nodes:
            if stmt.kind == "function":
                rewrite_nodes(stmt.children[0], module, fmap, {}, module_defaults.get(module))
    main_nodes = [n for n in main_nodes if n.kind != "import" or n.value not in source_imports]
    return linked_nodes + [QNode("import", name) for name in sorted(intrinsic_imports) if not any(n.kind == "import" and n.value == name for n in main_nodes)] + main_nodes


def parse_module_defaults(source):
    """Read generic trailing-argument defaults from # @defaults directives.

    Example: # @defaults open = 0, "". Defaults are literal-only and apply
    uniformly to interpreter module calls and native linked module calls.
    """
    result = {}
    for line_no, line in enumerate(source.splitlines(), 1):
        match = re.match(r"\s*#\s*@defaults\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$", line)
        if not match:
            continue
        name, values_text = match.groups()
        try:
            values = ast.literal_eval("[" + values_text + "]")
        except Exception as exc:
            raise QCompileError(f"第 {line_no} 行：模块默认参数必须是字面量列表：{exc}") from exc
        if not all(type(value) in (int, bool, str) for value in values):
            raise QCompileError(f"第 {line_no} 行：模块默认参数只支持 int/bool/str 字面量")
        if name in result:
            raise QCompileError(f"第 {line_no} 行：函数 {name} 的默认参数重复声明")
        result[name] = tuple(values)
    return result


def compile_source(source, output="output.exe", *, filename="<memory>", target="windows-x86_64-pe", windows_gui=False, resources=None):
    """Public API: parse, link executable .qu modules, then compile native PE."""
    temporary_res = None
    try:
        program = parse_program(source)
        program, resource_symbols = lower_resource_declarations(program)
        if resource_symbols and resources is None:
            source_path = Path(filename) if filename != "<memory>" else None
            rc_path = source_path.with_suffix(".rc") if source_path is not None else None
            if rc_path is None or not rc_path.is_file():
                raise QCompileError("源码声明了 &resource，但找不到同目录同名 .rc 文件")
            import tempfile, os
            fd, temporary_name = tempfile.mkstemp(suffix=".res")
            os.close(fd); temporary_res = Path(temporary_name)
            compile_rc_to_res(rc_path, temporary_res)
            records = parse_res_file(temporary_res)
            available = {name for typ, name, _lang, _payload in records if typ == RT_RCDATA}
            missing = sorted(set(resource_symbols.values()) - available)
            if missing:
                raise QCompileError(f"RC 文件缺少 RCDATA 资源编号：{missing}")
            resources = build_resource_section(records)
        program = _link_source_modules(program, filename=filename)
    except Exception as exc:
        if temporary_res is not None:
            temporary_res.unlink(missing_ok=True)
        if isinstance(exc, QCompileError):
            raise QCompileError(f"{filename}: {exc}") from exc
        raise QCompileError(f"{filename}: {exc}") from exc
    try:
        return compile_ast(program, output, target=target, windows_gui=windows_gui, resources=resources)
    except QCompileError as exc:
        raise QCompileError(f"{filename}: {exc}") from exc
    finally:
        if temporary_res is not None:
            temporary_res.unlink(missing_ok=True)


def compile_q_file(filename, output="output.exe", *, windows_gui=False, resources=None):
    """Compile one .qu source file to a standalone Windows x64 executable."""
    source_path = Path(filename)
    if source_path.suffix.lower() != ".qu":
        raise QCompileError("只支持 .qu 源文件；.q 后缀已停止支持")
    source = source_path.read_text(encoding="utf-8")
    result = compile_source(source, output, filename=str(source_path), windows_gui=windows_gui, resources=resources)
    print(f"编译成功：{result.output} ({result.bytes_written} bytes, {result.target}, {'GUI' if windows_gui else 'Console'})")
    return result.output


if __name__ == "__main__":
    print('Qunorene Native Compiler')
    args = sys.argv[1:]
    if not args or "-h" in args or "--help" in args:
        print("用法: python Compile.py <source.qu> [output.exe] [-w] [-r resource.res]")
        sys.exit(0 if args else 1)
    windows_gui = "-w" in args
    args = [a for a in args if a != "-w"]
    res_files = []
    positional = []
    i = 0
    while i < len(args):
        if args[i] in ("-r", "--res", "--resource"):
            if i + 1 >= len(args):
                print("错误：-r/--res 后必须指定 .res 文件")
                sys.exit(2)
            res_files.append(args[i + 1]); i += 2
        else:
            positional.append(args[i]); i += 1
    if len(positional) not in (1, 2):
        print("用法: python Compile.py <source.qu> [output.exe] [-w] [-r resource.res] [-r resource.res]")
        sys.exit(2)
    src = positional[0]
    out = positional[1] if len(positional) > 1 else str(Path(src).with_suffix(".exe"))
    try:
        resource_records = []
        for res_file in res_files:
            if Path(res_file).suffix.lower() != ".res":
                raise QCompileError(f"资源文件必须是 .res：{res_file}")
            resource_records.extend(parse_res_file(res_file))
        resources = build_resource_section(resource_records) if resource_records else None
        compile_q_file(src, out, windows_gui=windows_gui, resources=resources)
    except Exception as exc:
        print(f"Q 编译错误：{exc}")
        sys.exit(1)
