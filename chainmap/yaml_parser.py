"""Zero-dependency, line-tracking YAML subset parser tuned for GitHub Actions.

Why not regex? GitHub Actions workflows combine nested mappings, sequences of
mappings, flow collections (`[a, b]`, `{k: v}`), quotes, and multiline `run: |`
shell blocks. Regex scanning drifts easily across jobs and confuses comments
with real directives.

Each parsed value is wrapped in a `Node(value, line)` so every finding reports
the exact 1-based line number in the workflow file. Unsupported exotic YAML
features (anchors/aliases, complex tags) emit warnings rather than crashing or
silently fabricating results.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple


@dataclass
class YamlNode:
    """A parsed YAML value paired with its 1-based starting line number."""

    value: Any
    line: int

    def unwrap(self) -> Any:
        if isinstance(self.value, dict):
            return {k: v.unwrap() if isinstance(v, YamlNode) else v for k, v in self.value.items()}
        if isinstance(self.value, list):
            return [item.unwrap() if isinstance(item, YamlNode) else item for item in self.value]
        return self.value


def _strip_comment(line: str) -> str:
    """Strip an unquoted `# comment` while respecting single and double quotes."""
    in_single = False
    in_double = False
    i = 0
    length = len(line)
    while i < length:
        ch = line[i]
        if ch == "\\" and in_double and i + 1 < length:
            i += 2
            continue
        if ch == "'" and not in_double:
            # YAML escapes single quote inside single-quoted scalar as ''.
            if in_single and i + 1 < length and line[i + 1] == "'":
                i += 2
                continue
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if i == 0 or line[i - 1].isspace():
                return line[:i].rstrip()
        i += 1
    return line.rstrip()


def _split_top_level(text: str, sep: str = ",") -> List[str]:
    """Split a flow collection on `sep`, ignoring nested brackets and quotes."""
    parts: List[str] = []
    buf: List[str] = []
    depth_sq = 0
    depth_br = 0
    in_single = False
    in_double = False
    i = 0
    while i < len(text):
        ch = text[i]
        if ch == "\\" and in_double and i + 1 < len(text):
            buf.append(ch)
            buf.append(text[i + 1])
            i += 2
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif not in_single and not in_double:
            if ch == "[":
                depth_sq += 1
            elif ch == "]":
                depth_sq = max(0, depth_sq - 1)
            elif ch == "{":
                depth_br += 1
            elif ch == "}":
                depth_br = max(0, depth_br - 1)
            elif ch == sep and depth_sq == 0 and depth_br == 0:
                piece = "".join(buf).strip()
                if piece:
                    parts.append(piece)
                buf = []
                i += 1
                continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _split_key_value(text: str) -> Optional[Tuple[str, str]]:
    """Split `key: value` on the first unquoted colon followed by whitespace or EOL."""
    in_single = False
    in_double = False
    i = 0
    length = len(text)
    while i < length:
        ch = text[i]
        if ch == "\\" and in_double and i + 1 < length:
            i += 2
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == ":" and not in_single and not in_double:
            if i + 1 == length or text[i + 1].isspace():
                key = _unquote(text[:i].strip())
                val = text[i + 1 :].strip()
                return key, val
        i += 1
    return None


def _unquote(token: str) -> str:
    if len(token) >= 2 and token[0] == "'" and token[-1] == "'":
        return token[1:-1].replace("''", "'")
    if len(token) >= 2 and token[0] == '"' and token[-1] == '"':
        inner = token[1:-1]
        return (
            inner.replace('\\"', '"')
            .replace("\\n", "\n")
            .replace("\\t", "\t")
            .replace("\\\\", "\\")
        )
    return token


def _parse_scalar(token: str, line_no: int) -> YamlNode:
    token = token.strip()
    if token == "" or token in ("null", "Null", "NULL", "~"):
        return YamlNode(None, line_no)
    if token.startswith("[") and token.endswith("]"):
        inner = token[1:-1].strip()
        if not inner:
            return YamlNode([], line_no)
        items = [_parse_scalar(p, line_no) for p in _split_top_level(inner)]
        return YamlNode(items, line_no)
    if token.startswith("{") and token.endswith("}"):
        inner = token[1:-1].strip()
        mapping: Dict[str, YamlNode] = {}
        if inner:
            for pair in _split_top_level(inner):
                kv = _split_key_value(pair)
                if kv is None:
                    mapping[_unquote(pair)] = YamlNode(None, line_no)
                else:
                    k, v = kv
                    mapping[k] = _parse_scalar(v, line_no)
        return YamlNode(mapping, line_no)
    if (token.startswith('"') and token.endswith('"')) or (
        token.startswith("'") and token.endswith("'")
    ):
        return YamlNode(_unquote(token), line_no)
    low = token.lower()
    if low == "true":
        return YamlNode(True, line_no)
    if low == "false":
        return YamlNode(False, line_no)
    try:
        if token.startswith(("0x", "0X")):
            return YamlNode(int(token, 16), line_no)
        return YamlNode(int(token), line_no)
    except ValueError:
        pass
    try:
        return YamlNode(float(token), line_no)
    except ValueError:
        pass
    return YamlNode(token, line_no)


class _Parser:
    def __init__(self, text: str, path: str) -> None:
        self.raw_lines = text.splitlines()
        self.path = path
        self.warnings: List[str] = []
        self.items: List[Tuple[int, int, str]] = []  # (line_no, indent, stripped_content)
        self._preprocess()

    def _preprocess(self) -> None:
        for idx, raw in enumerate(self.raw_lines, start=1):
            expanded = raw.replace("\t", "  ")
            no_comment = _strip_comment(expanded)
            stripped = no_comment.strip()
            if not stripped or stripped == "---" or stripped == "...":
                continue
            indent = len(expanded) - len(expanded.lstrip(" "))
            self.items.append((idx, indent, stripped))

    def parse(self) -> Tuple[Optional[YamlNode], List[str]]:
        if not self.items:
            return YamlNode({}, 1), self.warnings
        node, _ = self._parse_block(0, self.items[0][1])
        return node, self.warnings

    def _read_block_scalar(self, raw_start_line: int, parent_indent: int, style: str) -> Tuple[str, int]:
        """Read a YAML literal (`|`) or folded (`>`) scalar straight from raw lines."""
        collected: List[str] = []
        content_indent: Optional[int] = None
        last_raw_line = raw_start_line

        for line_idx in range(raw_start_line, len(self.raw_lines)):
            raw = self.raw_lines[line_idx].replace("\t", "  ")
            if raw.strip() == "":
                collected.append("")
                last_raw_line = line_idx + 1
                continue
            ind = len(raw) - len(raw.lstrip(" "))
            if content_indent is None:
                if ind <= parent_indent:
                    break
                content_indent = ind
            elif ind < content_indent:
                break
            collected.append(raw[content_indent:])
            last_raw_line = line_idx + 1

        # Trim trailing empty lines if chomping is strip (`-`) or clip (default).
        while collected and collected[-1] == "":
            if style.endswith("+"):
                break
            collected.pop()

        if style.startswith(">"):
            # Fold single newlines into spaces, keep blank lines as paragraph breaks.
            paragraphs: List[str] = []
            buf: List[str] = []
            for ln in collected:
                if ln == "":
                    if buf:
                        paragraphs.append(" ".join(buf))
                        buf = []
                    paragraphs.append("")
                else:
                    buf.append(ln.strip())
            if buf:
                paragraphs.append(" ".join(buf))
            text = "\n".join(paragraphs)
        else:
            text = "\n".join(collected)

        return text, last_raw_line

    def _skip_past_line(self, idx: int, end_raw_line: int) -> int:
        while idx < len(self.items) and self.items[idx][0] <= end_raw_line:
            idx += 1
        return idx

    def _is_seq_item(self, content: str) -> bool:
        return content == "-" or content.startswith("- ")

    def _parse_block(self, idx: int, min_indent: int) -> Tuple[YamlNode, int]:
        if idx >= len(self.items):
            return YamlNode(None, 1), idx
        _, indent, content = self.items[idx]
        if self._is_seq_item(content):
            return self._parse_seq(idx, indent)
        return self._parse_map(idx, indent)

    def _parse_value(self, val_str: str, line_no: int, parent_indent: int, next_idx: int) -> Tuple[YamlNode, int]:
        if val_str in ("|", "|-", "|+", ">", ">-", ">+"):
            text, end_line = self._read_block_scalar(line_no, parent_indent, val_str)
            return YamlNode(text, line_no), self._skip_past_line(next_idx, end_line)
        if val_str.startswith(("&", "*")):
            self.warnings.append(f"{self.path}:{line_no}: YAML anchor/alias '{val_str}' not expanded")
            return YamlNode(val_str, line_no), next_idx
        if val_str != "":
            # Handle multi-line flow collection started on this line (`[a,\n b]`).
            if val_str.startswith("[") and not val_str.endswith("]"):
                joined = val_str
                idx = next_idx
                while idx < len(self.items) and not joined.endswith("]"):
                    joined = joined + " " + self.items[idx][2]
                    idx += 1
                return _parse_scalar(joined, line_no), idx
            if val_str.startswith("{") and not val_str.endswith("}"):
                joined = val_str
                idx = next_idx
                while idx < len(self.items) and not joined.endswith("}"):
                    joined = joined + " " + self.items[idx][2]
                    idx += 1
                return _parse_scalar(joined, line_no), idx
            return _parse_scalar(val_str, line_no), next_idx

        # Empty value: child block follows if indented deeper (or same-indent sequence).
        if next_idx < len(self.items):
            _, next_indent, next_content = self.items[next_idx]
            if next_indent > parent_indent:
                return self._parse_block(next_idx, next_indent)
            if next_indent == parent_indent and self._is_seq_item(next_content):
                return self._parse_seq(next_idx, next_indent)
        return YamlNode(None, line_no), next_idx

    def _parse_map(self, idx: int, map_indent: int) -> Tuple[YamlNode, int]:
        start_line = self.items[idx][0]
        mapping: Dict[str, YamlNode] = {}
        while idx < len(self.items):
            line_no, indent, content = self.items[idx]
            if indent < map_indent:
                break
            if indent > map_indent:
                # Unexpected extra indent; skip cleanly.
                self.warnings.append(f"{self.path}:{line_no}: unexpected indentation inside mapping")
                idx += 1
                continue
            if self._is_seq_item(content):
                break
            kv = _split_key_value(content)
            if kv is None:
                self.warnings.append(f"{self.path}:{line_no}: could not parse mapping entry '{content}'")
                idx += 1
                continue
            key, val_str = kv
            val_node, idx = self._parse_value(val_str, line_no, map_indent, idx + 1)
            mapping[key] = val_node
        return YamlNode(mapping, start_line), idx

    def _parse_seq(self, idx: int, seq_indent: int) -> Tuple[YamlNode, int]:
        start_line = self.items[idx][0]
        seq: List[YamlNode] = []
        while idx < len(self.items):
            line_no, indent, content = self.items[idx]
            if indent < seq_indent or not self._is_seq_item(content):
                break
            if indent > seq_indent:
                break
            after_dash = content[1:].strip() if len(content) > 1 else ""
            if not after_dash:
                if idx + 1 < len(self.items) and self.items[idx + 1][1] > seq_indent:
                    item_node, idx = self._parse_block(idx + 1, self.items[idx + 1][1])
                else:
                    item_node = YamlNode(None, line_no)
                    idx += 1
                seq.append(item_node)
                continue

            kv = _split_key_value(after_dash)
            if kv is not None and not after_dash.startswith(("{", "[", '"', "'")):
                # Inline mapping inside sequence: `- uses: actions/checkout@v4`
                first_key, first_val = kv
                item_indent = seq_indent + 2
                item_map: Dict[str, YamlNode] = {}
                val_node, idx = self._parse_value(first_val, line_no, item_indent, idx + 1)
                item_map[first_key] = val_node
                # Read remaining keys belonging to this same sequence item.
                while idx < len(self.items):
                    n_line, n_indent, n_content = self.items[idx]
                    if n_indent <= seq_indent:
                        break
                    if n_indent > item_indent:
                        self.warnings.append(f"{self.path}:{n_line}: unexpected indentation inside sequence map")
                        idx += 1
                        continue
                    if self._is_seq_item(n_content):
                        break
                    n_kv = _split_key_value(n_content)
                    if n_kv is None:
                        idx += 1
                        continue
                    nk, nv = n_kv
                    nv_node, idx = self._parse_value(nv, n_line, n_indent, idx + 1)
                    item_map[nk] = nv_node
                seq.append(YamlNode(item_map, line_no))
            else:
                item_node, idx = self._parse_value(after_dash, line_no, seq_indent + 2, idx + 1)
                seq.append(item_node)
        return YamlNode(seq, start_line), idx


def parse_yaml(text: str, path: str = "<string>") -> Tuple[YamlNode, List[str]]:
    """Parse a GitHub Actions YAML document, preserving 1-based line numbers."""
    node, warnings = _Parser(text, path).parse()
    return node if node is not None else YamlNode({}, 1), warnings
