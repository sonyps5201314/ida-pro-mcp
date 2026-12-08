"""将高文本密度 MCP 工具的结构化输出渲染为无转义纯文本。

该模块不依赖 IDA/IDAPython，可在 supervisor 边界直接将 worker 返回的
``structuredContent`` 转为原生纯文本 ``content`` 并移除 ``structuredContent``，
避免反编译伪代码、汇编列表、Python stdout 等在喂给 LLM 时经历冗余的 JSON 字符串转义。
"""

from __future__ import annotations

import copy
import re
from typing import Any, Callable


def _wrap_code_fence(text: str, lang: str = "") -> str:
    """用动态长度的 Markdown 围栏代码块包裹文本，避免前端 Markdown 渲染时吞掉换行、缩进或 <tag>。"""
    body = text.replace("\r\n", "\n").rstrip("\n")
    max_ticks = max((len(m.group(0)) for m in re.finditer(r"`+", body)), default=0)
    fence = "`" * max(3, max_ticks + 1)
    return f"{fence}{lang}\n{body}\n{fence}"


def _format_ref(ref: dict[str, Any]) -> str:
    addr = ref.get("addr", "")
    name = ref.get("name", "")
    parts = [p for p in (addr, name) if p]
    text = " ".join(parts)
    string_val = ref.get("string")
    if isinstance(string_val, str) and string_val != "":
        single_line = string_val.replace("\r", "\\r").replace("\n", "\\n")
        text = f'{text} "{single_line}"' if text else f'"{single_line}"'
    return text


def format_decompile(data: dict[str, Any]) -> str | None:
    addr = str(data.get("addr") or "")
    error = data.get("error")
    code = data.get("code")
    if code is None:
        if error:
            return _wrap_code_fence(f"Error decompiling {addr}: {error}", "text")
        return _wrap_code_fence(f"No pseudocode returned for {addr}.", "text")

    line_count = data.get("line_count")
    total_lines = data.get("total_lines")
    truncated = bool(data.get("truncated"))
    cursor = data.get("cursor") or {}

    header_parts = [f"// decompile {addr}"]
    if isinstance(line_count, int) and isinstance(total_lines, int):
        next_offset = cursor.get("next")
        if isinstance(next_offset, int):
            start_line = max(1, next_offset - line_count + 1)
            end_line = next_offset
        elif truncated:
            end_line = total_lines
            start_line = max(1, total_lines - line_count + 1)
        else:
            start_line = 1
            end_line = line_count
        header_parts.append(f"lines {start_line}-{end_line}/{total_lines}")

    if isinstance(cursor.get("next"), int):
        header_parts.append(f"next_offset={cursor['next']}")
    elif cursor.get("done"):
        header_parts.append("done")

    sections = [" | ".join(header_parts) + "\n" + str(code)]

    refs = data.get("refs")
    if isinstance(refs, list) and refs:
        refs_header = f"// refs ({len(refs)})"
        if data.get("refs_truncated"):
            refs_header += " (truncated)"
        ref_lines = [f"// {_format_ref(r)}" for r in refs if isinstance(r, dict)]
        if ref_lines:
            sections.append(refs_header + ":\n" + "\n".join(ref_lines))

    return _wrap_code_fence("\n\n".join(sections), "c")


def format_disasm(data: dict[str, Any]) -> str | None:
    addr = str(data.get("addr") or "")
    error = data.get("error")
    asm = data.get("asm")
    if not isinstance(asm, dict):
        if error:
            return _wrap_code_fence(f"Error disassembling {addr}: {error}", "text")
        return _wrap_code_fence(f"No disassembly returned for {addr}.", "text")

    name = asm.get("name") or addr
    start_ea = asm.get("start_ea") or addr
    segment = asm.get("segment")
    insn_count = data.get("instruction_count")
    total_insns = data.get("total_instructions")
    cursor = data.get("cursor") or {}

    header_parts = [f"; disasm {name} ({start_ea})"]
    if segment:
        header_parts.append(f"seg={segment}")
    if isinstance(insn_count, int):
        if isinstance(total_insns, int):
            header_parts.append(f"instructions={insn_count}/{total_insns}")
        else:
            header_parts.append(f"instructions={insn_count}")
    if isinstance(cursor.get("next"), int):
        header_parts.append(f"next_offset={cursor['next']}")
    elif cursor.get("done"):
        header_parts.append("done")

    out_lines = [" | ".join(header_parts)]

    ret_type = asm.get("return_type")
    arguments = asm.get("arguments")
    if ret_type or arguments is not None:
        args_str = ", ".join(
            f"{a.get('type', '')} {a.get('name', '')}".strip()
            for a in (arguments or [])
            if isinstance(a, dict)
        )
        out_lines.append(f"; prototype: {ret_type or ''} ({args_str})".rstrip())

    stack_frame = asm.get("stack_frame")
    if isinstance(stack_frame, list) and stack_frame:
        vars_desc = []
        for var in stack_frame:
            if not isinstance(var, dict):
                continue
            v_name = var.get("name", "")
            v_off = var.get("offset", "")
            v_size = var.get("size", "")
            v_type = var.get("type", "")
            detail = ", ".join(p for p in (v_off, f"size={v_size}" if v_size else "", v_type) if p)
            vars_desc.append(f"{v_name} ({detail})" if detail else v_name)
        if vars_desc:
            out_lines.append("; stack_frame: " + ", ".join(vars_desc))

    for item in asm.get("lines") or []:
        if not isinstance(item, dict):
            continue
        label = item.get("label")
        if label:
            out_lines.append(f"{label}:")

        line_addr = str(item.get("addr") or "")
        insn = str(item.get("instruction") or "")
        line = f"{line_addr}  {insn}" if line_addr else insn

        ignore_micro = item.get("ignore_micro")
        if ignore_micro:
            line += f"  [SKIP:{ignore_micro}]"

        annotations: list[str] = []
        comments = item.get("comments")
        if isinstance(comments, list) and comments:
            annotations.extend(str(c) for c in comments if c)
        refs = item.get("refs")
        if isinstance(refs, list) and refs:
            ref_texts = [_format_ref(r) for r in refs if isinstance(r, dict)]
            ref_texts = [t for t in ref_texts if t]
            if ref_texts:
                annotations.append("refs: " + ", ".join(ref_texts))

        if annotations:
            line += "  ; " + " | ".join(annotations)
        out_lines.append(line)

    return _wrap_code_fence("\n".join(out_lines), "asm")


def format_python_exec(data: dict[str, Any]) -> str | None:
    stdout = data.get("stdout") or ""
    result = data.get("result") or ""
    stderr = data.get("stderr") or ""

    non_empty = [
        (label, str(val))
        for label, val in (("stdout", stdout), ("result", result), ("stderr", stderr))
        if val
    ]
    if not non_empty:
        return _wrap_code_fence("(no output)", "text")
    if len(non_empty) == 1:
        label, val = non_empty[0]
        if label == "stderr":
            return _wrap_code_fence(f"[stderr]\n{val.rstrip()}", "text")
        return _wrap_code_fence(val.rstrip("\n"), "text")

    return _wrap_code_fence(
        "\n\n".join(f"[{label}]\n{val.rstrip()}" for label, val in non_empty), "text"
    )


def format_search_text(data: dict[str, Any]) -> str | None:
    error = data.get("error")
    if error:
        return _wrap_code_fence(f"Error in search_text: {error}", "text")

    hits = data.get("hits") or []
    count = data.get("n", len(hits))
    cursor = data.get("cursor") or {}

    header_parts = [f"// search_text | hits={count}"]
    if cursor.get("next") is not None:
        header_parts.append(f"next={cursor['next']}")
    if cursor.get("cancelled"):
        header_parts.append("cancelled")
    elif cursor.get("done"):
        header_parts.append("done")

    out_lines = [" | ".join(header_parts)]
    for hit in hits:
        if not isinstance(hit, dict):
            continue
        addr = str(hit.get("addr") or "")
        loc_parts = [p for p in (hit.get("function"), hit.get("segment")) if p]
        loc = f" [{' @ '.join(loc_parts)}]" if loc_parts else ""
        matches = [m for m in (hit.get("matches") or []) if isinstance(m, dict)]
        if len(matches) == 1:
            m = matches[0]
            kind = m.get("kind", "")
            text = m.get("text", "")
            prefix = f"{kind}: " if kind else ""
            out_lines.append(f"{addr}{loc}  {prefix}{text}")
        else:
            out_lines.append(f"{addr}{loc}:")
            for m in matches:
                kind = m.get("kind", "")
                text = m.get("text", "")
                prefix = f"{kind}: " if kind else ""
                out_lines.append(f"  {prefix}{text}")

    return _wrap_code_fence("\n".join(out_lines), "text")


PLAIN_TEXT_FORMATTERS: dict[str, Callable[[dict[str, Any]], str | None]] = {
    "decompile": format_decompile,
    "disasm": format_disasm,
    "py_eval": format_python_exec,
    "py_exec_file": format_python_exec,
    "search_text": format_search_text,
}


def is_plain_text_tool(tool_name: str | None) -> bool:
    return bool(tool_name and tool_name in PLAIN_TEXT_FORMATTERS)


def strip_plain_text_output_schema(tool_schema: dict[str, Any]) -> dict[str, Any]:
    if not is_plain_text_tool(tool_schema.get("name")):
        return tool_schema
    if "outputSchema" not in tool_schema:
        return tool_schema
    updated = dict(tool_schema)
    updated.pop("outputSchema", None)
    return updated


def format_plain_text_tool_result(
    tool_name: str, tool_result: dict[str, Any]
) -> dict[str, Any]:
    """将 MCP CallToolResult 改写为无转义纯文本 content 并移除 structuredContent。"""
    formatter = PLAIN_TEXT_FORMATTERS.get(tool_name)
    if formatter is None or tool_result.get("isError"):
        return tool_result

    structured = tool_result.get("structuredContent")
    if not isinstance(structured, dict):
        return tool_result

    rendered = formatter(structured)
    if rendered is None:
        return tool_result

    extra_content: list[dict[str, Any]] = []
    orig_content = tool_result.get("content")
    if isinstance(orig_content, list) and len(orig_content) > 1:
        extra_content = copy.deepcopy(orig_content[1:])

    updated = {
        k: v
        for k, v in tool_result.items()
        if k not in ("content", "structuredContent")
    }
    updated["content"] = [{"type": "text", "text": rendered}, *extra_content]
    return updated


def format_plain_text_rpc_response(
    tool_name: str, response: dict[str, Any] | None
) -> dict[str, Any] | None:
    if not isinstance(response, dict) or "error" in response:
        return response
    result = response.get("result")
    if not isinstance(result, dict):
        return response
    formatted = format_plain_text_tool_result(tool_name, result)
    if formatted is result:
        return response
    updated = dict(response)
    updated["result"] = formatted
    return updated
