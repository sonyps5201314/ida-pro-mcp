"""纯文本无转义格式化器与 supervisor 集成测试。"""

import json
from pathlib import Path

from ida_pro_mcp import idalib_supervisor as supmod
from ida_pro_mcp.plain_text import (
    format_decompile,
    format_disasm,
    format_plain_text_rpc_response,
    format_python_exec,
    format_search_text,
    strip_plain_text_output_schema,
)


def test_format_decompile_preserves_raw_code_and_refs():
    code = 'int __fastcall main()\n{\n  printf("路径: C:\\\\test\\n");\n  return 0;\n}'
    rendered = format_decompile(
        {
            "addr": "0x140001000",
            "code": code,
            "line_count": 5,
            "total_lines": 5,
            "truncated": False,
            "cursor": {"done": True},
            "refs": [
                {"addr": "0x140002000", "name": "printf"},
                {"addr": "0x140003000", "name": "aPath", "string": "路径: C:\\test\n"},
            ],
            "refs_truncated": True,
        }
    )

    assert rendered is not None
    assert rendered.startswith("```c\n")
    assert rendered.endswith("\n```")
    assert "// decompile 0x140001000 | lines 1-5/5 | done\n" in rendered
    assert code in rendered
    assert '\\"' not in rendered
    assert "// refs (2) (truncated):" in rendered
    assert '// 0x140002000 printf' in rendered
    assert '// 0x140003000 aPath "路径: C:\\test\\n"' in rendered


def test_format_decompile_pagination_and_error():
    page = format_decompile(
        {
            "addr": "0x1000",
            "code": "line11\nline12",
            "line_count": 2,
            "total_lines": 20,
            "truncated": True,
            "cursor": {"next": 12},
        }
    )
    assert page is not None
    assert page.startswith("```c\n// decompile 0x1000 | lines 11-12/20 | next_offset=12\n")
    assert page.endswith("\n```")

    err = format_decompile(
        {"addr": "0x1000", "code": None, "error": "Not a function", "cursor": {"done": True}}
    )
    assert err == "```text\nError decompiling 0x1000: Not a function\n```"


def test_format_disasm_preserves_ignore_micro_comments_and_refs():
    rendered = format_disasm(
        {
            "addr": "0x140001000",
            "instruction_count": 2,
            "total_instructions": 10,
            "cursor": {"next": 2},
            "asm": {
                "name": "main",
                "start_ea": "0x140001000",
                "segment": ".text",
                "return_type": "int",
                "arguments": [{"name": "argc", "type": "int"}],
                "stack_frame": [
                    {"name": "var_8", "offset": "-0x8", "size": "8", "type": "__int64"}
                ],
                "lines": [
                    {
                        "addr": "140001000",
                        "label": "main",
                        "instruction": "push rbp",
                        "ignore_micro": "prolog",
                        "comments": ["[ida-mcp: restore ignore_micro to prolog]"],
                    },
                    {
                        "addr": "140001001",
                        "instruction": 'lea rcx, aHello ; "hello"',
                        "refs": [{"addr": "0x140003000", "name": "aHello", "string": "hello"}],
                    },
                ],
            },
        }
    )

    assert rendered is not None
    assert rendered.startswith("```asm\n")
    assert rendered.endswith("\n```")
    assert "; disasm main (0x140001000) | seg=.text | instructions=2/10 | next_offset=2" in rendered
    assert "; prototype: int (int argc)" in rendered
    assert "; stack_frame: var_8 (-0x8, size=8, __int64)" in rendered
    assert "main:" in rendered
    assert "140001000  push rbp  [SKIP:prolog]  ; [ida-mcp: restore ignore_micro to prolog]" in rendered
    assert '140001001  lea rcx, aHello ; "hello"  ; refs: 0x140003000 aHello "hello"' in rendered


def test_format_python_exec_variants():
    assert format_python_exec({"result": "", "stdout": "hello\nworld\n", "stderr": ""}) == "```text\nhello\nworld\n```"
    assert format_python_exec({"result": "42", "stdout": "", "stderr": ""}) == "```text\n42\n```"
    assert format_python_exec({"result": "", "stdout": "", "stderr": "Boom\n"}) == "```text\n[stderr]\nBoom\n```"
    assert format_python_exec({"result": "", "stdout": "", "stderr": ""}) == "```text\n(no output)\n```"

    both = format_python_exec({"result": "ok", "stdout": "line1\n", "stderr": "warn\n"})
    assert both == "```text\n[stdout]\nline1\n\n[result]\nok\n\n[stderr]\nwarn\n```"


def test_code_fence_expands_for_embedded_backticks_and_preserves_angle_brackets():
    tb = '  File "<string>", line 5, in <module>\n```triple```'
    rendered = format_python_exec({"result": "", "stdout": "", "stderr": tb})
    assert rendered == f"````text\n[stderr]\n{tb}\n````"


def test_format_search_text():
    rendered = format_search_text(
        {
            "n": 1,
            "cursor": {"done": True},
            "hits": [
                {
                    "addr": "0x140001020",
                    "function": "main",
                    "segment": ".text",
                    "matches": [{"kind": "disasm", "text": 'mov rax, "abc"'}],
                }
            ],
        }
    )
    assert rendered is not None
    assert rendered.startswith("```text\n")
    assert rendered.endswith("\n```")
    assert "// search_text | hits=1 | done" in rendered
    assert '0x140001020 [main @ .text]  disasm: mov rax, "abc"' in rendered


def test_format_plain_text_rpc_response_strips_structured_and_preserves_extra():
    rpc = {
        "jsonrpc": "2.0",
        "id": 7,
        "result": {
            "content": [
                {"type": "text", "text": '{"addr":"0x1000","code":"a\\nb"}'},
                {"type": "text", "text": "Output truncated. Run: curl ..."},
            ],
            "structuredContent": {
                "addr": "0x1000",
                "code": 'a\n"b"',
                "line_count": 2,
                "total_lines": 2,
                "truncated": False,
                "cursor": {"done": True},
            },
            "_meta": {"ida_mcp": {"output_truncated": True}},
            "isError": False,
        },
    }
    formatted = format_plain_text_rpc_response("decompile", rpc)
    assert formatted is not None
    res = formatted["result"]
    assert "structuredContent" not in res
    assert res["_meta"] == {"ida_mcp": {"output_truncated": True}}
    assert len(res["content"]) == 2
    assert 'a\n"b"' in res["content"][0]["text"]
    assert res["content"][1]["text"] == "Output truncated. Run: curl ..."


def test_strip_plain_text_output_schema_only_targets_formatted_tools():
    decomp = {"name": "decompile", "inputSchema": {}, "outputSchema": {"type": "object"}}
    other = {"name": "lookup_funcs", "inputSchema": {}, "outputSchema": {"type": "object"}}
    assert "outputSchema" not in strip_plain_text_output_schema(decomp)
    assert "outputSchema" in strip_plain_text_output_schema(other)


def test_supervisor_plain_text_mode_strips_schema_and_formats_calls(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"x")

    class _PlainTextFakeSupervisor(supmod.IdalibSupervisor):
        def __init__(self):
            super().__init__(supmod.McpServer("test"), plain_text=True)

        def _spawn_worker(self):
            class _Proc:
                pid = 1
                returncode = None
                def poll(self): return self.returncode
                def terminate(self): self.returncode = 0
                def wait(self, timeout=None): return 0
                def kill(self): self.returncode = -9

            return supmod.WorkerSession(
                session_id="__schema__",
                input_path="",
                filename="",
                host="127.0.0.1",
                port=1,
                process=_Proc(),
            )

        def _session_is_reachable(self, session):
            return True

        def _probe_session_health(self, session, *, tcp_timeout=None, rpc_timeout=None):
            return {"reachable": True, "state": "ok"}

        def _worker_rpc(self, worker, payload, *, timeout=None):
            method = payload.get("method")
            if method == "tools/list":
                return {
                    "jsonrpc": "2.0",
                    "id": payload.get("id"),
                    "result": {
                        "tools": [
                            {
                                "name": "decompile",
                                "inputSchema": {"type": "object", "properties": {}},
                                "outputSchema": {"type": "object"},
                            },
                            {
                                "name": "lookup_funcs",
                                "inputSchema": {"type": "object", "properties": {}},
                                "outputSchema": {"type": "object"},
                            },
                        ]
                    },
                }
            return {
                "jsonrpc": "2.0",
                "id": payload.get("id"),
                "result": {
                    "content": [{"type": "text", "text": "{}"}],
                    "structuredContent": {
                        "addr": "0x1000",
                        "code": 'int f() { return puts("你好"); }',
                        "line_count": 1,
                        "total_lines": 1,
                        "truncated": False,
                        "cursor": {"done": True},
                    },
                    "isError": False,
                },
            }

    sup = _PlainTextFakeSupervisor()
    tools = {t["name"]: t for t in sup.worker_tools()}
    assert "outputSchema" not in tools["decompile"]
    assert "outputSchema" in tools["lookup_funcs"]

    with sup._lock:
        sup._register_session_locked(
            supmod.WorkerSession(
                session_id="s1",
                input_path=str(sample),
                filename="sample.bin",
                host="127.0.0.1",
                port=1,
            ),
            str(sample),
        )

    old_sup = supmod.supervisor
    supmod.supervisor = sup
    try:
        rpc_resp = supmod._handle_tools_call(
            {
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {"name": "decompile", "arguments": {"addr": "0x1000", "database": "s1"}},
            }
        )
    finally:
        supmod.supervisor = old_sup

    assert rpc_resp is not None
    res = rpc_resp["result"]
    assert "structuredContent" not in res
    assert 'int f() { return puts("你好"); }' in res["content"][0]["text"]


def test_zeromcp_ensure_ascii_false_for_chinese():
    srv = supmod.McpServer("test-unicode")

    @srv.tool
    def echo_cn() -> dict:
        return {"msg": "中文测试"}

    resp = srv._mcp_tools_call("echo_cn", {})
    text = resp["content"][0]["text"]
    assert "中文测试" in text
    assert "\\u" not in text
    assert json.loads(text) == {"msg": "中文测试"}
