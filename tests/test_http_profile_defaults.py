"""测试 IDA GUI /config.html 的 IDA_MCP_PROFILE 默认配置与 Default 按钮逻辑。"""

import importlib
import sys
import types
from pathlib import Path


def _load_http_module(monkeypatch, *, is_gui: bool, stored_enabled: dict | None):
    saved_store: dict = {}
    if stored_enabled is not None:
        saved_store["enabled_tools"] = dict(stored_enabled)

    fake_ida_netnode = types.ModuleType("ida_netnode")

    class _FakeNetnode:
        def __init__(self, name, *_args):
            self.name = name

        def getblob(self, *_args):
            return None

        def setblob(self, *_args):
            pass

    fake_ida_netnode.netnode = _FakeNetnode

    fake_ida_kernwin = types.ModuleType("ida_kernwin")
    fake_ida_kernwin.is_idaq = lambda: is_gui

    fake_sync = types.ModuleType("ida_pro_mcp.ida_mcp.sync")
    fake_sync.idasync = lambda fn: fn

    class _FakeRegistry:
        def __init__(self, methods):
            self.methods = dict(methods)

    def _mk_tool(doc: str):
        def _fn():
            pass

        _fn.__doc__ = doc
        return _fn

    fake_tools = {
        "decompile": _mk_tool("Decompile function"),
        "disasm": _mk_tool("Disassemble function"),
        "make_signature": _mk_tool("Create signature"),
        "py_eval": _mk_tool("Eval Python"),
    }
    fake_server = types.SimpleNamespace(
        tools=_FakeRegistry(fake_tools),
        cors_allowed_origins=None,
        cors_localhost=lambda _o: True,
    )

    class _BaseHandler:
        def __init__(self, *_args, **_kwargs):
            pass

    fake_rpc = types.ModuleType("ida_pro_mcp.ida_mcp.rpc")
    fake_rpc.McpRpcRegistry = _FakeRegistry
    fake_rpc.McpHttpRequestHandler = _BaseHandler
    fake_rpc.MCP_SERVER = fake_server
    fake_rpc.MCP_UNSAFE = {"py_eval"}
    fake_rpc.get_cached_output = lambda _id: None

    # 避免触发 ida_mcp/__init__.py 导入真实 IDA 模块
    pkg = types.ModuleType("ida_pro_mcp.ida_mcp")
    pkg.__path__ = [str(Path(__file__).resolve().parents[1] / "src" / "ida_pro_mcp" / "ida_mcp")]

    monkeypatch.setitem(sys.modules, "ida_netnode", fake_ida_netnode)
    monkeypatch.setitem(sys.modules, "ida_kernwin", fake_ida_kernwin)
    monkeypatch.setitem(sys.modules, "ida_pro_mcp.ida_mcp", pkg)
    monkeypatch.setitem(sys.modules, "ida_pro_mcp.ida_mcp.sync", fake_sync)
    monkeypatch.setitem(sys.modules, "ida_pro_mcp.ida_mcp.rpc", fake_rpc)
    monkeypatch.delitem(sys.modules, "ida_pro_mcp.ida_mcp.profile", raising=False)
    monkeypatch.delitem(sys.modules, "ida_pro_mcp.ida_mcp.http", raising=False)

    # 先导入 http 之前 patch 掉 config_json_get/set 需通过模块加载后直接测函数
    mod = importlib.import_module("ida_pro_mcp.ida_mcp.http")

    def fake_get(key, default):
        if key in saved_store:
            return dict(saved_store[key])
        return default

    def fake_set(key, value):
        saved_store[key] = dict(value) if isinstance(value, dict) else value

    monkeypatch.setattr(mod, "config_json_get", fake_get)
    monkeypatch.setattr(mod, "config_json_set", fake_set)

    # 用 patch 后的 config_json_get 重跑一次初始化模拟
    fake_server.tools.methods = dict(fake_tools)
    mod.ORIGINAL_TOOLS = mod.handle_enabled_tools(fake_server.tools, "enabled_tools")
    return mod, fake_server, saved_store


def test_gui_new_idb_uses_env_profile_as_default(monkeypatch, tmp_path):
    profile = tmp_path / "custom.txt"
    profile.write_text("decompile\npy_eval\n", encoding="utf-8")
    monkeypatch.setenv("IDA_MCP_PROFILE", str(profile))

    mod, server, saved = _load_http_module(monkeypatch, is_gui=True, stored_enabled=None)

    assert set(server.tools.methods) == {"decompile", "py_eval"}
    # 未修改时不应主动落盘，保持跟随默认 profile
    assert "enabled_tools" not in saved


def test_gui_existing_idb_preserves_saved_tools_and_renders_default_option(monkeypatch, tmp_path):
    profile = tmp_path / "custom.txt"
    profile.write_text("decompile\n", encoding="utf-8")
    monkeypatch.setenv("IDA_MCP_PROFILE", str(profile))

    stored = {
        "decompile": True,
        "disasm": True,
        "make_signature": True,
        "py_eval": True,
    }
    mod, server, _ = _load_http_module(monkeypatch, is_gui=True, stored_enabled=stored)

    # 旧 IDB 已保存过配置，应保留原勾选状态
    assert set(server.tools.methods) == {"decompile", "disasm", "make_signature", "py_eval"}

    # 渲染 /config.html，验证 Default 按钮与 data-default 标记
    handler = object.__new__(mod.IdaMcpHttpRequestHandler)
    handler.mcp_server = server
    captured: list[tuple[int, str]] = []
    handler._send_html = lambda status, body: captured.append((status, body))

    handler._handle_config_get()

    assert len(captured) == 1
    status, html_body = captured[0]
    assert status == 200
    assert "setTools('default')" in html_body
    assert "mode === 'default'" in html_body
    assert "name='decompile' value='decompile' checked data-default data-tool" in html_body
    assert "name='make_signature' value='make_signature' checked data-tool" in html_body
    assert "name='make_signature' value='make_signature' checked data-default" not in html_body


def test_gui_without_env_profile_defaults_to_all(monkeypatch):
    monkeypatch.delenv("IDA_MCP_PROFILE", raising=False)
    mod, server, _ = _load_http_module(monkeypatch, is_gui=True, stored_enabled=None)

    assert set(server.tools.methods) == {"decompile", "disasm", "make_signature", "py_eval"}

    handler = object.__new__(mod.IdaMcpHttpRequestHandler)
    handler.mcp_server = server
    captured: list[tuple[int, str]] = []
    handler._send_html = lambda status, body: captured.append((status, body))
    handler._handle_config_get()

    _, html_body = captured[0]
    assert "IDA_MCP_PROFILE is not set" in html_body
    for name in ("decompile", "disasm", "make_signature"):
        assert f"name='{name}' value='{name}' checked data-default data-tool" in html_body


def test_headless_mode_does_not_pre_filter_tools_by_env_profile(monkeypatch, tmp_path):
    profile = tmp_path / "custom.txt"
    profile.write_text("decompile\n", encoding="utf-8")
    monkeypatch.setenv("IDA_MCP_PROFILE", str(profile))

    _, server, _ = _load_http_module(monkeypatch, is_gui=False, stored_enabled=None)
    assert set(server.tools.methods) == {"decompile", "disasm", "make_signature", "py_eval"}
