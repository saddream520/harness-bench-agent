from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable


CONNECTORS_DIRS_ENV = "HB_CONNECTORS_DIRS"
CONNECTORS_ENV = "HB_CONNECTORS"
CONNECTOR_NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{0,47}$")
CONNECTOR_VERSION_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z._+-]{0,31}$")
TOOL_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,47}$")
MAX_CONNECTORS = 32
MAX_CONNECTOR_MANIFEST_BYTES = 256 * 1024


class ConnectorError(RuntimeError):
    """A local connector manifest or entrypoint could not be used."""


def _one_line(value: Any, label: str, *, max_length: int = 300) -> str:
    if not isinstance(value, str):
        raise ConnectorError(f"{label} 必须是字符串")
    text = " ".join(value.split())
    if not text:
        raise ConnectorError(f"{label} 不能为空")
    if len(text) > max_length:
        raise ConnectorError(f"{label} 不能超过 {max_length} 个字符")
    return text


def _permissions(value: Any) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise ConnectorError("permissions 必须是字符串列表")
    result: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip() or len(item.strip()) > 64:
            raise ConnectorError("permissions 中每一项必须是 1-64 字符的非空字符串")
        result.append(item.strip())
    return tuple(sorted(set(result)))


def _inside(path: Path, root: Path) -> Path:
    resolved = path.resolve()
    try:
        resolved.relative_to(root.resolve())
    except ValueError as exc:
        raise ConnectorError(f"路径超出 connector 目录: {path.name}") from exc
    return resolved


def _tool_schema(
    schema: Any,
    connector_name: str,
) -> tuple[dict[str, Any], str]:
    if not isinstance(schema, dict):
        raise ConnectorError(f"connector {connector_name} 的 tool schema 必须是对象")
    if schema.get("type") != "function":
        raise ConnectorError(f"connector {connector_name} 的 tool schema type 必须是 function")
    function = schema.get("function")
    if not isinstance(function, dict):
        raise ConnectorError(f"connector {connector_name} 缺少 function")
    name = function.get("name")
    if not isinstance(name, str) or not TOOL_NAME_RE.fullmatch(name):
        raise ConnectorError(
            f"connector {connector_name} 的工具名必须是 1-48 位小写字母、数字或下划线"
        )
    function_description = function.get("description")
    if not isinstance(function_description, str) or not function_description.strip():
        raise ConnectorError(f"connector {connector_name} 的工具 {name} 缺少 description")
    parameters = function.get("parameters")
    if not isinstance(parameters, dict) or parameters.get("type") != "object":
        raise ConnectorError(
            f"connector {connector_name} 的工具 {name} parameters 必须是 object schema"
        )
    if not isinstance(parameters.get("properties", {}), dict):
        raise ConnectorError(
            f"connector {connector_name} 的工具 {name} properties 必须是对象"
        )
    return copy.deepcopy(schema), name


@dataclass(frozen=True)
class ConnectorManifest:
    name: str
    version: str
    description: str
    permissions: tuple[str, ...]
    entrypoint: Path
    tools: tuple[dict[str, Any], ...]
    root: Path

    def tool_names(self) -> tuple[str, ...]:
        return tuple(
            str(schema["function"]["name"])
            for schema in self.tools
        )

    def tool_schemas(self) -> list[dict[str, Any]]:
        return [copy.deepcopy(schema) for schema in self.tools]

    def metadata(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "permissions": list(self.permissions),
            "tool_names": list(self.tool_names()),
        }


@dataclass
class LoadedConnector:
    manifest: ConnectorManifest
    module: Any

    def call_tool(self, name: str, arguments: dict[str, Any]) -> str:
        if name not in self.manifest.tool_names():
            raise ConnectorError(
                f"connector {self.manifest.name} 没有工具 {name}"
            )
        call = getattr(self.module, "call_tool", None)
        if not callable(call):
            raise ConnectorError(
                f"connector {self.manifest.name} 的入口缺少 call_tool(tool, arguments)"
            )
        try:
            result = call(name, arguments)
        except Exception as exc:
            raise ConnectorError(
                f"connector {self.manifest.name} 工具 {name} 执行失败: "
                f"{type(exc).__name__}: {exc}"
            ) from exc
        if isinstance(result, str):
            return result
        try:
            return json.dumps(result, ensure_ascii=False, separators=(",", ":"))
        except (TypeError, ValueError):
            return str(result)


def _parse_connector(directory: Path) -> ConnectorManifest:
    manifest_path = _inside(directory / "connector.json", directory)
    if not manifest_path.is_file():
        raise ConnectorError("connector.json 不是文件")
    try:
        if manifest_path.stat().st_size > MAX_CONNECTOR_MANIFEST_BYTES:
            raise ConnectorError("connector.json 过大")
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except ConnectorError:
        raise
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ConnectorError(f"connector.json 无法读取为 JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ConnectorError("connector.json 顶层必须是对象")
    name = data.get("name")
    if not isinstance(name, str) or not CONNECTOR_NAME_RE.fullmatch(name):
        raise ConnectorError(
            "name 必须是 1-48 位小写字母、数字、下划线或连字符"
        )
    if name != directory.name:
        raise ConnectorError("name 必须与 connector 目录名一致")
    version = data.get("version")
    if not isinstance(version, str) or not CONNECTOR_VERSION_RE.fullmatch(version):
        raise ConnectorError("version 格式无效")
    description = _one_line(data.get("description"), "description")
    permissions = _permissions(data.get("permissions"))
    entrypoint_value = data.get("entrypoint")
    if not isinstance(entrypoint_value, str) or not entrypoint_value.strip():
        raise ConnectorError("entrypoint 必须是非空相对路径")
    entrypoint_rel = Path(entrypoint_value.strip())
    if entrypoint_rel.is_absolute() or entrypoint_rel.drive:
        raise ConnectorError("entrypoint 必须是 connector 目录内的相对路径")
    entrypoint = _inside(directory / entrypoint_rel, directory)
    if entrypoint.suffix.lower() != ".py" or not entrypoint.is_file():
        raise ConnectorError("entrypoint 必须是 connector 目录内的 .py 文件")
    raw_tools = data.get("tools")
    if not isinstance(raw_tools, list) or not raw_tools:
        raise ConnectorError("tools 必须是非空列表")
    tools: list[dict[str, Any]] = []
    names: set[str] = set()
    for item in raw_tools:
        schema, tool_name = _tool_schema(item, name)
        if tool_name in names:
            raise ConnectorError(f"connector {name} 的 tool 名称重复: {tool_name}")
        names.add(tool_name)
        tools.append(schema)
    return ConnectorManifest(
        name=name,
        version=version,
        description=description,
        permissions=permissions,
        entrypoint=entrypoint,
        tools=tuple(tools),
        root=directory,
    )


def discover_connector_manifests(
    roots: Iterable[str | Path],
) -> tuple[dict[str, ConnectorManifest], list[str]]:
    """Read connector manifests only; never import connector entrypoints here."""
    found: dict[str, ConnectorManifest] = {}
    errors: list[str] = []
    seen_roots: set[Path] = set()
    for raw in roots:
        try:
            root = Path(raw).expanduser().resolve()
        except (OSError, RuntimeError, ValueError) as exc:
            errors.append(f"connector 目录无效 {raw!s}: {exc}")
            continue
        if root in seen_roots:
            continue
        seen_roots.add(root)
        if not root.is_dir():
            errors.append(f"connector 目录不存在或不是目录: {root}")
            continue
        try:
            children = sorted(
                root.iterdir(), key=lambda item: item.name.lower()
            )
        except OSError as exc:
            errors.append(f"无法扫描 connector 目录 {root}: {exc}")
            continue
        for child in children:
            try:
                if not child.is_dir() or not (child / "connector.json").is_file():
                    continue
                directory = _inside(child, root)
                if not directory.is_dir():
                    continue
                manifest = _parse_connector(directory)
            except (OSError, RuntimeError, ValueError, ConnectorError) as exc:
                errors.append(f"connector 目录 {child.name} 无效: {exc}")
                continue
            if manifest.name in found:
                errors.append(f"connector 名称重复，已忽略: {manifest.name}")
                continue
            if len(found) >= MAX_CONNECTORS:
                errors.append(
                    f"connector 数量超过上限 {MAX_CONNECTORS}，后续目录已忽略"
                )
                break
            found[manifest.name] = manifest
    return found, errors


def _load_entrypoint(manifest: ConnectorManifest) -> Any:
    digest = hashlib.sha1(
        str(manifest.entrypoint).encode("utf-8")
    ).hexdigest()[:12]
    module_name = f"_hb_connector_{manifest.name}_{digest}"
    module = sys.modules.get(module_name)
    if module is not None:
        return module
    spec = importlib.util.spec_from_file_location(
        module_name, manifest.entrypoint
    )
    if spec is None or spec.loader is None:
        raise ConnectorError(
            f"无法加载 connector {manifest.name} 的入口: {manifest.entrypoint.name}"
        )
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    root_text = str(manifest.root)
    sys.path.insert(0, root_text)
    try:
        spec.loader.exec_module(module)
    except Exception as exc:
        sys.modules.pop(module_name, None)
        raise ConnectorError(
            f"connector {manifest.name} 入口导入失败: "
            f"{type(exc).__name__}: {exc}"
        ) from exc
    finally:
        try:
            sys.path.remove(root_text)
        except ValueError:
            pass
    if not callable(getattr(module, "call_tool", None)):
        sys.modules.pop(module_name, None)
        raise ConnectorError(
            f"connector {manifest.name} 入口缺少 call_tool(tool, arguments)"
        )
    return module


class ConnectorRegistry:
    """Explicitly enabled local connectors; nothing is imported at discovery."""

    def __init__(
        self,
        connectors: Iterable[LoadedConnector] = (),
        errors: Iterable[str] = (),
    ) -> None:
        self._connectors: dict[str, LoadedConnector] = {
            connector.manifest.name: connector for connector in connectors
        }
        self.errors: list[str] = list(errors)

    @classmethod
    def from_environment(
        cls,
        extra_roots: Iterable[str | Path] = (),
    ) -> "ConnectorRegistry":
        roots: list[Path] = []
        configured_dirs = os.environ.get(CONNECTORS_DIRS_ENV, "")
        for part in configured_dirs.split(os.pathsep):
            if part.strip():
                roots.append(Path(part.strip()))
        roots.extend(Path(item) for item in extra_roots)
        manifests, errors = discover_connector_manifests(roots)
        enabled: list[str] = []
        for part in os.environ.get(CONNECTORS_ENV, "").split(","):
            name = part.strip()
            if not name:
                continue
            if not CONNECTOR_NAME_RE.fullmatch(name):
                raise ConnectorError(f"HB_CONNECTORS 中的名称无效: {name}")
            if name not in enabled:
                enabled.append(name)
        loaded: list[LoadedConnector] = []
        tool_names: dict[str, str] = {}
        for name in enabled:
            manifest = manifests.get(name)
            if manifest is None:
                raise ConnectorError(f"未发现已启用的 connector: {name}")
            module = _load_entrypoint(manifest)
            for tool_name in manifest.tool_names():
                if tool_name in tool_names:
                    raise ConnectorError(
                        f"connector 工具名称冲突: {tool_name} 同时来自 "
                        f"{tool_names[tool_name]} 和 {name}"
                    )
                tool_names[tool_name] = name
            loaded.append(LoadedConnector(manifest, module))
        return cls(loaded, errors)

    def connector_names(self) -> tuple[str, ...]:
        return tuple(sorted(self._connectors))

    def has_connectors(self) -> bool:
        return bool(self._connectors)

    def manifest(self) -> list[dict[str, Any]]:
        return [
            self._connectors[name].manifest.metadata()
            for name in sorted(self._connectors)
        ]

    def tool_schemas(self) -> list[dict[str, Any]]:
        schemas: list[dict[str, Any]] = []
        for name in sorted(self._connectors):
            schemas.extend(self._connectors[name].manifest.tool_schemas())
        return schemas

    def tool_names(self) -> tuple[str, ...]:
        return tuple(
            sorted(
                tool_name
                for connector in self._connectors.values()
                for tool_name in connector.manifest.tool_names()
            )
        )

    def call_tool(self, tool_name: str, arguments: dict[str, Any]) -> str:
        for connector in self._connectors.values():
            if tool_name in connector.manifest.tool_names():
                return connector.call_tool(tool_name, arguments)
        raise ConnectorError(f"未知 connector 工具: {tool_name}")
