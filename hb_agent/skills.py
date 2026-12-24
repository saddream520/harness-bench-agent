from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable


SKILLS_DIRS_ENV = "HB_SKILLS_DIRS"
BUILTIN_SKILLS_DIR = Path(__file__).resolve().parent / "skills_data"
SKILL_NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{0,47}$")
SKILL_VERSION_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z._+-]{0,31}$")
MAX_SKILLS = 32
MAX_SKILL_MANIFEST_BYTES = 128 * 1024
MAX_SKILL_BODY_BYTES = 64 * 1024
MAX_SKILL_RESOURCE_BYTES = 64 * 1024
MAX_SKILL_RESOURCES = 200
_SKIP_RESOURCE_DIRS = frozenset({"__pycache__"})

LOAD_SKILL_SCHEMA: dict[str, Any] = {
    "type": "function",
    "function": {
        "name": "load_skill",
        "description": (
            "按需加载本地技能的正文或资源。系统提示只列出技能名称和适用场景，"
            "不包含技能正文；需要按某个技能的流程操作时调用。"
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "name": {
                    "type": "string",
                    "description": "技能名称，例如 cryptanalysis",
                },
                "resource": {
                    "type": "string",
                    "description": (
                        "可选。技能目录内的相对资源路径，例如 scripts/crypto_kit.py；"
                        "省略时加载 SKILL.md 正文和资源清单"
                    ),
                },
            },
            "required": ["name"],
        },
    },
}


class SkillError(RuntimeError):
    """A skill manifest or resource could not be read safely."""


@dataclass(frozen=True)
class Skill:
    name: str
    version: str
    description: str
    when_to_use: str
    permissions: tuple[str, ...]
    root: Path
    body_path: Path

    def metadata(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "description": self.description,
            "when_to_use": self.when_to_use,
            "permissions": list(self.permissions),
        }


def _one_line(value: Any, label: str, *, max_length: int = 240) -> str:
    if not isinstance(value, str):
        raise SkillError(f"{label} 必须是字符串")
    text = " ".join(value.split())
    if not text:
        raise SkillError(f"{label} 不能为空")
    if len(text) > max_length:
        raise SkillError(f"{label} 不能超过 {max_length} 个字符")
    return text


def _permissions(value: Any) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise SkillError("permissions 必须是字符串列表")
    result: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip() or len(item.strip()) > 64:
            raise SkillError("permissions 中每一项必须是 1-64 字符的非空字符串")
        result.append(item.strip())
    return tuple(sorted(set(result)))


def _ensure_contained(path: Path, root: Path) -> Path:
    resolved = path.resolve()
    try:
        resolved.relative_to(root.resolve())
    except ValueError as exc:
        raise SkillError(f"路径超出技能目录: {path.name}") from exc
    return resolved


def _read_json(path: Path, label: str) -> Any:
    try:
        if path.stat().st_size > MAX_SKILL_MANIFEST_BYTES:
            raise SkillError(f"{label} 过大")
        return json.loads(path.read_text(encoding="utf-8"))
    except SkillError:
        raise
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise SkillError(f"{label} 无法读取为 JSON: {exc}") from exc


def _read_text_file(path: Path, limit: int, label: str) -> str:
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise SkillError(f"{label} 无法访问: {exc}") from exc
    if size == 0:
        raise SkillError(f"{label} 为空")
    if size > limit:
        raise SkillError(f"{label} 超过 {limit} 字节上限")
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise SkillError(f"{label} 无法读取: {exc}") from exc
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SkillError(f"{label} 不是合法 UTF-8 文本") from exc


def _parse_skill(directory: Path) -> Skill:
    manifest_path = _ensure_contained(directory / "skill.json", directory)
    if not manifest_path.is_file():
        raise SkillError("skill.json 不是文件")
    data = _read_json(manifest_path, "skill.json")
    if not isinstance(data, dict):
        raise SkillError("skill.json 顶层必须是对象")
    name = data.get("name")
    if not isinstance(name, str) or not SKILL_NAME_RE.fullmatch(name):
        raise SkillError("name 必须是 1-48 位小写字母、数字、下划线或连字符")
    if name != directory.name:
        raise SkillError("name 必须与技能目录名一致")
    version = data.get("version")
    if not isinstance(version, str) or not SKILL_VERSION_RE.fullmatch(version):
        raise SkillError("version 格式无效")
    description = _one_line(data.get("description"), "description")
    when_to_use = _one_line(data.get("when_to_use"), "when_to_use")
    permissions = _permissions(data.get("permissions"))
    body_path = _ensure_contained(directory / "SKILL.md", directory)
    if not body_path.is_file():
        raise SkillError("缺少 SKILL.md 正文文件")
    try:
        if body_path.stat().st_size == 0:
            raise SkillError("SKILL.md 为空")
    except OSError as exc:
        raise SkillError(f"SKILL.md 无法访问: {exc}") from exc
    return Skill(
        name=name,
        version=version,
        description=description,
        when_to_use=when_to_use,
        permissions=permissions,
        root=directory,
        body_path=body_path,
    )


class SkillRegistry:
    """Discover local skill manifests and load their bodies lazily."""

    def __init__(
        self,
        skills: Iterable[Skill] = (),
        errors: Iterable[str] = (),
    ) -> None:
        self._skills: dict[str, Skill] = {}
        for skill in skills:
            self._skills[skill.name] = skill
        self.errors: list[str] = list(errors)

    @classmethod
    def discover(cls, roots: Iterable[str | Path]) -> "SkillRegistry":
        skills: list[Skill] = []
        errors: list[str] = []
        seen_roots: set[Path] = set()
        for raw in roots:
            try:
                root = Path(raw).expanduser().resolve()
            except (OSError, RuntimeError, ValueError) as exc:
                errors.append(f"技能目录无效 {raw!s}: {exc}")
                continue
            if root in seen_roots:
                continue
            seen_roots.add(root)
            if not root.is_dir():
                errors.append(f"技能目录不存在或不是目录: {root}")
                continue
            try:
                children = sorted(
                    root.iterdir(), key=lambda item: item.name.lower()
                )
            except OSError as exc:
                errors.append(f"无法扫描技能目录 {root}: {exc}")
                continue
            for child in children:
                try:
                    if not child.is_dir() or not (child / "skill.json").is_file():
                        continue
                    directory = _ensure_contained(child, root)
                    if not directory.is_dir():
                        continue
                    skill = _parse_skill(directory)
                except (OSError, RuntimeError, ValueError, SkillError) as exc:
                    errors.append(f"技能目录 {child.name} 无效: {exc}")
                    continue
                if any(existing.name == skill.name for existing in skills):
                    errors.append(f"技能名称重复，已忽略: {skill.name}")
                    continue
                if len(skills) >= MAX_SKILLS:
                    errors.append(f"技能数量超过上限 {MAX_SKILLS}，后续目录已忽略")
                    break
                skills.append(skill)
        return cls(skills, errors)

    @classmethod
    def from_environment(
        cls,
        extra_roots: Iterable[str | Path] = (),
    ) -> "SkillRegistry":
        roots: list[Path] = [BUILTIN_SKILLS_DIR]
        configured = os.environ.get(SKILLS_DIRS_ENV, "")
        for part in configured.split(os.pathsep):
            if part.strip():
                roots.append(Path(part.strip()))
        roots.extend(Path(item) for item in extra_roots)
        return cls.discover(roots)

    def has_skills(self) -> bool:
        return bool(self._skills)

    def names(self) -> tuple[str, ...]:
        return tuple(sorted(self._skills))

    def manifest(self) -> list[dict[str, Any]]:
        return [
            {
                "name": self._skills[name].name,
                "version": self._skills[name].version,
                "permissions": list(self._skills[name].permissions),
            }
            for name in sorted(self._skills)
        ]

    def prompt_guidance(self) -> str:
        if not self._skills:
            return ""
        lines = ["已加载的本地技能（仅元数据，正文需用 load_skill 按需加载）："]
        for name in sorted(self._skills):
            skill = self._skills[name]
            lines.append(
                f"- {skill.name} v{skill.version}: {skill.description}"
                f" 适用场景：{skill.when_to_use}"
            )
        return "\n".join(lines)

    def _get(self, name: str) -> Skill:
        if not isinstance(name, str) or not name.strip():
            raise SkillError("技能名不能为空")
        skill = self._skills.get(name.strip())
        if skill is None:
            raise SkillError(f"未知技能: {name}")
        return skill

    def _list_resources(self, skill: Skill) -> list[str]:
        root = skill.root.resolve()
        resources: list[str] = []
        try:
            entries = sorted(
                skill.root.rglob("*"),
                key=lambda item: item.relative_to(skill.root).as_posix().lower(),
            )
        except OSError as exc:
            raise SkillError(f"技能 {skill.name} 资源无法扫描: {exc}") from exc
        for path in entries:
            rel = path.relative_to(skill.root)
            if any(
                part in _SKIP_RESOURCE_DIRS or part.startswith(".")
                for part in rel.parts
            ):
                continue
            if path.is_symlink() or not path.is_file():
                continue
            if path in {skill.body_path, skill.root / "skill.json"}:
                continue
            try:
                path.resolve().relative_to(root)
            except (OSError, ValueError):
                continue
            resources.append(rel.as_posix())
            if len(resources) > MAX_SKILL_RESOURCES:
                raise SkillError(
                    f"技能 {skill.name} 资源数量超过上限 {MAX_SKILL_RESOURCES}"
                )
        return resources

    def _resource_path(self, skill: Skill, resource: Any) -> Path:
        if not isinstance(resource, str) or not resource.strip():
            raise SkillError("resource 参数必须是非空相对路径")
        raw = resource.strip()
        candidate = Path(raw)
        if candidate.is_absolute() or candidate.drive or raw.startswith(("/", "\\")):
            raise SkillError("resource 必须是技能目录内的相对路径")
        target = _ensure_contained(skill.root / candidate, skill.root)
        if target in {skill.body_path, skill.root / "skill.json"}:
            raise SkillError("请直接加载正文，不要通过 resource 读取技能元数据或正文")
        if not target.is_file():
            raise SkillError(f"技能资源不存在: {raw}")
        return target

    def load(self, name: str, resource: Any = None) -> dict[str, Any]:
        skill = self._get(name)
        if resource is not None:
            target = self._resource_path(skill, resource)
            content = _read_text_file(
                target,
                MAX_SKILL_RESOURCE_BYTES,
                f"技能 {skill.name} 资源 {resource}",
            )
            return {
                "name": skill.name,
                "version": skill.version,
                "resource": target.relative_to(skill.root).as_posix(),
                "content": content,
            }
        body = _read_text_file(
            skill.body_path,
            MAX_SKILL_BODY_BYTES,
            f"技能 {skill.name} 正文",
        )
        return {
            "name": skill.name,
            "version": skill.version,
            "description": skill.description,
            "when_to_use": skill.when_to_use,
            "permissions": list(skill.permissions),
            "permissions_enforced": False,
            "body": body,
            "resources": self._list_resources(skill),
            "root": skill.root.as_posix(),
        }
