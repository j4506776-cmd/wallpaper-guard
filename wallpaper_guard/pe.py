"""极简 PE（exe/dll）解析器，只取安全分析需要的字段。

不依赖任何第三方库：读 DOS/NT 头、节表、导入表、安全目录和 overlay（附加数据）。
解析失败一律返回 None，绝不因为畸形文件抛异常。
"""

from __future__ import annotations

import struct
import time
from pathlib import Path
from typing import Any

MAX_READ = 64 * 1024 * 1024  # 超过 64MB 的 PE 只读需要的前 64MB


def _u16(data: bytes, off: int) -> int:
    return struct.unpack_from("<H", data, off)[0]


def _u32(data: bytes, off: int) -> int:
    return struct.unpack_from("<I", data, off)[0]


def _rva_to_offset(rva: int, sections: list[dict[str, int]], size_of_headers: int) -> int | None:
    for section in sections:
        start = section["virtual_address"]
        span = max(section["virtual_size"], section["raw_size"])
        if start <= rva < start + span:
            delta = rva - start
            if delta >= section["raw_size"]:
                return None
            return section["raw_pointer"] + delta
    if rva < size_of_headers:
        return rva
    return None


def _read_cstring(data: bytes, offset: int, limit: int = 256) -> str:
    if offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\x00", offset, min(len(data), offset + limit))
    if end < 0:
        end = min(len(data), offset + limit)
    return data[offset:end].decode("ascii", "replace")


def parse_pe(path: Path) -> dict[str, Any] | None:
    """解析 PE 文件，失败返回 None。"""
    try:
        size = path.stat().st_size
        with path.open("rb") as handle:
            data = handle.read(min(size, MAX_READ))
        if len(data) < 0x40 or data[:2] != b"MZ":
            return None
        e_lfanew = _u32(data, 0x3C)
        if e_lfanew <= 0 or e_lfanew + 24 > len(data):
            return None
        if data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
            return None

        coff = e_lfanew + 4
        machine = _u16(data, coff)
        number_of_sections = _u16(data, coff + 2)
        timestamp = _u32(data, coff + 4)
        size_of_optional = _u16(data, coff + 16)
        characteristics = _u16(data, coff + 18)
        optional = coff + 20
        if optional + 2 > len(data):
            return None
        magic = _u16(data, optional)
        if magic == 0x10B:
            is_64 = False
            dd_offset = optional + 96
            image_base = _u32(data, optional + 28)
        elif magic == 0x20B:
            is_64 = True
            dd_offset = optional + 112
            image_base = struct.unpack_from("<Q", data, optional + 24)[0]
        else:
            return None
        if dd_offset + 8 > len(data) or optional + size_of_optional > len(data) + 8:
            return None

        entry_point = _u32(data, optional + 16)
        size_of_image = _u32(data, optional + 56)
        size_of_headers = _u32(data, optional + 60)
        subsystem = _u16(data, optional + 68)
        number_of_dirs = _u32(data, dd_offset - 4)

        dirs: list[tuple[int, int]] = []
        for index in range(min(number_of_dirs, 16)):
            base = dd_offset + index * 8
            if base + 8 > len(data):
                break
            dirs.append((_u32(data, base), _u32(data, base + 4)))

        sections: list[dict[str, Any]] = []
        section_table = optional + size_of_optional
        for index in range(number_of_sections):
            base = section_table + index * 40
            if base + 40 > len(data):
                break
            name = data[base:base + 8].split(b"\x00", 1)[0].decode("ascii", "replace")
            virtual_size, virtual_address, raw_size, raw_pointer = struct.unpack_from("<IIII", data, base + 8)
            sections.append(
                {
                    "name": name,
                    "virtual_size": virtual_size,
                    "virtual_address": virtual_address,
                    "raw_size": raw_size,
                    "raw_pointer": raw_pointer,
                }
            )

        imports: dict[str, list[str]] = {}
        import_dir = dirs[1] if len(dirs) > 1 else (0, 0)
        if import_dir[0]:
            offset = _rva_to_offset(import_dir[0], sections, size_of_headers)
            if offset is not None:
                for index in range(64):  # 最多 64 个 DLL，防畸形文件死循环
                    desc = offset + index * 20
                    if desc + 20 > len(data):
                        break
                    original_first_thunk, _, _, name_rva, first_thunk = struct.unpack_from("<IIIII", data, desc)
                    if not any((original_first_thunk, name_rva, first_thunk)):
                        break
                    name_off = _rva_to_offset(name_rva, sections, size_of_headers)
                    dll = _read_cstring(data, name_off) if name_off is not None else ""
                    if not dll:
                        continue
                    thunk_rva = original_first_thunk or first_thunk
                    thunk_off = _rva_to_offset(thunk_rva, sections, size_of_headers)
                    funcs: list[str] = []
                    if thunk_off is not None:
                        step = 8 if is_64 else 4
                        for slot in range(512):
                            pos = thunk_off + slot * step
                            if pos + step > len(data):
                                break
                            value = struct.unpack_from("<Q" if is_64 else "<I", data, pos)[0]
                            if value == 0:
                                break
                            if value & (1 << (63 if is_64 else 31)):
                                funcs.append(f"ord#{value & 0xFFFF}")
                                continue
                            hint_off = _rva_to_offset(value & 0x7FFFFFFF, sections, size_of_headers)
                            if hint_off is None:
                                continue
                            funcs.append(_read_cstring(data, hint_off + 2, 128))
                    imports.setdefault(dll.lower(), []).extend(f for f in funcs if f)

        security_dir = dirs[4] if len(dirs) > 4 else (0, 0)
        signed = bool(security_dir[0] and security_dir[1])

        overlay_offset = 0
        for section in sections:
            overlay_offset = max(overlay_offset, section["raw_pointer"] + section["raw_size"])
        overlay_size = max(0, size - overlay_offset)

        entry_section = ""
        for section in sections:
            span = max(section["virtual_size"], section["raw_size"])
            if section["virtual_address"] <= entry_point < section["virtual_address"] + span:
                entry_section = section["name"]
                break

        try:
            compiled = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(timestamp)) if timestamp else ""
        except (OSError, ValueError, OverflowError):
            compiled = ""

        return {
            "machine": "x64" if machine == 0x8664 else ("x86" if machine == 0x14C else hex(machine)),
            "is_64": is_64,
            "is_dll": bool(characteristics & 0x2000),
            "subsystem": subsystem,
            "timestamp": timestamp,
            "compiled_utc": compiled,
            "image_base": image_base,
            "size_of_image": size_of_image,
            "entry_point": entry_point,
            "entry_section": entry_section,
            "sections": [s["name"] for s in sections],
            "section_count": len(sections),
            "imports": {dll: sorted(set(funcs))[:80] for dll, funcs in imports.items()},
            "import_dll_count": len(imports),
            "signed": signed,
            "overlay_size": overlay_size,
            "file_size": size,
        }
    except (OSError, struct.error, ValueError, IndexError):
        return None
