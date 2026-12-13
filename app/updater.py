"""Pembaruan otomatis dari GitHub Release publik.

Desktop hanya memeriksa versi dan memberi tautan unduhan exe; Android
mengunduh APK lalu membuka installer sistem (konfirmasi Install tetap dari
pengguna, Android tidak mengizinkan install diam-diam untuk aplikasi biasa).
"""

from __future__ import annotations

import json
import re
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable

RELEASES_API = (
    "https://api.github.com/repos/Indra725/Huawei-ONT-Inspector-Pro"
    "/releases/latest"
)
RELEASES_PAGE = (
    "https://github.com/Indra725/Huawei-ONT-Inspector-Pro/releases/latest"
)


@dataclass(frozen=True)
class UpdateInfo:
    current_version: str
    latest_version: str
    tag: str
    release_url: str
    asset_name: str
    asset_url: str
    asset_size: int

    @property
    def update_available(self) -> bool:
        return is_newer(self.latest_version, self.current_version)


def parse_version(value: str) -> tuple[int, ...]:
    """'v1.6.2' -> (1, 6, 2); bagian non-angka diabaikan, kosong -> (0,)."""
    numbers = re.findall(r"\d+", str(value or "").split("-")[0])
    return tuple(int(n) for n in numbers) or (0,)


def is_newer(latest: str, current: str) -> bool:
    a, b = parse_version(latest), parse_version(current)
    width = max(len(a), len(b))
    a += (0,) * (width - len(a))
    b += (0,) * (width - len(b))
    return a > b


def _fetch_json(url: str, timeout: float = 15.0) -> dict[str, Any]:
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "Universal-ONT-Inspector-Pro",
        },
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


def parse_release(data: dict[str, Any], current_version: str,
                  asset_suffix: str) -> UpdateInfo:
    tag = str(data.get("tag_name") or "")
    asset_name = asset_url = ""
    asset_size = 0
    for asset in data.get("assets") or []:
        name = str(asset.get("name") or "")
        if name.lower().endswith(asset_suffix.lower()):
            asset_name = name
            asset_url = str(asset.get("browser_download_url") or "")
            asset_size = int(asset.get("size") or 0)
            break
    return UpdateInfo(
        current_version=current_version,
        latest_version=tag.lstrip("vV") or current_version,
        tag=tag,
        release_url=str(data.get("html_url") or RELEASES_PAGE),
        asset_name=asset_name,
        asset_url=asset_url,
        asset_size=asset_size,
    )


def check_update(current_version: str, asset_suffix: str = ".exe",
                 fetch: Callable[[str], dict[str, Any]] | None = None,
                 ) -> UpdateInfo:
    data = (fetch or _fetch_json)(RELEASES_API)
    return parse_release(data, current_version, asset_suffix)
