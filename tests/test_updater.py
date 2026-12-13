"""Unit test perbandingan versi dan parsing GitHub Release."""

from app.updater import check_update, is_newer, parse_release, parse_version


def test_parse_version():
    assert parse_version("v1.6.2") == (1, 6, 2)
    assert parse_version("1.7") == (1, 7)
    assert parse_version("") == (0,)


def test_is_newer():
    assert is_newer("1.6.2", "1.6.1")
    assert is_newer("v1.7.0", "1.6.9")
    assert is_newer("2.0", "1.9.9")
    assert not is_newer("1.6.2", "1.6.2")
    assert not is_newer("1.6.1", "1.6.2")
    assert not is_newer("1.6", "1.6.0")


RELEASE = {
    "tag_name": "v1.7.0",
    "html_url": "https://github.com/Indra725/Huawei-ONT-Inspector-Pro/releases/tag/v1.7.0",
    "assets": [
        {"name": "Huawei_ONT_Inspector_Pro.apk", "size": 8400000,
         "browser_download_url": "https://example.invalid/app.apk"},
        {"name": "Huawei_ONT_Inspector_Pro.exe", "size": 51000000,
         "browser_download_url": "https://example.invalid/app.exe"},
    ],
}


def test_parse_release_picks_asset():
    apk = parse_release(RELEASE, "1.6.2", ".apk")
    assert apk.update_available
    assert apk.asset_name.endswith(".apk") and apk.asset_size == 8400000
    exe = parse_release(RELEASE, "1.7.0", ".exe")
    assert not exe.update_available
    assert exe.asset_url.endswith(".exe")


def test_check_update_with_fake_fetch():
    info = check_update("1.6.2", ".apk", fetch=lambda url: RELEASE)
    assert info.latest_version == "1.7.0" and info.update_available
