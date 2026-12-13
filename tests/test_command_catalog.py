"""Katalog perintah Telnet per merek."""

from app.command_catalog import BRANDS, CATALOG, GROUPS, commands_for, save_command


def test_catalog_covers_brands_and_groups():
    assert set(BRANDS) == {"Huawei", "ZTE", "FiberHome", "Umum"}
    for brand in ("Huawei", "ZTE", "FiberHome"):
        groups = {c.group for c in commands_for(brand)}
        assert groups == set(GROUPS), brand


def test_huawei_information_commands():
    texts = {c.template_text for c in commands_for("Huawei")}
    assert "display version" in texts
    assert "display equip hardinfo" in texts
    assert "display wan-info" in texts


def test_params_render_and_defaults():
    ssid = next(c for c in CATALOG if c.brand == "Huawei" and "SSID" in c.label)
    assert "DaffiyaNet" in ssid.render()
    assert "RumahKu" in ssid.render({"ssid": "RumahKu"})
    assert "{" not in ssid.render({"ssid": "RumahKu"})


def test_changing_commands_are_danger_and_templates_warned():
    for cmd in CATALOG:
        if cmd.group == "Upstream/Uplink" and "Ubah" in cmd.label:
            assert cmd.danger and cmd.template and cmd.note
        if cmd.template:
            assert cmd.note, cmd
        if cmd.template_text in {"reboot", "save", "write", "save config"}:
            assert cmd.danger


def test_save_command_per_brand():
    assert save_command("Huawei") == "save"
    assert save_command("ZTE") == "write"
    assert save_command("FiberHome") == "save config"
    assert save_command("Umum") == "save"
