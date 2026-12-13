"""Universal ONT Inspector Pro.

An authorized inspection, diagnostics and backup toolkit for Huawei, ZTE and FiberHome ONT CPE
devices reached over Telnet or the local Web UI.

Security posture of this package:
  * It performs read-only inspection plus explicit, operator-approved backups.
  * It never implements credential bypass, hash replacement, or privilege
    escalation of any kind.
  * Credentials live in memory only and are never written to disk or logs.
"""

from __future__ import annotations

__version__ = "1.7.2"
APP_NAME = "Universal ONT Inspector Pro"
APP_SLUG = "HuaweiONTInspectorPro"
APP_PUBLISHER = "DAFFIYANET"
DEV_CONTACT = "Dev: Indra (DaffiyaNet) - WA 085161643719"
DEV_WHATSAPP_URL = "https://wa.me/6285161643719"

__all__ = ["__version__", "APP_NAME", "APP_SLUG", "APP_PUBLISHER",
           "DEV_CONTACT", "DEV_WHATSAPP_URL"]
