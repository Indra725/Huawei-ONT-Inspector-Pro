"""Dark theme with blue/cyan accents for the PySide6 interface."""

from __future__ import annotations

PALETTE = {
    "bg": "#0b1220",
    "bg_alt": "#111a2b",
    "panel": "#141f33",
    "panel_alt": "#1a2740",
    "border": "#22314d",
    "text": "#e6edf7",
    "text_dim": "#8fa3c0",
    "accent": "#2f7bff",
    "accent_cyan": "#22d3ee",
    "ok": "#34d399",
    "warn": "#fbbf24",
    "error": "#f87171",
}

STYLESHEET = """
QWidget {{
    background-color: {bg};
    color: {text};
    font-family: "Segoe UI", "Inter", "DejaVu Sans", sans-serif;
    font-size: 13px;
}}
QMainWindow, QDialog {{ background-color: {bg}; }}

QFrame#Sidebar {{
    background-color: {bg_alt};
    border-right: 1px solid {border};
}}
QLabel#BrandTitle {{
    color: {text};
    font-size: 15px;
    font-weight: 600;
    padding: 14px 16px 2px 16px;
}}
QLabel#BrandSubtitle {{
    color: {accent_cyan};
    font-size: 11px;
    padding: 0 16px 14px 16px;
}}
QListWidget#Nav {{
    background: transparent;
    border: none;
    outline: none;
    padding: 6px;
}}
QListWidget#Nav::item {{
    padding: 10px 12px;
    border-radius: 8px;
    color: {text_dim};
    margin: 2px 4px;
}}
QListWidget#Nav::item:hover {{
    background-color: {panel};
    color: {text};
}}
QListWidget#Nav::item:selected {{
    background-color: {panel_alt};
    color: {accent_cyan};
    border-left: 3px solid {accent_cyan};
}}

QFrame#Card {{
    background-color: {panel};
    border: 1px solid {border};
    border-radius: 10px;
}}
QLabel#CardTitle {{
    color: {accent_cyan};
    font-size: 12px;
    font-weight: 600;
    letter-spacing: 0.6px;
    text-transform: uppercase;
}}
QLabel#CardValue {{
    color: {text};
    font-size: 14px;
}}
QLabel#PageTitle {{
    font-size: 20px;
    font-weight: 600;
    color: {text};
}}
QLabel#PageSubtitle {{
    color: {text_dim};
    font-size: 12px;
}}
QLabel#StatusChip {{
    border-radius: 9px;
    padding: 3px 10px;
    font-size: 11px;
    background-color: {panel_alt};
    color: {text_dim};
}}

QPushButton {{
    background-color: {panel_alt};
    border: 1px solid {border};
    border-radius: 7px;
    padding: 7px 14px;
    color: {text};
}}
QPushButton:hover {{ border-color: {accent}; color: {accent_cyan}; }}
QPushButton:pressed {{ background-color: {panel}; }}
QPushButton:disabled {{ color: {text_dim}; border-color: {panel}; }}
QPushButton#Primary {{
    background-color: {accent};
    border: 1px solid {accent};
    color: #ffffff;
    font-weight: 600;
}}
QPushButton#Primary:hover {{ background-color: {accent_cyan}; border-color: {accent_cyan}; }}
QPushButton#Danger {{ border-color: {error}; color: {error}; }}
QPushButton#Danger:hover {{ background-color: #2a1620; }}

QLineEdit, QSpinBox, QDoubleSpinBox, QComboBox, QPlainTextEdit, QTextEdit, QListWidget, QTableWidget {{
    background-color: {bg_alt};
    border: 1px solid {border};
    border-radius: 7px;
    padding: 6px 8px;
    selection-background-color: {accent};
}}
QLineEdit:focus, QSpinBox:focus, QDoubleSpinBox:focus, QComboBox:focus, QPlainTextEdit:focus {{
    border: 1px solid {accent_cyan};
}}
QPlainTextEdit#Console {{
    font-family: "Cascadia Mono", "Consolas", "DejaVu Sans Mono", monospace;
    font-size: 12px;
    background-color: #070d17;
    color: #cfe3ff;
}}
QTableWidget {{
    gridline-color: {border};
    alternate-background-color: {bg_alt};
}}
QHeaderView::section {{
    background-color: {panel_alt};
    color: {text_dim};
    border: none;
    padding: 6px;
}}
QProgressBar {{
    border: 1px solid {border};
    border-radius: 6px;
    background-color: {bg_alt};
    text-align: center;
    height: 8px;
}}
QProgressBar::chunk {{ background-color: {accent}; border-radius: 6px; }}
QStatusBar {{
    background-color: {bg_alt};
    border-top: 1px solid {border};
    color: {text_dim};
}}
QScrollBar:vertical {{ background: transparent; width: 10px; margin: 2px; }}
QScrollBar::handle:vertical {{ background: {border}; border-radius: 5px; min-height: 24px; }}
QScrollBar::handle:vertical:hover {{ background: {accent}; }}
QScrollBar::add-line, QScrollBar::sub-line {{ height: 0; width: 0; }}
QCheckBox::indicator {{ width: 15px; height: 15px; border: 1px solid {border}; border-radius: 4px; }}
QCheckBox::indicator:checked {{ background-color: {accent}; border-color: {accent}; }}
QToolTip {{
    background-color: {panel_alt};
    color: {text};
    border: 1px solid {accent};
    padding: 5px;
}}
QTabWidget::pane {{ border: 1px solid {border}; border-radius: 8px; top: -1px; }}
QTabBar::tab {{
    background: {bg_alt};
    color: {text_dim};
    padding: 7px 14px;
    border: 1px solid {border};
    border-bottom: none;
    border-top-left-radius: 7px;
    border-top-right-radius: 7px;
}}
QTabBar::tab:selected {{ color: {accent_cyan}; background: {panel}; }}
""".format(**PALETTE)


def chip_style(kind: str) -> str:
    """Return a stylesheet for a status chip of the given semantic kind."""
    colour = {
        "ok": PALETTE["ok"],
        "warn": PALETTE["warn"],
        "error": PALETTE["error"],
        "idle": PALETTE["text_dim"],
        "accent": PALETTE["accent_cyan"],
    }.get(kind, PALETTE["text_dim"])
    return (
        f"background-color: {PALETTE['panel_alt']}; color: {colour};"
        f" border: 1px solid {colour}; border-radius: 9px; padding: 3px 10px; font-size: 11px;"
    )


__all__ = ["PALETTE", "STYLESHEET", "chip_style"]
