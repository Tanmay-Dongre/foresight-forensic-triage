import sys

from PySide6.QtCore import Qt
from PySide6.QtGui import QFont
from PySide6.QtWidgets import (
    QApplication,
    QMainWindow,
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QFrame,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QHeaderView,
    QProgressBar,
)


# ============================================================
# COLORS
# ============================================================

BACKGROUND = "#0b0f14"
SIDEBAR = "#0f141b"
CARD = "#151b23"
CARD_HOVER = "#1b232d"
BORDER = "#252e38"

TEXT = "#e6edf3"
MUTED = "#8b98a7"

ACCENT = "#4da3ff"
GREEN = "#35d07f"
YELLOW = "#f0b429"
RED = "#ff5c5c"


# ============================================================
# HELPER FUNCTIONS
# ============================================================

def make_label(text, size=14, color=TEXT, bold=False):

    label = QLabel(text)

    font = QFont()
    font.setPointSize(size)
    font.setBold(bold)

    label.setFont(font)
    label.setStyleSheet(f"""
        QLabel {{
            color: {color};
        }}
    """)

    return label


def make_card():

    card = QFrame()

    card.setStyleSheet(f"""
        QFrame {{
            background-color: {CARD};
            border: 1px solid {BORDER};
            border-radius: 10px;
        }}
    """)

    return card


# ============================================================
# STAT CARD
# ============================================================

def create_stat_card(title, value, description):

    card = make_card()

    layout = QVBoxLayout(card)
    layout.setContentsMargins(20, 18, 20, 18)
    layout.setSpacing(5)

    title_label = make_label(
        title.upper(),
        11,
        MUTED,
        True
    )

    value_label = make_label(
        value,
        28,
        TEXT,
        True
    )

    description_label = make_label(
        description,
        11,
        MUTED
    )

    layout.addWidget(title_label)
    layout.addWidget(value_label)
    layout.addWidget(description_label)

    return card


# ============================================================
# DASHBOARD
# ============================================================

class DashboardPage(QWidget):

    def __init__(self):

        super().__init__()

        layout = QVBoxLayout(self)
        layout.setContentsMargins(35, 30, 35, 30)
        layout.setSpacing(25)

        # ----------------------------------------------------
        # Header
        # ----------------------------------------------------

        title = make_label(
            "Security Overview",
            27,
            TEXT,
            True
        )

        subtitle = make_label(
            "Monitor your cybersecurity analysis environment.",
            12,
            MUTED
        )

        layout.addWidget(title)
        layout.addWidget(subtitle)

        # ----------------------------------------------------
        # Statistics
        # ----------------------------------------------------

        stats = QHBoxLayout()
        stats.setSpacing(15)

        stats.addWidget(
            create_stat_card(
                "Threats",
                "12",
                "Detected threats"
            )
        )

        stats.addWidget(
            create_stat_card(
                "Anomalies",
                "07",
                "ML anomalies"
            )
        )

        stats.addWidget(
            create_stat_card(
                "Scans",
                "48",
                "Total analyses"
            )
        )

        stats.addWidget(
            create_stat_card(
                "Risk",
                "HIGH",
                "Current system risk"
            )
        )

        layout.addLayout(stats)

        # ----------------------------------------------------
        # Recent Analysis
        # ----------------------------------------------------

        recent_title = make_label(
            "Recent Analysis",
            17,
            TEXT,
            True
        )

        layout.addWidget(recent_title)

        table_card = make_card()

        table_layout = QVBoxLayout(table_card)
        table_layout.setContentsMargins(15, 15, 15, 15)

        table = QTableWidget()

        table.setColumnCount(4)

        table.setHorizontalHeaderLabels([
            "Artifact",
            "Risk",
            "Detection",
            "Status"
        ])

        data = [
            ["suspicious.exe", "HIGH", "Anomaly", "Flagged"],
            ["sample.exe", "LOW", "Normal", "Clean"],
            ["unknown.bin", "MEDIUM", "Behavior", "Review"],
            ["document.exe", "HIGH", "Rule Match", "Flagged"],
        ]

        table.setRowCount(len(data))

        for row, values in enumerate(data):

            for column, value in enumerate(values):

                item = QTableWidgetItem(value)

                item.setForeground(
                    Qt.GlobalColor.white
                )

                table.setItem(
                    row,
                    column,
                    item
                )

        table.horizontalHeader().setSectionResizeMode(
            QHeaderView.Stretch
        )

        table.verticalHeader().setVisible(False)

        table.setAlternatingRowColors(False)

        table.setStyleSheet(f"""
            QTableWidget {{
                background-color: {CARD};
                color: {TEXT};
                border: none;
                gridline-color: {BORDER};
                font-size: 12px;
            }}

            QHeaderView::section {{
                background-color: {CARD};
                color: {MUTED};
                border: none;
                border-bottom: 1px solid {BORDER};
                padding: 10px;
                font-weight: bold;
            }}

            QTableWidget::item {{
                padding: 10px;
                border-bottom: 1px solid {BORDER};
            }}

            QTableWidget::item:selected {{
                background-color: {CARD_HOVER};
            }}
        """)

        table_layout.addWidget(table)

        layout.addWidget(table_card)

        # ----------------------------------------------------
        # System status
        # ----------------------------------------------------

        status_title = make_label(
            "System Status",
            17,
            TEXT,
            True
        )

        layout.addWidget(status_title)

        status_card = make_card()

        status_layout = QHBoxLayout(status_card)

        status_layout.setContentsMargins(
            20, 15, 20, 15
        )

        status_layout.setSpacing(40)

        statuses = [
            ("●  ML Engine", GREEN, "READY"),
            ("●  Scanner", GREEN, "READY"),
            ("●  Risk Engine", GREEN, "READY"),
        ]

        for name, color, state in statuses:

            container = QVBoxLayout()

            name_label = make_label(
                name,
                12,
                color,
                True
            )

            state_label = make_label(
                state,
                11,
                MUTED
            )

            container.addWidget(name_label)
            container.addWidget(state_label)

            status_layout.addLayout(container)

        layout.addWidget(status_card)

        layout.addStretch()


# ============================================================
# ANALYZE PAGE
# ============================================================

class AnalyzePage(QWidget):

    def __init__(self):

        super().__init__()

        layout = QVBoxLayout(self)

        layout.setContentsMargins(
            35, 30, 35, 30
        )

        layout.setSpacing(20)

        title = make_label(
            "Artifact Analysis",
            27,
            TEXT,
            True
        )

        subtitle = make_label(
            "Analyze an artifact using the cybersecurity detection pipeline.",
            12,
            MUTED
        )

        layout.addWidget(title)
        layout.addWidget(subtitle)

        # File section

        file_card = make_card()

        file_layout = QVBoxLayout(file_card)

        file_layout.setContentsMargins(
            20, 20, 20, 20
        )

        file_label = make_label(
            "SELECT ARTIFACT",
            11,
            MUTED,
            True
        )

        file_path = make_label(
            "No file selected",
            13,
            TEXT
        )

        browse_button = QPushButton(
            "Browse"
        )

        browse_button.setFixedWidth(100)

        browse_button.setStyleSheet(f"""
            QPushButton {{
                background-color: {ACCENT};
                color: white;
                border: none;
                border-radius: 6px;
                padding: 9px;
                font-weight: bold;
            }}

            QPushButton:hover {{
                background-color: #6ab4ff;
            }}
        """)

        file_row = QHBoxLayout()

        file_row.addWidget(file_path)
        file_row.addStretch()
        file_row.addWidget(browse_button)

        file_layout.addWidget(file_label)
        file_layout.addLayout(file_row)

        layout.addWidget(file_card)

        # Analyze button

        analyze_button = QPushButton(
            "START ANALYSIS"
        )

        analyze_button.setFixedHeight(50)

        analyze_button.setStyleSheet(f"""
            QPushButton {{
                background-color: {GREEN};
                color: #07120c;
                border: none;
                border-radius: 7px;
                font-size: 14px;
                font-weight: bold;
            }}

            QPushButton:hover {{
                background-color: #54e894;
            }}
        """)

        layout.addWidget(analyze_button)

        # Result card

        result_card = make_card()

        result_layout = QVBoxLayout(result_card)

        result_layout.setContentsMargins(
            20, 20, 20, 20
        )

        result_title = make_label(
            "ANALYSIS RESULT",
            11,
            MUTED,
            True
        )

        risk = make_label(
            "Risk Score: --",
            22,
            TEXT,
            True
        )

        anomaly = make_label(
            "ML Anomaly Score: --",
            13,
            MUTED
        )

        detection = make_label(
            "Detection Status: Waiting",
            13,
            MUTED
        )

        progress = QProgressBar()

        progress.setValue(0)

        progress.setTextVisible(False)

        progress.setFixedHeight(8)

        progress.setStyleSheet(f"""
            QProgressBar {{
                background-color: {BORDER};
                border: none;
                border-radius: 4px;
            }}

            QProgressBar::chunk {{
                background-color: {RED};
                border-radius: 4px;
            }}
        """)

        result_layout.addWidget(result_title)
        result_layout.addSpacing(10)
        result_layout.addWidget(risk)
        result_layout.addWidget(anomaly)
        result_layout.addWidget(detection)
        result_layout.addSpacing(10)
        result_layout.addWidget(progress)

        layout.addWidget(result_card)

        layout.addStretch()


# ============================================================
# MAIN WINDOW
# ============================================================

class MainWindow(QMainWindow):

    def __init__(self):

        super().__init__()

        self.setWindowTitle(
            "Cybersecurity Analysis Platform"
        )

        self.resize(1250, 750)

        # ----------------------------------------------------
        # Main widget
        # ----------------------------------------------------

        central = QWidget()

        self.setCentralWidget(central)

        main_layout = QHBoxLayout(central)

        main_layout.setContentsMargins(
            0, 0, 0, 0
        )

        main_layout.setSpacing(0)

        # ----------------------------------------------------
        # Sidebar
        # ----------------------------------------------------

        sidebar = QFrame()

        sidebar.setFixedWidth(220)

        sidebar.setStyleSheet(f"""
            QFrame {{
                background-color: {SIDEBAR};
                border-right: 1px solid {BORDER};
            }}
        """)

        sidebar_layout = QVBoxLayout(sidebar)

        sidebar_layout.setContentsMargins(
            15, 25, 15, 20
        )

        sidebar_layout.setSpacing(8)

        logo = make_label(
            "CYBERSEC",
            21,
            TEXT,
            True
        )

        subtitle = make_label(
            "Security Analysis Platform",
            9,
            MUTED
        )

        sidebar_layout.addWidget(logo)
        sidebar_layout.addWidget(subtitle)

        sidebar_layout.addSpacing(25)

        # ----------------------------------------------------
        # Navigation
        # ----------------------------------------------------

        self.dashboard_button = self.create_nav_button(
            "◉   Dashboard"
        )

        self.analyze_button = self.create_nav_button(
            "⬡   Analyze"
        )

        self.history_button = self.create_nav_button(
            "◈   History"
        )

        self.reports_button = self.create_nav_button(
            "▣   Reports"
        )

        self.settings_button = self.create_nav_button(
            "⚙   Settings"
        )

        sidebar_layout.addWidget(
            self.dashboard_button
        )

        sidebar_layout.addWidget(
            self.analyze_button
        )

        sidebar_layout.addWidget(
            self.history_button
        )

        sidebar_layout.addWidget(
            self.reports_button
        )

        sidebar_layout.addWidget(
            self.settings_button
        )

        sidebar_layout.addStretch()

        status = make_label(
            "● SYSTEM ONLINE",
            10,
            GREEN,
            True
        )

        sidebar_layout.addWidget(status)

        main_layout.addWidget(sidebar)

        # ----------------------------------------------------
        # Pages
        # ----------------------------------------------------

        self.pages = QStackedWidget()

        self.dashboard_page = DashboardPage()
        self.analyze_page = AnalyzePage()

        self.pages.addWidget(
            self.dashboard_page
        )

        self.pages.addWidget(
            self.analyze_page
        )

        main_layout.addWidget(self.pages)

        # ----------------------------------------------------
        # Navigation connections
        # ----------------------------------------------------

        self.dashboard_button.clicked.connect(
            lambda: self.pages.setCurrentIndex(0)
        )

        self.analyze_button.clicked.connect(
            lambda: self.pages.setCurrentIndex(1)
        )

    # --------------------------------------------------------
    # Navigation button
    # --------------------------------------------------------

    def create_nav_button(self, text):

        button = QPushButton(text)

        button.setFixedHeight(42)

        button.setStyleSheet(f"""
            QPushButton {{
                text-align: left;
                padding-left: 15px;
                color: {MUTED};
                background-color: transparent;
                border: none;
                border-radius: 6px;
                font-size: 12px;
            }}

            QPushButton:hover {{
                background-color: {CARD_HOVER};
                color: {TEXT};
            }}

            QPushButton:pressed {{
                background-color: {CARD};
                color: {ACCENT};
            }}
        """)

        return button


# ============================================================
# APPLICATION
# ============================================================

if __name__ == "__main__":

    app = QApplication(sys.argv)

    app.setStyle("Fusion")

    window = MainWindow()

    window.show()

    sys.exit(app.exec())