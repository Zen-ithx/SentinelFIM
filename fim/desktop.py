"""Native Qt desktop client for SentinelFIM."""
import argparse
import json
import sys
from datetime import datetime
from pathlib import Path
from threading import Event

from PySide6.QtCore import QThread, QTimer, Qt, Signal
from PySide6.QtGui import QColor, QCloseEvent
from PySide6.QtWidgets import (
    QApplication, QFileDialog, QFrame, QGridLayout, QHBoxLayout, QHeaderView,
    QLabel, QLineEdit, QMainWindow, QMessageBox, QPlainTextEdit, QPushButton,
    QComboBox, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget,
    QAbstractItemView,
)

from .baseline import load_baseline, save_baseline
from .dashboard import recent_events
from .detector import Detector
from .monitor import monitor_directory
from .scanner import scan_directory
from .telemetry import EventLog


STYLE = """
QWidget { background: #0c1118; color: #e6edf6; font-family: 'Segoe UI', sans-serif; font-size: 13px; }
QFrame#panel { background: #131d29; border: 1px solid #27374b; border-radius: 12px; }
QFrame#panel QLabel { background: transparent; }
QLabel#brand { font-size: 28px; font-weight: 700; color: #66ead4; }
QLabel#muted { color: #99aabf; }
QLabel#section { font-size: 15px; font-weight: 650; }
QLabel#metric { font-size: 29px; font-weight: 700; color: #ecf5ff; }
QLabel#status { background: #172c30; border: 1px solid #28534f; border-radius: 8px; color: #82e9d9; padding: 8px 13px; }
QPushButton { background: #1f2e40; color: #edf4fa; border: 1px solid #334860; border-radius: 7px; padding: 9px 14px; font-weight: 600; }
QPushButton:hover { background: #2a4055; }
QPushButton#primary { background: #63dfc6; border: 1px solid #63dfc6; color: #09201e; }
QPushButton#primary:hover { background: #90eddb; }
QPushButton#stop { background: #422630; border: 1px solid #674050; color: #ffb7c6; }
QPushButton:disabled, QPushButton#stop:disabled, QPushButton#primary:disabled { background: #192330; color: #728196; border-color: #253247; }
QLineEdit, QComboBox, QPlainTextEdit { background: #0b131e; border: 1px solid #2a3a50; border-radius: 7px; padding: 8px; selection-background-color: #2d625e; }
QTableWidget { background: #131d29; alternate-background-color: #162231; border: 0; gridline-color: #233449; selection-background-color: #244b52; selection-color: #f5ffff; }
QHeaderView::section { background: #192738; color: #a4b7cd; padding: 10px 7px; border: 0; border-bottom: 1px solid #33465c; font-weight: 600; }
QScrollBar:vertical { background: #101824; width: 10px; margin: 0; }
QScrollBar::handle:vertical { background: #35495e; border-radius: 5px; min-height: 24px; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }
"""
SEVERITY_COLORS = {"CRITICAL": "#fb7185", "HIGH": "#fda4af", "MEDIUM": "#fcd34d",
                   "LOW": "#69d8c0", "INFO": "#a6b9cf"}


class Job(QThread):
    result = Signal(object)
    error = Signal(str)

    def __init__(self, task, parent=None):
        super().__init__(parent)
        self.task = task
        self.stop_requested = Event()

    def run(self):
        try:
            self.result.emit(self.task(self.stop_requested))
        except Exception as exc:
            self.error.emit(str(exc))


def label(text, style=None):
    widget = QLabel(text)
    if style:
        widget.setObjectName(style)
    return widget


def panel():
    widget = QFrame()
    widget.setObjectName("panel")
    return widget


class SentinelWindow(QMainWindow):
    def __init__(self, project_root: Path, state_dir: Path | None = None):
        super().__init__()
        self.project_root = project_root
        self.state_dir = (state_dir or project_root / ".sentinel").resolve()
        self.db = self.state_dir / "baseline.sqlite3"
        self.key = self.state_dir / "baseline.key"
        self.monitored_root = project_root / "demo_files"
        if not self.monitored_root.is_dir():
            self.monitored_root = project_root / "test_files"
        self.records = []
        self.visible_records = []
        self.job = None
        self.job_kind = None
        self.close_pending = False
        self.setWindowTitle("SentinelFIM - Endpoint Integrity")
        self.resize(1250, 820)
        self.setMinimumSize(850, 600)
        self._build()
        self._refresh_baseline()
        self._refresh_events()
        self.timer = QTimer(self)
        self.timer.timeout.connect(self._refresh_events)
        self.timer.start(1000)

    def _build(self):
        central = QWidget()
        self.setCentralWidget(central)
        outer = QVBoxLayout(central)
        outer.setContentsMargins(24, 20, 24, 20)
        outer.setSpacing(13)

        header = QHBoxLayout()
        brand = QVBoxLayout()
        brand.addWidget(label("SentinelFIM", "brand"))
        brand.addWidget(label("Endpoint integrity monitoring", "muted"))
        header.addLayout(brand)
        header.addStretch()
        self.status = label("Idle", "status")
        header.addWidget(self.status)
        outer.addLayout(header)

        content = QHBoxLayout()
        content.setSpacing(13)
        outer.addLayout(content, 1)

        side = panel()
        side.setFixedWidth(248)
        sidebar = QVBoxLayout(side)
        sidebar.setContentsMargins(15, 16, 15, 16)
        sidebar.setSpacing(10)
        sidebar.addWidget(label("MONITORED ENDPOINT", "section"))
        sidebar.addWidget(label("Directory", "muted"))
        self.folder_text = QLineEdit()
        self.folder_text.setReadOnly(True)
        sidebar.addWidget(self.folder_text)
        self.choose = QPushButton("Choose directory")
        self.choose.clicked.connect(self._choose_root)
        sidebar.addWidget(self.choose)
        self.baseline_status = label("Baseline: not created", "muted")
        self.baseline_status.setWordWrap(True)
        sidebar.addWidget(self.baseline_status)
        self.init = QPushButton("Create baseline")
        self.init.clicked.connect(self._create)
        sidebar.addWidget(self.init)
        self.verify = QPushButton("Verify baseline")
        self.verify.clicked.connect(self._verify)
        sidebar.addWidget(self.verify)
        self.scan = QPushButton("Scan now")
        self.scan.clicked.connect(self._scan)
        sidebar.addWidget(self.scan)
        self.start = QPushButton("Start monitoring")
        self.start.setObjectName("primary")
        self.start.clicked.connect(self._start)
        sidebar.addWidget(self.start)
        self.stop = QPushButton("Stop monitoring")
        self.stop.setObjectName("stop")
        self.stop.clicked.connect(self._stop)
        sidebar.addWidget(self.stop)
        sidebar.addStretch()
        self.state_label = label("Local telemetry\n" + str(self.state_dir), "muted")
        self.state_label.setWordWrap(True)
        sidebar.addWidget(self.state_label)
        content.addWidget(side)

        main = QVBoxLayout()
        main.setSpacing(12)
        content.addLayout(main, 1)
        cards = QGridLayout()
        cards.setSpacing(10)
        self.metric_labels = {}
        for i, (key, title) in enumerate([
            ("total", "Recent events"), ("high", "High / critical"),
            ("modified", "Changes"), ("renames", "Renames")
        ]):
            card = panel()
            layout = QVBoxLayout(card)
            layout.setContentsMargins(15, 12, 15, 12)
            layout.addWidget(label(title, "muted"))
            metric = label("0", "metric")
            self.metric_labels[key] = metric
            layout.addWidget(metric)
            cards.addWidget(card, 0, i)
        main.addLayout(cards)

        events_panel = panel()
        events_layout = QVBoxLayout(events_panel)
        events_layout.setContentsMargins(14, 12, 14, 14)
        top = QHBoxLayout()
        top.addWidget(label("Security event history", "section"))
        top.addStretch()
        self.count_label = label("Latest 250 events", "muted")
        top.addWidget(self.count_label)
        events_layout.addLayout(top)
        filters = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search filenames, events, or integrity status")
        self.search.textChanged.connect(self._render)
        filters.addWidget(self.search, 1)
        self.severity = QComboBox()
        self.severity.addItems(["All severities", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"])
        self.severity.currentTextChanged.connect(self._render)
        filters.addWidget(self.severity)
        events_layout.addLayout(filters)

        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(["Time (local)", "Severity", "Event", "File / destination", "Integrity"])
        self.table.setAlternatingRowColors(True)
        self.table.setShowGrid(False)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        header = self.table.horizontalHeader()
        for index in (0, 1, 2):
            header.setSectionResizeMode(index, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self.table.itemSelectionChanged.connect(self._select_event)
        events_layout.addWidget(self.table, 1)

        details_head = QHBoxLayout()
        details_head.addWidget(label("Selected event", "section"))
        details_head.addStretch()
        self.copy_event = QPushButton("Copy JSON")
        self.copy_event.clicked.connect(lambda: QApplication.clipboard().setText(self.details.toPlainText()))
        self.copy_event.setEnabled(False)
        details_head.addWidget(self.copy_event)
        events_layout.addLayout(details_head)
        self.details = QPlainTextEdit()
        self.details.setReadOnly(True)
        self.details.setPlaceholderText("Select an event to inspect its structured security telemetry.")
        self.details.setMaximumHeight(132)
        events_layout.addWidget(self.details)
        main.addWidget(events_panel, 1)

    def _refresh_baseline(self):
        if self.db.exists():
            try:
                baseline = load_baseline(self.db, self.key)
                self.monitored_root = baseline.root
                self.baseline_status.setText(f"Authenticated baseline\n{len(baseline.files):,} files")
            except Exception as exc:
                self.baseline_status.setText("Baseline verification failed")
                self._set_status(str(exc))
        else:
            self.baseline_status.setText("No baseline. Select a trusted directory and create one.")
        self.folder_text.setText(str(self.monitored_root))
        self.folder_text.setToolTip(str(self.monitored_root))
        self._buttons()

    def _set_status(self, text):
        self.status.setText(text)
        self.status.setToolTip(text)

    def _buttons(self):
        busy = self.job is not None
        exists = self.db.exists()
        self.choose.setEnabled(not busy and not exists)
        self.init.setEnabled(not busy and not exists)
        self.verify.setEnabled(not busy and exists)
        self.scan.setEnabled(not busy and exists)
        self.start.setEnabled(not busy and exists)
        self.stop.setEnabled(busy and self.job_kind == "monitor" and not self.job.stop_requested.is_set())

    def _choose_root(self):
        result = QFileDialog.getExistingDirectory(self, "Choose monitored directory", str(self.monitored_root))
        if result:
            self.monitored_root = Path(result).resolve()
            self.folder_text.setText(result)
            self.folder_text.setToolTip(result)

    def _check_root(self, root):
        if (self.state_dir.resolve().is_relative_to(root.resolve()) or
                root.resolve().is_relative_to(self.state_dir.resolve())):
            raise ValueError("The monitored directory and .sentinel storage cannot overlap.")
        if not root.is_dir():
            raise ValueError(f"Directory not found: {root}")

    def _launch(self, kind, task):
        if self.job is not None:
            return
        self.job_kind = kind
        self.job = Job(task, self)
        self.job.result.connect(self._result)
        self.job.error.connect(self._error)
        self.job.finished.connect(self._finished)
        self._set_status({"init": "Creating baseline...", "verify": "Authenticating...",
                          "scan": "Scanning...", "monitor": "Monitoring active"}[kind])
        self._buttons()
        self.job.start()

    def _result(self, message):
        self._set_status(str(message))

    def _error(self, message):
        self._set_status("Operation failed")
        QMessageBox.warning(self, "SentinelFIM", message)

    def _finished(self):
        old = self.job
        self.job = None
        self.job_kind = None
        if old:
            old.deleteLater()
        self._refresh_baseline()
        self._refresh_events()
        if self.close_pending:
            self.close()

    def _create(self):
        root = self.monitored_root
        reply = QMessageBox.question(
            self, "Create trusted baseline",
            f"Treat the current contents of this directory as trusted?\n\n{root}\n\n"
            "A baseline does not determine whether files are malicious."
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        def task(_):
            self._check_root(root)
            snapshot = scan_directory(root)
            if snapshot.errors:
                raise OSError("Incomplete snapshot: " + "; ".join(snapshot.errors[:5]))
            baseline = save_baseline(snapshot.files, root, (), self.db, self.key)
            return f"Baseline created | {len(baseline.files):,} files"
        self._launch("init", task)

    def _verify(self):
        def task(_):
            baseline = load_baseline(self.db, self.key)
            return f"Authentication verified | {len(baseline.files):,} files"
        self._launch("verify", task)

    def _scan(self):
        def task(_):
            baseline = load_baseline(self.db, self.key)
            self._check_root(baseline.root)
            snapshot = scan_directory(baseline.root, baseline.exclusions)
            log = EventLog(self.state_dir, quiet=True)
            if snapshot.errors:
                for problem in snapshot.errors:
                    log.emit("ERROR", source="desktop_scan", message=problem)
                raise OSError("Scan incomplete; missing-file classification skipped.")
            count = Detector(baseline.files, log.emit).reconcile(snapshot.files, "desktop_scan")
            return f"Scan complete | {count} integrity changes"
        self._launch("scan", task)

    def _start(self):
        def task(stop):
            baseline = load_baseline(self.db, self.key)
            self._check_root(baseline.root)
            monitor_directory(baseline, EventLog(self.state_dir, quiet=True), stop_event=stop)
            return "Monitoring stopped"
        self._launch("monitor", task)

    def _stop(self):
        if self.job and self.job_kind == "monitor":
            self.job.stop_requested.set()
            self._set_status("Stopping monitor...")
            self._buttons()

    def _refresh_events(self):
        try:
            records = recent_events(self.state_dir / "events.jsonl")
        except OSError:
            return
        if records == self.records:
            return
        self.records = records
        self.metric_labels["total"].setText(str(len(records)))
        self.metric_labels["high"].setText(str(sum(e.get("severity") in {"HIGH", "CRITICAL"} for e in records)))
        self.metric_labels["modified"].setText(str(sum(e.get("event") in {"MODIFIED", "METADATA_CHANGED"} for e in records)))
        self.metric_labels["renames"].setText(str(sum("RENAMED" in str(e.get("event")) for e in records)))
        self._render()

    def _render(self, *_):
        term = self.search.text().casefold()
        severity = self.severity.currentText()
        previous = self.details.toPlainText()
        self.visible_records = [
            record for record in self.records
            if (severity == "All severities" or record.get("severity") == severity)
            and term in json.dumps(record, ensure_ascii=False).casefold()
        ]
        self.count_label.setText(f"{len(self.visible_records)} of {len(self.records)} recent events")
        self.table.setUpdatesEnabled(False)
        self.table.blockSignals(True)
        self.table.setRowCount(len(self.visible_records))
        selected_row = None
        for row, record in enumerate(self.visible_records):
            timestamp = record.get("timestamp", "")
            try:
                timestamp = datetime.fromisoformat(timestamp).astimezone().strftime("%m-%d %H:%M:%S")
            except (TypeError, ValueError):
                pass
            path = " -> ".join(str(record[k]) for k in ("path", "destination") if record.get(k))
            status = " | ".join(str(record[k]) for k in ("integrity", "destination_integrity", "message") if record.get(k))
            values = [timestamp, record.get("severity", ""), record.get("event", ""), path, status]
            for col, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                item.setToolTip(str(value))
                if col == 1:
                    item.setForeground(QColor(SEVERITY_COLORS.get(value, "#a6b9cf")))
                self.table.setItem(row, col, item)
            if previous and json.dumps(record, indent=2, ensure_ascii=False) == previous:
                selected_row = row
        self.table.clearSelection()
        if selected_row is not None:
            self.table.selectRow(selected_row)
        self.table.blockSignals(False)
        self.table.setUpdatesEnabled(True)
        self._select_event()

    def _select_event(self):
        rows = self.table.selectionModel().selectedRows()
        if not rows:
            self.details.clear()
            self.copy_event.setEnabled(False)
            return
        self.details.setPlainText(json.dumps(self.visible_records[rows[0].row()], indent=2, ensure_ascii=False))
        self.copy_event.setEnabled(True)

    def closeEvent(self, event: QCloseEvent):
        if self.job is not None:
            self.close_pending = True
            self._stop()
            self._set_status("Waiting for background task...")
            event.ignore()
        else:
            event.accept()


def main():
    parser = argparse.ArgumentParser(description="SentinelFIM native desktop client")
    parser.add_argument("--state", type=Path, help="Separate state directory for a demo or another endpoint")
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    app = QApplication([sys.argv[0]])
    app.setStyle("Fusion")
    app.setStyleSheet(STYLE)
    window = SentinelWindow(root, root / args.state if args.state else None)
    window.show()
    return app.exec()
