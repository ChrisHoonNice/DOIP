from __future__ import annotations

import argparse
import csv
import ipaddress
import socket
import struct
import sys
import threading
import time
from datetime import datetime

from PyQt6.QtCore import QObject, QThread, QTimer, pyqtSignal, pyqtSlot
from PyQt6.QtWidgets import (
    QApplication,
    QComboBox,
    QFormLayout,
    QFileDialog,
    QGroupBox,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)


DOIP_PORT = 13400
MAX_DOIP_PAYLOAD = 1_048_576
ROUTING_ACTIVATION_SUCCESS = 0x10

PAYLOAD_TYPE_NAMES = {
    0x0000: "Generic Header NACK",
    0x0004: "Vehicle Announcement",
    0x0005: "Routing Activation Request",
    0x0006: "Routing Activation Response",
    0x0007: "Alive Check Request",
    0x0008: "Alive Check Response",
    0x8001: "Diagnostic Message",
    0x8002: "Diagnostic Positive ACK",
    0x8003: "Diagnostic Negative ACK",
}

UDS_SERVICE_NAMES = {
    0x10: "DiagnosticSessionControl",
    0x11: "ECUReset",
    0x14: "ClearDiagnosticInformation",
    0x19: "ReadDTCInformation",
    0x22: "ReadDataByIdentifier",
    0x27: "SecurityAccess",
    0x28: "CommunicationControl",
    0x2E: "WriteDataByIdentifier",
    0x31: "RoutineControl",
    0x34: "RequestDownload",
    0x36: "TransferData",
    0x37: "RequestTransferExit",
    0x3E: "TesterPresent",
}

UDS_NRC_NAMES = {
    0x11: "ServiceNotSupported",
    0x12: "SubFunctionNotSupported",
    0x13: "IncorrectMessageLengthOrInvalidFormat",
    0x22: "ConditionsNotCorrect",
    0x31: "RequestOutOfRange",
    0x33: "SecurityAccessDenied",
    0x35: "InvalidKey",
    0x78: "ResponsePending",
}


def build_doip_packet(
    payload_type: int,
    payload: bytes,
    protocol_version: int = 0x02,
) -> bytes:
    if len(payload) > MAX_DOIP_PAYLOAD:
        raise ValueError("DoIP payload exceeds the configured size limit.")
    header = struct.pack(
        ">BBHI",
        protocol_version,
        protocol_version ^ 0xFF,
        payload_type,
        len(payload),
    )
    return header + payload


class DoIPStreamParser:
    def __init__(self) -> None:
        self._buffer = bytearray()

    def feed(self, data: bytes) -> list[dict[str, object]]:
        self._buffer.extend(data)
        frames = []
        while len(self._buffer) >= 8:
            version, inverse_version, payload_type, payload_length = struct.unpack_from(
                ">BBHI", self._buffer
            )
            if version ^ inverse_version != 0xFF:
                self._buffer.clear()
                raise ValueError("Invalid DoIP version/inverse-version header.")
            if payload_length > MAX_DOIP_PAYLOAD:
                self._buffer.clear()
                raise ValueError(
                    f"DoIP payload length {payload_length} exceeds the safety limit."
                )
            frame_length = 8 + payload_length
            if len(self._buffer) < frame_length:
                break
            payload = bytes(self._buffer[8:frame_length])
            del self._buffer[:frame_length]
            frames.append(
                {
                    "version": version,
                    "payload_type": payload_type,
                    "payload": payload,
                }
            )
        return frames


def parse_vehicle_announcement(
    frame: dict[str, object],
    gateway_ip: str,
) -> dict[str, object] | None:
    if int(frame["payload_type"]) != 0x0004:
        return None
    payload = bytes(frame["payload"])
    if len(payload) < 32:
        return None

    return {
        "ip": gateway_ip,
        "vin": payload[:17].decode("ascii", errors="replace").strip(" \x00"),
        "logical_address": int.from_bytes(payload[17:19], "big"),
        "eid": payload[19:25].hex().upper(),
        "gid": payload[25:31].hex().upper(),
        "further_action": payload[31],
        "sync_status": payload[32] if len(payload) >= 33 else None,
    }


def discover_doip_gateways(
    udp_port: int = DOIP_PORT,
    timeout: float = 1.5,
    protocol_version: int = 0x02,
) -> list[dict[str, object]]:
    request = build_doip_packet(0x0001, b"", protocol_version)
    found: dict[tuple[str, int, str], dict[str, object]] = {}
    deadline = time.monotonic() + timeout

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as discovery_socket:
        discovery_socket.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        discovery_socket.bind(("", 0))
        discovery_socket.sendto(request, ("255.255.255.255", udp_port))

        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            discovery_socket.settimeout(min(0.25, remaining))
            try:
                response, peer = discovery_socket.recvfrom(65_535)
            except socket.timeout:
                continue

            try:
                frames = DoIPStreamParser().feed(response)
            except ValueError:
                continue
            for frame in frames:
                gateway = parse_vehicle_announcement(frame, peer[0])
                if gateway is not None:
                    key = (
                        str(gateway["ip"]),
                        int(gateway["logical_address"]),
                        str(gateway["vin"]),
                    )
                    found[key] = gateway

    return sorted(
        found.values(),
        key=lambda gateway: (
            ipaddress.ip_address(str(gateway["ip"])),
            int(gateway["logical_address"]),
        ),
    )


class DoIPDiscoveryWorker(QObject):
    gateways_found = pyqtSignal(object)
    failed = pyqtSignal(str)
    finished = pyqtSignal()

    def __init__(self, udp_port: int, protocol_version: int) -> None:
        super().__init__()
        self.udp_port = udp_port
        self.protocol_version = protocol_version

    @pyqtSlot()
    def run(self) -> None:
        try:
            gateways = discover_doip_gateways(
                udp_port=self.udp_port,
                protocol_version=self.protocol_version,
            )
            self.gateways_found.emit(gateways)
        except OSError as exc:
            self.failed.emit(f"Gateway discovery failed: {exc}")
        finally:
            self.finished.emit()


def describe_uds(data: bytes) -> str:
    if not data:
        return "Empty UDS payload"

    service_id = data[0]
    if service_id == 0x7F and len(data) >= 3:
        rejected_service = data[1]
        nrc = data[2]
        service_name = UDS_SERVICE_NAMES.get(
            rejected_service, f"Service 0x{rejected_service:02X}"
        )
        nrc_name = UDS_NRC_NAMES.get(nrc, "Unknown NRC")
        return (
            f"Negative response: {service_name}, "
            f"NRC=0x{nrc:02X} ({nrc_name}), raw={data.hex(' ').upper()}"
        )

    if service_id == 0x22:
        dids = [
            f"0x{int.from_bytes(data[index:index + 2], 'big'):04X}"
            for index in range(1, len(data) - 1, 2)
        ]
        suffix = f", DID {', '.join(dids)}" if dids else ""
        if (len(data) - 1) % 2:
            suffix += ", trailing byte present"
        return (
            f"Request: ReadDataByIdentifier{suffix}, "
            f"raw={data.hex(' ').upper()}"
        )

    if service_id == 0x62 and len(data) >= 3:
        did = int.from_bytes(data[1:3], byteorder="big")
        response_data = data[3:].hex(" ").upper() or "(empty)"
        return (
            f"Positive response: ReadDataByIdentifier DID=0x{did:04X}, "
            f"data={response_data}"
        )

    if service_id >= 0x40:
        request_service_id = service_id - 0x40
        service_name = UDS_SERVICE_NAMES.get(
            request_service_id, f"Service 0x{request_service_id:02X}"
        )
        description = f"Positive response: {service_name}"
    else:
        service_name = UDS_SERVICE_NAMES.get(
            service_id, f"Service 0x{service_id:02X}"
        )
        description = f"Request: {service_name}"

    return f"{description}, raw={data.hex(' ').upper()}"


def format_doip_frame(
    frame: dict[str, object],
    direction: str,
) -> dict[str, str]:
    payload_type = int(frame["payload_type"])
    payload = bytes(frame["payload"])
    type_name = PAYLOAD_TYPE_NAMES.get(payload_type, "Unknown payload type")
    source = ""
    target = ""
    details = ""

    if payload_type == 0x8001 and len(payload) >= 4:
        source_address, target_address = struct.unpack_from(">HH", payload)
        source = f"0x{source_address:04X}"
        target = f"0x{target_address:04X}"
        details = describe_uds(payload[4:])
    elif payload_type in (0x8002, 0x8003) and len(payload) >= 5:
        source_address, target_address = struct.unpack_from(">HH", payload)
        source = f"0x{source_address:04X}"
        target = f"0x{target_address:04X}"
        ack_name = "ACK" if payload_type == 0x8002 else "NACK"
        details = f"{ack_name} code=0x{payload[4]:02X}"
    elif payload_type == 0x0005 and len(payload) >= 3:
        source = f"0x{int.from_bytes(payload[:2], 'big'):04X}"
        details = f"Activation type=0x{payload[2]:02X}"
    elif payload_type == 0x0006 and len(payload) >= 5:
        source = f"0x{int.from_bytes(payload[:2], 'big'):04X}"
        target = f"0x{int.from_bytes(payload[2:4], 'big'):04X}"
        response_code = payload[4]
        result = (
            "accepted"
            if response_code == ROUTING_ACTIVATION_SUCCESS
            else "not accepted"
        )
        details = f"Routing activation {result}, code=0x{response_code:02X}"
    elif payload_type == 0x0007:
        details = "Alive check request"
    else:
        details = f"Payload={payload.hex(' ').upper() or '(empty)'}"

    if payload_type != 0x8001:
        details += f" | raw={payload.hex(' ').upper() or '(empty)'}"

    return {
        "timestamp": datetime.now().astimezone().isoformat(timespec="milliseconds"),
        "direction": direction,
        "payload_type": f"0x{payload_type:04X} {type_name}",
        "source": source,
        "target": target,
        "details": details,
        "raw": payload.hex(" ").upper(),
    }


class DoIPClient(QObject):
    frame_received = pyqtSignal(object)
    connected = pyqtSignal(str)
    routing_activated = pyqtSignal(bool, str)
    failed = pyqtSignal(str)
    finished = pyqtSignal()

    def __init__(
        self,
        host: str,
        port: int,
        source_address: int,
        protocol_version: int,
    ) -> None:
        super().__init__()
        self.host = host
        self.port = port
        self.source_address = source_address
        self.protocol_version = protocol_version
        self._socket: socket.socket | None = None
        self._socket_lock = threading.Lock()
        self._stop_event = threading.Event()

    def stop(self) -> None:
        self._stop_event.set()
        with self._socket_lock:
            if self._socket is not None:
                try:
                    self._socket.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def _send_packet(self, payload_type: int, payload: bytes) -> dict[str, str]:
        packet = build_doip_packet(
            payload_type,
            payload,
            protocol_version=self.protocol_version,
        )
        with self._socket_lock:
            if self._socket is None:
                raise ConnectionError("DoIP connection is not active.")
            self._socket.sendall(packet)
        return format_doip_frame(
            {
                "payload_type": payload_type,
                "payload": payload,
                "version": self.protocol_version,
            },
            "TX",
        )

    def send_did_read(self, target_address: int, did: int) -> dict[str, str]:
        diagnostic_payload = struct.pack(
            ">HHBH",
            self.source_address,
            target_address,
            0x22,
            did,
        )
        return self._send_packet(0x8001, diagnostic_payload)

    @pyqtSlot()
    def run(self) -> None:
        connection: socket.socket | None = None
        try:
            connection = socket.create_connection(
                (self.host, self.port),
                timeout=2.0,
            )
            connection.settimeout(0.25)
            with self._socket_lock:
                self._socket = connection

            if self._stop_event.is_set():
                return

            self.connected.emit(f"Connected to {self.host}:{self.port}")
            activation_payload = (
                struct.pack(">HB", self.source_address, 0x00) + bytes(4)
            )
            activation_log = self._send_packet(0x0005, activation_payload)
            self.frame_received.emit(activation_log)

            parser = DoIPStreamParser()
            while not self._stop_event.is_set():
                try:
                    data = connection.recv(65_536)
                except socket.timeout:
                    continue
                if not data:
                    break

                for frame in parser.feed(data):
                    self.frame_received.emit(format_doip_frame(frame, "RX"))
                    payload_type = int(frame["payload_type"])
                    payload = bytes(frame["payload"])
                    if payload_type == 0x0006 and len(payload) >= 5:
                        accepted = payload[4] == ROUTING_ACTIVATION_SUCCESS
                        status = (
                            "Routing activation accepted."
                            if accepted
                            else f"Routing activation denied (0x{payload[4]:02X})."
                        )
                        self.routing_activated.emit(accepted, status)
                    elif payload_type == 0x0007:
                        alive_response = self._send_packet(
                            0x0008,
                            struct.pack(">H", self.source_address),
                        )
                        self.frame_received.emit(alive_response)
        except Exception as exc:
            if not self._stop_event.is_set():
                self.failed.emit(f"{type(exc).__name__}: {exc}")
        finally:
            with self._socket_lock:
                self._socket = None
            if connection is not None:
                connection.close()
            self.finished.emit()


class DoIPAnalyzerWindow(QMainWindow):
    def __init__(
        self,
        host: str,
        port: int,
        source_address: int,
        target_address: int,
        protocol_version: int,
    ) -> None:
        super().__init__()
        self.setWindowTitle("DoIP / UDS Analyzer")
        self.resize(1200, 720)
        self._thread: QThread | None = None
        self._client: DoIPClient | None = None
        self._discovery_thread: QThread | None = None
        self._discovery_worker: DoIPDiscoveryWorker | None = None
        self._discovered_gateways: list[dict[str, object]] = []
        self._discovery_error: str | None = None
        self._logs: list[dict[str, str]] = []
        self._connected = False
        self._routing_active = False
        self._reconnect_after_disconnect = False

        self.host_edit = QLineEdit(host)
        self.port_spin = QSpinBox()
        self.port_spin.setRange(1, 65_535)
        self.port_spin.setValue(port)
        self.source_edit = QLineEdit(f"{source_address:04X}")
        self.source_edit.setToolTip(
            "Tester logical address. Changing it while connected requires reconnecting."
        )
        self.target_edit = QLineEdit(f"{target_address:04X}")
        self.target_edit.setToolTip(
            "Target ECU address is used by the next DID request."
        )
        self.version_box = QComboBox()
        self.version_box.addItem("0x02", 0x02)
        self.version_box.addItem("0x03", 0x03)
        version_index = self.version_box.findData(protocol_version)
        if version_index >= 0:
            self.version_box.setCurrentIndex(version_index)

        connection_group = QGroupBox("DoIP TCP 연결")
        connection_form = QFormLayout(connection_group)
        connection_form.addRow("Gateway IP / Host (manual)", self.host_edit)
        connection_form.addRow("TCP Port", self.port_spin)
        connection_form.addRow("Tester logical address (hex)", self.source_edit)
        connection_form.addRow("Target ECU address (hex)", self.target_edit)
        connection_form.addRow("DoIP version", self.version_box)

        self.did_edit = QLineEdit("F190")
        self.did_edit.setMaximumWidth(110)
        self.read_did_button = QPushButton("DID 읽기 (0x22)")
        self.read_did_button.setEnabled(False)
        self.discover_button = QPushButton("게이트웨이 자동 검색")
        self.discover_button.setToolTip(
            "로컬 네트워크에서 DoIP 게이트웨이를 검색한 뒤 연결합니다."
        )
        self.connect_button = QPushButton("수동 IP 연결")
        self.connect_button.setToolTip(
            "위 IP/Host 입력란의 주소로 검색 없이 직접 연결합니다."
        )
        self.disconnect_button = QPushButton("연결 해제")
        self.disconnect_button.setEnabled(False)
        self.save_button = QPushButton("로그 CSV 저장")
        self.clear_button = QPushButton("로그 지우기")
        self.status_label = QLabel("Disconnected")

        connection_controls = QHBoxLayout()
        connection_controls.addWidget(self.discover_button)
        connection_controls.addWidget(self.connect_button)
        connection_controls.addWidget(self.disconnect_button)
        connection_controls.addStretch()

        diagnostic_controls = QHBoxLayout()
        diagnostic_controls.addWidget(QLabel("DID (hex)"))
        diagnostic_controls.addWidget(self.did_edit)
        diagnostic_controls.addWidget(self.read_did_button)
        diagnostic_controls.addStretch()

        log_controls = QHBoxLayout()
        log_controls.addWidget(self.save_button)
        log_controls.addWidget(self.clear_button)
        log_controls.addStretch()
        log_controls.addWidget(self.status_label)

        self.table = QTableWidget(0, 7)
        self.table.setHorizontalHeaderLabels(
            ["Time", "Direction", "DoIP Payload", "Source", "Target", "Details", "Raw"]
        )
        self.table.setAlternatingRowColors(True)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setWordWrap(True)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setColumnWidth(0, 180)
        self.table.setColumnWidth(1, 75)
        self.table.setColumnWidth(2, 220)
        self.table.setColumnWidth(3, 90)
        self.table.setColumnWidth(4, 90)

        root_layout = QVBoxLayout()
        root_layout.addWidget(connection_group)
        root_layout.addLayout(connection_controls)
        root_layout.addLayout(diagnostic_controls)
        root_layout.addLayout(log_controls)
        root_layout.addWidget(self.table)
        root = QWidget()
        root.setLayout(root_layout)
        self.setCentralWidget(root)

        self.discover_button.clicked.connect(self.discover_gateway)
        self.connect_button.clicked.connect(self.connect_doip)
        self.disconnect_button.clicked.connect(self.disconnect_doip)
        self.read_did_button.clicked.connect(self.send_did_read)
        self.save_button.clicked.connect(self.save_log)
        self.clear_button.clicked.connect(self.clear_log)
        self.host_edit.textChanged.connect(self.update_read_button)
        self.source_edit.editingFinished.connect(self.apply_tester_address)

    def _parse_logical_address(self, field: QLineEdit, label: str) -> int:
        try:
            value = int(field.text().strip(), 16)
        except ValueError as exc:
            raise ValueError(f"{label} must be a hexadecimal 16-bit address.") from exc
        if not 0 <= value <= 0xFFFF:
            raise ValueError(f"{label} must be between 0x0000 and 0xFFFF.")
        return value

    @pyqtSlot()
    def connect_doip(self) -> None:
        if self._thread is not None or self._discovery_thread is not None:
            return
        try:
            source_address = self._parse_logical_address(
                self.source_edit,
                "Tester address",
            )
        except ValueError as exc:
            QMessageBox.warning(self, "Invalid address", str(exc))
            return

        self.discover_button.setEnabled(False)
        self.connect_button.setEnabled(False)
        self.disconnect_button.setEnabled(False)
        self.host_edit.setEnabled(False)
        self.port_spin.setEnabled(False)
        self.source_edit.setEnabled(False)
        self.target_edit.setEnabled(False)
        self.version_box.setEnabled(False)
        self.status_label.setText("Connecting...")
        self._thread = QThread(self)
        self._client = DoIPClient(
            self.host_edit.text().strip(),
            self.port_spin.value(),
            source_address,
            int(self.version_box.currentData()),
        )
        self._client.moveToThread(self._thread)
        self._thread.started.connect(self._client.run)
        self._client.connected.connect(self.on_connected)
        self._client.routing_activated.connect(self.on_routing_activated)
        self._client.frame_received.connect(self.add_log_entry)
        self._client.failed.connect(self.on_error)
        self._client.finished.connect(self._thread.quit)
        self._client.finished.connect(self._client.deleteLater)
        self._thread.finished.connect(self.on_disconnected)
        self._thread.finished.connect(self._thread.deleteLater)
        self._thread.start()

    @pyqtSlot()
    def discover_gateway(self) -> None:
        if self._thread is not None or self._discovery_thread is not None:
            return
        try:
            self._parse_logical_address(self.source_edit, "Tester address")
        except ValueError as exc:
            QMessageBox.warning(self, "Invalid address", str(exc))
            return

        self.discover_button.setEnabled(False)
        self.connect_button.setEnabled(False)
        self.disconnect_button.setEnabled(False)
        self.host_edit.setEnabled(False)
        self.port_spin.setEnabled(False)
        self.source_edit.setEnabled(False)
        self.target_edit.setEnabled(False)
        self.version_box.setEnabled(False)
        self.status_label.setText("Searching for DoIP gateways on the local network...")

        self._discovered_gateways = []
        self._discovery_error = None
        self._discovery_thread = QThread(self)
        self._discovery_worker = DoIPDiscoveryWorker(
            self.port_spin.value(),
            int(self.version_box.currentData()),
        )
        self._discovery_worker.moveToThread(self._discovery_thread)
        self._discovery_thread.started.connect(self._discovery_worker.run)
        self._discovery_worker.gateways_found.connect(self.on_gateways_found)
        self._discovery_worker.failed.connect(self.on_discovery_error)
        self._discovery_worker.finished.connect(self._discovery_thread.quit)
        self._discovery_worker.finished.connect(self._discovery_worker.deleteLater)
        self._discovery_thread.finished.connect(self.on_discovery_finished)
        self._discovery_thread.finished.connect(self._discovery_thread.deleteLater)
        self._discovery_thread.start()

    @pyqtSlot(object)
    def on_gateways_found(self, gateways: list[dict[str, object]]) -> None:
        self._discovered_gateways = gateways

    @pyqtSlot(str)
    def on_discovery_error(self, message: str) -> None:
        self._discovery_error = message
        self.status_label.setText("Gateway discovery error")

    @pyqtSlot()
    def on_discovery_finished(self) -> None:
        self._discovery_thread = None
        self._discovery_worker = None
        if self._discovery_error is not None:
            QMessageBox.warning(self, "Discovery error", self._discovery_error)
            self._discovery_error = None
        elif not self._discovered_gateways:
            self.status_label.setText("No DoIP gateway found.")
            QMessageBox.information(
                self,
                "Gateway not found",
                "No DoIP vehicle announcement was received. "
                "Check the connector, network adapter, firewall, and UDP port.",
            )
        else:
            selected_gateway = self._discovered_gateways[0]
            if len(self._discovered_gateways) > 1:
                labels = [
                    f"{gateway['ip']} | ECU 0x{int(gateway['logical_address']):04X} "
                    f"| VIN {gateway['vin'] or 'unknown'}"
                    for gateway in self._discovered_gateways
                ]
                selected, accepted = QInputDialog.getItem(
                    self,
                    "Select DoIP gateway",
                    "Multiple gateways responded:",
                    labels,
                    0,
                    False,
                )
                if accepted:
                    selected_gateway = self._discovered_gateways[labels.index(selected)]
                else:
                    selected_gateway = {}

            if selected_gateway:
                self.host_edit.setText(str(selected_gateway["ip"]))
                self.status_label.setText(
                    f"Found {selected_gateway['ip']}, connecting..."
                )
                self._discovered_gateways = []
                self.connect_doip()
                return
            self.status_label.setText("Gateway selection cancelled.")

        self._discovered_gateways = []
        self.discover_button.setEnabled(True)
        self.connect_button.setEnabled(True)
        self.host_edit.setEnabled(True)
        self.port_spin.setEnabled(True)
        self.source_edit.setEnabled(True)
        self.target_edit.setEnabled(True)
        self.version_box.setEnabled(True)

    def _set_connection_controls(self, connected: bool) -> None:
        self.discover_button.setEnabled(not connected)
        self.connect_button.setEnabled(not connected)
        self.disconnect_button.setEnabled(connected)
        self.host_edit.setEnabled(not connected)
        self.port_spin.setEnabled(not connected)
        self.source_edit.setEnabled(True)
        self.target_edit.setEnabled(True)
        self.version_box.setEnabled(not connected)
        self.update_read_button()

    @pyqtSlot()
    def apply_tester_address(self) -> None:
        if not self._connected or self._client is None:
            return
        try:
            source_address = self._parse_logical_address(
                self.source_edit,
                "Tester address",
            )
        except ValueError as exc:
            QMessageBox.warning(self, "Invalid address", str(exc))
            self.source_edit.setText(f"{self._client.source_address:04X}")
            return

        if source_address == self._client.source_address:
            return

        confirmation = QMessageBox.question(
            self,
            "Reconnect with new Tester address?",
            "The Tester address is negotiated during DoIP routing activation. "
            "The current TCP session must reconnect to apply the new address.\n\n"
            "Reconnect now?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if confirmation != QMessageBox.StandardButton.Yes:
            self.source_edit.setText(f"{self._client.source_address:04X}")
            return

        self._reconnect_after_disconnect = True
        self.status_label.setText("Reconnecting with the new Tester address...")
        self.disconnect_doip()

    @pyqtSlot(str)
    def on_connected(self, status: str) -> None:
        self.status_label.setText(status)
        self._connected = True
        self._set_connection_controls(True)

    @pyqtSlot(bool, str)
    def on_routing_activated(self, accepted: bool, status: str) -> None:
        self._routing_active = accepted
        self.status_label.setText(status)
        self.update_read_button()

    @pyqtSlot()
    def disconnect_doip(self) -> None:
        if self._client is not None:
            self._client.stop()
        self.disconnect_button.setEnabled(False)
        self.read_did_button.setEnabled(False)
        self.source_edit.setEnabled(False)
        self.target_edit.setEnabled(False)
        self.status_label.setText("Disconnecting...")

    @pyqtSlot(str)
    def on_error(self, message: str) -> None:
        self.status_label.setText("Connection error")
        QMessageBox.critical(self, "DoIP connection error", message)

    @pyqtSlot()
    def on_disconnected(self) -> None:
        self._client = None
        self._thread = None
        self._connected = False
        self._routing_active = False
        self._set_connection_controls(False)
        if self._reconnect_after_disconnect:
            self._reconnect_after_disconnect = False
            self.status_label.setText("Reconnecting...")
            QTimer.singleShot(0, self.connect_doip)
        else:
            self.status_label.setText("Disconnected")

    def update_read_button(self) -> None:
        self.read_did_button.setEnabled(
            self._connected and self._routing_active
        )
        self.read_did_button.setToolTip(
            "Read-only DID requests become available after routing activation."
            if not self._routing_active
            else "Send a read-only UDS 0x22 DID request to the selected ECU. "
            "Use only on systems you are authorized to diagnose."
        )

    @pyqtSlot()
    def send_did_read(self) -> None:
        if self._client is None:
            return
        try:
            target_address = self._parse_logical_address(
                self.target_edit,
                "Target ECU address",
            )
            did = int(self.did_edit.text().strip(), 16)
            if not 0 <= did <= 0xFFFF:
                raise ValueError("DID must be between 0x0000 and 0xFFFF.")
            entry = self._client.send_did_read(target_address, did)
        except (ValueError, PermissionError, ConnectionError, OSError) as exc:
            QMessageBox.warning(self, "Cannot send DID request", str(exc))
            return
        self.add_log_entry(entry)

    @pyqtSlot(object)
    def add_log_entry(self, entry: dict[str, str]) -> None:
        self._logs.append(entry)
        row = self.table.rowCount()
        self.table.insertRow(row)
        columns = (
            "timestamp",
            "direction",
            "payload_type",
            "source",
            "target",
            "details",
            "raw",
        )
        for column, key in enumerate(columns):
            self.table.setItem(row, column, QTableWidgetItem(entry[key]))
        self.table.scrollToBottom()

    @pyqtSlot()
    def save_log(self) -> None:
        if not self._logs:
            QMessageBox.information(
                self,
                "No logs",
                "There are no communication logs to save.",
            )
            return
        suggested_name = datetime.now().strftime("doip_log_%Y%m%d_%H%M%S.csv")
        path, _ = QFileDialog.getSaveFileName(
            self,
            "Save DoIP log",
            suggested_name,
            "CSV files (*.csv)",
        )
        if not path:
            return
        try:
            with open(path, "w", newline="", encoding="utf-8-sig") as log_file:
                writer = csv.DictWriter(
                    log_file,
                    fieldnames=(
                        "timestamp",
                        "direction",
                        "payload_type",
                        "source",
                        "target",
                        "details",
                        "raw",
                    ),
                )
                writer.writeheader()
                writer.writerows(self._logs)
        except OSError as exc:
            QMessageBox.critical(self, "Save failed", str(exc))
            return
        self.status_label.setText(f"Saved {len(self._logs)} log entries")

    @pyqtSlot()
    def clear_log(self) -> None:
        self.table.setRowCount(0)
        self._logs.clear()

    def closeEvent(self, event) -> None:
        if self._client is not None:
            self._client.stop()
        if self._thread is not None:
            self._thread.quit()
            self._thread.wait(2500)
        event.accept()


def main() -> int:
    parser = argparse.ArgumentParser(description="DoIP / UDS TCP monitor")
    parser.add_argument("--host", default="169.254.19.1")
    parser.add_argument("--port", type=int, default=DOIP_PORT)
    parser.add_argument(
        "--source-address",
        type=lambda value: int(value, 16),
        default=0x0E80,
    )
    parser.add_argument(
        "--target-address",
        type=lambda value: int(value, 16),
        default=0x1001,
    )
    parser.add_argument(
        "--version",
        type=lambda value: int(value, 16),
        choices=(0x02, 0x03),
        default=0x02,
    )
    args = parser.parse_args()

    app = QApplication(sys.argv)
    window = DoIPAnalyzerWindow(
        args.host,
        args.port,
        args.source_address,
        args.target_address,
        args.version,
    )
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())