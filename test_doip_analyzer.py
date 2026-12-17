import os
import unittest
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtWidgets import QApplication, QMessageBox

from DOIP_Analyzer import DoIPAnalyzerWindow


class DoIPAddressEditingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.window = DoIPAnalyzerWindow(
            "127.0.0.1",
            13400,
            0x0E80,
            0x1001,
            0x02,
        )

    def tearDown(self):
        self.window.close()
        self.app.processEvents()

    def test_tester_and_target_addresses_remain_editable_when_connected(self):
        self.window._set_connection_controls(True)

        self.assertTrue(self.window.source_edit.isEnabled())
        self.assertTrue(self.window.target_edit.isEnabled())
        self.assertFalse(self.window.host_edit.isEnabled())
        self.assertFalse(self.window.port_spin.isEnabled())

    def test_changed_tester_address_requests_reconnection(self):
        class FakeClient:
            source_address = 0x0E80

            def __init__(self):
                self.stopped = False

            def stop(self):
                self.stopped = True

        client = FakeClient()
        self.window._connected = True
        self.window._client = client
        self.window.source_edit.setText("0E81")

        with patch(
            "DOIP_Analyzer.QMessageBox.question",
            return_value=QMessageBox.StandardButton.Yes,
        ):
            self.window.apply_tester_address()

        self.assertTrue(client.stopped)
        self.assertTrue(self.window._reconnect_after_disconnect)

        with patch("DOIP_Analyzer.QTimer.singleShot") as schedule_reconnect:
            self.window.on_disconnected()

        schedule_reconnect.assert_called_once_with(0, self.window.connect_doip)
        self.assertFalse(self.window._reconnect_after_disconnect)

    def test_did_read_uses_current_target_address(self):
        class FakeClient:
            def __init__(self):
                self.request = None

            def send_did_read(self, target_address, did):
                self.request = (target_address, did)
                return {
                    "timestamp": "now",
                    "direction": "TX",
                    "payload_type": "Diagnostic Message",
                    "source": "0x0E80",
                    "target": f"0x{target_address:04X}",
                    "details": "",
                    "raw": "",
                }

            def stop(self):
                pass

        client = FakeClient()
        self.window._client = client
        self.window.target_edit.setText("1002")
        self.window.did_edit.setText("F187")

        self.window.send_did_read()

        self.assertEqual(client.request, (0x1002, 0xF187))


if __name__ == "__main__":
    unittest.main()
