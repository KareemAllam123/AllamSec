"""Security regression tests for Windows event XML parsing."""

import unittest

from defusedxml.common import DefusedXmlException

from app.windows_event_collector import (
    parse_windows_event,
    parse_windows_xml,
)


VALID_EVENT = """
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
    <System>
        <EventID>4625</EventID>
        <EventRecordID>100</EventRecordID>
        <TimeCreated SystemTime="2026-01-01T12:00:00Z"/>
        <Computer>TEST-PC</Computer>
    </System>
    <EventData>
        <Data Name="TargetUserName">test-user</Data>
        <Data Name="IpAddress">192.0.2.10</Data>
        <Data Name="LogonType">3</Data>
    </EventData>
</Event>
"""


class TestWindowsXmlSecurity(unittest.TestCase):

    def test_valid_authentication_event(self):
        event = parse_windows_event(VALID_EVENT)

        self.assertIsNotNone(event)
        self.assertEqual(
            event["event_type"],
            "FAILED_LOGIN",
        )
        self.assertEqual(
            event["username"],
            "test-user",
        )
        self.assertEqual(
            event["windows_record_id"],
            "100",
        )

    def test_valid_event_batch(self):
        events, invalid = parse_windows_xml(
            VALID_EVENT + VALID_EVENT
        )

        self.assertEqual(len(events), 2)
        self.assertEqual(invalid, 0)

    def test_dtd_rejected(self):
        xml = "<!DOCTYPE Event>" + VALID_EVENT

        with self.assertRaises(DefusedXmlException):
            parse_windows_event(xml)

    def test_internal_entity_rejected(self):
        xml = (
            '<!DOCTYPE Event ['
            '<!ENTITY sample "synthetic-value">'
            ']>'
            '<Event>&sample;</Event>'
        )

        with self.assertRaises(DefusedXmlException):
            parse_windows_event(xml)

    def test_external_entity_rejected(self):
        xml = (
            '<!DOCTYPE Event ['
            '<!ENTITY sample SYSTEM '
            '"file:///nonexistent-test-file.txt">'
            ']>'
            '<Event>&sample;</Event>'
        )

        with self.assertRaises(DefusedXmlException):
            parse_windows_event(xml)

    def test_external_dtd_rejected(self):
        xml = (
            '<!DOCTYPE Event SYSTEM '
            '"https://example.invalid/test.dtd">'
            '<Event/>'
        )

        with self.assertRaises(DefusedXmlException):
            parse_windows_event(xml)

    def test_batch_dtd_rejected(self):
        events, invalid = parse_windows_xml(
            "<!DOCTYPE Event>" + VALID_EVENT
        )

        self.assertEqual(events, [])
        self.assertEqual(invalid, 1)

    def test_batch_entity_rejected(self):
        xml = (
            '<!DOCTYPE Event ['
            '<!ENTITY sample "synthetic-value">'
            ']>'
            + VALID_EVENT
        )

        events, invalid = parse_windows_xml(xml)

        self.assertEqual(events, [])
        self.assertEqual(invalid, 1)

    def test_malformed_xml_handled(self):
        events, invalid = parse_windows_xml(
            "<Event><System></Event>"
        )

        self.assertEqual(events, [])
        self.assertEqual(invalid, 1)

    def test_empty_xml_handled(self):
        events, invalid = parse_windows_xml("")

        self.assertEqual(events, [])
        self.assertEqual(invalid, 0)

    def test_standard_xml_escaping_supported(self):
        xml = VALID_EVENT.replace(
            "test-user",
            "test&amp;user",
        )

        event = parse_windows_event(xml)

        self.assertEqual(
            event["username"],
            "test&user",
        )


if __name__ == "__main__":
    unittest.main()
