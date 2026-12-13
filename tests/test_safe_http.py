import socket
import unittest
from unittest.mock import MagicMock, patch

from scanner.safe_http import (
    PinnedHTTPConnection,
    PinnedHTTPSConnection,
    safe_https_headers,
)


class TestSafeHTTP(unittest.TestCase):

    @patch("scanner.safe_http.socket.getaddrinfo")
    def test_private_ip_is_rejected(self, mock_dns):
        mock_dns.return_value = [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                ("192.168.1.10", 443)
            )
        ]

        with self.assertRaisesRegex(ValueError, "non-public IP"):
            safe_https_headers("https://example.com")

    @patch("scanner.safe_http.PinnedHTTPSConnection")
    def test_redirect_response_is_rejected(self, mock_connection):
        mock_response = (
            mock_connection.return_value.getresponse.return_value
        )
        mock_response.status = 302

        with self.assertRaisesRegex(
            ValueError, "Redirect responses are not followed"
        ):
            safe_https_headers(
                "https://example.com",
                pinned_ip="93.184.216.34"
            )

        mock_connection.return_value.close.assert_called_once()

    @patch("scanner.safe_http.socket.create_connection")
    def test_http_connection_uses_pinned_ip(self, mock_connect):
        mock_socket = MagicMock()
        mock_connect.return_value = mock_socket

        connection = PinnedHTTPConnection(
            "example.com",
            "93.184.216.34",
            timeout=7
        )

        connection.connect()

        mock_connect.assert_called_once_with(
            ("93.184.216.34", 80),
            timeout=7
        )

        self.assertIs(connection.sock, mock_socket)
        connection.close()

    @patch("scanner.safe_http.socket.create_connection")
    def test_https_connection_uses_pinned_ip_and_original_hostname(
        self, mock_connect
    ):
        mock_socket = MagicMock()
        mock_tls_socket = MagicMock()
        mock_context = MagicMock()
        mock_context.wrap_socket.return_value = mock_tls_socket
        mock_connect.return_value = mock_socket

        connection = PinnedHTTPSConnection(
            "example.com",
            "93.184.216.34",
            timeout=7
        )

        connection._context = mock_context
        connection.connect()

        mock_connect.assert_called_once_with(
            ("93.184.216.34", 443),
            timeout=7
        )

        mock_context.wrap_socket.assert_called_once_with(
            mock_socket,
            server_hostname="example.com"
        )

        self.assertIs(connection.sock, mock_tls_socket)
        connection.close()


if __name__ == "__main__":
    unittest.main()