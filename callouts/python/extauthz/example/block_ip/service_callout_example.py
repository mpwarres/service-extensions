# Copyright 2025 Google LLC.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import logging
import ipaddress
import traceback
import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '../..')))
from service.callout_server import CalloutServerAuth
from service.callout_tools import allow_request, deny_request
from envoy.service.auth.v3 import external_auth_pb2 as auth_pb2
from envoy.type.v3 import http_status_pb2

class CalloutServerExample(CalloutServerAuth):
    """External authorization server implementing IP-based access control.

    Attributes:
        trusted_proxy_hops: Number of trusted proxy IPs appended to the right
            of the client IP in ``X-Forwarded-For``. Defaults to ``0``, which
            uses ``request.attributes.source.address`` when populated by Envoy
            and otherwise falls back to the rightmost ``X-Forwarded-For``
            entry. Set to ``1`` when deployed behind a Google Cloud External
            Application Load Balancer (which appends ``<client-ip>, <lb-ip>``)
            and extracting the client IP from ``X-Forwarded-For``.
    """

    BLOCKED_IP_RANGE = ipaddress.ip_network('10.0.0.0/24')

    def __init__(self, *args, trusted_proxy_hops: int = 0, **kwargs):
        if trusted_proxy_hops < 0:
            raise ValueError("trusted_proxy_hops must be non-negative")
        self.trusted_proxy_hops = trusted_proxy_hops
        super().__init__(*args, **kwargs)

    def on_check(self, request: auth_pb2.CheckRequest, context) -> auth_pb2.CheckResponse:
        try:
            client_ip = self.extract_client_ip(request)

            # Reject if no client IP could be extracted
            if client_ip is None:
                logging.info("Request denied: could not extract client IP")
                return deny_request(
                    status_code=http_status_pb2.StatusCode.Forbidden,
                    headers=[('x-client-ip-allowed', 'false')]
                )

            # Reject if IP is invalid
            if not self.is_valid_ip(client_ip):
                logging.info(f"Request denied: invalid IP address: {client_ip}")
                return deny_request(
                    status_code=http_status_pb2.StatusCode.Forbidden,
                    headers=[('x-client-ip-allowed', 'false')]
                )

            # Reject if IP is in blocked range
            if self.is_ip_blocked(client_ip):
                logging.info(f"Request denied for blocked IP: {client_ip}")
                return deny_request(
                    status_code=http_status_pb2.StatusCode.Forbidden,
                    headers=[('x-client-ip-allowed', 'false')]
                )

            # ALLOW the request if all checks pass
            logging.info(f"Request allowed for IP: {client_ip}")
            return allow_request(headers_to_add=[('x-client-ip-allowed', 'true')])

        except Exception as e:
            logging.error(f"Error in Check method: {str(e)}")
            logging.error(traceback.format_exc())
            return deny_request(
                status_code=http_status_pb2.StatusCode.InternalServerError,
                headers=[('x-client-ip-allowed', 'false')]
            )

    def _extract_source_address(self, request: auth_pb2.CheckRequest) -> str | None:
        """Extracts the Envoy-populated downstream peer IP from attributes.source.address."""
        if (
            request.HasField('attributes')
            and request.attributes.HasField('source')
            and request.attributes.source.HasField('address')
            and request.attributes.source.address.HasField('socket_address')
        ):
            addr = request.attributes.source.address.socket_address.address.strip()
            if addr:
                return addr
        return None

    def extract_client_ip(self, request: auth_pb2.CheckRequest) -> str | None:
        """Extracts the trusted client IP address from the CheckRequest.

        When ``trusted_proxy_hops == 0`` (the default), prefers the
        non-spoofable Envoy-populated ``attributes.source.address`` if present,
        and otherwise extracts the rightmost entry of ``X-Forwarded-For``.
        When ``trusted_proxy_hops > 0``, extracts the entry
        ``trusted_proxy_hops`` positions to the left of the rightmost
        ``X-Forwarded-For`` entry (skipping trusted proxy IPs appended on the
        right).
        """
        if self.trusted_proxy_hops == 0:
            source_ip = self._extract_source_address(request)
            if source_ip is not None:
                return source_ip

        xff_entries: list[str] = []
        if (
            request.HasField('attributes')
            and request.attributes.HasField('request')
            and request.attributes.request.HasField('http')
        ):
            http_req = request.attributes.request.http
            if http_req.HasField('header_map'):
                for header in http_req.header_map.headers:
                    if header.key.lower() == 'x-forwarded-for':
                        if header.raw_value:
                            try:
                                raw_str = header.raw_value.decode('utf-8')
                            except UnicodeDecodeError:
                                logging.warning(
                                    "Invalid UTF-8 in x-forwarded-for header"
                                )
                                return None
                            xff_entries.extend(
                                entry.strip() for entry in raw_str.split(',')
                            )
                        elif header.value:
                            xff_entries.extend(
                                entry.strip() for entry in header.value.split(',')
                            )

            if not xff_entries and http_req.headers:
                for key, value in http_req.headers.items():
                    if key.lower() == 'x-forwarded-for' and value:
                        xff_entries.extend(
                            entry.strip() for entry in value.split(',')
                        )

        target_index = len(xff_entries) - 1 - self.trusted_proxy_hops
        if target_index < 0:
            return None

        client_ip = xff_entries[target_index]
        return client_ip if client_ip else None

    def is_valid_ip(self, ip_str: str) -> bool:
        """Check if the IP address is valid."""
        try:
            ipaddress.ip_address(ip_str)
            return True
        except ValueError:
            return False

    def is_ip_blocked(self, ip_str: str) -> bool:
        """Check if the IP address is in the blocked range."""
        try:
            ip_addr = ipaddress.ip_address(ip_str)
            if (
                isinstance(ip_addr, ipaddress.IPv6Address)
                and ip_addr.ipv4_mapped is not None
            ):
                ip_addr = ip_addr.ipv4_mapped
            return ip_addr in self.BLOCKED_IP_RANGE
        except ValueError:
            logging.warning(f"Invalid IP address in is_ip_blocked: {ip_str}")
            return True

if __name__ == '__main__':
    logging.basicConfig(level=logging.DEBUG)
    CalloutServerExample().run()
