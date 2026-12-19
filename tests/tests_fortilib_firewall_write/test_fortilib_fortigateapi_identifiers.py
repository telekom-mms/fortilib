import unittest
from unittest.mock import Mock

from httpx import (
    Client,
    Response,
)

from fortilib.fortigateapi import (
    FortiGateApi,
    FortiGateApiPolicyDirection,
)

BASE = "https://127.0.0.1:443/api/v2/cmdb/firewall"


class TestFortiGateApiIdentifierEncoding(unittest.TestCase):
    def setUp(self):
        response = Mock(spec=Response)
        response.json.return_value = {}
        response.status_code = 200
        not_found = Mock(spec=Response)
        not_found.status_code = 404

        self.client = Mock(spec=Client)
        self.client.get.return_value = not_found
        self.client.post.return_value = response
        self.client.put.return_value = response
        self.client.delete.return_value = response

        self.api = FortiGateApi("127.0.0.1", "test", "test")
        self.api.client = self.client

    def test_create_checks_existence_with_encoded_name(self):
        self.api.create_firewall_address("NET_10.0.0.0/24", {})

        self.client.get.assert_called_once_with(
            f"{BASE}/address/NET_10.0.0.0%2F24",
            params={"vdom": "root"},
        )

    def test_update_encodes_name(self):
        self.api.update_firewall_address("NET_10.0.0.0/24", {})

        self.client.put.assert_called_once_with(
            f"{BASE}/address//NET_10.0.0.0%2F24",
            json={},
            params={"vdom": "root"},
        )

    def test_delete_encodes_name(self):
        self.api.delete_address_group("grp #1?")

        self.client.delete.assert_called_once_with(
            f"{BASE}/addrgrp//grp%20%231%3F",
            params={"vdom": "root"},
        )

    def test_move_encodes_identifier(self):
        self.api.move_firewall_policy(
            "12", FortiGateApiPolicyDirection.BEFORE, "3"
        )

        self.client.put.assert_called_once_with(
            f"{BASE}/policy//12",
            json=None,
            params={"action": "move", "before": "3", "vdom": "root"},
        )

    def test_proxy_address_is_encoded_once(self):
        self.api.update_firewall_proxy_address("proxy a/b", {})
        self.api.delete_firewall_proxy_address("proxy a/b")

        self.client.put.assert_called_once_with(
            f"{BASE}/proxy-address//proxy%20a%2Fb",
            json={},
            params={"vdom": "root"},
        )
        self.client.delete.assert_called_once_with(
            f"{BASE}/proxy-address//proxy%20a%2Fb",
            params={"vdom": "root"},
        )
