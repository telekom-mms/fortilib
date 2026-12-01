import unittest
from unittest.mock import (
    MagicMock,
    Mock,
)

from httpx import (
    Client,
    Response,
)

from fortilib import get_by
from fortilib.fortigateapi import FortiGateApi
from fortilib.interface import FortigateInterface
from fortilib.policy import FortigatePolicy
from fortilib.proxypolicy import FortigateProxyPolicy
from fortilib.zone import FortigateZone
from tests import (
    FortigateTest,
    FortiproxyTest,
    data,
)
from tests.test_data import data_zone


class TestFortilibFirewallZones(FortigateTest):
    def test_firewall_base_zones(self):
        self.assertEqual(len(self.fw.zones), 2)

        zone: FortigateZone = get_by("name", "CST", self.fw.zones)
        self.assertIsInstance(zone, FortigateZone)
        self.assertEqual(
            zone.render(),
            {
                "name": "CST",
                "description": "customer zone",
                "intrazone": "deny",
                "interface": [
                    {"interface-name": "port1"},
                    {"interface-name": "port2"},
                ],
            },
        )

    def test_firewall_base_zone_members_resolved(self):
        zone: FortigateZone = get_by("name", "CST", self.fw.zones)

        self.assertEqual(
            [interface.name for interface in zone.interfaces],
            ["port1", "port2"],
        )
        for interface in zone.interfaces:
            self.assertIsInstance(interface, FortigateInterface)
            self.assertIs(
                interface, get_by("name", interface.name, self.fw.interfaces)
            )

    def test_firewall_base_zone_without_members(self):
        zone: FortigateZone = get_by("name", "EMPTY", self.fw.zones)

        self.assertEqual(zone.interfaces, [])
        self.assertEqual(
            zone.render(),
            {
                "name": "EMPTY",
                "description": "",
                "intrazone": "allow",
                "interface": [],
            },
        )

    def test_firewall_base_zones_not_in_interfaces(self):
        self.assertIsNone(get_by("name", "CST", self.fw.interfaces))
        self.assertIs(
            get_by("name", "CST", self.fw.get_interfaces_and_zones()),
            get_by("name", "CST", self.fw.zones),
        )

    def test_firewall_base_zone_missing_interface(self):
        self.fw.fortigate.get_firewall_zone = MagicMock(
            return_value=data_zone.zones_missing_interface
        )

        with self.assertRaises(Exception) as ex:
            self.fw.get_all_objects()

        self.assertEqual(
            str(ex.exception),
            "no interface found with name port1010 for zone BROKEN",
        )

    def test_firewall_base_policy_with_zone(self):
        self.fw.fortigate.get_firewall_policies = MagicMock(
            return_value=data_zone.policies
        )
        self.fw.get_all_objects()

        policy: FortigatePolicy = get_by(
            "name", "policy zone", self.fw.policies
        )
        self.assertIsInstance(policy.srcintf[0], FortigateZone)
        self.assertIs(policy.srcintf[0], get_by("name", "CST", self.fw.zones))
        self.assertIsInstance(policy.dstintf[0], FortigateInterface)

        rendered = policy.render()
        self.assertEqual(rendered["srcintf"], [{"name": "CST"}])
        self.assertEqual(rendered["dstintf"], [{"name": "port5"}])

    def test_firewall_base_policy_missing_zone(self):
        self.fw.fortigate.get_firewall_policies = MagicMock(
            return_value=data_zone.policies_missing_zone
        )

        with self.assertRaises(Exception) as ex:
            self.fw.get_all_objects()

        self.assertEqual(
            str(ex.exception),
            "no interface found with name MISSING",
        )

    def test_firewall_base_proxy_policy_with_zone(self):
        self.fw.fortigate.get_firewall_proxy_policies = MagicMock(
            return_value=data_zone.proxy_policies
        )
        self.fw.get_all_objects()

        policy: FortigateProxyPolicy = get_by(
            "name", "policy 129", self.fw.proxy_policies
        )
        self.assertIsInstance(policy.srcintf[0], FortigateZone)
        self.assertEqual(policy.render()["srcintf"], [{"name": "CST"}])

    def test_firewall_base_address_with_zone(self):
        self.fw.fortigate.get_firewall_address = MagicMock(
            return_value=data_zone.addresses
        )
        self.fw.get_all_objects()

        address = get_by("name", "NET_10.30.224.0_24", self.fw.addresses)
        self.assertIs(address.interface, get_by("name", "CST", self.fw.zones))
        self.assertEqual(address.render()["associated-interface"], "CST")


class TestFortilibFortiproxyZones(FortiproxyTest):
    def test_fortiproxy_no_zones(self):
        self.assertEqual(self.prx.zones, [])
        self.prx.fortigate.get_firewall_zone.assert_not_called()


class TestFortilibZoneApi(unittest.TestCase):
    def setUp(self):
        self.response = Mock(spec=Response)
        self.response.status_code = 200

        self.mock_session = Mock(spec=Client)
        self.fortigate_api = FortiGateApi("127.0.0.1", "test", "test")
        self.fortigate_api.client = self.mock_session

    def test_get_firewall_zone(self):
        self.response.json.return_value = {"results": data.zones}
        self.mock_session.get.return_value = self.response

        result = self.fortigate_api.get_firewall_zone()

        self.mock_session.get.assert_called_once_with(
            "https://127.0.0.1:443/api/v2/cmdb/system/zone/",
            params={"vdom": "root"},
        )
        self.assertEqual(data.zones, result)

    def test_create_firewall_zone(self):
        not_found = Mock(spec=Response)
        not_found.status_code = 404
        self.mock_session.get.return_value = not_found
        self.response.json.return_value = {"status": "success"}
        self.mock_session.post.return_value = self.response
        zone_data = {"name": "CST", "interface": []}

        self.fortigate_api.create_firewall_zone("CST", zone_data)

        self.mock_session.get.assert_called_once_with(
            "https://127.0.0.1:443/api/v2/cmdb/system/zone/CST",
            params={"vdom": "root"},
        )
        self.mock_session.post.assert_called_once_with(
            "https://127.0.0.1:443/api/v2/cmdb/system/zone/",
            json=zone_data,
            params={"vdom": "root"},
        )

    def test_update_firewall_zone(self):
        self.response.json.return_value = {"status": "success"}
        self.mock_session.put.return_value = self.response
        zone_data = {"name": "CST", "interface": []}

        self.fortigate_api.update_firewall_zone("CST", zone_data)

        self.mock_session.put.assert_called_once_with(
            "https://127.0.0.1:443/api/v2/cmdb/system/zone//CST",
            json=zone_data,
            params={"vdom": "root"},
        )

    def test_delete_firewall_zone(self):
        self.response.json.return_value = {"status": "success"}
        self.mock_session.delete.return_value = self.response

        self.fortigate_api.delete_firewall_zone("CST")

        self.mock_session.delete.assert_called_once_with(
            "https://127.0.0.1:443/api/v2/cmdb/system/zone//CST",
            params={"vdom": "root"},
        )
