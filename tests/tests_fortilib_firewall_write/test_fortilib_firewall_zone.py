from fortilib import get_by
from fortilib.policy import FortigatePolicy
from fortilib.zone import FortigateZone
from tests import FortigateTest


class TestFortilibFirewallZone(FortigateTest):
    def test_firewall_base_zone_create(self):
        zone = FortigateZone()
        zone.name = "APP"
        zone.description = "application zone"
        zone.add_interface(get_by("name", "port5", self.fw.interfaces))
        zone.add_interface(get_by("name", "port4", self.fw.interfaces))
        # duplicate member is ignored
        zone.add_interface(get_by("name", "port4", self.fw.interfaces))

        self.fw.create_firewall_zone(zone)

        self.fw.fortigate.create_firewall_zone.assert_called_once_with(
            "APP",
            {
                "name": "APP",
                "description": "application zone",
                "intrazone": "deny",
                "interface": [
                    {"interface-name": "port4"},
                    {"interface-name": "port5"},
                ],
            },
        )
        self.assertTrue(zone in self.fw.zones)
        self.assertIs(
            get_by("name", "APP", self.fw.get_interfaces_and_zones()), zone
        )

    def test_firewall_base_zone_update(self):
        zone: FortigateZone = get_by("name", "CST", self.fw.zones)
        zone.intrazone = "allow"
        zone.remove_interface(get_by("name", "port2", self.fw.interfaces))

        self.fw.update_firewall_zone(zone)

        self.fw.fortigate.update_firewall_zone.assert_called_once_with(
            "CST",
            {
                "name": "CST",
                "description": "customer zone",
                "intrazone": "allow",
                "interface": [
                    {"interface-name": "port1"},
                ],
            },
        )

    def test_firewall_base_zone_delete(self):
        zone: FortigateZone = get_by("name", "CST", self.fw.zones)

        self.fw.delete_firewall_zone(zone)

        self.fw.fortigate.delete_firewall_zone.assert_called_once_with("CST")
        self.assertTrue(zone not in self.fw.zones)

    def test_firewall_base_policy_create_with_zone(self):
        policy = FortigatePolicy()
        policy.add_source_interface(get_by("name", "CST", self.fw.zones))
        policy.add_destination_interface(
            get_by("name", "port5", self.fw.interfaces)
        )
        policy.service.append(get_by("name", "HTTP", self.fw.services))
        policy.add_source_address(
            get_by("name", "NET_172.16.240.120_29", self.fw.addresses)
        )
        policy.add_destination_address(
            get_by("name", "NET_198.141.216.0_22", self.fw.addresses)
        )

        self.fw.create_firewall_policy(policy)

        rendered = self.fw.fortigate.create_firewall_policy.call_args[0][1]
        self.assertEqual(rendered["srcintf"], [{"name": "CST"}])
        self.assertEqual(rendered["dstintf"], [{"name": "port5"}])

    def test_firewall_base_zone_equal_independent_of_member_order(self):
        port1 = get_by("name", "port1", self.fw.interfaces)
        port2 = get_by("name", "port2", self.fw.interfaces)

        zone = FortigateZone()
        zone.name = "CST"
        zone.add_interface(port2)
        zone.add_interface(port1)

        other = FortigateZone()
        other.name = "CST"
        other.add_interface(port1)
        other.add_interface(port2)

        self.assertEqual(zone, other)

        other.remove_interface(port2)
        self.assertNotEqual(zone, other)
