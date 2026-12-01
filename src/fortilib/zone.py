from fortilib import get_by
from fortilib.base import FortigateNamedObject
from fortilib.interface import FortigateInterface


class FortigateZone(FortigateNamedObject):
    """Fortigate object for zones (``system/zone``).

    A zone groups several interfaces. Policies can use a zone like an
    interface as ``srcintf``/``dstintf``.

    :ivar description: Description of the zone
    :ivar intrazone: Allow or deny traffic between interfaces of the zone
        (``allow`` or ``deny``)
    :ivar interfaces: list of member :class:`fortilib.interface.FortigateInterface`
    """

    def __init__(self):
        super().__init__()

        self.description: str = ""
        self.intrazone: str = "deny"
        self.interfaces: list[FortigateInterface] = []

    def __eq__(self, other):
        if isinstance(other, FortigateZone):
            return (
                self.name == other.name
                and self.intrazone == other.intrazone
                and sorted(interface.name for interface in self.interfaces)
                == sorted(interface.name for interface in other.interfaces)
            )

        return False

    def populate(self, object_data: dict):
        super().populate(object_data)

        self.description = object_data.get("description", self.description)
        self.intrazone = object_data.get("intrazone", self.intrazone)

    def find_interfaces(self, all_interfaces: list[FortigateInterface]):
        """Resolve member interfaces of the zone from the raw `object_data`.

        :param all_interfaces: list of all interfaces of the firewall
        :raises Exception: if a member interface is not found
        """
        interfaces: list[FortigateInterface] = []
        for member in self.object_data.get("interface", []):
            name = member["interface-name"]
            interface = get_by("name", name, all_interfaces)
            if interface is None:
                raise Exception(
                    f"no interface found with name {name} for zone {self.name}"
                )
            interfaces.append(interface)

        self.interfaces = interfaces

    def add_interface(self, interface: FortigateInterface):
        """Add member interface to the zone."""
        if interface not in self.interfaces:
            self.interfaces.append(interface)

    def remove_interface(self, interface: FortigateInterface):
        """Remove member interface from the zone."""
        self.interfaces.remove(interface)

    def render(self) -> dict:
        """Generate dict with all object arguments for fortigate api call.

        :example:
            .. code-block:: json

                {
                    "name": "CST",
                    "description": "Customer zone",
                    "intrazone": "deny",
                    "interface": [
                        {"interface-name": "port2"},
                        {"interface-name": "port3"},
                    ],
                }
        """
        return {
            "name": self.name,
            "description": self.description,
            "intrazone": self.intrazone,
            "interface": [
                {"interface-name": interface.name}
                for interface in sorted(
                    self.interfaces, key=lambda interface: interface.name
                )
            ],
        }

    def __repr__(self):
        return (
            f"{self.__class__.__name__} {self.name} "
            f"Interfaces: {[interface.name for interface in self.interfaces]}"
        )
