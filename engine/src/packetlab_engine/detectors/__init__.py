"""Independent streaming detector families."""

from packetlab_engine.model import Detector, Limits

from .arp import ARP
from .dns import DNS
from .snmp import SNMP
from .tcp import TCP
from .vlan import VLAN


def default_detectors(limits: Limits) -> list[Detector]:
    return [TCP(limits), ARP(limits), VLAN(limits), SNMP(limits), DNS(limits)]
