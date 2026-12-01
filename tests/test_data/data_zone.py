from tests import data

policies = [
    {
        "policyid": 50,
        "q_origin_key": 50,
        "name": "policy zone",
        "srcintf": [{"name": "CST", "q_origin_key": "CST"}],
        "dstintf": [{"name": "port5", "q_origin_key": "port5"}],
        "srcaddr": [
            {
                "name": "NET_172.16.240.120_29",
                "q_origin_key": "NET_172.16.240.120_29",
            }
        ],
        "dstaddr": [
            {
                "name": "NET_198.141.216.0_22",
                "q_origin_key": "NET_198.141.216.0_22",
            },
        ],
        "action": "accept",
        "status": "enable",
        "schedule": "always",
        "service": [{"name": "HTTP", "q_origin_key": "HTTP"}],
        "logtraffic": "all",
        "nat": "disable",
        "ippool": "disable",
        "poolname": [],
        "comments": "zone policy",
    },
]

policies_missing_zone = [
    {
        **policies[0],
        "srcintf": [{"name": "MISSING", "q_origin_key": "MISSING"}],
    },
]

proxy_policies = [
    {
        **data.proxy_policies[0],
        "srcintf": [{"name": "CST", "q_origin_key": "CST"}],
    },
]

addresses = data.addresses + [
    {
        "name": "NET_10.30.224.0_24",
        "q_origin_key": "NET_10.30.224.0_24",
        "subnet": "10.30.224.0 255.255.255.0",
        "type": "ipmask",
        "associated-interface": "CST",
        "comment": "",
    },
]

zones_missing_interface = [
    {
        "name": "BROKEN",
        "q_origin_key": "BROKEN",
        "description": "",
        "intrazone": "deny",
        "interface": [
            {"interface-name": "port1010", "q_origin_key": "port1010"},
        ],
    },
]
