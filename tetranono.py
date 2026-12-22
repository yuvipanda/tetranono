import asyncio
import ipaddress
import json
import sys

from kubernetes.aio import client, config
from kubernetes.aio.client.api.core_v1_api import CoreV1Api
from kubernetes.aio.client.api_client import ApiClient
from traitlets import List, Unicode
from traitlets.config import Application, LoggingConfigurable
from traitlets.config.application import ArgvType


class Processor(LoggingConfigurable):
    def can_process(self, event: dict) -> bool: ...

    def match(self, event: dict) -> bool: ...

    def get_pod_info(self, event: dict) -> dict: ...


class ExecWhacker(Processor):
    def can_process(self, event: dict) -> bool:
        return "process_exec" in event

    def match(self, event: dict) -> bool:
        cmdline = event["process_exec"]["process"]["binary"] + event["process_exec"][
            "process"
        ].get("arguments", "")
        return "yuvi-test" in cmdline

    def get_pod_info(self, event: dict) -> dict:
        return event["process_exec"]["process"]["pod"]


class TCPFlowKiller(Processor):
    banned_network_cidrs = List(
        Unicode(),
        help="""
        List of CIDRs where any outgoing connections to them immediately results in a pod kill
        """,
        config=True,
    )

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.pod_unique_connects: dict[
            tuple[str, str], set[ipaddress.IPv4Address | ipaddress.IPv6Address]
        ] = {}
        self.banned_network_cidrs_processed = [
            ipaddress.ip_network(n) for n in self.banned_network_cidrs
        ]

    def can_process(self, event: dict) -> bool:
        return (
            "process_kprobe" in event
            and event["process_kprobe"]["policy_name"]
            == "capture-outgoing-network-connections"
        )

    def match(self, event: dict) -> bool:
        key = (
            event["process_kprobe"]["process"]["pod"]["namespace"],
            event["process_kprobe"]["process"]["pod"]["name"],
        )
        daddr = ipaddress.ip_address(
            event["process_kprobe"]["args"][0]["sock_arg"]["daddr"]
        )

        print(daddr)
        # Kill if the destination IP is part of our kill list
        if any(daddr in network for network in self.banned_network_cidrs_processed):
            return True
        self.pod_unique_connects.setdefault(
            key, set[ipaddress.IPv4Address | ipaddress.IPv6Address]()
        ).add(daddr)

        return len(self.pod_unique_connects[key]) > 2

    def get_pod_info(self, event: dict) -> dict:
        return event["process_kprobe"]["process"]["pod"]


class TetraNoNo(Application):
    config_file = Unicode(
        "tetragon_config.py",
        help="""
        Traitlets config file to load
        """,
        config=True,
    )
    tetragon_namespace = Unicode(
        "",
        help="""
        Namespace to look for tetragon pods in
        """,
        config=True,
    )

    async def kill_pod(self, api: CoreV1Api, ns: str, pod_name: str):
        await api.delete_namespaced_pod(pod_name, ns, grace_period_seconds=0)
        self.log.info(f"Killed pod {pod_name}")

    def initialize(self, argv: ArgvType = None) -> None:
        super().initialize(argv)
        self.parse_command_line(argv)
        self.load_config_file(self.config_file)
        self.processors = [ExecWhacker(parent=self), TCPFlowKiller(parent=self)]

    async def start(self, *args, **kwargs):
        await config.load_kube_config()
        async with ApiClient() as api:
            v1: CoreV1Api = client.CoreV1Api(api)
            print(self.tetragon_namespace)
            pods = await v1.list_namespaced_pod(
                self.tetragon_namespace,
                label_selector="app.kubernetes.io/name=tetragon",
            )
            # Only support 1 pod atm
            assert len(pods.items) == 1
            pod_name = pods.items[0].metadata.name

            print(f"watching logs from {pod_name}")
            raw_resp = await v1.read_namespaced_pod_log_without_preload_content(
                pod_name,
                self.tetragon_namespace,
                "export-stdout",
                tail_lines=50,  # Start from last 50lines, not from start of container
                follow=True,
                _request_timeout=None,
            )
            while True:
                line = await raw_resp.content.readline()

                event: dict = json.loads(line)
                for processor in self.processors:
                    if processor.can_process(event):
                        if processor.match(event):
                            pod = processor.get_pod_info(event)
                            await self.kill_pod(v1, pod["namespace"], pod["name"])


async def main():
    app = TetraNoNo()
    app.initialize(sys.argv)
    await app.start()


asyncio.run(main())
