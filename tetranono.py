import asyncio
import json
import sys

from kubernetes.aio import client, config
from kubernetes.aio.client.api.core_v1_api import CoreV1Api
from kubernetes.aio.client.api_client import ApiClient
from traitlets import Unicode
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
    def __init__(self):
        self.pod_unique_connects: dict[tuple[str, str], set[str]] = {}

    def can_process(self, event: dict) -> bool:
        return (
            "process_kprobe" in event
            and event["process_kprobe"]["policy_name"]
            != "capture-outgoing-network-connections"
        )

    def match(self, event: dict) -> bool:
        key = (
            event["process_kprobe"]["process"]["pod"]["namespace"],
            event["process_kprobe"]["process"]["pod"]["name"],
        )
        daddr = event["process_kprobe"]["args"][0]["sock_arg"]["daddr"]

        self.pod_unique_connects.setdefault(key, set[str]()).add(daddr)

        return len(self.pod_unique_connects[key]) > 2

    def get_pod_info(self, event: dict) -> dict:
        return event["process_kprobe"]["process"]["pod"]


class TetraNoNo(Application):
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
        self.processors = [ExecWhacker(), TCPFlowKiller()]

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
                print(line)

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
