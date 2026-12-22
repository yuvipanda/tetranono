import asyncio
import json

from kubernetes.aio import client, config
from kubernetes.aio.client.api.core_v1_api import CoreV1Api
from kubernetes.aio.client.api_client import ApiClient


async def kill_pod(api: CoreV1Api, ns: str, pod_name: str):
    await api.delete_namespaced_pod(pod_name, ns, grace_period_seconds=0)
    print(f"Killed pod {pod_name}")


class ExecWhacker:
    def can_process(self, event: dict) -> bool:
        return "process_exec" in event

    def match(self, event: dict) -> bool:
        cmdline = event["process_exec"]["process"]["binary"] + event["process_exec"][
            "process"
        ].get("arguments", "")
        return "yuvi-test" in cmdline

    def get_pod_info(self, event: dict) -> dict:
        return event["process_exec"]["process"]["pod"]


class TCPFlowKiller:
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


async def main():
    processors = [ExecWhacker(), TCPFlowKiller()]
    await config.load_kube_config()
    async with ApiClient() as api:
        v1: CoreV1Api = client.CoreV1Api(api)
        raw_resp = await v1.read_namespaced_pod_log_without_preload_content(
            "hetzner-2i2c-kkvbg",
            "hetzner-2i2c",
            "export-stdout",
            tail_lines=50,  # Start from last 50lines, not from start of container
            follow=True,
            _request_timeout=None,
        )
        while True:
            line = await raw_resp.content.readline()

            event: dict = json.loads(line)
            for processor in processors:
                if processor.can_process(event):
                    if processor.match(event):
                        pod = processor.get_pod_info(event)
                        await kill_pod(v1, pod["namespace"], pod["name"])


asyncio.run(main())
