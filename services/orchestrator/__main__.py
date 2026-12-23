"""Temporal worker and durable outbox dispatcher; explicit legacy migration mode."""

import asyncio
import logging
import os
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "apps/api"))
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
import django

django.setup()
from asgiref.sync import sync_to_async  # noqa: E402
from core.execution import reap_expired  # noqa: E402
from core.models import OutboxEvent  # noqa: E402
from django.conf import settings  # noqa: E402
from django.db import close_old_connections  # noqa: E402
from django.utils import timezone  # noqa: E402
from temporalio.client import Client  # noqa: E402
from temporalio.common import WorkflowIDReusePolicy  # noqa: E402
from temporalio.exceptions import WorkflowAlreadyStartedError  # noqa: E402
from temporalio.worker import Worker  # noqa: E402

from services.orchestrator.activities import advance_scan  # noqa: E402
from services.orchestrator.workflows import ScanWorkflow  # noqa: E402

QUEUE = "appsec-static-v1"
# Temporal runs workflow activations and synchronous activities on separate
# executors. The activity limit alone leaves the workflow pool at the SDK default.
WORKFLOW_THREADS = 4
ACTIVITY_THREADS = 4


def pending():
    close_old_connections()
    return list(
        OutboxEvent.objects.filter(
            kind="run.created", delivered_at__isnull=True, run__orchestration="temporal"
        )
        .order_by("created_at")
        .values_list("id", "run_id")[:100]
    )


def acknowledge(event_id):
    close_old_connections()
    OutboxEvent.objects.filter(id=event_id, delivered_at__isnull=True).update(
        delivered_at=timezone.now()
    )


async def dispatch(client):
    while True:
        try:
            for event_id, run_id in await sync_to_async(pending)():
                try:
                    await client.start_workflow(
                        ScanWorkflow.run,
                        str(run_id),
                        id=f"scan-{run_id}",
                        task_queue=QUEUE,
                        id_reuse_policy=WorkflowIDReusePolicy.REJECT_DUPLICATE,
                    )
                except WorkflowAlreadyStartedError:
                    pass
                await sync_to_async(acknowledge)(event_id)
        except Exception:
            logging.exception("Temporal outbox dispatch failed; retained for retry")
        await asyncio.sleep(2)


async def maintenance():
    from core.triage_policies import escalate

    while True:
        try:
            await sync_to_async(escalate)()
        except Exception:
            logging.exception("Finding notifications retained for retry")
        await asyncio.sleep(30)


async def serve_worker(client):
    # Limit both the tasks admitted by Temporal and the threads servicing them.
    # Let the worker finish shutting down before closing either executor.
    with (
        ThreadPoolExecutor(max_workers=WORKFLOW_THREADS, thread_name_prefix="workflow") as workflows,
        ThreadPoolExecutor(max_workers=ACTIVITY_THREADS, thread_name_prefix="activity") as activities,
    ):
        async with Worker(
            client,
            task_queue=QUEUE,
            workflows=[ScanWorkflow],
            activities=[advance_scan],
            workflow_task_executor=workflows,
            max_concurrent_workflow_tasks=WORKFLOW_THREADS,
            activity_executor=activities,
            max_concurrent_activities=ACTIVITY_THREADS,
        ):
            await dispatch(client)


async def main():
    asyncio.create_task(maintenance())
    asyncio.create_task(registry_inputs())
    if settings.ORCHESTRATION == "legacy":
        while True:
            await sync_to_async(reap_expired)()
            await asyncio.sleep(5)
    elif settings.ORCHESTRATION == "temporal":
        while True:
            try:
                client = await Client.connect(
                    settings.TEMPORAL_ADDRESS, namespace=settings.TEMPORAL_NAMESPACE
                )
                break
            except Exception:
                logging.exception("Temporal unavailable; waiting before reconnect")
                await asyncio.sleep(5)
        await serve_worker(client)
    else:
        raise ValueError("Unknown orchestration backend")


async def registry_inputs():
    from core.registry_inputs import process_next

    while True:
        try:
            await asyncio.to_thread(process_next)
        except Exception:
            logging.error("Registry input queue unavailable; retrying")
        await asyncio.sleep(5)


if __name__ == "__main__":
    asyncio.run(main())
