"""Durable, source-free SSE replay. Authorization is rechecked each polling interval."""

import asyncio
import json
import uuid

from asgiref.sync import sync_to_async
from django.contrib.auth import get_user_model
from django.contrib.sessions.models import Session
from django.db import close_old_connections
from django.db.models import Q
from django.http import Http404, StreamingHttpResponse
from django.utils import timezone
from rest_framework.exceptions import PermissionDenied, ValidationError
from rest_framework.renderers import BaseRenderer, JSONRenderer
from rest_framework.views import APIView

from .authorization import authorize
from .models import OutboxEvent


def read_batch(user_id, run_id, project_id, cursor, session_key=None):
    close_old_connections()
    try:
        if (
            session_key is not None
            and not Session.objects.filter(
                session_key=session_key, expire_date__gt=timezone.now()
            ).exists()
        ):
            raise PermissionDenied("Session expired or revoked")
        user = get_user_model().objects.get(id=user_id, is_active=True)
        authorize(user, project_id)
        query = OutboxEvent.objects.filter(
            run_id=run_id, kind__in=["run.created", "run.state", "job.progress"]
        )
        if cursor is not None:
            created, event_id = cursor
            query = query.filter(Q(created_at__gt=created) | Q(created_at=created, id__gt=event_id))
        return list(query.order_by("created_at", "id")[:100])
    except get_user_model().DoesNotExist:
        raise PermissionDenied() from None
    finally:
        close_old_connections()


def wire_event(event):
    # Deliberately project only state metadata; future outbox payloads may contain sensitive fields.
    payload = {
        "event_id": str(event.id),
        "run_id": str(event.run_id),
        "type": event.kind,
        "timestamp": event.created_at.isoformat(),
        "status": "running" if event.kind == "job.progress" else event.payload.get("status", "unknown"),
    }
    return f"id: {event.id}\ndata: {json.dumps(payload)}\n\n"


async def stream(user_id, run_id, project_id, cursor, session_key=None):
    while True:
        try:
            events = await sync_to_async(read_batch, thread_sensitive=True)(
                user_id, run_id, project_id, cursor, session_key
            )
        except (PermissionDenied, Http404):
            yield "event: access_revoked\ndata: {}\n\n"
            return
        for event in events:
            yield wire_event(event)
            cursor = (event.created_at, event.id)
        if len(events) < 100:
            yield ": keepalive\n\n"
            await asyncio.sleep(1)


class EventStreamRenderer(BaseRenderer):
    media_type = "text/event-stream"
    format = "sse"

    def render(self, data, accepted_media_type=None, renderer_context=None):
        # Successful streams bypass rendering; non-2xx errors remain structured.
        return JSONRenderer().render(data, renderer_context=renderer_context)


class Events(APIView):
    renderer_classes = [JSONRenderer, EventStreamRenderer]

    def get(self, request, id):
        from .models import ScanRun

        run = ScanRun.objects.filter(id=id).first()
        if run is None:
            raise Http404
        authorize(request.user, run.project_id)
        cursor = None
        last = request.headers.get("Last-Event-ID") or request.query_params.get("after")
        if last:
            try:
                event_id = uuid.UUID(last)
            except ValueError:
                raise ValidationError("Invalid Last-Event-ID") from None
            event = OutboxEvent.objects.filter(id=event_id, run=run).first()
            if event is None:
                raise ValidationError("Replay cursor is not available for this run")
            cursor = (event.created_at, event.id)
        response = StreamingHttpResponse(
            stream(
                request.user.id,
                run.id,
                run.project_id,
                cursor,
                request._request.session.session_key,
            ),
            content_type="text/event-stream",
        )
        response["Cache-Control"] = "no-store"
        response["X-Accel-Buffering"] = "no"
        return response
