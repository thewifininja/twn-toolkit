from __future__ import annotations

import math
import os
import secrets
import time

from flask import Blueprint, Response, jsonify, render_template, request, stream_with_context

from .activity_context import record_current_activity
from .audit import annotate_tool_run, suppress_audit_event
from .investigation_context import record_current_investigation_event
from .route_utils import disable_client_caching

SPEED_TEST_CHUNK_SIZE = 256 * 1024
SPEED_TEST_DEFAULT_DOWNLOAD_SIZE = 512 * 1024 * 1024
SPEED_TEST_MAX_DOWNLOAD_SIZE = 512 * 1024 * 1024
SPEED_TEST_MAX_UPLOAD_SIZE = 16 * 1024 * 1024
SPEED_TEST_DOWNLOAD_CHUNK = os.urandom(SPEED_TEST_CHUNK_SIZE)


def register_speed_test_routes(tools_bp: Blueprint) -> None:
    @tools_bp.get("/speed-test")
    def speed_test():
        return render_template("tools/speed_test.html")

    @tools_bp.route("/speed-test/ping", methods=["GET", "HEAD"])
    def speed_test_ping():
        response = Response(status=204)
        disable_client_caching(response)
        return response

    @tools_bp.get("/speed-test/download")
    def speed_test_download():
        try:
            size = int(request.args.get("bytes", SPEED_TEST_DEFAULT_DOWNLOAD_SIZE))
        except ValueError:
            return jsonify({"error": "Download size must be a whole number of bytes."}), 400
        if not 1 <= size <= SPEED_TEST_MAX_DOWNLOAD_SIZE:
            return jsonify({"error": "Download size must be between 1 byte and 512 MiB."}), 400
        @stream_with_context
        def generate():
            remaining = size
            while remaining:
                length = min(remaining, SPEED_TEST_CHUNK_SIZE)
                yield SPEED_TEST_DOWNLOAD_CHUNK[:length]
                remaining -= length

        response = Response(generate(), mimetype="application/octet-stream")
        response.headers["Content-Length"] = str(size)
        response.headers["Content-Encoding"] = "identity"
        response.headers["X-Accel-Buffering"] = "no"
        disable_client_caching(response)
        return response

    @tools_bp.post("/speed-test/upload")
    def speed_test_upload():
        suppress_audit_event()
        content_length = request.content_length
        if content_length is None:
            return jsonify({"error": "Upload requests require a Content-Length header."}), 411
        if not 1 <= content_length <= SPEED_TEST_MAX_UPLOAD_SIZE:
            return jsonify({"error": "Upload size must be between 1 byte and 16 MiB."}), 413

        received = 0
        while True:
            chunk = request.stream.read(
                min(SPEED_TEST_CHUNK_SIZE, SPEED_TEST_MAX_UPLOAD_SIZE - received + 1)
            )
            if not chunk:
                break
            received += len(chunk)
            if received > SPEED_TEST_MAX_UPLOAD_SIZE:
                return jsonify({"error": "Upload exceeds the 16 MiB limit."}), 413
        response = jsonify({"bytes_received": received})
        disable_client_caching(response)
        return response

    @tools_bp.post("/speed-test/activity")
    def speed_test_activity():
        operation_id = f"speed-test:{secrets.token_hex(12)}"
        journal_started_at = time.time()
        payload = request.get_json(silent=True) or {}
        try:
            download_bytes = int(payload.get("download_bytes", 0))
            upload_bytes = int(payload.get("upload_bytes", 0))
        except (TypeError, ValueError):
            annotate_tool_run(
                category="Network tools",
                action_namespace="speed_test",
                tool_name="speed test",
                outcome="failed",
            )
            return jsonify({"error": "Speed test results must be numeric."}), 400
        max_reported_bytes = 100 * 1024 * 1024 * 1024
        if not 0 <= download_bytes <= max_reported_bytes or not (
            0 <= upload_bytes <= max_reported_bytes
        ):
            annotate_tool_run(
                category="Network tools",
                action_namespace="speed_test",
                tool_name="speed test",
                outcome="failed",
            )
            return jsonify({"error": "Speed test byte counts are outside the allowed range."}), 400
        measurement_keys = (
            "download_mbps",
            "upload_mbps",
            "latency_ms",
            "jitter_ms",
        )
        raw_measurements = [payload.get(key) for key in measurement_keys]
        measurements = None
        if any(value is not None for value in raw_measurements):
            try:
                measurements = tuple(float(value) for value in raw_measurements)
            except (TypeError, ValueError):
                measurements = ()
        if measurements is not None and (
            len(measurements) != len(measurement_keys)
            or not all(
                math.isfinite(value) and 0 <= value <= 1_000_000
                for value in measurements
            )
        ):
            annotate_tool_run(
                category="Network tools",
                action_namespace="speed_test",
                tool_name="speed test",
                outcome="failed",
            )
            return jsonify({"error": "Speed test measurements are outside the allowed range."}), 400
        total_bytes = download_bytes + upload_bytes
        record_current_activity(
            "Throughput",
            "Completed speed test",
            f"{download_bytes} download bytes · {upload_bytes} upload bytes",
            counters={"speedtest": {"runs": 1, "bytes_transferred": total_bytes}},
        )
        annotate_tool_run(
            category="Network tools",
            action_namespace="speed_test",
            tool_name="speed test",
            outcome="succeeded",
            details={
                "download byte count": download_bytes,
                "upload byte count": upload_bytes,
            },
        )
        metrics = {
            "download_bytes": download_bytes,
            "upload_bytes": upload_bytes,
        }
        if measurements is not None:
            download_mbps, upload_mbps, latency_ms, jitter_ms = measurements
            metrics.update(
                {
                    "download_mbps": round(download_mbps, 2),
                    "upload_mbps": round(upload_mbps, 2),
                    "latency_ms": round(latency_ms, 1),
                    "jitter_ms": round(jitter_ms, 1),
                }
            )
            journal_summary = (
                f"Measured {metrics['download_mbps']} Mbps download and "
                f"{metrics['upload_mbps']} Mbps upload between the browser and "
                f"toolkit server, with {metrics['latency_ms']} ms latency."
            )
        else:
            journal_summary = (
                f"Completed a browser-to-toolkit speed test transferring "
                f"{download_bytes} download bytes and {upload_bytes} upload bytes."
            )
        journal_event = record_current_investigation_event(
            operation_id=operation_id,
            event_type="diagnostic.completed",
            tool_id="tools.speed_test",
            action="Wi-Fi / LAN speed test",
            outcome="succeeded",
            summary=journal_summary,
            targets={"scope": "browser-to-toolkit-server"},
            parameters={"duration_seconds_per_direction": 8, "streams": 2},
            metrics=metrics,
            details={"measurement_scope": "Local browser-to-toolkit connection"},
            started_at=journal_started_at,
            completed_at=time.time(),
        )
        return jsonify(
            {
                "ok": True,
                "case_recorded": bool(journal_event),
                "investigation_id": (
                    journal_event.get("investigation_id") if journal_event else None
                ),
                "journal_event_id": journal_event.get("id") if journal_event else None,
            }
        )
