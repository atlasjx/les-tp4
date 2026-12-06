import json
import uuid
from pathlib import Path


def uid() -> str:
    return str(uuid.uuid4())


def actor(cid, name, x, y, threats=None):
    threats = threats or []
    return {
        "position": {"x": x, "y": y},
        "size": {"width": 140, "height": 70},
        "attrs": {
            "text": {"text": name},
            "body": {"stroke": "#333333", "strokeWidth": 1.5, "strokeDasharray": None},
        },
        "visible": True,
        "shape": "actor",
        "zIndex": 2,
        "id": cid,
        "data": {
            "type": "tm.Actor",
            "name": name,
            "description": "External customer interacting with Juice Shop.",
            "outOfScope": False,
            "reasonOutOfScope": "",
            "hasOpenThreats": bool(threats),
            "providesAuthentication": False,
            "threats": threats,
            "isTrustBoundary": False,
        },
    }


def process(cid, name, x, y, threats=None, desc=""):
    threats = threats or []
    return {
        "position": {"x": x, "y": y},
        "size": {"width": 160, "height": 80},
        "attrs": {
            "text": {"text": name},
            "body": {"stroke": "#333333", "strokeWidth": 1.5, "strokeDasharray": None},
        },
        "visible": True,
        "shape": "process",
        "zIndex": 3,
        "id": cid,
        "data": {
            "type": "tm.Process",
            "name": name,
            "description": desc,
            "outOfScope": False,
            "reasonOutOfScope": "",
            "hasOpenThreats": bool(threats),
            "handlesCardPayment": False,
            "handlesGoodsOrServices": True,
            "isWebApplication": True,
            "privilegeLevel": "",
            "threats": threats,
            "isTrustBoundary": False,
        },
    }


def store(cid, name, x, y, threats=None):
    threats = threats or []
    return {
        "position": {"x": x, "y": y},
        "size": {"width": 160, "height": 80},
        "attrs": {
            "text": {"text": name},
            "topLine": {"stroke": "#333333", "strokeWidth": 2, "strokeDasharray": None},
            "bottomLine": {"stroke": "#333333", "strokeWidth": 2, "strokeDasharray": None},
        },
        "visible": True,
        "shape": "store",
        "zIndex": 3,
        "id": cid,
        "data": {
            "type": "tm.Store",
            "name": name,
            "description": "SQLite data store used by Juice Shop.",
            "outOfScope": False,
            "reasonOutOfScope": "",
            "hasOpenThreats": bool(threats),
            "isALog": False,
            "storesCredentials": True,
            "isEncrypted": False,
            "isSigned": False,
            "threats": threats,
            "isTrustBoundary": False,
        },
    }


def flow(cid, name, source, target, threats=None, encrypted=False, public=True, protocol="HTTP"):
    threats = threats or []
    return {
        "shape": "flow",
        "attrs": {
            "line": {
                "stroke": "#333333",
                "strokeWidth": 1.5,
                "targetMarker": {"name": "block"},
                "strokeDasharray": None,
            }
        },
        "width": 200,
        "height": 100,
        "zIndex": 10,
        "connector": "smooth",
        "id": cid,
        "labels": [{"position": 0.5, "attrs": {"label": {"text": name}}}],
        "source": {"cell": source},
        "target": {"cell": target},
        "vertices": [],
        "data": {
            "type": "tm.Flow",
            "name": name,
            "description": "",
            "outOfScope": False,
            "reasonOutOfScope": "",
            "protocol": protocol,
            "isEncrypted": encrypted,
            "isPublicNetwork": public,
            "hasOpenThreats": bool(threats),
            "threats": threats,
            "isTrustBoundary": False,
        },
    }


def boundary_box(cid, name, x, y, w, h):
    return {
        "position": {"x": x, "y": y},
        "size": {"width": w, "height": h},
        "attrs": {
            "text": {"text": name},
            "body": {
                "stroke": "#7A0000",
                "strokeWidth": 2,
                "strokeDasharray": "10 5",
                "fill": "transparent",
            },
        },
        "visible": True,
        "shape": "trust-boundary-box",
        "zIndex": 1,
        "id": cid,
        "data": {
            "type": "tm.Boundary",
            "name": name,
            "description": "Trust boundary of the Juice Shop Docker container.",
            "isTrustBoundary": True,
            "hasOpenThreats": False,
            "threats": [],
        },
    }


def main() -> None:
    id_user = uid()
    id_browser = uid()
    id_app = uid()
    id_db = uid()
    id_boundary = uid()
    id_f1, id_f2, id_f3, id_f4, id_f5 = uid(), uid(), uid(), uid(), uid()

    threats_user = [
        {
            "id": uid(),
            "status": "Open",
            "severity": "High",
            "modelType": "STRIDE",
            "type": "Spoofing",
            "title": "Account impersonation",
            "description": (
                "An attacker steals or guesses session tokens/credentials and acts as a "
                "legitimate customer against Juice Shop."
            ),
            "mitigation": (
                "Use short-lived secure cookies (HttpOnly, Secure, SameSite), enforce MFA "
                "for sensitive actions, and invalidate sessions on logout/password change."
            ),
        }
    ]

    threats_browser = [
        {
            "id": uid(),
            "status": "Open",
            "severity": "High",
            "modelType": "STRIDE",
            "type": "Tampering",
            "title": "Cross-site scripting (XSS)",
            "description": (
                "Malicious scripts injected into Juice Shop pages execute in the victim "
                "browser, enabling session theft or UI redressing."
            ),
            "mitigation": (
                "Apply contextual output encoding, Content-Security-Policy, and sanitize "
                "any HTML rendering paths in the Angular frontend and API responses."
            ),
        }
    ]

    threats_http = [
        {
            "id": uid(),
            "status": "Open",
            "severity": "High",
            "modelType": "STRIDE",
            "type": "Information disclosure",
            "title": "HTTP interception or tampering",
            "description": (
                "Without TLS, credentials and personal data between browser and Juice Shop "
                "can be sniffed or modified on the path."
            ),
            "mitigation": (
                "Terminate TLS (HTTPS only), enable HSTS, and disallow plaintext HTTP in "
                "production deployments."
            ),
        }
    ]

    threats_app = [
        {
            "id": uid(),
            "status": "Open",
            "severity": "High",
            "modelType": "STRIDE",
            "type": "Tampering",
            "title": "SQL injection",
            "description": (
                "Crafted input reaches SQL queries in Juice Shop routes/models and alters "
                "query logic, exposing or corrupting data."
            ),
            "mitigation": (
                "Use parameterized queries/ORM bindings everywhere, validate inputs, and "
                "add SAST plus dynamic tests for injection in CI."
            ),
        },
        {
            "id": uid(),
            "status": "Open",
            "severity": "Medium",
            "modelType": "STRIDE",
            "type": "Denial of service",
            "title": "Application-layer denial of service",
            "description": (
                "Unauthenticated expensive endpoints can be flooded, exhausting container "
                "CPU/memory and denying service to customers."
            ),
            "mitigation": (
                "Add rate limiting, request size limits, resource quotas on the container, "
                "and health-based restarts behind a reverse proxy."
            ),
        },
        {
            "id": uid(),
            "status": "Open",
            "severity": "High",
            "modelType": "STRIDE",
            "type": "Elevation of privilege",
            "title": "Broken access control / privilege escalation",
            "description": (
                "Missing authorization checks on API routes let a customer access admin "
                "functions or other users' data (IDOR)."
            ),
            "mitigation": (
                "Enforce server-side authorization on every route, use role-based access "
                "control, and cover access-control cases in automated tests."
            ),
        },
    ]

    threats_db = [
        {
            "id": uid(),
            "status": "Open",
            "severity": "High",
            "modelType": "STRIDE",
            "type": "Information disclosure",
            "title": "Unauthorized data access",
            "description": (
                "If the SQLite store or container filesystem is reachable, an attacker "
                "reads customer PII, credential hashes, and challenge secrets."
            ),
            "mitigation": (
                "Keep the DB only inside the container network namespace, encrypt data at "
                "rest where feasible, restrict volume mounts, and never expose DB ports."
            ),
        }
    ]

    cells = [
        boundary_box(id_boundary, "Docker Container Boundary", 360, 80, 420, 360),
        actor(id_user, "Customer / User", 40, 200, threats_user),
        process(id_browser, "Web Browser", 220, 190, threats_browser, "Customer browser process."),
        process(
            id_app,
            "Juice Shop Application",
            430,
            190,
            threats_app,
            "Node.js / Express Juice Shop inside Docker.",
        ),
        store(id_db, "Juice Shop Database", 650, 300, threats_db),
        flow(id_f1, "User requests", id_user, id_browser),
        flow(
            id_f2,
            "HTTP requests",
            id_browser,
            id_app,
            threats_http,
            encrypted=False,
            public=True,
            protocol="HTTP",
        ),
        flow(
            id_f3,
            "HTTP responses",
            id_app,
            id_browser,
            encrypted=False,
            public=True,
            protocol="HTTP",
        ),
        flow(
            id_f4,
            "Read/write operations",
            id_app,
            id_db,
            encrypted=False,
            public=False,
            protocol="SQLite",
        ),
        flow(
            id_f5,
            "Retrieved data",
            id_db,
            id_app,
            encrypted=False,
            public=False,
            protocol="SQLite",
        ),
    ]

    model = {
        "version": "2.0",
        "summary": {
            "title": "Juice Shop Secure Pipeline",
            "owner": "LES2026 Deliverable 4",
            "description": (
                "Threat model for OWASP Juice Shop as deployed for the DevSecOps lab "
                "pipeline (container-based CI/CD target)."
            ),
            "id": 0,
        },
        "detail": {
            "contributors": [{"name": "LES lab group"}],
            "diagrams": [
                {
                    "id": 0,
                    "title": "Juice Shop Application DFD",
                    "diagramType": "STRIDE",
                    "placeholder": "Data flow diagram for the Juice Shop container deployment",
                    "thumbnail": "./public/content/images/thumbnail.stride.jpg",
                    "version": "2.0",
                    "cells": cells,
                }
            ],
            "diagramTop": 1,
            "reviewer": "",
            "threatTop": 10,
        },
    }

    out_dir = Path("ThreatDragonModels")
    out_dir.mkdir(exist_ok=True)
    out = out_dir / "Juice Shop Secure Pipeline.json"
    out.write_text(json.dumps(model, indent=2), encoding="utf-8")
    threat_count = sum(len(c["data"].get("threats") or []) for c in cells)
    print(f"wrote {out} with {threat_count} threats")


if __name__ == "__main__":
    main()
