# Architecture

## System overview

```mermaid
flowchart LR
    subgraph Attacker
        A[Source IP]
    end

    subgraph Services["Fake Services (services/)"]
        SSH[SSH :2222<br/>asyncssh]
        FTP[FTP :2121<br/>asyncio streams]
        HTTP[HTTP :8080<br/>asyncio streams]
    end

    subgraph Core["core/eventbus.py"]
        BUS((Event Bus))
    end

    subgraph Consumers
        PERSIST[Persistence<br/>core/persistence.py]
        DETECT[Detection Engine<br/>detections/engine.py]
    end

    subgraph Storage
        DB[(SQLite / Postgres)]
    end

    subgraph API["api/main.py — FastAPI"]
        REST[REST API]
        DASH[Dashboard static files]
    end

    A --> SSH & FTP & HTTP
    SSH --> BUS
    FTP --> BUS
    HTTP --> BUS
    BUS --> PERSIST --> DB
    BUS --> DETECT
    DETECT -->|signatures.py| DETECT
    DETECT -->|rule_engine.py + rules/*.yaml| DETECT
    DETECT -->|mitre.py mapping| DB
    DB --> REST
    REST --> DASH
```

## Event flow for a single interaction

```mermaid
sequenceDiagram
    participant Attacker
    participant SSHService as Fake SSH Service
    participant Bus as Event Bus
    participant Detect as Detection Engine
    participant DB as Database
    participant Dash as Dashboard

    Attacker->>SSHService: TCP connect, password auth attempts
    SSHService->>Bus: publish(auth_attempt, success=False)
    Bus->>Detect: handle_event()
    Detect->>Detect: update rolling per-IP counters
    Detect->>Detect: run signature detectors (signatures.py)
    Detect->>Detect: evaluate YAML rules (rule_engine.py)
    Detect->>DB: write Alert + MitreMapping (if triggered)
    Bus->>DB: persistence.py writes Session + InteractionEvent
    Dash->>DB: GET /alerts, /mitre, /sessions (polled every 5s)
```

## Why this shape

- **Services never touch the database.** They only publish `Event` objects
  to the bus. This means a new fake service (e.g. Redis) only needs to
  know the event schema, not anything about persistence or detection —
  the same reason microservice teams put a message bus between producers
  and consumers.
- **Detection is a bus subscriber, not something services call.** A
  service that got compromised or behaved unexpectedly can't suppress
  its own detection — it has no reference to the detection engine at all.
- **Two detection paths, one alert sink.** Fast, stateless pattern
  matching (`signatures.py`) catches single-event attacks (a SQLi
  payload, a known tool's user-agent). Stateful threshold rules
  (`rule_engine.py` + `rules/*.yaml`) catch attacks that only look
  malicious in aggregate (20 failed logins in 60 seconds). Both write to
  the same `Alert` table so the dashboard/API don't need to know which
  path produced an alert.
- **MITRE mapping is a lookup table, not inference.** `detections/mitre.py`
  is a small, auditable dict from our own signature names to ATT&CK
  technique IDs — every mapping can be traced back to the exact detector
  that produced it.
