# MERIDIAN — Multi-Entity Resource Integration, Dissemination & Intelligence Access Network

**Version**: 2.4.1  
**Classification**: UNCLASSIFIED // FOUO  
**Program Office**: PEO-IEW&S / PM DCGS-A  
**Contract**: W15P7T-22-C-0431  
**CAGE Code**: 7RXB2  

## Overview

MERIDIAN is a web-based portal for managing the lifecycle of classified intelligence products across Joint and Coalition partner organizations. It provides role-based document access, personnel clearance verification, inter-agency data exchange via STIX/TAXII and custom XML schemas, and full audit trail compliance per CNSSI 1253 and NIST SP 800-53 Rev 5.

Deployed on JWICS (TS/SCI) and SIPRNet (SECRET) enclaves. NIPRNet instance available for UNCLASSIFIED // FOUO handling only.

## Requirements

- Python 3.9+
- PostgreSQL 14+
- Redis 6+
- OpenSSL 1.1.1+
- libxml2 / libxslt (for inter-agency XML processing)
- wkhtmltopdf (for report generation)
- Celery 5.x (async task processing)

## Quick Start (Development)

```bash
cp .env.example .env
# Edit .env with your local database credentials and key material path

pip install -r requirements.txt
python scripts/seed_db.py
flask db upgrade
flask run --host=0.0.0.0 --port=5000
```

For Celery workers:
```bash
celery -A app.celery_app worker --loglevel=info --concurrency=4
```

## Deployment

Production deployments use the provided Docker Compose stack. See `deploy/` for Ansible playbooks targeting RHEL 8 hardened baselines (DISA STIG V1R12).

```bash
docker-compose -f docker-compose.yml -f docker-compose.prod.yml up -d
```

Ensure PKI certificates are placed in `certs/` prior to launch. The application expects:
- `server.crt` / `server.key` — TLS endpoint certificate
- `ca-chain.pem` — DoD PKI CA chain for CAC authentication
- `interagency.pem` — Mutual TLS client cert for TAXII feeds

## Architecture

```
┌─────────────┐     ┌──────────────┐     ┌───────────────┐
│  Nginx/HAP  │────▶│  Flask WSGI  │────▶│  PostgreSQL   │
│  (TLS Term) │     │  (Gunicorn)  │     │  (Primary)    │
└─────────────┘     └──────┬───────┘     └───────────────┘
                           │
                    ┌──────┴───────┐
                    │    Redis     │
                    │  (Sessions/  │
                    │   Cache)     │
                    └──────────────┘
```

## Authorization Model

MERIDIAN implements a hybrid RBAC/ABAC model mapped to IC classification markings:

| Role | Clearance Floor | Compartment Access |
|------|----------------|--------------------|
| ANALYST | SECRET | By assignment |
| SENIOR_ANALYST | TS | By assignment |
| COLLECTION_MGR | TS/SCI | All within program |
| SYS_ADMIN | SECRET | Infrastructure only |
| ORG_ADMIN | TS/SCI | Full org scope |

Document access requires both sufficient clearance level AND explicit compartment authorization. Foreign disclosure markings (REL TO, FVEY) are enforced at the API layer.

## ATO Status

| Enclave | ATO Authority | Expiry | RMF Package |
|---------|--------------|--------|-------------|
| JWICS | DISA | 2025-09-30 | MERIDIAN-JWICS-2023-0047 |
| SIPRNet | Army CIO/G-6 | 2025-06-15 | MERIDIAN-SIPR-2023-0112 |
| NIPRNet | Local AO | 2025-12-01 | MERIDIAN-NIPR-2024-0008 |

## Testing

```bash
pytest tests/ -v --cov=app --cov-report=html
```

Integration tests require a running PostgreSQL and Redis instance. See `tests/conftest.py` for fixture configuration.

## Points of Contact

- **Tech Lead**: GS-14, Bldg 2870 Rm 214, Fort Belvoir
- **ISSM**: [REDACTED] DSN 555-0147
- **Help Desk**: meridian-support@[REDACTED].army.mil

## License

Distribution authorized to U.S. Government agencies and their contractors. Other requests shall be referred to PEO-IEW&S.
