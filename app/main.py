
import logging
import uuid
import os

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.audit.domain_audit import run_domain_audit
from app.database import get_db
from app.models.audit import Audit
from app.services.dns_resolver import DNSResolver
from app.services.rate_limiter import InMemoryRateLimiter




logger = logging.getLogger(__name__)
rate_limiter = InMemoryRateLimiter(
    limit=10,
    window_seconds=60,
)


def get_client_ip(request: Request) -> str:
    """
    Return the caller's IP address.

    X-Forwarded-For is only trusted when TRUST_PROXY_HEADERS is enabled,
    i.e. when the API runs behind a reverse proxy you control. Otherwise
    anyone could spoof the header and dodge the rate limit.
    """
    if os.getenv("TRUST_PROXY_HEADERS", "false").strip().lower() in {
        "1", "true", "yes", "on"
    }:
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            return forwarded.split(",")[-1].strip() or "unknown"

    return request.client.host if request.client else "unknown"


def enforce_rate_limit(request: Request):
    client_ip = get_client_ip(request)

    allowed, retry_after = rate_limiter.is_allowed(client_ip)

    if not allowed:
        raise HTTPException(
            status_code=429,
            detail="Too many audit requests. Please try again later.",
            headers={"Retry-After": str(retry_after)},
        )


app = FastAPI(
    title="Email Setup & Authentication Audit",
    description="API for auditing email authentication configurations.",
    version="1.0.0",
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        origin.strip()
        for origin in os.getenv(
            "CORS_ORIGINS",
            "http://localhost:5173,http://127.0.0.1:5173",
        ).split(",")
        if origin.strip()
    ],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


class AuditRequest(BaseModel):
    domain: str
    selectors: list[str] | None = None


def get_dns_resolver():
    return DNSResolver()


@app.get("/api/health")
def health_check():
    return {
        "status": "ok",
        "service": "email-audit-api",
    }


@app.post("/api/audits")
def create_audit(
    request: AuditRequest,
    client_request: Request,
    dns_resolver: DNSResolver = Depends(get_dns_resolver),
    db: Session = Depends(get_db),
):
    enforce_rate_limit(client_request)
    
    try:
        result = run_domain_audit(
            value=request.domain,
            dns_resolver=dns_resolver,
            selectors=request.selectors,
        )

        # Invalid inputs should not be stored as completed audits.
        if result.get("overall_status") == "invalid_input":
            return result

        audit = Audit(
            domain=result["domain"],
            root_domain=result["root_domain"],
            overall_status=result["overall_status"],
            report=result,
        )

        db.add(audit)
        db.commit()
        db.refresh(audit)

        return {
            **result,
            "audit_id": str(audit.audit_id),
        }

    except Exception as exc:
        db.rollback()

        logger.exception(
            "Unexpected error while auditing domain: %s",
            request.domain,
        )

        raise HTTPException(
            status_code=500,
            detail="An unexpected error occurred while processing the audit.",
        ) from exc


@app.get("/api/audits/{audit_id}")
def get_audit(
    audit_id: uuid.UUID,
    db: Session = Depends(get_db),
):

    try:
        audit = db.get(Audit, audit_id)

    except SQLAlchemyError as exc:
        logger.exception(
            "Database error while retrieving audit: %s",
            audit_id,
        )

        raise HTTPException(
            status_code=500,
            detail="An unexpected error occurred while retrieving the audit.",
        ) from exc

    if audit is None:
        raise HTTPException(
            status_code=404,
            detail="Audit not found.",
        )

    return {
        **audit.report,
        "audit_id": str(audit.audit_id),
        "created_at": audit.created_at.isoformat()
        if audit.created_at
        else None,
    }

@app.get("/api/audits")
def get_audit_history(
    domain: str | None = None,
    db: Session = Depends(get_db),
):
    audit_list_enabled = os.getenv(
        "ENABLE_AUDIT_LIST", "false"
    ).strip().lower() in {"1", "true", "yes", "on"}

    if not audit_list_enabled:
        raise HTTPException(
            status_code=404,
            detail="Audit history is disabled.",
       )

    try:
        statement = select(Audit)

        if domain:
            statement = statement.where(
                Audit.domain == domain.strip().lower()
            )

        statement = statement.order_by(
            Audit.created_at.desc()
        )

        audits = db.scalars(statement).all()

        return [
            {
                "audit_id": str(audit.audit_id),
                "domain": audit.domain,
                "root_domain": audit.root_domain,
                "overall_status": audit.overall_status,
                "created_at": (
                    audit.created_at.isoformat()
                    if audit.created_at
                    else None
                ),
            }
            for audit in audits
        ]

    except SQLAlchemyError as exc:
        logger.exception(
            "Database error while retrieving audit history."
        )

        raise HTTPException(
            status_code=500,
            detail="An unexpected error occurred while retrieving audit history.",
        ) from exc

@app.post("/api/audits/{audit_id}/recheck")
def recheck_audit(
    audit_id: uuid.UUID,
    client_request: Request,
    dns_resolver: DNSResolver = Depends(get_dns_resolver),
    db: Session = Depends(get_db),
):
    enforce_rate_limit(client_request)
    
    # Retrieve the original audit.
    try:
        original_audit = db.get(Audit, audit_id)

    except SQLAlchemyError as exc:
        logger.exception(
            "Database error while retrieving audit for recheck: %s",
            audit_id,
        )
        raise HTTPException(
            status_code=500,
            detail="An unexpected error occurred while retrieving the audit.",
        ) from exc

    if original_audit is None:
        raise HTTPException(
            status_code=404,
            detail="Audit not found.",
        )

    # Recover the DKIM selectors used in the original audit.
    dkim_check = original_audit.report.get(
        "checks", {}
    ).get("dkim", {})

    selectors_checked = dkim_check.get("selectors_checked", [])

    selectors = [
        item["selector"]
        for item in selectors_checked
        if isinstance(item, dict)
        and isinstance(item.get("selector"), str)
    ]

    try:
        # Run a fresh audit.
        result = run_domain_audit(
            value=original_audit.domain,
            dns_resolver=dns_resolver,
            selectors=selectors,
        )

        if result.get("overall_status") == "invalid_input":
            raise HTTPException(
                status_code=400,
                detail="The original domain is no longer valid for auditing.",
            )

        # Save the new result as a separate audit record.
        new_audit = Audit(
            domain=result["domain"],
            root_domain=result["root_domain"],
            overall_status=result["overall_status"],
            report=result,
        )

        db.add(new_audit)
        db.commit()
        db.refresh(new_audit)

        return {
            **result,
            "audit_id": str(new_audit.audit_id),
        }

    except HTTPException:
        raise

    except Exception as exc:
        db.rollback()

        logger.exception(
            "Unexpected error while rechecking audit: %s",
            audit_id,
        )

        raise HTTPException(
            status_code=500,
            detail="An unexpected error occurred while rechecking the audit.",
        ) from exc
