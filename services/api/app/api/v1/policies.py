"""Policies, Exceptions, Versioned Rules Catalog, and Audit Log API Endpoints."""

from __future__ import annotations

from typing import Optional
from fastapi import APIRouter, Path, Query, status

from app.core.errors import NotFoundException
from app.schemas.policy import (
    OrganizationPolicyUpdate,
    PolicyExceptionCreate,
    PolicyExceptionRecord,
)
from app.services.persistence import persistent_store
from app.services.rules import RULESET_VERSION, SCORING_VERSION, get_rule_catalog

router = APIRouter(tags=["Policies & Governance"])


@router.get("/organizations/{org_login}/policy")
async def get_organization_policy(org_login: str = Path(..., description="GitHub organization login")):
    """Retrieves the organization-level security baseline and locked enforcement controls."""
    policy = persistent_store.get_org_policy(org_login)
    return {"organization": org_login, "policy": policy}


@router.put("/organizations/{org_login}/policy")
@router.patch("/organizations/{org_login}/policy")
async def update_organization_policy(
    org_login: str = Path(..., description="GitHub organization login"),
    body: OrganizationPolicyUpdate = ...,
):
    """Creates or updates organization-level security thresholds and locked controls."""
    saved = persistent_store.save_org_policy(org_login, body.policy)
    return {"organization": org_login, "policy": saved}


@router.get("/policies/exceptions")
async def list_policy_exceptions(
    scope_target: Optional[str] = Query(None, description="Filter by organization or owner/repo"),
    active_only: bool = Query(True, description="Only include unrevoked waivers"),
):
    """Lists configured security policy waivers/exceptions."""
    exceptions = persistent_store.list_exceptions(scope_target=scope_target, active_only=active_only)
    return {"exceptions": exceptions, "total": len(exceptions)}


@router.post("/policies/exceptions", response_model=PolicyExceptionRecord, status_code=status.HTTP_201_CREATED)
async def create_policy_exception(body: PolicyExceptionCreate):
    """Creates an auditable, time-bounded policy exception/waiver for a rule, fingerprint, or file path."""
    return persistent_store.create_exception(body)


@router.delete("/policies/exceptions/{exception_id}")
async def revoke_policy_exception(exception_id: str = Path(..., description="Exception ID")):
    """Revokes a previously granted policy exception and records audit telemetry."""
    revoked = persistent_store.revoke_exception(exception_id)
    if not revoked:
        raise NotFoundException(message=f"Policy exception {exception_id} not found.", code="RESOURCE_NOT_FOUND")
    return {"status": "revoked", "exception_id": exception_id}


@router.get("/rules")
async def list_detection_rules(
    category: Optional[str] = Query(None, description="Filter by threat category"),
    engine: Optional[str] = Query(None, description="Filter by source engine"),
):
    """Lists versioned security detection rules with CWE mappings and risk weights."""
    rules = get_rule_catalog(category=category, engine=engine)
    return {
        "ruleset_version": RULESET_VERSION,
        "scoring_version": SCORING_VERSION,
        "total": len(rules),
        "rules": [r.model_dump() for r in rules],
    }


@router.get("/audit/events")
async def list_audit_events(
    organization: Optional[str] = Query(None, description="Filter by organization login"),
    resource_id: Optional[str] = Query(None, description="Filter by scan, repo, or exception ID"),
    limit: int = Query(50, ge=1, le=500),
):
    """Returns immutable audit trail for scan decisions, policy edits, waivers, and feedback."""
    events = persistent_store.list_audit_events(organization=organization, resource_id=resource_id, limit=limit)
    return {"events": events, "total": len(events)}
