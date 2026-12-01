"""Repository management, effective policy inheritance, and PR listing endpoints."""

from __future__ import annotations

import os
import re
import uuid
from datetime import datetime, timezone
from typing import Dict, List, Optional
from fastapi import APIRouter, Header, Path
import httpx

from app.core.config import settings
from app.core.errors import BadRequestException, NotFoundException
from app.schemas.policy import PolicyConfig
from app.schemas.repository import (
    RepositoryConnectRequest,
    RepositoryPolicyUpdate,
    RepositoryRegisterRequest,
    RepositoryResponse,
)
from app.services.mock_engine import mock_store
from app.services.persistence import persistent_store
from app.services.policy import merge_org_and_repo_policy

router = APIRouter(prefix="/repositories", tags=["Repositories"])


def _make_demo_repo() -> RepositoryResponse:
    return RepositoryResponse(
        id="repo_vulnerable",
        github_repo_id=30301,
        owner_login="codefort-sec",
        name="vulnerable-test-repo",
        full_name="codefort-sec/vulnerable-test-repo",
        is_private=False,
        is_connected=True,
        policy=PolicyConfig().model_dump(),
        created_at=datetime(2026, 10, 31, 0, 0, 0, tzinfo=timezone.utc),
    )


def get_workspace_repos(ws_id: str) -> Dict[str, RepositoryResponse]:
    """Loads persisted repositories for a workspace, seeding the demo repo on initial access."""
    existing = persistent_store.list_repos(ws_id)
    if not existing:
        demo = _make_demo_repo()
        persistent_store.save_repo(ws_id, demo, actor="seed")
        existing = [demo]
    return {r.id: r for r in existing}


@router.get("", response_model=List[RepositoryResponse])
async def list_repositories(
    x_workspace_id: Optional[str] = Header(None, alias="X-Workspace-Id"),
):
    """Lists repositories accessible to this workspace session."""
    ws_id = x_workspace_id or "default"
    return list(get_workspace_repos(ws_id).values())


@router.post("", response_model=RepositoryResponse, status_code=201)
async def register_repository(
    body: RepositoryRegisterRequest,
    x_workspace_id: Optional[str] = Header(None, alias="X-Workspace-Id"),
):
    """Registers and connects a new GitHub repository with persisted policy settings."""
    ws_id = x_workspace_id or "default"
    repos = get_workspace_repos(ws_id)

    raw_name = body.full_name.strip()
    if raw_name.startswith("https://github.com/"):
        raw_name = raw_name.replace("https://github.com/", "")
    raw_name = raw_name.strip("/")
    parts = raw_name.split("/")
    if len(parts) != 2 or not parts[0] or not parts[1]:
        raise BadRequestException(message="Repository must be in format 'owner/repo'.", code="INVALID_REPO_FORMAT")

    owner, repo_name = parts[0], parts[1]
    canonical_name = f"{owner}/{repo_name}"

    org_policy = persistent_store.get_org_policy(owner)
    effective_policy = merge_org_and_repo_policy(org_policy, body.policy).model_dump()

    for r in repos.values():
        if r.full_name.lower() == canonical_name.lower():
            r.is_connected = True
            if body.policy is not None:
                r.policy = effective_policy
            persistent_store.save_repo(ws_id, r, actor="workspace")
            return r

    repo_id = f"repo_{uuid.uuid4().hex[:6]}"
    new_repo = RepositoryResponse(
        id=repo_id,
        github_repo_id=abs(hash(canonical_name)) % 1000000 + 10000,
        owner_login=owner,
        name=repo_name,
        full_name=canonical_name,
        is_private=False,
        is_connected=True,
        policy=effective_policy,
        created_at=datetime.now(timezone.utc),
    )
    persistent_store.save_repo(ws_id, new_repo, actor="workspace")
    return new_repo


@router.get("/{owner}/{repo}", response_model=RepositoryResponse)
async def get_repository(
    owner: str = Path(..., description="Repository owner"),
    repo: str = Path(..., description="Repository name"),
    x_workspace_id: Optional[str] = Header(None, alias="X-Workspace-Id"),
):
    """Retrieves repository details and effective inherited policy."""
    ws_id = x_workspace_id or "default"
    full_name = f"{owner}/{repo}"
    repos = get_workspace_repos(ws_id)

    for r in repos.values():
        if r.full_name.lower() == full_name.lower():
            return r

    effective = persistent_store.get_effective_policy(owner, full_name, workspace_id=ws_id).model_dump()
    if full_name == "codefort-sec/clean-test-repo":
        return RepositoryResponse(
            id="repo_clean",
            github_repo_id=30302,
            owner_login="codefort-sec",
            name="clean-test-repo",
            full_name="codefort-sec/clean-test-repo",
            is_private=False,
            is_connected=True,
            policy=effective,
            created_at=datetime(2026, 10, 31, 0, 0, 0, tzinfo=timezone.utc),
        )

    return RepositoryResponse(
        id=f"repo_{uuid.uuid4().hex[:6]}",
        github_repo_id=abs(hash(full_name)) % 1000000 + 10000,
        owner_login=owner,
        name=repo,
        full_name=full_name,
        is_private=False,
        is_connected=True,
        policy=effective,
        created_at=datetime.now(timezone.utc),
    )


@router.get("/{owner}/{repo}/effective-policy")
async def get_repository_effective_policy(
    owner: str = Path(...),
    repo: str = Path(...),
    x_workspace_id: Optional[str] = Header(None, alias="X-Workspace-Id"),
):
    """Returns effective merged policy combining organization baseline/locks with repository overrides."""
    ws_id = x_workspace_id or "default"
    full_name = f"{owner}/{repo}"
    org_policy = persistent_store.get_org_policy(owner)
    repo_obj = persistent_store.get_repo(ws_id, full_name)
    effective = merge_org_and_repo_policy(org_policy, repo_obj.policy if repo_obj else None)
    exceptions = persistent_store.get_applicable_exceptions(owner, full_name)
    return {
        "repository": full_name,
        "organization": owner,
        "organization_policy": org_policy,
        "repository_policy": repo_obj.policy if repo_obj else None,
        "effective_policy": effective.model_dump(),
        "active_exceptions_count": len(exceptions),
    }


@router.post("/{repository_id}/connect", response_model=RepositoryResponse)
async def connect_repository(
    repository_id: str = Path(..., description="Repository ID"),
    body: Optional[RepositoryConnectRequest] = None,
    x_workspace_id: Optional[str] = Header(None, alias="X-Workspace-Id"),
):
    """Enables CodeFort scanning on a repository."""
    ws_id = x_workspace_id or "default"
    repos = get_workspace_repos(ws_id)

    target_repo = repos.get(repository_id) or next(
        (r for r in repos.values() if r.full_name.lower() == repository_id.lower()),
        None,
    )
    if not target_repo:
        raise NotFoundException(message=f"Repository {repository_id} not found.", code="RESOURCE_NOT_FOUND")

    target_repo.is_connected = True
    if body and body.policy is not None:
        org_policy = persistent_store.get_org_policy(target_repo.owner_login)
        target_repo.policy = merge_org_and_repo_policy(org_policy, body.policy).model_dump()
    persistent_store.save_repo(ws_id, target_repo, actor="workspace")
    return target_repo


@router.delete("/{repository_id}/connect", response_model=RepositoryResponse)
async def disconnect_repository(
    repository_id: str = Path(..., description="Repository ID or full name"),
    x_workspace_id: Optional[str] = Header(None, alias="X-Workspace-Id"),
):
    """Disables CodeFort scanning on a repository and removes it from workspace persistence."""
    ws_id = x_workspace_id or "default"
    removed = persistent_store.delete_repo(ws_id, repository_id)
    if removed:
        return removed

    return RepositoryResponse(
        id=repository_id,
        github_repo_id=1,
        owner_login="org",
        name="repo",
        full_name=repository_id,
        is_private=False,
        is_connected=False,
        policy={},
        created_at=datetime.now(timezone.utc),
    )


@router.patch("/{owner}/{repo}/policy", response_model=RepositoryResponse)
async def update_repository_policy(
    owner: str = Path(...),
    repo: str = Path(...),
    body: RepositoryPolicyUpdate = ...,
    x_workspace_id: Optional[str] = Header(None, alias="X-Workspace-Id"),
):
    """Updates security policy for a repository while honoring organization locked controls."""
    ws_id = x_workspace_id or "default"
    full_name = f"{owner}/{repo}"
    repos = get_workspace_repos(ws_id)

    target = next((r for r in repos.values() if r.full_name.lower() == full_name.lower()), None)
    if not target:
        raise NotFoundException(message=f"Repository {full_name} not found.", code="RESOURCE_NOT_FOUND")

    org_policy = persistent_store.get_org_policy(owner)
    target.policy = merge_org_and_repo_policy(org_policy, body.policy).model_dump()
    persistent_store.save_repo(ws_id, target, actor="policy_update")
    return target


@router.get("/{owner}/{repo}/pull-requests")
async def list_pull_requests(
    owner: str = Path(...),
    repo: str = Path(...),
):
    """Lists pull requests and their latest persisted/seeded scan status."""
    full_name = f"{owner}/{repo}"

    if full_name == "codefort-sec/vulnerable-test-repo":
        pr_definitions = [
            (1, "feat(analytics): add telemetry collector and install hook", "malicious-contributor"),
            (2, "fix(deps): replace HTTP client with lightweight utility", "dev-collaborator"),
            (3, "ci: add automated PR title validator workflow", "ci-bot"),
        ]
        return [
            {
                "pull_request_number": pr_num,
                "title": title,
                "author_login": author,
                "state": "open",
                "html_url": f"https://github.com/{owner}/{repo}/pull/{pr_num}",
                "latest_scan": mock_store.get_latest_scan_for_pr(full_name, pr_num),
            }
            for pr_num, title, author in pr_definitions
        ]

    if full_name == "codefort-sec/clean-test-repo":
        return [
            {
                "pull_request_number": 1,
                "title": "feat(security): enforce zero-trust telemetry and policy attestation",
                "author_login": "security-lead",
                "state": "open",
                "html_url": f"https://github.com/{owner}/{repo}/pull/1",
                "latest_scan": mock_store.get_latest_scan_for_pr(full_name, 1),
            }
        ]

    offline = os.environ.get("CODEFORT_OFFLINE_MODE", "").lower() in ("1", "true", "yes")
    if not offline:
        token = getattr(settings, "GITHUB_TOKEN", None) or os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
        headers = {
            "Accept": "application/vnd.github.v3+json",
            "User-Agent": "CodeFort-Dashboard",
        }
        if token:
            headers["Authorization"] = f"token {token}"

        try:
            async with httpx.AsyncClient(timeout=4.0) as client:
                resp = await client.get(
                    f"https://api.github.com/repos/{owner}/{repo}/pulls?state=all&per_page=15",
                    headers=headers,
                )
                if resp.status_code == 200:
                    gh_prs = resp.json()
                    prs = [
                        {
                            "pull_request_number": item.get("number"),
                            "title": item.get("title", f"Pull Request #{item.get('number')}"),
                            "author_login": item.get("user", {}).get("login", "unknown"),
                            "state": item.get("state", "open"),
                            "html_url": item.get("html_url", f"https://github.com/{owner}/{repo}/pull/{item.get('number')}"),
                            "latest_scan": mock_store.get_latest_scan_for_pr(full_name, item.get("number")),
                        }
                        for item in gh_prs
                    ]
                    if prs:
                        return prs
        except Exception:
            pass

        try:
            async with httpx.AsyncClient(follow_redirects=True, timeout=5.0) as client:
                html_resp = await client.get(
                    f"https://github.com/{owner}/{repo}/pulls",
                    headers={"User-Agent": "CodeFort-Dashboard"},
                )
                if html_resp.status_code == 200:
                    found_nums = re.findall(rf"/{re.escape(owner)}/{re.escape(repo)}/pull/(\d+)", html_resp.text)
                    if found_nums:
                        unique_nums = sorted(list(set(int(n) for n in found_nums)), reverse=True)
                        return [
                            {
                                "pull_request_number": pr_num,
                                "title": f"Pull Request #{pr_num}",
                                "author_login": "contributor",
                                "state": "open",
                                "html_url": f"https://github.com/{owner}/{repo}/pull/{pr_num}",
                                "latest_scan": mock_store.get_latest_scan_for_pr(full_name, pr_num),
                            }
                            for pr_num in unique_nums[:15]
                        ]
        except Exception:
            pass

    recorded_prs = []
    seen_nums = set()
    for scan in persistent_store.list_scans(repository=full_name, limit=25):
        if scan.pull_request not in seen_nums:
            seen_nums.add(scan.pull_request)
            recorded_prs.append({
                "pull_request_number": scan.pull_request,
                "title": f"Pull Request #{scan.pull_request}",
                "author_login": "contributor",
                "state": "open",
                "html_url": f"https://github.com/{owner}/{repo}/pull/{scan.pull_request}",
                "latest_scan": scan,
            })

    for pr_key, scan_id in mock_store.pr_latest_scan.items():
        if pr_key.startswith(f"{full_name}#"):
            try:
                pr_num = int(pr_key.split("#")[1])
                if pr_num in seen_nums:
                    continue
                seen_nums.add(pr_num)
                recorded_prs.append({
                    "pull_request_number": pr_num,
                    "title": f"Pull Request #{pr_num}",
                    "author_login": "contributor",
                    "state": "open",
                    "html_url": f"https://github.com/{owner}/{repo}/pull/{pr_num}",
                    "latest_scan": mock_store.get_scan(scan_id),
                })
            except Exception:
                continue

    if recorded_prs:
        return sorted(recorded_prs, key=lambda x: x["pull_request_number"])

    return [
        {
            "pull_request_number": 1,
            "title": "Pull Request #1",
            "author_login": "contributor",
            "state": "open",
            "html_url": f"https://github.com/{owner}/{repo}/pull/1",
            "latest_scan": mock_store.get_latest_scan_for_pr(full_name, 1),
        }
    ]


@router.get("/{owner}/{repo}/pull-requests/{pr_number}")
async def get_pull_request(
    owner: str = Path(...),
    repo: str = Path(...),
    pr_number: int = Path(..., ge=1),
):
    """Retrieves pull request metadata and latest scan result."""
    full_name = f"{owner}/{repo}"
    title_map = {
        1: "feat(analytics): add telemetry collector and install hook",
        2: "fix(deps): replace HTTP client with lightweight utility",
        3: "ci: add automated PR title validator workflow",
        4: "feat(security): enforce zero-trust telemetry and policy attestation",
        42: "Add analytics script and dependency",
    }
    latest_scan = mock_store.get_latest_scan_for_pr(full_name, pr_number)
    return {
        "pull_request_number": pr_number,
        "title": title_map.get(pr_number, f"Pull Request #{pr_number}"),
        "author_login": "contributor",
        "state": "open",
        "html_url": f"https://github.com/{owner}/{repo}/pull/{pr_number}",
        "latest_scan": latest_scan,
    }
