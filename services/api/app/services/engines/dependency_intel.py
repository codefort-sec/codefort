"""Dependency Intelligence Engine: OSV CVE lookups, Typosquatting heuristics, and Supply Chain Checks."""

from __future__ import annotations

import json
import re
from typing import List, Optional, Tuple
from app.schemas.common import Severity
from app.schemas.finding import FindingBase
from app.services.rules import build_finding, compute_sha256

# High-profile popular packages commonly targeted by typosquatters (>= 5 chars to prevent short-word collisions)
POPULAR_PACKAGES = {
    "npm": [
        "express", "react", "react-dom", "lodash", "axios", "crypto-js",
        "chalk", "moment", "commander", "webpack", "cross-env", "dotenv",
        "typescript", "debug", "tslib", "rxjs", "request", "requests",
        "prisma", "openai", "langchain", "semver", "minimist", "eslint",
    ],
    "pypi": [
        "requests", "numpy", "pandas", "flask", "django", "urllib3",
        "cryptography", "boto3", "scipy", "pytest", "pydantic", "pillow",
        "fastapi", "uvicorn", "pyyaml", "langchain", "openai", "setuptools",
    ],
}

# Whitelist of legitimate packages that sit near popular package names cleanly
KNOWN_LEGITIMATE_PACKAGES = {
    "nest", "jest", "vite", "nuxt", "koa", "pinia", "redux", "mobx",
    "esbuild", "parcel", "rollup", "turbo", "gulp", "grunt", "zod",
    "yup", "joi", "swr", "fastify", "supertest", "prettier", "eslint",
    "blue", "text", "test", "vue", "next", "vitest", "tsx", "tsup",
    "clsx", "dayjs", "luxon", "undici", "node-fetch", "ky", "got",
    "chalk", "chart", "recharts", "flash", "click", "black", "rich",
    "typer", "httpx", "attrs", "tomli", "orjson", "ujson", "regex",
    "lxml", "sympy", "torch", "keras", "polars", "pyarrow", "pyjwt",
    "starlette", "gunicorn", "sqlalchemy", "asyncpg", "alembic", "bcrypt",
    "colorama", "tqdm", "joblib", "botocore", "paramiko", "pika",
    "celery", "redis", "pytest-asyncio", "lucide-react", "tailwindcss",
    "postcss", "autoprefixer", "playwright", "cypress",
}

_OFFICIAL_NPM_HOSTS = ("registry.npmjs.org", "registry.yarnpkg.com", "npm.pkg.github.com")
_IP_URL_RE = re.compile(r"https?://\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?/", re.IGNORECASE)
_INSECURE_HTTP_RE = re.compile(r"^(?:git\+)?http://", re.IGNORECASE)
_UNTRUSTED_RAW_SOURCE_RE = re.compile(r"https?://(?:gist\.githubusercontent\.com|pastebin\.com|paste\.ee|transfer\.sh)/", re.IGNORECASE)


def levenshtein_distance(s1: str, s2: str) -> int:
    """Computes Levenshtein edit distance between two strings."""
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)

    previous_row = list(range(len(s2) + 1))
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row

    return previous_row[-1]


def damerau_levenshtein_distance(s1: str, s2: str) -> int:
    """Computes Optimal String Alignment distance treating adjacent swaps as cost 1."""
    len1, len2 = len(s1), len(s2)
    dp = [[0] * (len2 + 1) for _ in range(len1 + 1)]
    for i in range(len1 + 1):
        dp[i][0] = i
    for j in range(len2 + 1):
        dp[0][j] = j

    for i in range(1, len1 + 1):
        for j in range(1, len2 + 1):
            cost = 0 if s1[i - 1] == s2[j - 1] else 1
            dp[i][j] = min(
                dp[i - 1][j] + 1,
                dp[i][j - 1] + 1,
                dp[i - 1][j - 1] + cost,
            )
            if i > 1 and j > 1 and s1[i - 1] == s2[j - 2] and s1[i - 2] == s2[j - 1]:
                dp[i][j] = min(dp[i][j], dp[i - 2][j - 2] + 1)
    return dp[len1][len2]


class DependencyIntelligence:
    """Detects typosquats, OSV CVEs, insecure tarball URLs, and version confusion attacks."""

    def __init__(self, osv_base_url: str = "https://api.osv.dev/v1/query"):
        self.osv_base_url = osv_base_url
        self.version = "2.0.0"

    async def scan_file(self, file_path: str, content: str) -> List[FindingBase]:
        findings: List[FindingBase] = []
        if not content:
            return findings

        artifact_sha = compute_sha256(content)
        lines = content.splitlines()

        if file_path.endswith("package.json"):
            packages = self._extract_npm_packages(content)
            findings.extend(self._check_typosquats(packages, ecosystem="npm", file_path=file_path, lines=lines, artifact_sha=artifact_sha))
            findings.extend(self._check_compromise_indicators(packages, file_path=file_path, lines=lines, artifact_sha=artifact_sha))
            findings.extend(await self._query_osv_batch(packages, ecosystem="npm", file_path=file_path, lines=lines, artifact_sha=artifact_sha))

        elif file_path.endswith("package-lock.json"):
            findings.extend(self._scan_package_lock(content, file_path=file_path, lines=lines, artifact_sha=artifact_sha))

        elif file_path.endswith("requirements.txt"):
            packages, req_findings = self._extract_pypi_packages(content, file_path=file_path, lines=lines, artifact_sha=artifact_sha)
            findings.extend(req_findings)
            findings.extend(self._check_typosquats(packages, ecosystem="pypi", file_path=file_path, lines=lines, artifact_sha=artifact_sha))
            findings.extend(self._check_compromise_indicators(packages, file_path=file_path, lines=lines, artifact_sha=artifact_sha))
            findings.extend(await self._query_osv_batch(packages, ecosystem="PyPI", file_path=file_path, lines=lines, artifact_sha=artifact_sha))

        return findings

    def _extract_npm_packages(self, content: str) -> List[Tuple[str, Optional[str], str, int]]:
        """Returns list of (package_name, cleaned_version, raw_spec, line_number)."""
        packages: List[Tuple[str, Optional[str], str, int]] = []
        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return packages

        lines = content.splitlines()
        for dep_type in ["dependencies", "devDependencies", "optionalDependencies"]:
            deps = data.get(dep_type, {})
            if isinstance(deps, dict):
                for name, ver in deps.items():
                    line_no = self._find_package_line(lines, name)
                    raw_spec = str(ver).strip()
                    clean_ver = raw_spec.lstrip("^~>=<")
                    packages.append((name, clean_ver, raw_spec, line_no))

        return packages

    def _extract_pypi_packages(
        self,
        content: str,
        file_path: str,
        lines: List[str],
        artifact_sha: str,
    ) -> Tuple[List[Tuple[str, Optional[str], str, int]], List[FindingBase]]:
        packages: List[Tuple[str, Optional[str], str, int]] = []
        index_findings: List[FindingBase] = []

        for idx, raw_line in enumerate(lines, start=1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue

            # Detect insecure custom index URLs (--index-url / --extra-index-url)
            if line.startswith(("--index-url", "--extra-index-url", "-i ")):
                if "http://" in line or _IP_URL_RE.search(line):
                    index_findings.append(
                        build_finding(
                            rule_id="dep.supply_chain.untrusted_source",
                            title="Insecure or IP-based PyPI package index override",
                            description=f"Requirements file overrides package index using unencrypted HTTP or IP literal: `{line}`.",
                            severity=Severity.CRITICAL,
                            file_path=file_path,
                            line_start=idx,
                            confidence=0.96,
                            snippet=line,
                            artifact_sha256=artifact_sha,
                            source_engine="dependency_intel",
                        )
                    )
                continue

            if " @ " in line:
                name_part, url_part = line.split(" @ ", 1)
                packages.append((name_part.strip(), None, url_part.strip(), idx))
                continue

            parts = re.split(r"[=><~!]", line)
            if parts and parts[0].strip():
                name = parts[0].strip()
                ver = next((p.strip() for p in parts[1:] if p.strip()), None)
                packages.append((name, ver, line, idx))

        return packages, index_findings

    def _check_typosquats(
        self,
        packages: List[Tuple[str, Optional[str], str, int]],
        ecosystem: str,
        file_path: str,
        lines: List[str],
        artifact_sha: str,
    ) -> List[FindingBase]:
        findings: List[FindingBase] = []
        targets = POPULAR_PACKAGES.get(ecosystem.lower(), [])

        for name, _ver, _raw, line_no in packages:
            name_lower = name.lower()

            if name_lower in targets or name_lower in KNOWN_LEGITIMATE_PACKAGES:
                continue

            # Scoped packages (e.g. @types/node, @nestjs/core) do not match unqualified names
            if name_lower.startswith("@"):
                continue

            for target in targets:
                if len(target) < 5:
                    continue

                dist = levenshtein_distance(name_lower, target)
                d_dist = damerau_levenshtein_distance(name_lower, target)
                is_typosquat = (
                    (d_dist == 1 and abs(len(name_lower) - len(target)) <= 1)
                    or (dist == 1 and abs(len(name_lower) - len(target)) <= 1)
                    or (dist == 2 and len(target) >= 7 and abs(len(name_lower) - len(target)) <= 1)
                )

                if is_typosquat:
                    findings.append(
                        build_finding(
                            rule_id=f"dep.typosquat.{target}",
                            title=f"Potential typosquat dependency '{name}' targeting '{target}'",
                            description=(
                                f"The introduced package '{name}' closely resembles popular package '{target}' "
                                f"(edit distance: {dist}). Malicious packages often typosquat popular names to trick developers."
                            ),
                            severity=Severity.HIGH,
                            file_path=file_path,
                            line_start=line_no,
                            recommendation=f"Verify if you intended to install the official package '{target}' instead of '{name}'.",
                            confidence=0.88,
                            snippet=self._line_at(lines, line_no),
                            artifact_sha256=artifact_sha,
                            source_engine="dependency_intel",
                        )
                    )
                    break

        return findings

    def _check_compromise_indicators(
        self,
        packages: List[Tuple[str, Optional[str], str, int]],
        file_path: str,
        lines: List[str],
        artifact_sha: str,
    ) -> List[FindingBase]:
        """Detects unencrypted tarballs, raw IP/paste dependency URLs, and dependency confusion spikes."""
        findings: List[FindingBase] = []
        for name, clean_ver, raw_spec, line_no in packages:
            snippet = self._line_at(lines, line_no)
            if _INSECURE_HTTP_RE.search(raw_spec) or _IP_URL_RE.search(raw_spec) or _UNTRUSTED_RAW_SOURCE_RE.search(raw_spec):
                findings.append(
                    build_finding(
                        rule_id="dep.supply_chain.untrusted_source",
                        title=f"Untrusted or unencrypted dependency URL for '{name}'",
                        description=f"Package '{name}' resolves to an insecure HTTP, IP-literal, or untrusted raw paste URL ({raw_spec}).",
                        severity=Severity.CRITICAL,
                        file_path=file_path,
                        line_start=line_no,
                        confidence=0.96,
                        snippet=snippet,
                        artifact_sha256=artifact_sha,
                        source_engine="dependency_intel",
                    )
                )
            elif clean_ver and re.match(r"^(?:99+|999)\.\d+\.\d+", clean_ver):
                findings.append(
                    build_finding(
                        rule_id="dep.supply_chain.version_confusion",
                        title=f"Potential dependency confusion extreme version on '{name}@{clean_ver}'",
                        description=(
                            f"Package '{name}' pins an anomalous extreme major version ({clean_ver}), a common "
                            "indicator of namespace hijacking / dependency confusion."
                        ),
                        severity=Severity.HIGH,
                        file_path=file_path,
                        line_start=line_no,
                        confidence=0.90,
                        snippet=snippet,
                        artifact_sha256=artifact_sha,
                        source_engine="dependency_intel",
                    )
                )
        return findings

    def _scan_package_lock(
        self,
        content: str,
        file_path: str,
        lines: List[str],
        artifact_sha: str,
    ) -> List[FindingBase]:
        """Inspects package-lock.json resolved URLs and integrity presence for lockfile poisoning."""
        findings: List[FindingBase] = []
        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return findings

        packages_map = data.get("packages") or data.get("dependencies") or {}
        if not isinstance(packages_map, dict):
            return findings

        for pkg_key, entry in packages_map.items():
            if not isinstance(entry, dict):
                continue
            resolved = entry.get("resolved", "")
            integrity = entry.get("integrity", "")
            if not resolved or not isinstance(resolved, str):
                continue

            is_http = _INSECURE_HTTP_RE.search(resolved) or _IP_URL_RE.search(resolved)
            is_untrusted_host = (
                resolved.startswith("https://")
                and not any(host in resolved for host in _OFFICIAL_NPM_HOSTS)
                and not integrity
            )
            if is_http or is_untrusted_host:
                line_no = self._find_package_line(lines, resolved)
                findings.append(
                    build_finding(
                        rule_id="dep.supply_chain.untrusted_source",
                        title=f"Lockfile poisoning indicator in '{pkg_key or 'root'}'",
                        description=f"package-lock.json points '{pkg_key}' to an untrusted or unverified tarball URL ({resolved}).",
                        severity=Severity.CRITICAL,
                        file_path=file_path,
                        line_start=line_no,
                        confidence=0.96,
                        snippet=self._line_at(lines, line_no),
                        artifact_sha256=artifact_sha,
                        source_engine="dependency_intel",
                    )
                )
        return findings

    async def _query_osv_batch(
        self,
        packages: List[Tuple[str, Optional[str], str, int]],
        ecosystem: str,
        file_path: str,
        lines: List[str],
        artifact_sha: str,
    ) -> List[FindingBase]:
        findings: List[FindingBase] = []
        from app.services.engines.osv_client import get_vulnerabilities

        for name, ver, _raw, line_no in packages:
            if not ver or ver.startswith(("http://", "https://", "git+", "file:")):
                continue
            try:
                vulns = await get_vulnerabilities(name, ecosystem, ver, timeout=5.0)
                for vuln in vulns[:2]:
                    vuln_id = vuln.get("id", "VULN")
                    summary = vuln.get("summary", "Known vulnerability reported in OSV")
                    findings.append(
                        build_finding(
                            rule_id=f"dep.cve.{vuln_id}",
                            title=f"Vulnerability in {name}@{ver}: {vuln_id}",
                            description=f"{summary} (OSV ID: {vuln_id})",
                            severity=Severity.HIGH,
                            file_path=file_path,
                            line_start=line_no,
                            recommendation=f"Upgrade package '{name}' to a patched release.",
                            confidence=0.99,
                            snippet=self._line_at(lines, line_no),
                            artifact_sha256=artifact_sha,
                            source_engine="dependency_intel",
                        )
                    )
            except Exception:
                pass

        return findings

    def _find_package_line(self, lines: List[str], token: str) -> int:
        for idx, line in enumerate(lines, start=1):
            if f'"{token}"' in line or f"'{token}'" in line or token in line:
                return idx
        return 1

    def _line_at(self, lines: List[str], line_no: int) -> Optional[str]:
        if 1 <= line_no <= len(lines):
            return lines[line_no - 1].strip()
        return None
