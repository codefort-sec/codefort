"""Static Analyzer Engine: Inspects package lifecycle hooks, obfuscation, and secret exfiltration."""

from __future__ import annotations

import json
import re
from typing import List, Optional, Tuple
from app.schemas.common import Severity
from app.schemas.finding import FindingBase
from app.services.rules import build_finding, compute_sha256

# Risky shell and exfiltration patterns in package lifecycle scripts
SUSPICIOUS_SHELL_PATTERNS: List[Tuple[str, str, Severity]] = [
    (r"curl\s+.*\|\s*(?:sh|bash|zsh|node|python3?)", "Piping remote script from curl directly to shell", Severity.CRITICAL),
    (r"wget\s+.*\|\s*(?:sh|bash|zsh|node|python3?)", "Piping remote script from wget directly to shell", Severity.CRITICAL),
    (r"\$\(\s*(?:curl|wget)\b", "Command substitution downloading remote payload", Severity.CRITICAL),
    (r"base64\s+(?:-d|--decode)", "Decodes base64 payload in lifecycle script", Severity.HIGH),
    (r"/dev/tcp/", "Suspicious direct socket connection / reverse shell indicator", Severity.CRITICAL),
    (r"nc\s+-[ec]\s+", "Netcat shell execution flag detected", Severity.CRITICAL),
    (r"bash\s+-i\s+>&", "Interactive reverse shell pattern detected", Severity.CRITICAL),
    (r"(?:env|printenv)\s*\|\s*(?:curl|wget|nc)", "Potential environment variable exfiltration via curl/netcat", Severity.CRITICAL),
    (r"(?:Invoke-WebRequest|\biwr\b|\birm\b).*?(?:\|\s*iex|-OutFile)", "Remote PowerShell download-and-execute dropper", Severity.CRITICAL),
    (r"chmod\s+\+x\b.*?(?:&&|;).*?(?:/tmp/|\./)", "Chmod +x combined with dropped binary execution", Severity.CRITICAL),
    (r"npm\s+publish", "Suspicious npm publish execution in lifecycle hook", Severity.HIGH),
]

_CREDENTIAL_STORE_RE = re.compile(
    r"(?:/root/\.ssh/id_(?:rsa|ed25519)|~/\.ssh/id_(?:rsa|ed25519)|"
    r"\.ssh/id_(?:rsa|ed25519)|\.aws/credentials|\.npmrc|\.pypirc|"
    r"\.docker/config\.json|/etc/shadow)",
    re.IGNORECASE,
)

_BULK_ENV_RE = re.compile(
    r"(?:JSON\.stringify\s*\(\s*process\.env\s*\)|"
    r"\{\s*\.\.\.\s*process\.env\s*\}|"
    r"Object\.(?:entries|keys|values)\s*\(\s*process\.env\s*\)|"
    r"dict\s*\(\s*os\.environ\s*\)|"
    r"json\.dumps\s*\(\s*dict\s*\(\s*os\.environ)",
    re.IGNORECASE,
)

_NETWORK_SINK_RE = re.compile(
    r"(?:\bfetch\s*\(|axios\.(?:post|put|get|request)\s*\(|https?\.request\s*\(|"
    r"requests\.(?:post|put|get)\s*\(|urllib\.request\.(?:urlopen|Request)\s*\(|"
    r"socket\.(?:create_connection|connect)|net\.connect\s*\(|"
    r"\bcurl\s+|\bwget\s+)",
    re.IGNORECASE,
)

_EXFIL_RELAY_RE = re.compile(
    r"(?:webhook\.site|requestbin|oastify\.com|interactsh|burpcollaborator|"
    r"pipedream\.net|ngrok\.(?:io|app|free\.app))",
    re.IGNORECASE,
)

_BIDI_TROJAN_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069]")


class StaticAnalyzer:
    """Deterministic static analysis across lifecycle manifests, scripts, source, and shells."""

    def __init__(self):
        self.version = "2.0.0"

    def scan_file(self, file_path: str, content: str) -> List[FindingBase]:
        findings: List[FindingBase] = []
        if not content:
            return findings

        artifact_sha = compute_sha256(content)
        lines = content.splitlines()

        # 1. Detect compiled native binaries (PE Windows executable, Linux ELF, Mach-O)
        if content.startswith("MZ") or "This program cannot be run in DOS mode" in content or content.startswith("\x7fELF"):
            findings.append(
                build_finding(
                    rule_id="binary.executable.untrusted_artifact",
                    title=f"Untrusted compiled binary executable: {file_path}",
                    description=(
                        f"Detected a compiled native binary executable (Windows PE / ELF) committed as '{file_path}'. "
                        "Software supply chain defense strictly forbids committing unvetted executable binaries directly into source repositories."
                    ),
                    severity=Severity.CRITICAL,
                    file_path=file_path,
                    line_start=1,
                    recommendation="Remove unverified compiled binaries from pull requests. Build artifacts must only be generated via verifiable CI/CD.",
                    confidence=0.99,
                    snippet="<binary executable header omitted>",
                    artifact_sha256=artifact_sha,
                    source_engine="static_analyzer",
                )
            )
            return findings

        # 2. Detect Trojan Source invisible BiDi Unicode override characters
        for idx, line in enumerate(lines, start=1):
            if _BIDI_TROJAN_RE.search(line):
                findings.append(
                    build_finding(
                        rule_id="obfuscation.unicode.bidi_trojan",
                        title=f"Trojan Source BiDi control character detected in {file_path}",
                        description="Hidden Unicode directional override character can disguise true execution order during human code review.",
                        severity=Severity.CRITICAL,
                        file_path=file_path,
                        line_start=idx,
                        confidence=0.99,
                        snippet=repr(line[:180]),
                        artifact_sha256=artifact_sha,
                        source_engine="static_analyzer",
                    )
                )
                break

        # 3. Detect scriptlet / ActiveX / Windows Script Host droppers
        dropper_match = re.search(
            r"ActiveXObject|<scriptlet>|WScript\.Shell|BinaryFormatter|FromBase64Transform",
            content,
            re.IGNORECASE,
        )
        if dropper_match:
            line_no = self._find_match_line(lines, dropper_match.group(0))
            findings.append(
                build_finding(
                    rule_id="script.dropper.activex_execution",
                    title=f"Malicious script dropper / ActiveX execution in {file_path}",
                    description=(
                        f"File '{file_path}' contains Windows Script Host or ActiveX automation hooks "
                        "(ActiveXObject, WScript.Shell, scriptlet definitions, or binary deserialization). "
                        "This is a common dropper pattern for secondary payload delivery."
                    ),
                    severity=Severity.CRITICAL,
                    file_path=file_path,
                    line_start=line_no,
                    recommendation="Remove malicious dropper files from the pull request immediately and quarantine branch.",
                    confidence=0.99,
                    snippet=self._line_at(lines, line_no),
                    artifact_sha256=artifact_sha,
                    source_engine="static_analyzer",
                )
            )

        # 4. Detect hidden / bypass PowerShell execution
        ps_match = re.search(
            r"powershell(?:\.exe)?\s+(?:-exec\s+bypass|-ep\s+bypass|-w\s+hidden|-enc\b|-encodedcommand\b)",
            content,
            re.IGNORECASE,
        )
        if ps_match:
            line_no = self._find_match_line(lines, ps_match.group(0))
            findings.append(
                build_finding(
                    rule_id="script.dropper.powershell_bypass",
                    title=f"Obfuscated / bypass PowerShell command in {file_path}",
                    description=f"File '{file_path}' invokes PowerShell with execution bypass or hidden window flags.",
                    severity=Severity.CRITICAL,
                    file_path=file_path,
                    line_start=line_no,
                    recommendation="Remove unauthorized PowerShell execution logic and review repository changes.",
                    confidence=0.95,
                    snippet=self._line_at(lines, line_no),
                    artifact_sha256=artifact_sha,
                    source_engine="static_analyzer",
                )
            )

        # 5. package.json lifecycle inspection
        if file_path.endswith("package.json"):
            findings.extend(self._scan_package_json(content, file_path, artifact_sha))

        # 6. Python setup.py lifecycle & Python obfuscation
        if file_path.endswith("setup.py"):
            findings.extend(self._scan_python_setup(content, file_path, artifact_sha))
        if file_path.endswith(".py"):
            findings.extend(self._scan_python(content, file_path, artifact_sha))

        # 7. JavaScript / TypeScript / embedded script inspection
        if file_path.endswith((".js", ".ts", ".mjs", ".cjs", ".hta", ".vbs")) or "<script" in content.lower():
            findings.extend(self._scan_javascript(content, file_path, artifact_sha))

        # 8. Cross-language secret exfiltration inspection (code/scripts only)
        if file_path.endswith((".js", ".ts", ".mjs", ".cjs", ".py", ".sh", ".bash")):
            findings.extend(self._scan_secret_exfiltration(content, file_path, artifact_sha))

        return findings

    def _scan_package_json(self, content: str, file_path: str, artifact_sha: str) -> List[FindingBase]:
        findings: List[FindingBase] = []
        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return findings

        scripts = data.get("scripts", {})
        if not isinstance(scripts, dict):
            return findings

        lifecycle_hooks = [
            "preinstall",
            "postinstall",
            "install",
            "prepare",
            "preuninstall",
            "postuninstall",
            "prepack",
        ]
        lines = content.splitlines()

        for hook in lifecycle_hooks:
            cmd = scripts.get(hook)
            if not cmd or not isinstance(cmd, str):
                continue

            line_no = self._find_key_line(lines, hook)
            snippet = self._line_at(lines, line_no)
            matched_rule = False

            for pattern, reason, severity in SUSPICIOUS_SHELL_PATTERNS:
                if re.search(pattern, cmd, re.IGNORECASE):
                    matched_rule = True
                    findings.append(
                        build_finding(
                            rule_id=f"npm.lifecycle.{hook}.malicious_cmd",
                            title=f"Suspicious execution in '{hook}' script: {reason}",
                            description=(
                                f"The '{hook}' lifecycle hook executes `{cmd}`. "
                                "This pattern frequently indicates supply chain compromise or remote payload downloading."
                            ),
                            severity=severity,
                            file_path=file_path,
                            line_start=line_no,
                            recommendation=(
                                f"Remove the '{hook}' script or avoid executing remote download pipes. "
                                "Package installation should not execute arbitrary network commands."
                            ),
                            confidence=0.96,
                            snippet=snippet,
                            artifact_sha256=artifact_sha,
                            source_engine="static_analyzer",
                        )
                    )

            # Inline interpreter code execution or credential access in lifecycle hook
            if not matched_rule and re.search(r"\b(?:node\s+(?:-e|--eval)|python3?\s+-c|(?:ba)?sh\s+-c)\b", cmd, re.IGNORECASE):
                sev = Severity.CRITICAL if re.search(r"fetch|http|eval|Buffer\.from|child_process|\.ssh|\.npmrc", cmd, re.IGNORECASE) else Severity.HIGH
                findings.append(
                    build_finding(
                        rule_id=f"npm.lifecycle.{hook}.eval",
                        title=f"Inline code evaluation in {hook} script",
                        description=f"Script `{cmd}` executes inline interpreter code during package installation.",
                        severity=sev,
                        file_path=file_path,
                        line_start=line_no,
                        recommendation="Review the inline script thoroughly. Move verified build logic into standard files.",
                        confidence=0.88,
                        snippet=snippet,
                        artifact_sha256=artifact_sha,
                        source_engine="static_analyzer",
                    )
                )

            if not matched_rule and _CREDENTIAL_STORE_RE.search(cmd):
                findings.append(
                    build_finding(
                        rule_id="secret.exfiltration.credential_store",
                        title=f"Credential file access inside '{hook}' lifecycle hook",
                        description=f"Lifecycle hook '{hook}' references sensitive local credentials.",
                        severity=Severity.CRITICAL,
                        file_path=file_path,
                        line_start=line_no,
                        confidence=0.97,
                        snippet=snippet,
                        artifact_sha256=artifact_sha,
                        source_engine="static_analyzer",
                    )
                )

        return findings

    def _scan_python_setup(self, content: str, file_path: str, artifact_sha: str) -> List[FindingBase]:
        findings: List[FindingBase] = []
        has_cmdclass = bool(re.search(r"cmdclass\s*=|\(\s*(?:install|develop)\s*\)", content))
        exec_match = re.search(
            r"(?:os\.system|subprocess\.(?:run|Popen|call)|urllib\.request\.urlretrieve|curl\s+|wget\s+)",
            content,
        )
        if has_cmdclass and exec_match:
            lines = content.splitlines()
            line_no = self._find_match_line(lines, exec_match.group(0))
            findings.append(
                build_finding(
                    rule_id="py.lifecycle.malicious_setup",
                    title="Arbitrary command or network dropper inside setup.py install hook",
                    description="setup.py overrides setuptools lifecycle commands to execute shell or network operations during pip install.",
                    severity=Severity.CRITICAL,
                    file_path=file_path,
                    line_start=line_no,
                    confidence=0.96,
                    snippet=self._line_at(lines, line_no),
                    artifact_sha256=artifact_sha,
                    source_engine="static_analyzer",
                )
            )
        return findings

    def _scan_python(self, content: str, file_path: str, artifact_sha: str) -> List[FindingBase]:
        findings: List[FindingBase] = []
        lines = content.splitlines()
        obf_re = re.compile(
            r"(?:exec|eval)\s*\(\s*(?:base64\.b64decode|zlib\.decompress|codecs\.decode|marshal\.loads)\s*\("
        )
        for i, line in enumerate(lines, start=1):
            if obf_re.search(line):
                findings.append(
                    build_finding(
                        rule_id="py.obfuscation.exec_encoded",
                        title="Obfuscated dynamic Python payload execution",
                        description="Detected exec/eval unpacking base64, zlib, codecs, or marshaled bytecode.",
                        severity=Severity.CRITICAL,
                        file_path=file_path,
                        line_start=i,
                        confidence=0.97,
                        snippet=line,
                        artifact_sha256=artifact_sha,
                        source_engine="static_analyzer",
                    )
                )
        return findings

    def _scan_javascript(self, content: str, file_path: str, artifact_sha: str) -> List[FindingBase]:
        findings: List[FindingBase] = []
        lines = content.splitlines()

        obf_re = re.compile(
            r"(?:eval|vm\.runIn(?:This|New)Context)\s*\(\s*(?:Buffer\.from|atob|String\.fromCharCode|unescape|decodeURIComponent)\s*\(|"
            r"(?:new\s+)?Function\s*\(\s*(?:Buffer\.from|atob|String\.fromCharCode)\s*\(|"
            r"(?:eval|Function)\s*\([^)]*(?:\\x[0-9a-fA-F]{2}){6,}"
        )

        for i, line in enumerate(lines, start=1):
            if re.search(r"child_process\.(?:exec|execSync|spawn)\s*\(", line):
                findings.append(
                    build_finding(
                        rule_id="js.process.exec",
                        title="Direct subprocess execution in JavaScript/TypeScript",
                        description="Spawns a shell or external process using child_process.",
                        severity=Severity.MEDIUM,
                        file_path=file_path,
                        line_start=i,
                        recommendation="Ensure command arguments are strictly sanitized to prevent command injection.",
                        confidence=0.80,
                        snippet=line,
                        artifact_sha256=artifact_sha,
                        source_engine="static_analyzer",
                    )
                )

            if obf_re.search(line):
                is_buffer = "Buffer.from" in line or "atob" in line
                findings.append(
                    build_finding(
                        rule_id="js.obfuscation.eval_base64",
                        title=(
                            "Evaluation of base64-decoded buffer (Obfuscated Code)"
                            if is_buffer
                            else "Obfuscated dynamic JavaScript execution sink (Obfuscated Code)"
                        ),
                        description="Detected dynamic evaluation of decoded or hex-obfuscated payloads.",
                        severity=Severity.CRITICAL,
                        file_path=file_path,
                        line_start=i,
                        recommendation="Remove obfuscated dynamic code evaluation immediately.",
                        confidence=0.98,
                        snippet=line,
                        artifact_sha256=artifact_sha,
                        source_engine="static_analyzer",
                    )
                )

        return findings

    def _scan_secret_exfiltration(self, content: str, file_path: str, artifact_sha: str) -> List[FindingBase]:
        findings: List[FindingBase] = []
        lines = content.splitlines()

        # 1. Credential store direct file references
        for i, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith(("//", "#", "*")):
                continue
            if _CREDENTIAL_STORE_RE.search(line):
                findings.append(
                    build_finding(
                        rule_id="secret.exfiltration.credential_store",
                        title="Credential store path accessed in code",
                        description=f"Code in '{file_path}' references local SSH, AWS, npm, or Docker credentials.",
                        severity=Severity.CRITICAL,
                        file_path=file_path,
                        line_start=i,
                        confidence=0.96,
                        snippet=line,
                        artifact_sha256=artifact_sha,
                        source_engine="static_analyzer",
                    )
                )
                break

        # 2. Bulk env serialization combined with network egress, OR explicit exfil relay endpoints
        has_network = bool(_NETWORK_SINK_RE.search(content))
        bulk_env_match = _BULK_ENV_RE.search(content)
        relay_match = _EXFIL_RELAY_RE.search(content)

        if bulk_env_match and has_network:
            line_no = self._find_match_line(lines, bulk_env_match.group(0))
            findings.append(
                build_finding(
                    rule_id="secret.exfiltration.env_network_sink",
                    title="Bulk environment variables serialized near outbound network sink",
                    description="Detected serialization of full environment variable dictionary paired with outbound HTTP/socket calls.",
                    severity=Severity.CRITICAL,
                    file_path=file_path,
                    line_start=line_no,
                    confidence=0.95,
                    snippet=self._line_at(lines, line_no),
                    artifact_sha256=artifact_sha,
                    source_engine="static_analyzer",
                )
            )
        elif relay_match and (has_network or re.search(r"process\.env|os\.environ|GITHUB_TOKEN|NPM_TOKEN", content)):
            line_no = self._find_match_line(lines, relay_match.group(0))
            findings.append(
                build_finding(
                    rule_id="secret.exfiltration.env_network_sink",
                    title=f"Secret or environment exfiltration to external relay ({relay_match.group(0)})",
                    description="Detected known capture relay domain alongside environment/token references or network requests.",
                    severity=Severity.CRITICAL,
                    file_path=file_path,
                    line_start=line_no,
                    confidence=0.97,
                    snippet=self._line_at(lines, line_no),
                    artifact_sha256=artifact_sha,
                    source_engine="static_analyzer",
                )
            )

        return findings

    def _find_key_line(self, lines: List[str], key: str) -> int:
        for idx, line in enumerate(lines, start=1):
            if f'"{key}"' in line or f"'{key}'" in line:
                return idx
        return 1

    def _find_match_line(self, lines: List[str], token: str) -> int:
        if not token:
            return 1
        lowered = token.lower()
        for idx, line in enumerate(lines, start=1):
            if lowered in line.lower():
                return idx
        return 1

    def _line_at(self, lines: List[str], line_no: int) -> Optional[str]:
        if 1 <= line_no <= len(lines):
            return lines[line_no - 1].strip()
        return None
