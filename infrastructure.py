"""
Infrastructure detection and replacement.

Detects infrastructure values (IPs, hostnames, VLANs, domains, paths,
MAC addresses, container IDs) in text content using config-driven
regex patterns. Replaces detected values with deterministic
``${PLACEHOLDER}`` tokens for public output sanitisation.

All patterns are built dynamically from configuration — no real
infrastructure values are hardcoded in this module.

This module is used to produce the **public** output tier. Private
output retains infrastructure values; public output has them replaced.

Usage::

    config = InfrastructureConfig(
        internal_subnets=["10.0.10.0/24", "192.168.1.0/24"],
        known_hostnames=["lab-host-01"],
        internal_domains=["acme.internal"],
        vlan_ids=["20", "30"],
        internal_paths=["/data/projects/"],
    )
    detector = InfrastructureDetector(config)
    matches = detector.scan_text(content)

    replacer = InfrastructureReplacer()
    replacement_map = replacer.build_replacement_map(matches)
    new_content, subs = replacer.replace_in_content(content, replacement_map)
"""

import ipaddress
import re
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


# ===================================================================
# Categories
# ===================================================================

class InfraCategory(Enum):
    """Categories of infrastructure values."""
    IP_ADDRESS = "ip_address"
    DOMAIN = "domain"
    HOSTNAME = "hostname"
    VLAN = "vlan"
    FILE_PATH = "file_path"
    CONTAINER_ID = "container_id"
    MAC_ADDRESS = "mac_address"
    SSH_PATH = "ssh_path"
    PVE_HOST = "pve_host"


# ===================================================================
# Configuration
# ===================================================================

@dataclass
class InfrastructureConfig:
    """Configuration for infrastructure detection patterns.

    All fields are lists of strings. Empty lists disable that
    category of config-driven detection (generic patterns like
    RFC 1918 IPs and MAC addresses are always active).

    Attributes:
        internal_subnets: CIDR notations, e.g. ``["10.0.10.0/24"]``.
        known_hostnames: Hostnames to detect, e.g. ``["lab-host-01"]``.
        internal_domains: Internal domains, e.g. ``["acme.internal"]``.
        vlan_ids: VLAN IDs to detect, e.g. ``["20", "30"]``.
        internal_paths: Path prefixes to detect, e.g. ``["/data/"]``.
    """
    internal_subnets: List[str] = field(default_factory=list)
    known_hostnames: List[str] = field(default_factory=list)
    internal_domains: List[str] = field(default_factory=list)
    vlan_ids: List[str] = field(default_factory=list)
    internal_paths: List[str] = field(default_factory=list)


# ===================================================================
# Result dataclasses
# ===================================================================

@dataclass
class InfrastructureMatch:
    """A single detected infrastructure value.

    Attributes:
        text: The matched text.
        category: Category of infrastructure (IP, hostname, etc.).
        pattern_name: Name of the pattern that matched.
        line: Line number (1-based).
        confidence: Confidence score (0.0–1.0).
        file: Relative path to the file (set during batch scan).
    """
    text: str = ""
    category: InfraCategory = InfraCategory.IP_ADDRESS
    pattern_name: str = ""
    line: int = 0
    confidence: float = 0.0
    file: str = ""


# ===================================================================
# Existing-placeholder regex — skip ${...} patterns
# ===================================================================

_PLACEHOLDER_PATTERN = re.compile(r"\$\{[A-Z_][A-Z_0-9]*\}")


# Well-known standard paths that should not be flagged as infrastructure.
_WELL_KNOWN_PATHS = frozenset({
    "~/.ssh/authorized_keys",
    "~/.ssh/known_hosts",
    "~/.ssh/config",
    "~/.ssh/id_rsa",
    "~/.ssh/id_rsa.pub",
    "~/.ssh/id_ed25519",
    "~/.ssh/id_ed25519.pub",
    ".ssh/authorized_keys",
    ".ssh/known_hosts",
    ".ssh/config",
    ".ssh/id_rsa",
    ".ssh/id_rsa.pub",
    ".ssh/id_ed25519",
    ".ssh/id_ed25519.pub",
})


# ===================================================================
# Pattern building helpers
# ===================================================================

# Pattern type: (regex_str, category, confidence, replacement_template)
PatternDef = Tuple[str, InfraCategory, float, str]


def _subnet_to_regex(cidr: str) -> Optional[str]:
    """Convert a CIDR subnet to a regex matching IPs in that range.

    Only supports /8, /16, /24 subnets (common cases).

    Args:
        cidr: CIDR notation, e.g. ``10.0.10.0/24``.

    Returns:
        Regex string, or None if the CIDR is not supported.
    """
    try:
        network = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return None

    parts = str(network.network_address).split(".")
    prefix_len = network.prefixlen

    if prefix_len == 24:
        return (
            rf"{re.escape(parts[0])}\."
            rf"{re.escape(parts[1])}\."
            rf"{re.escape(parts[2])}\.\d{{1,3}}"
        )
    elif prefix_len == 16:
        return (
            rf"{re.escape(parts[0])}\."
            rf"{re.escape(parts[1])}\.\d{{1,3}}\.\d{{1,3}}"
        )
    elif prefix_len == 8:
        return (
            rf"{re.escape(parts[0])}\.\d{{1,3}}\.\d{{1,3}}\.\d{{1,3}}"
        )
    else:
        return None


# ===================================================================
# InfrastructureDetector
# ===================================================================

class InfrastructureDetector:
    """Detects infrastructure values in text content.

    Patterns are built dynamically from ``InfrastructureConfig``. No
    real infrastructure values are hardcoded in this class.

    Generic patterns (RFC 1918 IPs, MAC addresses, SSH paths) are
    always active. Config-driven patterns (specific subnets, hostnames,
    domains, VLANs, paths) are added when configured.

    Usage::

        config = InfrastructureConfig(
            internal_subnets=["10.0.10.0/24"],
            known_hostnames=["lab-host-01"],
        )
        detector = InfrastructureDetector(config)
        matches = detector.scan_text(content)
    """

    def __init__(self, config: Optional[InfrastructureConfig] = None):
        self._config = config or InfrastructureConfig()
        self._patterns: Dict[str, PatternDef] = {}
        self._build_patterns()

    @property
    def pattern_count(self) -> int:
        """Number of active detection patterns."""
        return len(self._patterns)

    @property
    def config(self) -> InfrastructureConfig:
        """The configuration used for detection."""
        return self._config

    # ---------------------------------------------------------------
    # Pattern building
    # ---------------------------------------------------------------

    def _build_patterns(self) -> None:
        """Build all detection patterns from config and generic rules."""
        self._add_generic_patterns()
        self._add_subnet_patterns()
        self._add_domain_patterns()
        self._add_hostname_patterns()
        self._add_vlan_patterns()
        self._add_path_patterns()

    def _add_generic_patterns(self) -> None:
        """Add patterns that are always active (not config-dependent)."""
        # RFC 1918 private IPs
        self._patterns["rfc1918_class_a"] = (
            r"\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b",
            InfraCategory.IP_ADDRESS,
            0.70,
            "${INTERNAL_IP}",
        )
        self._patterns["rfc1918_class_b"] = (
            r"\b172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}\b",
            InfraCategory.IP_ADDRESS,
            0.70,
            "${INTERNAL_IP}",
        )
        self._patterns["rfc1918_class_c"] = (
            r"\b192\.168\.\d{1,3}\.\d{1,3}\b",
            InfraCategory.IP_ADDRESS,
            0.75,
            "${INTERNAL_IP}",
        )

        # MAC addresses
        self._patterns["mac_address_colon"] = (
            r"\b(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b",
            InfraCategory.MAC_ADDRESS,
            0.80,
            "${MAC_ADDRESS}",
        )
        self._patterns["mac_address_dash"] = (
            r"\b(?:[0-9A-Fa-f]{2}-){5}[0-9A-Fa-f]{2}\b",
            InfraCategory.MAC_ADDRESS,
            0.80,
            "${MAC_ADDRESS}",
        )

        # SSH key paths
        self._patterns["ssh_key_path"] = (
            r"~?/?\.ssh/[a-zA-Z0-9_\-]+(?:\.pub)?",
            InfraCategory.SSH_PATH,
            0.85,
            "${SSH_KEY_PATH}",
        )

        # LXC/CT container ID references
        self._patterns["lxc_container_id"] = (
            r"\b(?:LXC|CT|lxc|ct)\s+(\d{2,4})\b",
            InfraCategory.CONTAINER_ID,
            0.80,
            "LXC ${CONTAINER_ID}",
        )

        # PVE host references (pve followed by digits)
        self._patterns["pve_host"] = (
            r"\bpve\d{2,4}\b",
            InfraCategory.PVE_HOST,
            0.90,
            "${PVE_HOST}",
        )

    def _add_subnet_patterns(self) -> None:
        """Add IP detection patterns from configured subnets."""
        for i, cidr in enumerate(self._config.internal_subnets):
            regex = _subnet_to_regex(cidr)
            if regex:
                self._patterns[f"subnet_{i}"] = (
                    rf"\b{regex}\b",
                    InfraCategory.IP_ADDRESS,
                    0.90,
                    "${INTERNAL_IP}",
                )

    def _add_domain_patterns(self) -> None:
        """Add internal domain detection patterns from config."""
        for i, domain in enumerate(self._config.internal_domains):
            if not domain:
                continue
            escaped = re.escape(domain)
            self._patterns[f"domain_{i}"] = (
                rf"\b[a-zA-Z0-9\-]*\.?{escaped}\b",
                InfraCategory.DOMAIN,
                0.90,
                "${INTERNAL_DOMAIN}",
            )
            self._patterns[f"email_at_domain_{i}"] = (
                rf"[a-zA-Z0-9._%+\-]+@{escaped}\b",
                InfraCategory.DOMAIN,
                0.90,
                "user@example.internal",
            )

    def _add_hostname_patterns(self) -> None:
        """Add known hostname detection patterns from config."""
        for i, hostname in enumerate(self._config.known_hostnames):
            if not hostname:
                continue
            escaped = re.escape(hostname)
            self._patterns[f"hostname_{i}"] = (
                rf"(?<![a-zA-Z0-9\-]){escaped}(?![a-zA-Z0-9\-])",
                InfraCategory.HOSTNAME,
                0.90,
                "${HOSTNAME}",
            )

    def _add_vlan_patterns(self) -> None:
        """Add VLAN ID detection patterns from config."""
        for i, vlan_id in enumerate(self._config.vlan_ids):
            if not vlan_id:
                continue
            escaped = re.escape(vlan_id)
            self._patterns[f"vlan_{i}"] = (
                rf"\bVLAN\s*{escaped}\b",
                InfraCategory.VLAN,
                0.85,
                "${VLAN_ID}",
            )

    def _add_path_patterns(self) -> None:
        """Add internal path detection patterns from config."""
        for i, path in enumerate(self._config.internal_paths):
            if not path:
                continue
            escaped = re.escape(path.rstrip("/"))
            self._patterns[f"path_{i}"] = (
                rf"{escaped}[a-zA-Z0-9/_\-]*",
                InfraCategory.FILE_PATH,
                0.85,
                "${INTERNAL_PATH}",
            )

    # ---------------------------------------------------------------
    # Scanning
    # ---------------------------------------------------------------

    def scan_text(
        self,
        content: str,
        file_path: str = "",
    ) -> List[InfrastructureMatch]:
        """Scan text content for infrastructure patterns.

        Args:
            content: Text content to scan.
            file_path: Optional file path for reporting.

        Returns:
            List of InfrastructureMatch objects.
        """
        matches: List[InfrastructureMatch] = []
        lines = content.splitlines()

        for pattern_name, (regex_str, category, confidence, _) in self._patterns.items():
            try:
                flags = re.IGNORECASE if category == InfraCategory.VLAN else 0
                pattern = re.compile(regex_str, flags)
            except re.error:
                continue

            for line_num, line_text in enumerate(lines, 1):
                for m in pattern.finditer(line_text):
                    matched_text = m.group(0)

                    # Skip already-replaced ${...} patterns
                    if _PLACEHOLDER_PATTERN.search(matched_text):
                        continue

                    # Skip well-known standard paths
                    if matched_text in _WELL_KNOWN_PATHS:
                        continue

                    # Skip if inside an unclosed ${...} placeholder
                    start = m.start()
                    prefix = line_text[:start]
                    if "${" in prefix:
                        last_dollar = prefix.rfind("${")
                        between = prefix[last_dollar:]
                        if "}" not in between:
                            continue

                    matches.append(InfrastructureMatch(
                        text=matched_text,
                        category=category,
                        pattern_name=pattern_name,
                        line=line_num,
                        confidence=confidence,
                        file=file_path,
                    ))

        return matches


# ===================================================================
# InfrastructureReplacer
# ===================================================================

class InfrastructureReplacer:
    """Replaces detected infrastructure values with ``${PLACEHOLDER}`` tokens.

    Builds a consistent replacement map: the same real value always
    maps to the same placeholder across all content. Uses per-category
    counters for unique naming (e.g. ``${INTERNAL_IP_1}``,
    ``${INTERNAL_IP_2}``).

    Usage::

        replacer = InfrastructureReplacer()
        replacement_map = replacer.build_replacement_map(matches)
        new_content, subs = replacer.replace_in_content(
            content, replacement_map,
        )
    """

    def build_replacement_map(
        self,
        matches: List[InfrastructureMatch],
        prior_replacements: Optional[Dict[str, str]] = None,
    ) -> Dict[str, str]:
        """Build an infrastructure value → ``${PLACEHOLDER}`` mapping.

        Deduplicates: the same value always gets the same replacement.
        If ``prior_replacements`` is provided (from secret replacement),
        values already replaced are reused with the existing placeholder.

        Args:
            matches: Detected infrastructure matches.
            prior_replacements: Optional mapping from secret replacement
                stage — avoids conflicting placeholders.

        Returns:
            Dict mapping real values to their ``${PLACEHOLDER}``.
        """
        replacement_map: Dict[str, str] = {}

        # Per-category counters for unique naming
        counters: Dict[InfraCategory, int] = {cat: 0 for cat in InfraCategory}

        for match in matches:
            text = match.text

            if text in replacement_map:
                continue

            # Reuse prior placeholder if available
            if prior_replacements and text in prior_replacements:
                replacement_map[text] = prior_replacements[text]
                continue

            cat = match.category
            counters[cat] += 1
            count = counters[cat]

            if cat == InfraCategory.IP_ADDRESS:
                replacement_map[text] = f"${{INTERNAL_IP_{count}}}"
            elif cat == InfraCategory.HOSTNAME:
                replacement_map[text] = f"${{HOSTNAME_{count}}}"
            elif cat == InfraCategory.DOMAIN:
                replacement_map[text] = f"${{INTERNAL_DOMAIN_{count}}}"
            elif cat == InfraCategory.VLAN:
                replacement_map[text] = f"${{VLAN_{count}}}"
            elif cat == InfraCategory.FILE_PATH:
                replacement_map[text] = f"${{INTERNAL_PATH_{count}}}"
            elif cat == InfraCategory.MAC_ADDRESS:
                replacement_map[text] = f"${{MAC_ADDRESS_{count}}}"
            elif cat == InfraCategory.CONTAINER_ID:
                replacement_map[text] = f"${{CONTAINER_ID_{count}}}"
            elif cat == InfraCategory.SSH_PATH:
                replacement_map[text] = "${SSH_KEY_PATH}"
            elif cat == InfraCategory.PVE_HOST:
                replacement_map[text] = "${PVE_HOST}"
            else:
                replacement_map[text] = (
                    f"${{INFRA_{match.pattern_name.upper()}}}"
                )

        return replacement_map

    def replace_in_content(
        self,
        content: str,
        replacement_map: Dict[str, str],
    ) -> Tuple[str, List[Tuple[str, str]]]:
        """Replace infrastructure values in text content.

        Applies longest-first replacement to avoid partial matches.

        Args:
            content: Text content to process.
            replacement_map: Value → ``${PLACEHOLDER}`` mapping.

        Returns:
            Tuple of (new_content, list of (value, placeholder) applied).
        """
        new_content = content
        substitutions: List[Tuple[str, str]] = []

        # Sort longest-first to prevent partial replacement
        sorted_entries = sorted(
            replacement_map.items(),
            key=lambda kv: len(kv[0]),
            reverse=True,
        )

        for value, placeholder in sorted_entries:
            if _PLACEHOLDER_PATTERN.fullmatch(value):
                continue
            if value not in new_content:
                continue
            new_content = new_content.replace(value, placeholder)
            substitutions.append((value, placeholder))

        return new_content, substitutions
