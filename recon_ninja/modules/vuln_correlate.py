"""Vulnerability correlation module for ReconNinja v2.

Correlates discovered services with known vulnerabilities using
searchsploit, nuclei, direct NVD API keyword search, GitHub
Security Advisories, and CISA KEV, then enriches CVE findings
with severity data.

Workflow:
    1. For each ServiceInfo with product+version, query searchsploit.
    2. Broader searchsploit search if specific query returns nothing.
    3. For each detected tech with version, query NVD API keyword search.
    4. For open-source tools, query GitHub Security Advisories.
    5. Run nuclei templates against web targets (if available).
    6. Deduplicate findings (same CVE from multiple sources → one finding).
    7. Cross-reference CVEs against CISA KEV catalog (actively exploited).
    8. Enrich CVE severity via the NVD API.

Tools used:
    - searchsploit: local exploit database lookups
    - NVD API: direct keyword search for CVE discovery + severity enrichment
    - GitHub Advisory API: open-source vulnerability advisories
    - CISA KEV: Known Exploited Vulnerabilities cross-reference
    - nuclei: template-based vulnerability scanning (optional)
"""

from __future__ import annotations

import json
import logging
import re
import shutil
import time
from pathlib import Path
from typing import Any

import requests

# Small delay between NVD API requests to respect rate limits
_NVD_REQUEST_DELAY = 0.6  # seconds
_GITHUB_REQUEST_DELAY = 0.3  # seconds

from recon_ninja.core.models import (
    Finding,
    ModuleResult,
    ReconConfig,
    ScanState,
    ServiceInfo,
    Severity,
)
from recon_ninja.core.runner import run_tool
from recon_ninja.core.utils import module_guard

logger = logging.getLogger(__name__)

MODULE_NAME = "vuln_correlate"

# NVD API endpoint for CVE lookups
_NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# Timeout for NVD API requests (seconds)
_NVD_TIMEOUT = 15


# ---------------------------------------------------------------------------
# Severity helpers
# ---------------------------------------------------------------------------


def _severity_from_exploit_type(exploit_type: str) -> Severity:
    """Map searchsploit exploit type to a Severity level.

    Args:
        exploit_type: The type string from searchsploit (e.g. ``remote``,
            ``webapps``, ``local``, ``dos``).

    Returns:
        Severity based on exploit type:
        - remote / webapps → HIGH
        - local / dos → MEDIUM
        - anything else → LOW
    """
    exploit_lower = exploit_type.lower()
    if "remote" in exploit_lower or "webapps" in exploit_lower:
        return Severity.HIGH
    if "local" in exploit_lower or "dos" in exploit_lower:
        return Severity.MEDIUM
    return Severity.LOW


def _severity_from_cvss(cvss_score: float) -> Severity:
    """Convert a CVSS v3.x base score to a Severity enum.

    Args:
        cvss_score: CVSS base score (0.0 – 10.0).

    Returns:
        Severity mapping:
        - 9.0+ → CRITICAL
        - 7.0+ → HIGH
        - 4.0+ → MEDIUM
        - otherwise → LOW
    """
    if cvss_score >= 9.0:
        return Severity.CRITICAL
    if cvss_score >= 7.0:
        return Severity.HIGH
    if cvss_score >= 4.0:
        return Severity.MEDIUM
    return Severity.LOW


# ---------------------------------------------------------------------------
# NVD API enrichment
# ---------------------------------------------------------------------------


def _lookup_nvd_severity(cve_id: str, api_key: str | None = None) -> Severity | None:
    """Query the NVD API for a CVE's CVSS severity.

    Uses the ``keywordSearch`` parameter to find the CVE entry and
    extracts the CVSS v3 (preferred) or v2 base score.

    Args:
        cve_id: CVE identifier (e.g. ``CVE-2021-44228``).
        api_key: Optional NVD API key for higher rate limits.

    Returns:
        Severity derived from the CVSS score, or ``None`` if lookup fails.
    """
    params: dict[str, str] = {"keywordSearch": cve_id}
    headers: dict[str, str] = {"User-Agent": "ReconNinja/2.0 vuln_correlate"}

    if api_key:
        headers["apiKey"] = api_key

    try:
        resp = requests.get(
            _NVD_API_URL,
            params=params,
            headers=headers,
            timeout=_NVD_TIMEOUT,
        )
        resp.raise_for_status()
        data: dict[str, Any] = resp.json()

        vulnerabilities = data.get("vulnerabilities", [])
        if not vulnerabilities:
            return None

        cve_item = vulnerabilities[0].get("cve", {})

        # Try CVSS v3 first
        metrics = cve_item.get("metrics", {})
        cvss_v3 = metrics.get("cvssMetricV31", []) or metrics.get("cvssMetricV30", [])
        if cvss_v3:
            cvss_data = cvss_v3[0].get("cvssData", {})
            base_score = cvss_data.get("baseScore")
            if base_score is not None:
                return _severity_from_cvss(float(base_score))

        # Fall back to CVSS v2
        cvss_v2 = metrics.get("cvssMetricV2", [])
        if cvss_v2:
            cvss_data = cvss_v2[0].get("cvssData", {})
            base_score = cvss_data.get("baseScore")
            if base_score is not None:
                return _severity_from_cvss(float(base_score))

    except requests.exceptions.RequestException as exc:
        logger.debug("NVD lookup failed for %s: %s", cve_id, exc)
    except (KeyError, IndexError, TypeError, ValueError) as exc:
        logger.debug("NVD parse error for %s: %s", cve_id, exc)

    return None


# ---------------------------------------------------------------------------
# NVD API keyword search (proactive CVE discovery)
# ---------------------------------------------------------------------------


def _query_nvd_keyword(
    product: str,
    version: str,
    api_key: str | None = None,
) -> list[dict[str, Any]]:
    """Query the NVD API directly for CVEs matching *product* + *version*.

    Unlike :func:`_lookup_nvd_severity` which enriches a known CVE ID,
    this function performs a **keyword search** to discover CVEs that
    may not have been found by searchsploit or nuclei.

    Args:
        product: Product name (e.g. ``Apache``, ``OpenSSH``).
        version: Version string (e.g. ``2.4.52``).
        api_key: Optional NVD API key for higher rate limits.

    Returns:
        List of dicts with ``cve_id``, ``cvss_score``, ``severity``,
        ``description`` keys.  Empty list on failure.
    """
    results: list[dict[str, Any]] = []
    keyword = f"{product} {version}".strip()
    if not keyword:
        return results

    params: dict[str, str] = {
        "keywordSearch": keyword,
        "resultsPerPage": "5",
    }
    headers: dict[str, str] = {"User-Agent": "ReconNinja/2.0 vuln_correlate"}

    if api_key:
        headers["apiKey"] = api_key

    try:
        resp = requests.get(
            _NVD_API_URL,
            params=params,
            headers=headers,
            timeout=_NVD_TIMEOUT,
        )
        resp.raise_for_status()
        data: dict[str, Any] = resp.json()

        for vuln in data.get("vulnerabilities", []):
            cve_item = vuln.get("cve", {})
            cve_id = cve_item.get("id", "")

            # Extract description (prefer English)
            descriptions = cve_item.get("descriptions", [])
            description = ""
            for desc in descriptions:
                if desc.get("lang") == "en":
                    description = desc.get("value", "")
                    break
            if not description and descriptions:
                description = descriptions[0].get("value", "")

            # Extract CVSS score
            metrics = cve_item.get("metrics", {})
            cvss_score: float = 0.0
            cvss_v3 = metrics.get("cvssMetricV31", []) or metrics.get("cvssMetricV30", [])
            if cvss_v3:
                cvss_data = cvss_v3[0].get("cvssData", {})
                base_score = cvss_data.get("baseScore")
                if base_score is not None:
                    cvss_score = float(base_score)
            else:
                cvss_v2 = metrics.get("cvssMetricV2", [])
                if cvss_v2:
                    cvss_data = cvss_v2[0].get("cvssData", {})
                    base_score = cvss_data.get("baseScore")
                    if base_score is not None:
                        cvss_score = float(base_score)

            severity = _severity_from_cvss(cvss_score) if cvss_score > 0 else Severity.INFO

            results.append({
                "cve_id": cve_id,
                "cvss_score": cvss_score,
                "severity": severity,
                "description": description[:500] if description else "",
            })

    except requests.exceptions.RequestException as exc:
        logger.debug("NVD keyword search failed for '%s': %s", keyword, exc)
    except (KeyError, IndexError, TypeError, ValueError) as exc:
        logger.debug("NVD keyword parse error for '%s': %s", keyword, exc)

    return results


# ---------------------------------------------------------------------------
# GitHub Advisory search
# ---------------------------------------------------------------------------

# GitHub Advisory API endpoint
_GH_ADVISORY_URL = "https://api.github.com/advisories"

# Timeout for GitHub API requests (seconds)
_GH_TIMEOUT = 12


def _query_github_advisories(
    product: str,
    version: str = "",
    ecosystem: str = "",
) -> list[dict[str, Any]]:
    """Search GitHub Security Advisories for vulnerabilities in *product*.

    Queries the GitHub Advisory API to find published security
    advisories affecting the given product.  This is especially
    useful for open-source libraries and frameworks that may have
    GitHub-specific advisories not yet in NVD.

    Args:
        product: Product / library name (e.g. ``express``, ``django``).
        version: Optional version string for filtering.
        ecosystem: Optional ecosystem filter (e.g. ``pip``, ``npm``,
            ``maven``, ``rubygems``, ``nuget``).

    Returns:
        List of dicts with ``ghsa_id``, ``cve_id``, ``severity``,
        ``summary`` keys.  Empty list on failure.
    """
    results: list[dict[str, Any]] = []
    keyword = f"{product} {version}".strip() if version else product
    if not keyword:
        return results

    params: dict[str, str] = {"keyword": keyword}
    if ecosystem:
        params["ecosystem"] = ecosystem

    headers: dict[str, str] = {
        "User-Agent": "ReconNinja/2.0 vuln_correlate",
        "Accept": "application/vnd.github+json",
    }

    try:
        resp = requests.get(
            _GH_ADVISORY_URL,
            params=params,
            headers=headers,
            timeout=_GH_TIMEOUT,
        )
        resp.raise_for_status()
        advisories: list[dict[str, Any]] = resp.json()

        for adv in advisories[:10]:
            ghsa_id = adv.get("ghsa_id", "")
            cve_id = adv.get("cve_id", "")
            summary = adv.get("summary", "")

            # Extract severity
            severity_str = adv.get("severity", "LOW").upper()
            severity_map: dict[str, Severity] = {
                "CRITICAL": Severity.CRITICAL,
                "HIGH": Severity.HIGH,
                "MEDIUM": Severity.MEDIUM,
                "LOW": Severity.LOW,
            }
            severity = severity_map.get(severity_str, Severity.LOW)

            results.append({
                "ghsa_id": ghsa_id,
                "cve_id": cve_id,
                "severity": severity,
                "summary": summary[:500] if summary else "",
            })

    except requests.exceptions.RequestException as exc:
        logger.debug("GitHub Advisory search failed for '%s': %s", keyword, exc)
    except (KeyError, IndexError, TypeError, ValueError) as exc:
        logger.debug("GitHub Advisory parse error for '%s': %s", keyword, exc)

    return results


# ---------------------------------------------------------------------------
# CISA KEV (Known Exploited Vulnerabilities) cross-reference
# ---------------------------------------------------------------------------

# CISA KEV catalog URL
_CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

# Timeout for CISA KEV download (seconds)
_CISA_KEV_TIMEOUT = 30

# Cache duration for KEV catalog (24 hours in seconds)
_CISA_KEV_CACHE_TTL = 86400


def _load_cisa_kev(output_dir: Path | None = None) -> set[str]:
    """Load the CISA Known Exploited Vulnerabilities catalog.

    Downloads the KEV catalog from CISA and caches it locally for 24 hours.
    Returns a set of CVE IDs that are known to be actively exploited.

    Args:
        output_dir: Directory to cache the KEV catalog file. If None, the
            catalog is downloaded fresh each time.

    Returns:
        Set of CVE IDs present in the CISA KEV catalog.
    """
    cve_set: set[str] = set()

    # Check cache
    cache_file: Path | None = None
    if output_dir:
        cache_file = output_dir / "cisa_kev_cache.json"
        if cache_file.is_file():
            import os
            import time as _time
            cache_age = _time.time() - cache_file.stat().st_mtime
            if cache_age < _CISA_KEV_CACHE_TTL:
                try:
                    data = json.loads(cache_file.read_text(encoding="utf-8"))
                    for vuln in data.get("vulnerabilities", []):
                        cve_id = vuln.get("cveID", "")
                        if cve_id:
                            cve_set.add(cve_id)
                    logger.debug(
                        "Loaded %d CVEs from CISA KEV cache (%.0fh old)",
                        len(cve_set), cache_age / 3600,
                    )
                    return cve_set
                except (json.JSONDecodeError, KeyError, TypeError) as exc:
                    logger.debug("Failed to parse CISA KEV cache: %s", exc)

    # Download fresh catalog
    headers: dict[str, str] = {
        "User-Agent": "ReconNinja/2.0 vuln_correlate",
        "Accept": "application/json",
    }

    try:
        resp = requests.get(
            _CISA_KEV_URL,
            headers=headers,
            timeout=_CISA_KEV_TIMEOUT,
        )
        resp.raise_for_status()
        data: dict[str, Any] = resp.json()

        for vuln in data.get("vulnerabilities", []):
            cve_id = vuln.get("cveID", "")
            if cve_id:
                cve_set.add(cve_id)

        logger.info("Downloaded CISA KEV catalog: %d actively exploited CVEs", len(cve_set))

        # Cache the catalog
        if cache_file:
            try:
                cache_file.parent.mkdir(parents=True, exist_ok=True)
                cache_file.write_text(json.dumps(data, indent=2), encoding="utf-8")
            except OSError as exc:
                logger.debug("Failed to cache CISA KEV catalog: %s", exc)

    except requests.exceptions.RequestException as exc:
        logger.debug("Failed to download CISA KEV catalog: %s", exc)
    except (json.JSONDecodeError, KeyError, TypeError) as exc:
        logger.debug("Failed to parse CISA KEV catalog: %s", exc)

    return cve_set


# ---------------------------------------------------------------------------
# searchsploit parsing
# ---------------------------------------------------------------------------


def _parse_searchsploit_json(
    stdout: str, product: str, version: str, port: int
) -> list[Finding]:
    """Parse searchsploit JSON output into Findings.

    searchsploit ``--json`` returns a structure like::

        {
          "RESULTS_SEARCH": [
            {
              "Title": "...",
              "Type": "remote",
              "Path": "exploits/.../12345.py",
              "CVE": "CVE-20XX-XXXX"
            }
          ]
        }

    Args:
        stdout: Raw searchsploit JSON output.
        product: Product name that was queried.
        version: Version string that was queried.
        port: Port on which the service runs.

    Returns:
        List of Findings, one per exploit result.
    """
    findings: list[Finding] = []

    try:
        data: dict[str, Any] = json.loads(stdout)
    except json.JSONDecodeError as exc:
        logger.warning("Failed to parse searchsploit JSON: %s", exc)
        return findings

    # searchsploit uses different keys depending on version
    results: list[dict[str, Any]] = (
        data.get("RESULTS_SEARCH", [])
        or data.get("RESULTS_EXPLOIT", [])
        or data.get("results", [])
    )

    for entry in results:
        title = entry.get("Title", "Unknown exploit")
        exploit_type = entry.get("Type", "")
        exploit_path = entry.get("Path", "")
        cve = entry.get("CVE", None)

        # Clean up CVE field — sometimes it's a list or comma-separated
        if cve and isinstance(cve, list):
            cve = cve[0] if cve else None
        if cve and isinstance(cve, str):
            # Extract first CVE from potentially messy strings
            cve_match = re.search(r"CVE-\d{4}-\d{4,}", cve)
            cve = cve_match.group(0) if cve_match else None

        severity = _severity_from_exploit_type(exploit_type)

        findings.append(
            Finding(
                severity=severity,
                title=f"[Port {port}] {product} {version}: {title}",
                description=f"searchsploit found an exploit for {product} {version}: "
                f"{title} (type: {exploit_type})",
                module=MODULE_NAME,
                evidence=f"Path: {exploit_path}  Type: {exploit_type}",
                cve=cve,
                suggested_commands=[
                    f"searchsploit -x {exploit_path}" if exploit_path else "",
                    "searchsploit --nmap xml/nmap.xml",
                ],
            )
        )

    return findings


# ---------------------------------------------------------------------------
# nuclei parsing
# ---------------------------------------------------------------------------


def _parse_nuclei_output(stdout: str) -> list[Finding]:
    """Parse nuclei JSON output into Findings.

    nuclei with ``-json`` outputs one JSON object per line::

        {
          "templateID": "cves/2021/CVE-2021-44228",
          "type": "cve",
          "host": "https://example.com",
          "matched": "https://example.com",
          "info": {
            "name": "Apache Log4j RCE",
            "severity": "critical",
            "description": "...",
            "reference": ["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"]
          }
        }

    Args:
        stdout: Raw nuclei output (may contain JSON lines mixed with text).

    Returns:
        List of Findings from nuclei results.
    """
    findings: list[Finding] = []

    for line in stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue

        try:
            entry: dict[str, Any] = json.loads(line)
        except json.JSONDecodeError:
            continue

        info = entry.get("info", {})
        name = info.get("name", "Unknown nuclei finding")
        severity_str = info.get("severity", "info").upper()
        template_id = entry.get("templateID", "")
        host = entry.get("host", entry.get("matched", ""))
        description = info.get("description", "")
        references = info.get("reference", [])

        # Map nuclei severity to our Severity enum
        severity_map: dict[str, Severity] = {
            "CRITICAL": Severity.CRITICAL,
            "HIGH": Severity.HIGH,
            "MEDIUM": Severity.MEDIUM,
            "LOW": Severity.LOW,
            "INFO": Severity.INFO,
            "WARNING": Severity.MEDIUM,
            "UNKNOWN": Severity.LOW,
        }
        severity = severity_map.get(severity_str, Severity.INFO)

        # Try to extract CVE from template ID or references
        cve: str | None = None
        cve_match = re.search(r"CVE-\d{4}-\d{4,}", template_id)
        if cve_match:
            cve = cve_match.group(0)
        else:
            for ref in references:
                ref_cve = re.search(r"CVE-\d{4}-\d{4,}", str(ref))
                if ref_cve:
                    cve = ref_cve.group(0)
                    break

        findings.append(
            Finding(
                severity=severity,
                title=f"[nuclei] {name}",
                description=description or f"nuclei template {template_id} matched on {host}",
                module=MODULE_NAME,
                evidence=f"Template: {template_id}  Host: {host}",
                cve=cve,
                suggested_commands=[
                    f"nuclei -u {host} -t {template_id}" if template_id else "",
                ],
            )
        )

    return findings


# ---------------------------------------------------------------------------
# Deduplication
# ---------------------------------------------------------------------------


def _deduplicate_findings(findings: list[Finding]) -> list[Finding]:
    """Deduplicate findings where the same CVE appears from multiple sources.

    Two findings are considered duplicates if they share the same CVE ID.
    When merging, the finding with the higher severity is kept.

    Args:
        findings: Raw list of potentially duplicate Findings.

    Returns:
        Deduplicated list of Findings.
    """
    by_cve: dict[str, Finding] = {}
    no_cve: list[Finding] = []
    seen_titles: set[str] = set()

    for f in findings:
        if f.cve:
            existing = by_cve.get(f.cve)
            if existing is None:
                by_cve[f.cve] = f
            else:
                # Keep the one with higher severity
                if f.severity.rank < existing.severity.rank:
                    by_cve[f.cve] = f
        else:
            # Deduplicate non-CVE findings by title
            if f.title not in seen_titles:
                no_cve.append(f)
                seen_titles.add(f.title)

    return list(by_cve.values()) + no_cve


# ---------------------------------------------------------------------------
# Service enumeration helpers
# ---------------------------------------------------------------------------


def _services_with_version(state: ScanState) -> list[ServiceInfo]:
    """Filter services that have both product and version information.

    Args:
        state: Current scan state.

    Returns:
        List of ServiceInfo objects with non-empty product and version.
    """
    return [
        svc
        for svc in state.services.values()
        if svc.product.strip() and svc.version.strip()
    ]


def _web_targets(state: ScanState) -> list[str]:
    """Build a list of web target URLs from the scan state.

    Args:
        state: Current scan state.

    Returns:
        List of URLs for HTTP/HTTPS services.
    """
    targets: list[str] = []
    for port, svc in state.services.items():
        url = svc.url
        if url:
            # Replace 'TARGET' placeholder with the actual target
            url = url.replace("TARGET", state.target)
            targets.append(url)
    return targets


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------


@module_guard()
async def run_vuln_correlate_module(
    target: str, state: ScanState, config: ReconConfig, output_dir: Path
) -> ModuleResult:
    """Correlate discovered services with known vulnerabilities.

    Queries searchsploit for each service with product+version, runs
    nuclei templates against web targets, and enriches CVE findings
    with severity data from the NVD API.

    Args:
        target: The primary target IP or hostname.
        state: Current scan state with discovered services.
        config: Scan configuration (timeouts, toggles, API keys, etc.).
        output_dir: Directory for module output files.

    Returns:
        ModuleResult with vulnerability findings, or a skipped result
        if no services have product/version info and no web targets exist.
    """
    start_time = time.monotonic()
    findings: list[Finding] = []
    raw_outputs: list[str] = []

    # Ensure output directory exists
    vuln_output_dir = output_dir / "vuln_correlate"
    vuln_output_dir.mkdir(parents=True, exist_ok=True)

    timeout = config.default_timeout
    has_searchsploit = shutil.which("searchsploit") is not None
    has_nuclei = shutil.which("nuclei") is not None

    # ------------------------------------------------------------------
    # searchsploit queries
    # ------------------------------------------------------------------
    versioned_services = _services_with_version(state)

    if versioned_services and has_searchsploit:
        for svc in versioned_services:
            product = svc.product.strip()
            version = svc.version.strip()
            port = svc.port

            # Specific query: "Product Version"
            specific_query = f"{product} {version}"
            specific_output = vuln_output_dir / f"searchsploit_{port}_specific.txt"
            rc, stdout, stderr = await run_tool(
                cmd=["searchsploit", "--json", specific_query],
                output_file=specific_output,
                timeout=timeout,
            )
            raw_outputs.append(
                f"=== searchsploit '{specific_query}' (port {port}) ===\n{stdout}"
            )

            specific_findings: list[Finding] = []
            if rc >= 0 and stdout:
                specific_findings = _parse_searchsploit_json(
                    stdout, product, version, port
                )

            # Broader query if specific returns nothing
            if not specific_findings:
                broad_query = product
                broad_output = vuln_output_dir / f"searchsploit_{port}_broad.txt"
                rc, stdout, stderr = await run_tool(
                    cmd=["searchsploit", "--json", broad_query],
                    output_file=broad_output,
                    timeout=timeout,
                )
                raw_outputs.append(
                    f"=== searchsploit '{broad_query}' (port {port}) ===\n{stdout}"
                )

                if rc >= 0 and stdout:
                    broad_findings = _parse_searchsploit_json(
                        stdout, product, "", port
                    )
                    findings.extend(broad_findings)
            else:
                findings.extend(specific_findings)

    elif not versioned_services:
        logger.info("No services with product+version info — skipping searchsploit")
    else:
        logger.info("searchsploit not available — skipping exploit search")

    # ------------------------------------------------------------------
    # NVD API keyword search + GitHub Advisory search
    # ------------------------------------------------------------------
    # For each detected tech with a version, query NVD and GitHub
    # in addition to searchsploit.  This catches CVEs that searchsploit
    # may not have indexed yet.
    # ------------------------------------------------------------------
    nvd_api_key: str | None = None
    api_keys = getattr(config, "api_keys", None)
    if api_keys and hasattr(api_keys, "nvd") and api_keys.nvd:
        nvd_api_key = api_keys.nvd

    # Collect techs from state (both from services and detected_techs)
    tech_queries: list[tuple[str, str, int]] = []  # (product, version, port)
    seen_tech_keys: set[str] = set()

    # From services with product+version
    for svc in versioned_services:
        key = f"{svc.product.strip().lower()}:{svc.version.strip().lower()}"
        if key not in seen_tech_keys:
            seen_tech_keys.add(key)
            tech_queries.append((svc.product.strip(), svc.version.strip(), svc.port))

    # From detected technologies
    for tech in state.detected_techs:
        if tech.version:
            key = f"{tech.name.strip().lower()}:{tech.version.strip().lower()}"
            if key not in seen_tech_keys:
                seen_tech_keys.add(key)
                tech_queries.append((tech.name.strip(), tech.version.strip(), tech.port))

    if tech_queries:
        logger.info(
            "Querying NVD keyword search + GitHub Advisories for %d products",
            len(tech_queries),
        )
        seen_cve_ids: set[str] = {f.cve for f in findings if f.cve}

        for product, version, port in tech_queries:
            # --- NVD keyword search ---
            nvd_results = _query_nvd_keyword(product, version, api_key=nvd_api_key)
            for cve_data in nvd_results:
                cve_id = cve_data["cve_id"]
                if cve_id in seen_cve_ids:
                    continue
                seen_cve_ids.add(cve_id)

                cvss_score = cve_data["cvss_score"]
                severity = cve_data["severity"]
                description = cve_data["description"]

                findings.append(
                    Finding(
                        severity=severity,
                        title=f"[Port {port}] NVD: {product} {version} — {cve_id} (CVSS {cvss_score})",
                        description=description or f"NVD reports {cve_id} affecting {product} {version}",
                        module=MODULE_NAME,
                        evidence=f"Source: NVD API keyword search | CVSS: {cvss_score} | Severity: {severity.value}",
                        cve=cve_id,
                        suggested_commands=[
                            f"searchsploit {cve_id}",
                            f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                        ],
                    )
                )

            # Rate-limit between NVD requests
            time.sleep(_NVD_REQUEST_DELAY)

            # --- GitHub Advisory search ---
            # Only query for open-source tools (skip OS-level products)
            _oss_indicators = (
                "js", "py", "rb", "gem", "npm", "node", "django", "flask",
                "express", "react", "angular", "spring", "rails", "laravel",
                "wordpress", "drupal", "joomla", "magento", "composer",
                "pip", "maven", "nuget", "rubygems", "pypi", "npmjs",
                "library", "framework", "plugin", "package",
            )
            product_lower = product.lower()
            is_oss = any(ind in product_lower for ind in _oss_indicators)

            # Also check tech category for framework/library
            for tech in state.detected_techs:
                if tech.name.strip().lower() == product_lower:
                    if tech.category in ("framework", "library", "cms", "language"):
                        is_oss = True
                    break

            if is_oss:
                # Determine ecosystem from category
                ecosystem = ""
                for tech in state.detected_techs:
                    if tech.name.strip().lower() == product_lower:
                        cat_to_eco: dict[str, str] = {
                            "framework": "pip" if "python" in tech.name.lower() or "django" in tech.name.lower() or "flask" in tech.name.lower() else "npm",
                            "library": "pip",
                            "language": "pip",
                            "cms": "npm" if "wordpress" in tech.name.lower() or "drupal" in tech.name.lower() else "pip",
                        }
                        ecosystem = cat_to_eco.get(tech.category, "")
                        break

                gh_results = _query_github_advisories(product, version, ecosystem=ecosystem)
                for adv in gh_results:
                    cve_id = adv["cve_id"] or adv["ghsa_id"]
                    if cve_id in seen_cve_ids:
                        continue
                    seen_cve_ids.add(cve_id)

                    findings.append(
                        Finding(
                            severity=adv["severity"],
                            title=f"[Port {port}] GitHub Advisory: {product} {version} — {adv['ghsa_id']}",
                            description=adv["summary"] or f"GitHub Advisory {adv['ghsa_id']} affecting {product} {version}",
                            module=MODULE_NAME,
                            evidence=f"Source: GitHub Advisory API | GHSA: {adv['ghsa_id']} | CVE: {adv['cve_id'] or 'N/A'} | Severity: {adv['severity'].value}",
                            cve=adv["cve_id"] or adv["ghsa_id"],
                            suggested_commands=[
                                f"https://github.com/advisories/{adv['ghsa_id']}",
                                f"searchsploit {adv['cve_id']}" if adv["cve_id"] else "",
                            ],
                        )
                    )

                # Rate-limit between GitHub requests
                time.sleep(_GITHUB_REQUEST_DELAY)

    # ------------------------------------------------------------------
    # nuclei scan against web targets
    # ------------------------------------------------------------------
    web_targets = _web_targets(state)

    if web_targets and has_nuclei:
        for url in web_targets:
            safe_name = re.sub(r"[^a-zA-Z0-9._-]", "_", url)[:60]
            nuclei_output = vuln_output_dir / f"nuclei_{safe_name}.txt"

            # Build nuclei command with JSON output and specific templates
            nuclei_cmd: list[str] = [
                "nuclei",
                "-u", url,
                "-t", "cves/",
                "-t", "exposures/",
                "-severity", "critical,high,medium",
                "-exclude-tags", "fuzz,headless,dos",
                "-jsonl",
                "-silent",
            ]

            # Add custom templates path if configured
            if config.nuclei_templates:
                nuclei_cmd.extend(["-t", config.nuclei_templates])

            rc, stdout, stderr = await run_tool(
                cmd=nuclei_cmd,
                output_file=nuclei_output,
                timeout=timeout * 3,  # nuclei can be slow
            )
            raw_outputs.append(f"=== nuclei {url} ===\n{stdout}")

            if rc >= 0 and stdout:
                nuclei_findings = _parse_nuclei_output(stdout)
                findings.extend(nuclei_findings)

    elif not web_targets:
        logger.info("No web targets found — skipping nuclei")
    else:
        logger.info("nuclei not available — skipping template scan")

    # ------------------------------------------------------------------
    # Early exit if nothing was found
    # ------------------------------------------------------------------
    if not findings:
        return ModuleResult(
            module_name=MODULE_NAME,
            status="done",
            findings=[],
            raw_output="\n\n".join(raw_outputs)[:5000],
            output_file=vuln_output_dir,
            duration_seconds=time.monotonic() - start_time,
        )

    # ------------------------------------------------------------------
    # Deduplicate findings (same CVE from multiple sources)
    # ------------------------------------------------------------------
    findings = _deduplicate_findings(findings)

    # ------------------------------------------------------------------
    # CISA KEV cross-reference — flag actively exploited CVEs
    # ------------------------------------------------------------------
    cve_findings_pre_kev = [f for f in findings if f.cve]
    if cve_findings_pre_kev:
        logger.info("Cross-referencing %d CVE findings against CISA KEV", len(cve_findings_pre_kev))
        kev_cves = _load_cisa_kev(vuln_output_dir)
        if kev_cves:
            kev_count = 0
            for f in cve_findings_pre_kev:
                if f.cve and f.cve in kev_cves:
                    kev_count += 1
                    # Upgrade severity to CRITICAL if not already — CISA KEV
                    # means the vulnerability is ACTIVELY exploited in the wild
                    if f.severity != Severity.CRITICAL:
                        logger.info(
                            "CISA KEV: %s is actively exploited — upgrading %s → CRITICAL",
                            f.cve, f.severity.value,
                        )
                        f.severity = Severity.CRITICAL
                    # Append KEV status to evidence
                    f.evidence += " | CISA KEV: ACTIVELY EXPLOITED"
                    # Add KEV reference to suggested commands
                    f.suggested_commands.append(
                        f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
                    )
            if kev_count > 0:
                logger.info(
                    "CISA KEV: %d of %d CVEs are actively exploited",
                    kev_count, len(cve_findings_pre_kev),
                )
        else:
            logger.debug("CISA KEV catalog unavailable — skipping KEV cross-reference")

    # ------------------------------------------------------------------
    # NVD API enrichment for CVE findings
    # ------------------------------------------------------------------
    cve_findings = [f for f in findings if f.cve]
    if cve_findings:
        logger.info("Enriching %d CVE findings via NVD API", len(cve_findings))
        for f in cve_findings:
            cve_id = f.cve
            if cve_id is not None:
                nvd_severity = _lookup_nvd_severity(cve_id, api_key=nvd_api_key)
                if nvd_severity is not None:
                    # Upgrade severity if NVD says it's worse than our initial guess
                    if nvd_severity.rank < f.severity.rank:
                        logger.debug(
                            "Upgrading %s severity: %s → %s (NVD)",
                            cve_id,
                            f.severity.value,
                            nvd_severity.value,
                        )
                        f.severity = nvd_severity

    # Save enriched results
    results_file = vuln_output_dir / "vuln_findings.json"
    try:
        results_data = [f.to_dict() for f in findings]
        results_file.write_text(
            json.dumps(results_data, indent=2), encoding="utf-8"
        )
    except OSError as exc:
        logger.warning("Failed to write vuln correlation results: %s", exc)

    duration = time.monotonic() - start_time

    return ModuleResult(
        module_name=MODULE_NAME,
        status="done",
        findings=findings,
        raw_output="\n\n".join(raw_outputs)[:10000],
        output_file=vuln_output_dir,
        duration_seconds=duration,
    )
