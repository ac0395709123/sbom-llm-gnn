import json
import os
from collections import defaultdict
from datetime import datetime
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from openai import OpenAI

try:
    from openai import OpenAI

    OPENAI_AVAILABLE = True
except ImportError:
    OPENAI_AVAILABLE = False
    OpenAI = None  # type: ignore[misc,assignment]

from ..prompts import get_mcp_system_prompt


class MCPSystem:
    """
    MCP (Model Context Protocol) system that gives the LLM direct access to query the knowledge graph
    through function calling, enabling structured interaction with security data and conversation memory.

    WARNING: This is the legacy monolithic version. For better maintainability and separation of concerns,
    consider migrating to MCPSystemRefactored which splits functionality into focused modules:
    - KnowledgeGraphManager: Graph data management
    - SecurityAnalyzer: Security analysis functionality
    - ComponentAnalyzer: Component-specific analysis
    - QueryEngine: Search and query operations
    - StreamHandler: OpenAI streaming responses
    - MCPTools: Tool definitions and execution

    Usage:
    from sbom_toolkit.intelligence.retrieval import MCPSystemRefactored
    mcp = MCPSystemRefactored(api_key="your_key")
    """

    def __init__(self, api_key: str | None = None, require_openai: bool = True):
        """Initialize the MCP system with OpenAI client"""
        self.chat_model = "gpt-5"
        self.client: Any | None = None
        self.chat_history: list[dict[str, str]] = []  # Store conversation history

        if not OPENAI_AVAILABLE:
            if require_openai:
                raise Exception("OpenAI package not installed. Install with: pip install openai")
            else:
                print("Warning: OpenAI not available. MCP system requires OpenAI.")
                return

        try:
            provided_key = api_key or os.getenv("OPENAI_API_KEY")
            if provided_key and OpenAI is not None:
                self.client = OpenAI(api_key=provided_key)
            elif require_openai:
                raise Exception("OpenAI API key required but not provided")
        except Exception as e:
            if require_openai:
                print(f"Error initializing MCP system: {e}")
                raise
            else:
                print(f"Warning: OpenAI client not initialized: {e}")

    def load_knowledge_graph(self, graph_data: dict[str, Any]):
        """Load a knowledge graph into the RAG system.

        Args:
            graph_data: Dictionary containing 'nodes' and 'edges' of the knowledge graph
        """
        self.kg_nodes = {node["id"]: node for node in graph_data.get("nodes", [])}
        self.kg_edges = graph_data.get("edges", [])

        # Build node type indices for faster lookups
        self.kg_nodes_by_type = defaultdict(dict)
        for node_id, node in self.kg_nodes.items():
            node_type = node.get("type", "unknown")
            self.kg_nodes_by_type[node_type][node_id] = node

        # Build edge indices for graph traversal
        self.kg_edges_by_source = defaultdict(list)
        self.kg_edges_by_target = defaultdict(list)
        for edge in self.kg_edges:
            source_id = edge.get("source_id")
            target_id = edge.get("target_id")
            if source_id:
                self.kg_edges_by_source[source_id].append(edge)
            if target_id:
                self.kg_edges_by_target[target_id].append(edge)

        print(
            f"MCP: Loaded knowledge graph with {len(self.kg_nodes)} nodes and {len(self.kg_edges)} edges."
        )
        print(f"Node types: {list(self.kg_nodes_by_type.keys())}")

    def get_kg_tools(self) -> list[dict[str, Any]]:
        """Get a simplified set of function definitions that the LLM can use effectively."""
        return [
            {
                "type": "function",
                "function": {
                    "name": "analyze_security_comprehensive",
                    "description": "Get comprehensive security analysis including all vulnerabilities, CVE details, CWE mappings, CAPEC attack patterns, and component analysis. This is the main function that provides all security data in one call.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "focus": {
                                "type": "string",
                                "description": "Optional focus area: 'critical' for high-severity only, 'patterns' for CWE/CAPEC emphasis, 'components' for component emphasis, or 'comprehensive' for everything",
                                "enum": [
                                    "critical",
                                    "patterns",
                                    "components",
                                    "comprehensive",
                                ],
                                "default": "comprehensive",
                            }
                        },
                        "required": [],
                    },
                },
            }
        ]

    def execute_kg_function(self, function_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """Execute a knowledge graph function call.

        Args:
            function_name: Name of the function to execute
            arguments: Arguments for the function

        Returns:
            Function execution results
        """
        if not hasattr(self, "kg_nodes"):
            return {"error": "Knowledge graph not loaded"}

        try:
            if function_name == "analyze_security_comprehensive":
                return self._analyze_security_comprehensive(**arguments)
            else:
                return {"error": f"Unknown function: {function_name}"}
        except Exception as e:
            return {"error": f"Function execution failed: {str(e)}"}

    def _analyze_security_comprehensive(self, focus: str = "comprehensive") -> dict[str, Any]:
        """Comprehensive security analysis that returns everything in one call."""

        # Get all vulnerable components with full details
        vulnerable_components = []
        all_cves_detailed = []
        all_cwes_detailed = []
        all_capecs_detailed = []

        # Process all vulnerable versions and gather comprehensive data
        for node_id, node in self.kg_nodes_by_type.get("Version", {}).items():
            if node.get("vulnerability_count", 0) > 0:
                component_name = node.get(
                    "component_id", node_id.split("@")[0] if "@" in node_id else node_id
                )
                version = node.get("version", "unknown")
                max_cvss = node.get("max_cvss_score", 0.0)
                vuln_count = node.get("vulnerability_count", 0)

                # Handle None values for CVSS scores
                if max_cvss is None:
                    max_cvss = 0.0

                # Filter based on focus for components
                if focus == "critical" and max_cvss < 7.0:
                    continue

                # Get detailed CVE information for this version
                cves_for_component = []
                for edge in self.kg_edges_by_source.get(node_id, []):
                    if edge.get("type") == "HAS_VULNERABILITY":
                        cve_id = edge.get("target_id", "")
                        if cve_id.startswith("CVE-"):
                            cve_node = self.kg_nodes.get(cve_id, {})
                            cvss_score = cve_node.get("cvss_score", 0.0)
                            if cvss_score is None:
                                cvss_score = 0.0
                            cve_detail = {
                                "cve_id": cve_id,
                                "cvss_score": cvss_score,
                                "severity": cve_node.get("cvss_severity", "unknown"),
                                "description": cve_node.get("description", ""),
                                "component": component_name,
                                "version": version,
                            }
                            cves_for_component.append(cve_detail)

                            # Add to global CVE list (avoid duplicates)
                            if not any(c["cve_id"] == cve_id for c in all_cves_detailed):
                                # Get CWEs and CAPECs for this CVE
                                related_cwes = []
                                related_capecs = []

                                # Find CWEs for this CVE
                                for cve_edge in self.kg_edges_by_source.get(cve_id, []):
                                    if cve_edge.get("type") == "HAS_CWE":
                                        cwe_id = cve_edge.get("target_id", "")
                                        if cwe_id.startswith("CWE-"):
                                            cwe_node = self.kg_nodes.get(cwe_id, {})
                                            related_cwes.append(
                                                {
                                                    "cwe_id": cwe_id,
                                                    "name": cwe_node.get("name", ""),
                                                    "description": cwe_node.get("description", ""),
                                                }
                                            )

                                            # Find CAPECs that exploit this CWE
                                            for capec_edge in self.kg_edges_by_target.get(
                                                cwe_id, []
                                            ):
                                                if capec_edge.get("type") == "CAPEC_EXPLOITS_CWE":
                                                    capec_id = capec_edge.get("source_id", "")
                                                    if capec_id.startswith("CAPEC-"):
                                                        capec_node = self.kg_nodes.get(capec_id, {})
                                                        related_capecs.append(
                                                            {
                                                                "capec_id": capec_id,
                                                                "name": capec_node.get("name", ""),
                                                                "description": capec_node.get(
                                                                    "description", ""
                                                                ),
                                                            }
                                                        )

                                cve_detail_full = cve_detail.copy()
                                cve_detail_full["related_cwes"] = related_cwes
                                cve_detail_full["related_capecs"] = related_capecs
                                all_cves_detailed.append(cve_detail_full)

                # Get CWEs for this version
                cwes_for_component = []
                for edge in self.kg_edges_by_source.get(node_id, []):
                    if edge.get("type") == "HAS_CWE":
                        cwe_id = edge.get("target_id", "")
                        if cwe_id.startswith("CWE-"):
                            cwe_node = self.kg_nodes.get(cwe_id, {})
                            cwe_detail = {
                                "cwe_id": cwe_id,
                                "name": cwe_node.get("name", ""),
                                "description": cwe_node.get("description", ""),
                            }
                            cwes_for_component.append(cwe_detail)

                            # Add to global CWE list (avoid duplicates)
                            if not any(c["cwe_id"] == cwe_id for c in all_cwes_detailed):
                                all_cwes_detailed.append(cwe_detail)

                vulnerable_components.append(
                    {
                        "component": component_name,
                        "version": version,
                        "version_id": node_id,
                        "vulnerability_count": vuln_count,
                        "max_cvss_score": max_cvss,
                        "cves": cves_for_component,
                        "cwes": cwes_for_component,
                        "purl": node.get("purl", ""),
                    }
                )

        # Get all CAPEC attack patterns
        for node_id, node in self.kg_nodes_by_type.get("CAPEC", {}).items():
            if focus != "components":  # Include CAPECs unless focus is purely on components
                capec_detail = {
                    "capec_id": node_id,
                    "name": node.get("name", ""),
                    "description": node.get("description", ""),
                }
                all_capecs_detailed.append(capec_detail)

        # Sort components by severity
        vulnerable_components.sort(key=lambda x: x["max_cvss_score"], reverse=True)

        # Sort CVEs by severity
        all_cves_detailed.sort(key=lambda x: x["cvss_score"], reverse=True)

        # Calculate highest CVSS score safely
        highest_cvss = 0.0
        if vulnerable_components:
            cvss_scores = [
                c["max_cvss_score"]
                for c in vulnerable_components
                if c["max_cvss_score"] is not None
            ]
            if cvss_scores:
                highest_cvss = max(cvss_scores)

        # Create comprehensive analysis
        analysis = {
            "summary": {
                "total_vulnerable_components": len(vulnerable_components),
                "total_cves": len(all_cves_detailed),
                "total_cwes": len(all_cwes_detailed),
                "total_capecs": len(all_capecs_detailed),
                "highest_cvss": highest_cvss,
                "focus": focus,
            },
            "vulnerable_components": vulnerable_components,
            "all_cves": all_cves_detailed,
            "all_cwes": all_cwes_detailed,
            "all_capecs": all_capecs_detailed if focus in ["comprehensive", "patterns"] else [],
            "security_patterns": {
                "common_cwes": [
                    cwe
                    for cwe in all_cwes_detailed
                    if any(
                        cwe["cwe_id"] in [c["cwe_id"] for c in comp["cwes"]]
                        for comp in vulnerable_components
                    )
                ],
                "attack_chains": [
                    {
                        "cve": cve["cve_id"],
                        "cwes": [cwe["cwe_id"] for cwe in cve.get("related_cwes", [])],
                        "capecs": [capec["capec_id"] for capec in cve.get("related_capecs", [])],
                    }
                    for cve in all_cves_detailed
                    if cve.get("related_cwes") or cve.get("related_capecs")
                ],
            },
            "citation_data": {
                "cve_ids": [cve["cve_id"] for cve in all_cves_detailed],
                "cwe_ids": [cwe["cwe_id"] for cwe in all_cwes_detailed],
                "capec_ids": [capec["capec_id"] for capec in all_capecs_detailed],
                "component_versions": [
                    f"{c['component']} v{c['version']}" for c in vulnerable_components
                ],
            },
        }

        return analysis

    def _get_available_component_names(self) -> list[str]:
        """Get list of available component names from the knowledge graph."""
        component_names = []
        for node_id, node in self.kg_nodes_by_type.get("Version", {}).items():
            if "component_id" in node:
                component_names.append(node["component_id"])
            elif "@" in node_id:
                component_names.append(node_id.split("@")[0])
        return list(set(component_names))[:10]  # Return first 10 unique names

    def _get_available_cve_ids(self) -> list[str]:
        """Get list of available CVE IDs from the knowledge graph."""
        cve_ids = []
        for node_id, _node in self.kg_nodes_by_type.get("CVE", {}).items():
            if node_id.startswith("CVE-"):
                cve_ids.append(node_id)
        return cve_ids[:10]  # Return first 10 CVE IDs

    def _query_vulnerabilities(
        self, focus: str = "all", include_attack_patterns: bool = True
    ) -> dict[str, Any]:
        """Main vulnerability query function that provides comprehensive security data."""
        # Get all vulnerable components
        vulnerable_components = []
        all_cves = []
        all_cwes = []
        all_capecs = []

        # Process vulnerable versions
        for node_id, node in self.kg_nodes_by_type.get("Version", {}).items():
            if node.get("vulnerability_count", 0) > 0:
                component_name = node.get(
                    "component_id", node_id.split("@")[0] if "@" in node_id else node_id
                )
                version = node.get("version", "unknown")
                max_cvss = node.get("max_cvss_score", 0.0)
                vuln_count = node.get("vulnerability_count", 0)

                # Get CVEs for this version
                cves = []
                for edge in self.kg_edges_by_source.get(node_id, []):
                    if edge.get("type") == "HAS_VULNERABILITY":
                        cve_id = edge.get("target_id", "")
                        if cve_id.startswith("CVE-"):
                            cve_node = self.kg_nodes.get(cve_id, {})
                            cves.append(
                                {
                                    "cve_id": cve_id,
                                    "cvss_score": cve_node.get("cvss_score", 0.0),
                                    "severity": cve_node.get("cvss_severity", "unknown"),
                                    "description": cve_node.get("description", ""),
                                }
                            )
                            all_cves.append(cve_id)

                # Get CWEs for this version
                cwes = []
                for edge in self.kg_edges_by_source.get(node_id, []):
                    if edge.get("type") == "HAS_CWE":
                        cwe_id = edge.get("target_id", "")
                        if cwe_id.startswith("CWE-"):
                            cwe_node = self.kg_nodes.get(cwe_id, {})
                            cwes.append(
                                {
                                    "cwe_id": cwe_id,
                                    "name": cwe_node.get("name", ""),
                                    "description": cwe_node.get("description", ""),
                                }
                            )
                            all_cwes.append(cwe_id)

                # Filter based on focus
                if focus == "critical" and max_cvss < 7.0:
                    continue

                vulnerable_components.append(
                    {
                        "component": component_name,
                        "version": version,
                        "version_id": node_id,
                        "vulnerability_count": vuln_count,
                        "max_cvss_score": max_cvss,
                        "cves": cves,
                        "cwes": cwes,
                        "purl": node.get("purl", ""),
                    }
                )

        # Get CAPEC attack patterns if requested
        if include_attack_patterns:
            for node_id, node in self.kg_nodes_by_type.get("CAPEC", {}).items():
                all_capecs.append(
                    {
                        "capec_id": node_id,
                        "name": node.get("name", ""),
                        "description": node.get("description", ""),
                    }
                )

        # Sort components by severity
        vulnerable_components.sort(key=lambda x: x["max_cvss_score"], reverse=True)

        # Create comprehensive result
        result = {
            "vulnerable_components": vulnerable_components,
            "summary": {
                "total_vulnerable_components": len(vulnerable_components),
                "total_cves": len(set(all_cves)),
                "total_cwes": len(set(all_cwes)),
                "total_capecs": len(all_capecs),
                "highest_cvss": max(
                    [c["max_cvss_score"] for c in vulnerable_components], default=0.0
                ),
                "focus": focus,
            },
            "all_cve_ids": list(set(all_cves)),
            "all_cwe_ids": list(set(all_cwes)),
            "attack_patterns": all_capecs if include_attack_patterns else [],
        }

        return result

    def _analyze_component(self, component_name: str) -> dict[str, Any]:
        """Analyze a specific component in detail."""
        component_info = {
            "component_name": component_name,
            "versions": [],
            "total_vulnerabilities": 0,
            "cves": [],
            "cwes": [],
            "dependencies": [],
            "dependents": [],
        }

        # Find all versions of this component
        for node_id, node in self.kg_nodes_by_type.get("Version", {}).items():
            node_component = node.get(
                "component_id", node_id.split("@")[0] if "@" in node_id else node_id
            )
            if node_component.lower() == component_name.lower():
                version_info = {
                    "version": node.get("version", "unknown"),
                    "version_id": node_id,
                    "vulnerability_count": node.get("vulnerability_count", 0),
                    "max_cvss_score": node.get("max_cvss_score", 0.0),
                    "is_vulnerable": node.get("is_vulnerable", False),
                    "cves": [],
                }

                # Get CVEs for this version
                for edge in self.kg_edges_by_source.get(node_id, []):
                    if edge.get("type") == "HAS_VULNERABILITY":
                        cve_id = edge.get("target_id", "")
                        if cve_id.startswith("CVE-"):
                            cve_node = self.kg_nodes.get(cve_id, {})
                            cve_info = {
                                "cve_id": cve_id,
                                "cvss_score": cve_node.get("cvss_score", 0.0),
                                "severity": cve_node.get("cvss_severity", "unknown"),
                                "description": cve_node.get("description", ""),
                            }
                            version_info["cves"].append(cve_info)
                            component_info["cves"].append(cve_info)

                # Get CWEs for this version
                for edge in self.kg_edges_by_source.get(node_id, []):
                    if edge.get("type") == "HAS_CWE":
                        cwe_id = edge.get("target_id", "")
                        if cwe_id.startswith("CWE-"):
                            cwe_node = self.kg_nodes.get(cwe_id, {})
                            cwe_info = {
                                "cwe_id": cwe_id,
                                "name": cwe_node.get("name", ""),
                                "description": cwe_node.get("description", ""),
                            }
                            component_info["cwes"].append(cwe_info)

                component_info["versions"].append(version_info)
                component_info["total_vulnerabilities"] += version_info["vulnerability_count"]

        # Remove duplicates
        component_info["cves"] = list(
            {cve["cve_id"]: cve for cve in component_info["cves"]}.values()
        )
        component_info["cwes"] = list(
            {cwe["cwe_id"]: cwe for cwe in component_info["cwes"]}.values()
        )

        # Sort by severity
        component_info["cves"].sort(key=lambda x: x["cvss_score"], reverse=True)
        component_info["versions"].sort(key=lambda x: x["max_cvss_score"], reverse=True)

        return component_info

    def _get_cve_analysis(self, cve_id: str) -> dict[str, Any]:
        """Get comprehensive analysis of a specific CVE."""
        cve_node = self.kg_nodes.get(cve_id, {})
        if not cve_node:
            return {"error": f"CVE {cve_id} not found in knowledge graph"}

        analysis = {
            "cve_id": cve_id,
            "cvss_score": cve_node.get("cvss_score", 0.0),
            "severity": cve_node.get("cvss_severity", "unknown"),
            "description": cve_node.get("description", ""),
            "affected_components": [],
            "related_cwes": [],
            "attack_patterns": [],
        }

        # Find affected components
        for edge in self.kg_edges_by_target.get(cve_id, []):
            if edge.get("type") == "HAS_VULNERABILITY":
                version_id = edge.get("source_id", "")
                version_node = self.kg_nodes.get(version_id, {})
                if version_node:
                    component_name = version_node.get(
                        "component_id",
                        version_id.split("@")[0] if "@" in version_id else version_id,
                    )
                    analysis["affected_components"].append(
                        {
                            "component": component_name,
                            "version": version_node.get("version", "unknown"),
                            "version_id": version_id,
                        }
                    )

        # Find related CWEs
        for edge in self.kg_edges_by_source.get(cve_id, []):
            if edge.get("type") == "HAS_CWE":
                cwe_id = edge.get("target_id", "")
                cwe_node = self.kg_nodes.get(cwe_id, {})
                if cwe_node:
                    analysis["related_cwes"].append(
                        {
                            "cwe_id": cwe_id,
                            "name": cwe_node.get("name", ""),
                            "description": cwe_node.get("description", ""),
                        }
                    )

        # Find related attack patterns
        for cwe_info in analysis["related_cwes"]:
            cwe_id = cwe_info["cwe_id"]
            for edge in self.kg_edges_by_source.get(cwe_id, []):
                if edge.get("type") == "CAPEC_EXPLOITS_CWE":
                    capec_id = edge.get("source_id", "")
                    capec_node = self.kg_nodes.get(capec_id, {})
                    if capec_node:
                        analysis["attack_patterns"].append(
                            {
                                "capec_id": capec_id,
                                "name": capec_node.get("name", ""),
                                "description": capec_node.get("description", ""),
                            }
                        )

        return analysis

    def _get_vulnerable_components(
        self,
        min_severity_score: float = 0.0,
        limit: int = 10,
        include_paths: bool = True,
    ) -> dict[str, Any]:
        """Get vulnerable components with filtering."""
        vulnerable_components = []
        all_cve_ids = set()
        all_cwe_ids = set()

        for node_id, node in self.kg_nodes_by_type.get("Version", {}).items():
            vuln_count = node.get("vulnerability_count", 0)
            max_cvss = node.get("max_cvss_score", 0)
            if vuln_count > 0 and max_cvss >= min_severity_score:
                component_name = node.get(
                    "component_id", node_id.split("@")[0] if "@" in node_id else node_id
                )

                # Gather all CVE IDs for this version node (version HAS_VULNERABILITY -> CVE)
                cve_ids = [
                    edge.get("target_id")
                    for edge in self.kg_edges_by_source.get(node_id, [])
                    if edge.get("type") == "HAS_VULNERABILITY"
                    and edge.get("target_id", "").startswith("CVE-")
                ]

                # Gather all CWE IDs for this version node (version HAS_CWE -> CWE)
                cwe_ids = [
                    edge.get("target_id")
                    for edge in self.kg_edges_by_source.get(node_id, [])
                    if edge.get("type") == "HAS_CWE"
                    and edge.get("target_id", "").startswith("CWE-")
                ]

                # Get dependency information for impact analysis
                dependency_count = len(
                    [
                        edge
                        for edge in self.kg_edges_by_source.get(node_id, [])
                        if edge.get("type") == "DEPENDS_ON"
                    ]
                )
                dependent_count = len(
                    [
                        edge
                        for edge in self.kg_edges_by_target.get(node_id, [])
                        if edge.get("type") == "DEPENDS_ON"
                    ]
                )

                # Add to global sets for comprehensive citations
                all_cve_ids.update(cve_ids)
                all_cwe_ids.update(cwe_ids)

                vulnerable_components.append(
                    {
                        "component": component_name,
                        "version": node.get("version", "unknown"),
                        "vulnerabilities": vuln_count,
                        "max_cvss_score": max_cvss,
                        "version_id": node_id,
                        "cve_ids": cve_ids,
                        "cwe_ids": cwe_ids,
                        "dependency_count": dependency_count,
                        "dependent_count": dependent_count,
                        "blast_radius_indicator": dependent_count,
                        "purl": node.get("purl", ""),
                    }
                )

        vulnerable_components.sort(
            key=lambda x: (x["max_cvss_score"], x["vulnerabilities"]), reverse=True
        )

        return {
            "components": vulnerable_components[:limit],  # Use expected key name
            "vulnerable_components": vulnerable_components[:limit],  # Keep both for compatibility
            "total_found": len(vulnerable_components),
            "filtered_by_severity": min_severity_score > 0,
            "include_paths": include_paths,
            "summary_statistics": {
                "total_vulnerable_components": len(vulnerable_components),
                "total_cves": len(all_cve_ids),
                "total_cwes": len(all_cwe_ids),
                "highest_cvss": max(
                    (c["max_cvss_score"] for c in vulnerable_components), default=0.0
                ),
                "critical_count": len(
                    [c for c in vulnerable_components if c["max_cvss_score"] >= 9.0]
                ),
                "high_count": len(
                    [c for c in vulnerable_components if 7.0 <= c["max_cvss_score"] < 9.0]
                ),
                "medium_count": len(
                    [c for c in vulnerable_components if 4.0 <= c["max_cvss_score"] < 7.0]
                ),
                "low_count": len([c for c in vulnerable_components if c["max_cvss_score"] < 4.0]),
            },
            "citations": {
                "all_cve_ids": sorted(all_cve_ids),
                "all_cwe_ids": sorted(all_cwe_ids),
                "cve_details": {
                    cve_id: {
                        "description": self.kg_nodes.get(cve_id, {}).get("description", ""),
                        "cvss_score": self.kg_nodes.get(cve_id, {}).get("cvss_score"),
                        "cvss_severity": self.kg_nodes.get(cve_id, {}).get("cvss_severity"),
                        "summary": self.kg_nodes.get(cve_id, {}).get("summary", ""),
                        "published": self.kg_nodes.get(cve_id, {}).get("published", ""),
                    }
                    for cve_id in all_cve_ids
                },
                "cwe_details": {
                    cwe_id: {
                        "name": self.kg_nodes.get(cwe_id, {}).get("name", ""),
                        "description": (
                            self.kg_nodes.get(cwe_id, {}).get("description", "")[:200] + "..."
                            if len(self.kg_nodes.get(cwe_id, {}).get("description", "")) > 200
                            else self.kg_nodes.get(cwe_id, {}).get("description", "")
                        ),
                    }
                    for cwe_id in all_cwe_ids
                },
                "evidence_source": "knowledge_graph_analysis",
                "analysis_scope": (
                    f"filtered_by_severity_{min_severity_score}"
                    if min_severity_score > 0
                    else "all_vulnerabilities"
                ),
            },
        }

    def _get_component_details(
        self, component_name: str, include_dependents: bool = True
    ) -> dict[str, Any]:
        """Get detailed information about a specific component."""
        component_summary = {
            "component_name": component_name,
            "total_versions": 0,
            "vulnerable_versions": 0,
            "total_vulnerabilities": 0,
            "max_cvss_score": 0.0,
            "versions": [],
        }

        all_cve_ids = set()
        all_cwe_ids = set()
        all_capec_ids = set()
        all_dependents = set()
        all_dependencies = set()
        version_risk_analysis = {}

        for node_id, node in self.kg_nodes_by_type.get("Version", {}).items():
            component_id = node.get("component_id", node_id.split("@")[0] if "@" in node_id else "")
            if (
                component_name.lower() in component_id.lower()
                or component_name.lower() in node_id.lower()
            ):
                vuln_count = node.get("vulnerability_count", 0)
                max_cvss = node.get("max_cvss_score", 0)

                # CVEs for this version (version HAS_VULNERABILITY -> CVE)
                cve_ids = [
                    edge.get("target_id")
                    for edge in self.kg_edges_by_source.get(node_id, [])
                    if edge.get("type") == "HAS_VULNERABILITY"
                    and edge.get("target_id", "").startswith("CVE-")
                ]
                all_cve_ids.update(cve_ids)

                # CWEs for this version
                cwe_ids = [
                    edge.get("target_id")
                    for edge in self.kg_edges_by_source.get(node_id, [])
                    if edge.get("type") == "HAS_CWE"
                    and edge.get("target_id", "").startswith("CWE-")
                ]
                all_cwe_ids.update(cwe_ids)

                # Find CAPEC patterns for the CWEs
                version_capecs = set()
                for cwe_id in cwe_ids:
                    capec_patterns = [
                        edge.get("target_id")
                        for edge in self.kg_edges_by_source.get(cwe_id, [])
                        if edge.get("type") == "EXPLOITS_CWE"
                        and edge.get("target_id", "").startswith("CAPEC-")
                    ]
                    version_capecs.update(capec_patterns)
                all_capec_ids.update(version_capecs)

                # Dependencies for this version
                dependencies = [
                    edge.get("target_id")
                    for edge in self.kg_edges_by_source.get(node_id, [])
                    if edge.get("type") == "DEPENDS_ON"
                ]
                all_dependencies.update(dependencies)

                # Dependents for this version (blast radius)
                dependents = [
                    edge.get("source_id")
                    for edge in self.kg_edges_by_target.get(node_id, [])
                    if edge.get("type") == "DEPENDS_ON"
                ]
                all_dependents.update(dependents)

                # Calculate risk metrics for this version
                risk_score = vuln_count * max_cvss if max_cvss > 0 else 0
                blast_radius = len(dependents)
                dependency_depth = len(dependencies)

                version_risk_analysis[node_id] = {
                    "risk_score": risk_score,
                    "blast_radius": blast_radius,
                    "dependency_depth": dependency_depth,
                    "criticality": (
                        "CRITICAL"
                        if max_cvss >= 9.0
                        else "HIGH"
                        if max_cvss >= 7.0
                        else "MEDIUM"
                        if max_cvss >= 4.0
                        else "LOW"
                    ),
                }

                version_info = {
                    "version": node.get("version", "unknown"),
                    "version_id": node_id,
                    "vulnerabilities": vuln_count,
                    "max_cvss_score": max_cvss,
                    "is_vulnerable": node.get("is_vulnerable", False),
                    "purl": node.get("purl", ""),
                    "cve_ids": cve_ids,
                    "cwe_ids": cwe_ids,
                    "capec_ids": sorted(version_capecs),
                    "dependencies": dependencies,
                    "dependents": dependents,
                    "blast_radius": blast_radius,
                    "dependency_depth": dependency_depth,
                    "risk_score": risk_score,
                    "criticality": version_risk_analysis[node_id]["criticality"],
                }

                component_summary["versions"].append(version_info)
                component_summary["total_versions"] += 1
                component_summary["total_vulnerabilities"] += vuln_count
                component_summary["max_cvss_score"] = max(
                    component_summary["max_cvss_score"], max_cvss
                )

                if vuln_count > 0:
                    component_summary["vulnerable_versions"] += 1

        # Calculate aggregate risk analysis
        if component_summary["versions"]:
            total_blast_radius = sum(v["blast_radius"] for v in component_summary["versions"])
            max_blast_radius = max(v["blast_radius"] for v in component_summary["versions"])
            avg_dependency_depth = sum(
                v["dependency_depth"] for v in component_summary["versions"]
            ) / len(component_summary["versions"])
            critical_versions = [
                v for v in component_summary["versions"] if v["criticality"] in ["CRITICAL", "HIGH"]
            ]
        else:
            total_blast_radius = max_blast_radius = avg_dependency_depth = 0
            critical_versions = []

        # Add comprehensive summary data
        component_summary.update(
            {
                "all_cve_ids": sorted(all_cve_ids),
                "all_cwe_ids": sorted(all_cwe_ids),
                "all_capec_ids": sorted(all_capec_ids),
                "all_dependencies": sorted(all_dependencies),
                "dependency_count": len(all_dependencies),
                "supply_chain_position": {
                    "total_blast_radius": total_blast_radius,
                    "max_blast_radius": max_blast_radius,
                    "avg_dependency_depth": avg_dependency_depth,
                    "supply_chain_risk": (
                        "HIGH"
                        if max_blast_radius > 5 or avg_dependency_depth > 10
                        else "MEDIUM"
                        if max_blast_radius > 1 or avg_dependency_depth > 5
                        else "LOW"
                    ),
                },
                "attack_surface_analysis": {
                    "unique_attack_patterns": len(all_capec_ids),
                    "weakness_categories": len(all_cwe_ids),
                    "attack_sophistication": (
                        "HIGH"
                        if len(all_capec_ids) > 5
                        else "MEDIUM"
                        if len(all_capec_ids) > 2
                        else "LOW"
                    ),
                    "exploitability": (
                        "HIGH"
                        if component_summary["max_cvss_score"] >= 7.0 and len(all_capec_ids) > 0
                        else "MEDIUM"
                        if component_summary["max_cvss_score"] >= 4.0
                        else "LOW"
                    ),
                },
                "version_distribution": {
                    "critical_versions": len(
                        [v for v in component_summary["versions"] if v["criticality"] == "CRITICAL"]
                    ),
                    "high_risk_versions": len(
                        [v for v in component_summary["versions"] if v["criticality"] == "HIGH"]
                    ),
                    "total_risk_versions": len(critical_versions),
                    "vulnerability_density": component_summary["total_vulnerabilities"]
                    / max(component_summary["total_versions"], 1),
                },
            }
        )

        if include_dependents:
            component_summary["all_dependents"] = sorted(all_dependents)
            component_summary["dependent_count"] = len(all_dependents)

        # Add detailed information for citations
        cve_details = {}
        for cve_id in all_cve_ids:
            cve_node = self.kg_nodes.get(cve_id, {})
            cve_details[cve_id] = {
                "description": cve_node.get("description", ""),
                "cvss_score": cve_node.get("cvss_score"),
                "cvss_severity": cve_node.get("cvss_severity"),
                "summary": cve_node.get("summary", ""),
                "published": cve_node.get("published", ""),
            }

        cwe_details = {}
        for cwe_id in all_cwe_ids:
            cwe_node = self.kg_nodes.get(cwe_id, {})
            cwe_details[cwe_id] = {
                "name": cwe_node.get("name", ""),
                "description": (
                    cwe_node.get("description", "")[:200] + "..."
                    if len(cwe_node.get("description", "")) > 200
                    else cwe_node.get("description", "")
                ),
            }

        capec_details = {}
        for capec_id in all_capec_ids:
            capec_node = self.kg_nodes.get(capec_id, {})
            capec_details[capec_id] = {
                "name": capec_node.get("name", ""),
                "description": (
                    capec_node.get("description", "")[:150] + "..."
                    if len(capec_node.get("description", "")) > 150
                    else capec_node.get("description", "")
                ),
            }

        # Add comprehensive citations
        component_summary["citations"] = {
            "component_name": component_name,
            "all_cve_ids": sorted(all_cve_ids),
            "all_cwe_ids": sorted(all_cwe_ids),
            "all_capec_ids": sorted(all_capec_ids),
            "cve_details": cve_details,
            "cwe_details": cwe_details,
            "capec_details": capec_details,
            "evidence_source": "component_knowledge_graph_analysis",
            "analysis_scope": f"all_versions_of_{component_name}",
            "version_ids_analyzed": [v["version_id"] for v in component_summary["versions"]],
        }

        return component_summary

    def _get_cve_details(self, cve_id: str) -> dict[str, Any]:
        """Get detailed information about a specific CVE."""
        if cve_id not in self.kg_nodes:
            return {"error": f"CVE {cve_id} not found in knowledge graph"}

        cve_node = self.kg_nodes[cve_id]

        # Find affected components
        affected_components = []
        related_cves = set()
        component_blast_radius = {}

        for edge in self.kg_edges_by_target.get(cve_id, []):
            if edge.get("type") == "HAS_VULNERABILITY":
                source_id = edge.get("source_id", "")
                source_node = self.kg_nodes.get(source_id)
                if source_node:
                    component_name = source_node.get("component_id", source_id)

                    # Calculate blast radius for this component
                    dependent_count = len(
                        [
                            e
                            for e in self.kg_edges_by_target.get(source_id, [])
                            if e.get("type") == "DEPENDS_ON"
                        ]
                    )
                    dependency_count = len(
                        [
                            e
                            for e in self.kg_edges_by_source.get(source_id, [])
                            if e.get("type") == "DEPENDS_ON"
                        ]
                    )

                    # Find other CVEs affecting this component for context
                    other_cves = [
                        e.get("target_id")
                        for e in self.kg_edges_by_source.get(source_id, [])
                        if e.get("type") == "HAS_VULNERABILITY"
                        and e.get("target_id") != cve_id
                        and e.get("target_id", "").startswith("CVE-")
                    ]
                    related_cves.update(other_cves)

                    affected_components.append(
                        {
                            "component_id": source_id,
                            "component_name": component_name,
                            "version": source_node.get("version", ""),
                            "cvss_score": edge.get("cvss_score"),
                            "cvss_severity": edge.get("cvss_severity"),
                            "purl": source_node.get("purl", ""),
                            "blast_radius": dependent_count,
                            "dependency_depth": dependency_count,
                            "other_cves": sorted(other_cves),
                            "total_vulnerabilities": source_node.get("vulnerability_count", 1),
                        }
                    )

                    component_blast_radius[component_name] = dependent_count

        # Find related CWEs and their CAPEC attack patterns
        related_cwes = []
        related_capecs = set()

        for edge in self.kg_edges_by_source.get(cve_id, []):
            if edge.get("type") == "HAS_CWE":
                cwe_id = edge.get("target_id", "")
                cwe_node = self.kg_nodes.get(cwe_id)
                if cwe_node:
                    # Find CAPEC patterns for this CWE
                    capec_patterns = []
                    for cwe_edge in self.kg_edges_by_source.get(cwe_id, []):
                        if cwe_edge.get("type") == "EXPLOITS_CWE":
                            capec_id = cwe_edge.get("target_id", "")
                            capec_node = self.kg_nodes.get(capec_id)
                            if capec_node:
                                related_capecs.add(capec_id)
                                capec_patterns.append(
                                    {
                                        "capec_id": capec_id,
                                        "name": capec_node.get("name", ""),
                                        "description": (
                                            capec_node.get("description", "")[:100] + "..."
                                            if len(capec_node.get("description", "")) > 100
                                            else capec_node.get("description", "")
                                        ),
                                    }
                                )

                    related_cwes.append(
                        {
                            "cwe_id": cwe_id,
                            "name": cwe_node.get("name", ""),
                            "description": (
                                cwe_node.get("description", "")[:200] + "..."
                                if len(cwe_node.get("description", "")) > 200
                                else cwe_node.get("description", "")
                            ),
                            "attack_patterns": capec_patterns,
                        }
                    )

        # Calculate impact analysis
        total_blast_radius = sum(component_blast_radius.values())
        max_blast_radius = max(component_blast_radius.values()) if component_blast_radius else 0
        high_impact_components = [comp for comp in affected_components if comp["blast_radius"] > 0]

        return {
            "cve_id": cve_id,
            "summary": cve_node.get("summary", ""),
            "description": cve_node.get("description", ""),
            "cvss_score": cve_node.get("cvss_score"),
            "cvss_severity": cve_node.get("cvss_severity"),
            "published": cve_node.get("published"),
            "affected_components": affected_components,
            "related_cwes": related_cwes,
            "total_affected_components": len(affected_components),
            "impact_analysis": {
                "total_blast_radius": total_blast_radius,
                "max_component_blast_radius": max_blast_radius,
                "high_impact_components": len(high_impact_components),
                "supply_chain_risk": (
                    "HIGH" if max_blast_radius > 5 else "MEDIUM" if max_blast_radius > 1 else "LOW"
                ),
            },
            "attack_intelligence": {
                "exploitable_weakness_count": len(related_cwes),
                "attack_pattern_count": len(related_capecs),
                "attack_sophistication": (
                    "HIGH"
                    if len(related_capecs) > 2
                    else "MEDIUM"
                    if len(related_capecs) > 0
                    else "LOW"
                ),
            },
            "citations": {
                "cve_id": cve_id,
                "related_cves": sorted(related_cves),
                "cwe_ids": [cwe["cwe_id"] for cwe in related_cwes],
                "capec_ids": sorted(related_capecs),
                "evidence_source": "cve_knowledge_graph_analysis",
                "affected_component_ids": [comp["component_id"] for comp in affected_components],
            },
            "risk_context": {
                "component_diversity": len(
                    {comp["component_name"] for comp in affected_components}
                ),
                "version_spread": len(
                    {f"{comp['component_name']}@{comp['version']}" for comp in affected_components}
                ),
                "max_cvss_in_analysis": max(
                    (comp.get("cvss_score", 0) for comp in affected_components),
                    default=cve_node.get("cvss_score", 0),
                ),
            },
        }

    def _get_sbom_overview(self) -> dict[str, Any]:
        """Get a high-level overview of the SBOM."""
        overview = {
            "total_components": len(self.kg_nodes_by_type.get("Component", {})),
            "total_versions": len(self.kg_nodes_by_type.get("Version", {})),
            "total_cves": len(self.kg_nodes_by_type.get("CVE", {})),
            "total_cwes": len(self.kg_nodes_by_type.get("CWE", {})),
            "total_capecs": len(self.kg_nodes_by_type.get("CAPEC", {})),
            "vulnerable_components": 0,
            "total_vulnerabilities": 0,
            "highest_cvss": 0.0,
            "severity_distribution": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
            "top_vulnerable_components": [],
            "ecosystems": [],
        }

        component_vulns = {}
        all_cve_ids = set()
        all_cwe_ids = set()
        all_capec_ids = set()
        critical_cves = []
        high_cves = []

        for node_id, node in self.kg_nodes_by_type.get("Version", {}).items():
            vuln_count = node.get("vulnerability_count", 0)
            max_cvss = node.get("max_cvss_score", 0)
            if vuln_count > 0:
                overview["vulnerable_components"] += 1
                overview["total_vulnerabilities"] += vuln_count
                overview["highest_cvss"] = max(overview["highest_cvss"], max_cvss)

                # Categorize vulnerabilities by severity
                if max_cvss >= 9.0:
                    overview["severity_distribution"]["CRITICAL"] += vuln_count
                elif max_cvss >= 7.0:
                    overview["severity_distribution"]["HIGH"] += vuln_count
                elif max_cvss >= 4.0:
                    overview["severity_distribution"]["MEDIUM"] += vuln_count
                else:
                    overview["severity_distribution"]["LOW"] += vuln_count

                component_name = node.get(
                    "component_id", node_id.split("@")[0] if "@" in node_id else node_id
                )
                if component_name not in component_vulns:
                    component_vulns[component_name] = {
                        "vulns": 0,
                        "max_cvss": 0,
                        "cve_ids": set(),
                    }
                component_vulns[component_name]["vulns"] += vuln_count
                component_vulns[component_name]["max_cvss"] = max(
                    component_vulns[component_name]["max_cvss"], max_cvss
                )

                # Add CVEs for this version and collect by severity (version HAS_VULNERABILITY -> CVE)
                cve_ids = [
                    edge.get("target_id")
                    for edge in self.kg_edges_by_source.get(node_id, [])
                    if edge.get("type") == "HAS_VULNERABILITY"
                    and edge.get("target_id", "").startswith("CVE-")
                ]
                component_vulns[component_name]["cve_ids"].update(cve_ids)
                all_cve_ids.update(cve_ids)

                # Collect CVEs by severity for detailed citation
                for cve_id in cve_ids:
                    cve_node = self.kg_nodes.get(cve_id, {})
                    cvss_score = cve_node.get("cvss_score", max_cvss)  # fallback to component max
                    if cvss_score is not None:
                        if cvss_score >= 9.0:
                            critical_cves.append(cve_id)
                        elif cvss_score >= 7.0:
                            high_cves.append(cve_id)

                # Add CWE IDs for this version
                cwe_ids = [
                    edge.get("target_id")
                    for edge in self.kg_edges_by_source.get(node_id, [])
                    if edge.get("type") == "HAS_CWE"
                    and edge.get("target_id", "").startswith("CWE-")
                ]
                all_cwe_ids.update(cwe_ids)

        # Collect all CAPEC IDs from the knowledge graph
        for capec_id in self.kg_nodes_by_type.get("CAPEC", {}):
            all_capec_ids.add(capec_id)

        top_vulns = sorted(
            component_vulns.items(),
            key=lambda x: (x[1]["vulns"], x[1]["max_cvss"]),
            reverse=True,
        )[:5]
        overview["top_vulnerable_components"] = [
            {
                "component": comp,
                "vulnerabilities": data["vulns"],
                "max_cvss_score": data["max_cvss"],
                "cve_ids": sorted(data["cve_ids"]),
            }
            for comp, data in top_vulns
        ]

        for node_id, node in self.kg_nodes_by_type.get("Ecosystem", {}).items():
            overview["ecosystems"].append(
                {"name": node.get("name", node_id), "ecosystem_id": node_id}
            )

        # Add detailed CVE information for proper citations
        cve_details = {}
        for cve_id in all_cve_ids:
            cve_node = self.kg_nodes.get(cve_id, {})
            cve_details[cve_id] = {
                "description": cve_node.get("description", ""),
                "cvss_score": cve_node.get("cvss_score"),
                "cvss_severity": cve_node.get("cvss_severity"),
                "summary": cve_node.get("summary", ""),
                "published": cve_node.get("published", ""),
            }

        # Add detailed CWE information for proper citations
        cwe_details = {}
        for cwe_id in all_cwe_ids:
            cwe_node = self.kg_nodes.get(cwe_id, {})
            cwe_details[cwe_id] = {
                "name": cwe_node.get("name", ""),
                "description": (
                    cwe_node.get("description", "")[:200] + "..."
                    if len(cwe_node.get("description", "")) > 200
                    else cwe_node.get("description", "")
                ),
            }

        # Add detailed CAPEC information for proper citations
        capec_details = {}
        for capec_id in all_capec_ids:
            capec_node = self.kg_nodes.get(capec_id, {})
            capec_details[capec_id] = {
                "name": capec_node.get("name", ""),
                "description": (
                    capec_node.get("description", "")[:150] + "..."
                    if len(capec_node.get("description", "")) > 150
                    else capec_node.get("description", "")
                ),
            }

        # Add comprehensive citations and analysis metadata
        overview["citations"] = {
            "all_cve_ids": sorted(all_cve_ids),
            "all_cwe_ids": sorted(all_cwe_ids),
            "all_capec_ids": sorted(all_capec_ids),
            "critical_cves": sorted(critical_cves),
            "high_severity_cves": sorted(high_cves),
            "cve_details": cve_details,
            "cwe_details": cwe_details,
            "capec_details": capec_details,
            "evidence_source": "comprehensive_knowledge_graph_analysis",
            "node_type_counts": {
                "components": len(self.kg_nodes_by_type.get("Component", {})),
                "versions": len(self.kg_nodes_by_type.get("Version", {})),
                "cves": len(self.kg_nodes_by_type.get("CVE", {})),
                "cwes": len(self.kg_nodes_by_type.get("CWE", {})),
                "capecs": len(self.kg_nodes_by_type.get("CAPEC", {})),
            },
        }

        # Add risk analysis summary
        overview["risk_analysis"] = {
            "risk_level": (
                "CRITICAL"
                if overview["highest_cvss"] >= 9.0
                else (
                    "HIGH"
                    if overview["highest_cvss"] >= 7.0
                    else "MEDIUM"
                    if overview["highest_cvss"] >= 4.0
                    else "LOW"
                )
            ),
            "vulnerability_density": overview["total_vulnerabilities"]
            / max(overview["total_components"], 1),
            "critical_component_ratio": len(
                [c for c in overview["top_vulnerable_components"] if c["max_cvss_score"] >= 9.0]
            )
            / max(len(overview["top_vulnerable_components"]), 1),
        }

        return overview

    def _analyze_attack_surface(
        self, include_transitive: bool = True, severity_threshold: float = 4.0
    ) -> dict[str, Any]:
        """Analyze the attack surface by finding all externally-facing components and their vulnerability exposure."""
        exposed_components = []
        for node_id, node in self.kg_nodes_by_type.get("Version", {}).items():
            if node.get("is_vulnerable", False):
                component_name = node.get(
                    "component_id", node_id.split("@")[0] if "@" in node_id else node_id
                )
                cve_ids = [
                    edge.get("source_id")
                    for edge in self.kg_edges_by_target.get(node_id, [])
                    if edge.get("type") == "HAS_VULNERABILITY"
                    and edge.get("source_id", "").startswith("CVE-")
                ]
                cwe_ids = [
                    edge.get("target_id")
                    for edge in self.kg_edges_by_source.get(node_id, [])
                    if edge.get("type") == "HAS_CWE"
                    and edge.get("target_id", "").startswith("CWE-")
                ]
                exposed_components.append(
                    {
                        "component": component_name,
                        "version": node.get("version", "unknown"),
                        "vulnerabilities": node.get("vulnerability_count", 0),
                        "max_cvss_score": node.get("max_cvss_score", 0),
                        "cve_ids": cve_ids,
                        "cwe_ids": cwe_ids,
                        "version_id": node_id,
                    }
                )
        filtered_components = [
            comp for comp in exposed_components if comp["max_cvss_score"] >= severity_threshold
        ]
        return {
            "exposed_components": filtered_components,
            "total_exposed_components": len(filtered_components),
            "include_transitive": include_transitive,
            "severity_threshold": severity_threshold,
        }

    def _find_vulnerability_clusters(
        self, max_hops: int = 4, min_cluster_size: int = 2
    ) -> dict[str, Any]:
        """Find clusters of vulnerabilities that could enable complex attack chains through component relationships."""
        clusters = []
        vulnerable_components = []

        # First, find all vulnerable components and their CVEs
        for node_id, node in self.kg_nodes_by_type.get("Version", {}).items():
            if node.get("is_vulnerable", False):
                # Find CVEs for this component version
                component_cves = []
                for edge in self.kg_edges_by_source.get(node_id, []):
                    if edge.get("type") == "HAS_VULNERABILITY":
                        cve_id = edge.get("target_id", "")
                        if cve_id.startswith("CVE-"):
                            cve_node = self.kg_nodes.get(cve_id, {})
                            component_cves.append(
                                {
                                    "cve_id": cve_id,
                                    "cvss_score": cve_node.get("cvss_score", "Unknown"),
                                    "severity": cve_node.get("cvss_severity", "Unknown"),
                                    "description": cve_node.get(
                                        "description",
                                        "[No description found in the provided data]",
                                    ),
                                }
                            )

                if component_cves:
                    vulnerable_components.append(
                        {
                            "component_id": node_id,
                            "component_name": node.get("name", node_id),
                            "version": node.get("version", "Unknown"),
                            "vulnerability_count": len(component_cves),
                            "max_cvss": node.get("max_cvss_score", 0),
                            "cves": component_cves,
                        }
                    )

        # Create clusters based on components that share similar vulnerabilities or are related
        for i, comp1 in enumerate(vulnerable_components):
            for _j, comp2 in enumerate(vulnerable_components[i + 1 :], i + 1):
                # Find common CVEs
                cves1 = {cve["cve_id"] for cve in comp1["cves"]}
                cves2 = {cve["cve_id"] for cve in comp2["cves"]}
                common_cves = cves1 & cves2

                # Also check for similar vulnerability types or patterns
                is_related = False
                cluster_type = ""

                if common_cves:
                    is_related = True
                    cluster_type = "shared_vulnerabilities"
                elif comp1["max_cvss"] >= 7.0 and comp2["max_cvss"] >= 7.0:
                    # Both are high-severity
                    is_related = True
                    cluster_type = "high_severity_cluster"
                elif len(cves1 | cves2) >= 3:
                    # Combined they have many vulnerabilities
                    is_related = True
                    cluster_type = "vulnerability_density_cluster"

                if is_related:
                    risk_level = (
                        "high"
                        if (comp1["max_cvss"] >= 7.0 or comp2["max_cvss"] >= 7.0)
                        else "medium"
                    )
                    clusters.append(
                        {
                            "components": [
                                comp1["component_name"],
                                comp2["component_name"],
                            ],
                            "common_cves": list(common_cves) if common_cves else [],
                            "all_cves": list(cves1 | cves2),
                            "cluster_type": cluster_type,
                            "risk_level": risk_level,
                            "combined_cvss_max": max(comp1["max_cvss"], comp2["max_cvss"]),
                            "total_vulnerabilities": comp1["vulnerability_count"]
                            + comp2["vulnerability_count"],
                        }
                    )

        return {
            "vulnerability_clusters": clusters,
            "vulnerable_components": vulnerable_components,
            "total_clusters": len(clusters),
            "total_vulnerable_components": len(vulnerable_components),
            "max_hops": max_hops,
            "min_cluster_size": min_cluster_size,
            "analysis_summary": f"Found {len(vulnerable_components)} vulnerable components and {len(clusters)} potential attack clusters",
        }

    def _analyze_supply_chain_risk(
        self, focus_component: str | None = None, include_risk_scores: bool = True
    ) -> dict[str, Any]:
        """Analyze supply chain risks by examining dependency depths, maintainer trust, and vulnerability propagation."""
        risk_analysis = {}
        high_risk_components = []

        # Analyze all vulnerable components
        for node_id, node in self.kg_nodes_by_type.get("Version", {}).items():
            if node.get("is_vulnerable", False):
                component_name = node.get("name", node_id)
                version = node.get("version", "Unknown")
                vuln_count = node.get("vulnerability_count", 0)
                max_cvss = node.get("max_cvss_score", 0)

                # Get CVE details
                cve_details = []
                for edge in self.kg_edges_by_source.get(node_id, []):
                    if edge.get("type") == "HAS_VULNERABILITY":
                        cve_id = edge.get("target_id", "")
                        if cve_id.startswith("CVE-"):
                            cve_node = self.kg_nodes.get(cve_id, {})
                            cve_details.append(
                                {
                                    "cve_id": cve_id,
                                    "cvss_score": cve_node.get("cvss_score", "Unknown"),
                                    "severity": cve_node.get("cvss_severity", "Unknown"),
                                }
                            )

                # Calculate dependency depth by looking at how many components depend on this one
                dependents = []
                for edge in self.kg_edges_by_target.get(node_id, []):
                    if edge.get("type") == "DEPENDS_ON":
                        dependent_id = edge.get("source_id", "")
                        dependent_node = self.kg_nodes.get(dependent_id)
                        if dependent_node:
                            dependents.append(dependent_node.get("name", dependent_id))

                dependency_depth = len(dependents)

                # Calculate risk score
                if include_risk_scores:
                    risk_score = (vuln_count * max_cvss) / max(1, dependency_depth)
                else:
                    risk_score = 0

                component_risk = {
                    "component_name": component_name,
                    "version": version,
                    "vulnerability_count": vuln_count,
                    "max_cvss_score": max_cvss,
                    "dependency_depth": dependency_depth,
                    "risk_score": risk_score,
                    "dependents": dependents[:5],  # Limit to first 5 for readability
                    "cve_details": cve_details,
                }

                risk_analysis[component_name] = component_risk

                # Identify high-risk components
                if max_cvss >= 7.0 or vuln_count >= 3:
                    high_risk_components.append(component_risk)

        # Sort high-risk components by risk score
        high_risk_components.sort(key=lambda x: x["risk_score"], reverse=True)

        return {
            "risk_analysis": risk_analysis,
            "high_risk_components": high_risk_components[:10],  # Top 10 highest risk
            "total_components_analyzed": len(risk_analysis),
            "total_high_risk_components": len(high_risk_components),
            "include_risk_scores": include_risk_scores,
            "focus_component": focus_component,
        }

    def _trace_vulnerability_impact(
        self, cve_id: str, include_mitigation_analysis: bool = True
    ) -> dict[str, Any]:
        """Trace the full impact of specific vulnerabilities through the dependency graph."""
        if cve_id not in self.kg_nodes:
            return {"error": f"CVE {cve_id} not found in knowledge graph"}
        impact_analysis = []

        def dfs_trace_impact(current_node: str, path: list[dict], cves: list[str], depth: int):
            if depth > 5:
                return
            for edge in self.kg_edges_by_source.get(current_node, []):
                if edge.get("type") == "HAS_VULNERABILITY":
                    target_id = edge.get("target_id", "")
                    target_node = self.kg_nodes.get(target_id)
                    cve_edge_id = (
                        edge.get("source_id", "")
                        if edge.get("source_id", "").startswith("CVE-")
                        else None
                    )
                    if target_node:
                        new_path = path + [{"node": target_node, "edge": edge}]
                        new_cves = cves + ([cve_edge_id] if cve_edge_id else [])
                        if target_node.get("is_vulnerable", False):
                            impact_analysis.append(
                                {
                                    "path": [
                                        step.get("node", {}).get(
                                            "name", step.get("node", {}).get("id", "")
                                        )
                                        for step in new_path
                                        if step.get("node", {}).get("type")
                                        in ["Component", "Version"]
                                    ],
                                    "depth": depth,
                                    "vulnerabilities": target_node.get("vulnerability_count", 0),
                                    "max_cvss_score": target_node.get("max_cvss_score", 0),
                                    "cve_ids": new_cves,
                                }
                            )
                        dfs_trace_impact(target_id, new_path, new_cves, depth + 1)

        start_node = self.kg_nodes[cve_id]
        dfs_trace_impact(cve_id, [{"node": start_node, "edge": None}], [cve_id], 0)
        return {
            "impact_analysis": impact_analysis,
            "total_paths_analyzed": len(impact_analysis),
            "include_mitigation_analysis": include_mitigation_analysis,
        }

    def _analyze_security_patterns(
        self, include_attack_scenarios: bool = True, threat_actor_focus: str = "any"
    ) -> dict[str, Any]:
        """Analyze security patterns by correlating CWE weaknesses with CAPEC attack patterns and component relationships."""
        security_patterns = []
        all_cves = set()
        all_cwes = set()
        all_capecs = set()
        cwe_capec_mappings = {}
        attack_scenarios_by_severity = {"critical": [], "high": [], "medium": []}

        for cwe_id, cwe_node in self.kg_nodes_by_type.get("CWE", {}).items():
            all_cwes.add(cwe_id)

            # Find CAPEC patterns that exploit this CWE
            related_capecs = [
                edge.get("target_id")
                for edge in self.kg_edges_by_source.get(cwe_id, [])
                if edge.get("type") == "EXPLOITS_CWE"
            ]

            if related_capecs:
                cwe_name = cwe_node.get("name", cwe_id)
                cwe_description = (
                    cwe_node.get("description", "")[:150] + "..."
                    if len(cwe_node.get("description", "")) > 150
                    else cwe_node.get("description", "")
                )

                # Track CWE-CAPEC mappings for comprehensive overview
                cwe_capec_mappings[cwe_id] = {
                    "cwe_name": cwe_name,
                    "capec_ids": related_capecs,
                    "affected_cves": [],
                }

                for capec_id in related_capecs:
                    all_capecs.add(capec_id)
                    capec_node = self.kg_nodes.get(capec_id)
                    if capec_node:
                        capec_name = capec_node.get("name", capec_id)
                        capec_description = (
                            capec_node.get("description", "")[:150] + "..."
                            if len(capec_node.get("description", "")) > 150
                            else capec_node.get("description", "")
                        )

                        # Find components vulnerable to this CWE and collect CVEs
                        attack_scenarios = []
                        component_relationships = []
                        scenario_cves = set()
                        max_scenario_cvss = 0.0

                        # Look for components with this CWE vulnerability
                        for version_id, version_node in self.kg_nodes_by_type.get(
                            "Version", {}
                        ).items():
                            # Check if this version has the CWE
                            has_cwe = any(
                                edge.get("target_id") == cwe_id and edge.get("type") == "HAS_CWE"
                                for edge in self.kg_edges_by_source.get(version_id, [])
                            )

                            if has_cwe:
                                # Get CVEs for this component
                                component_cves = [
                                    edge.get("source_id")
                                    for edge in self.kg_edges_by_target.get(version_id, [])
                                    if edge.get("type") == "HAS_VULNERABILITY"
                                    and edge.get("source_id", "").startswith("CVE-")
                                ]

                                scenario_cves.update(component_cves)
                                all_cves.update(component_cves)
                                cwe_capec_mappings[cwe_id]["affected_cves"].extend(component_cves)

                                max_cvss = version_node.get("max_cvss_score", 0)
                                max_scenario_cvss = max(max_scenario_cvss, max_cvss)

                                # Build attack scenario
                                attack_scenario = {
                                    "target_component": version_node.get(
                                        "component_id", version_id
                                    ),
                                    "target_version": version_node.get("version", "unknown"),
                                    "vulnerability_count": version_node.get(
                                        "vulnerability_count", 0
                                    ),
                                    "max_cvss_score": max_cvss,
                                    "cve_ids": component_cves,
                                    "blast_radius": len(
                                        [
                                            edge
                                            for edge in self.kg_edges_by_target.get(version_id, [])
                                            if edge.get("type") == "DEPENDS_ON"
                                        ]
                                    ),
                                }
                                attack_scenarios.append(attack_scenario)
                                component_relationships.append(attack_scenario)

                        # Categorize scenario by severity for prioritization
                        if max_scenario_cvss >= 9.0:
                            attack_scenarios_by_severity["critical"].append(
                                {
                                    "cwe_id": cwe_id,
                                    "capec_id": capec_id,
                                    "max_cvss": max_scenario_cvss,
                                    "cve_count": len(scenario_cves),
                                }
                            )
                        elif max_scenario_cvss >= 7.0:
                            attack_scenarios_by_severity["high"].append(
                                {
                                    "cwe_id": cwe_id,
                                    "capec_id": capec_id,
                                    "max_cvss": max_scenario_cvss,
                                    "cve_count": len(scenario_cves),
                                }
                            )
                        else:
                            attack_scenarios_by_severity["medium"].append(
                                {
                                    "cwe_id": cwe_id,
                                    "capec_id": capec_id,
                                    "max_cvss": max_scenario_cvss,
                                    "cve_count": len(scenario_cves),
                                }
                            )

                        threat_actor_capability = {
                            "threat_actor": threat_actor_focus,
                            "capability": capec_name,
                            "sophistication_required": (
                                "high" if max_scenario_cvss >= 7.0 else "medium"
                            ),
                            "attack_feasibility": "high" if len(attack_scenarios) > 0 else "low",
                        }

                        security_patterns.append(
                            {
                                "cwe_id": cwe_id,
                                "cwe_name": cwe_name,
                                "cwe_description": cwe_description,
                                "capec_id": capec_id,
                                "capec_name": capec_name,
                                "capec_description": capec_description,
                                "attack_scenarios": (
                                    attack_scenarios if include_attack_scenarios else []
                                ),
                                "component_relationships": component_relationships,
                                "threat_actor_capability": threat_actor_capability,
                                "scenario_cves": sorted(scenario_cves),
                                "max_scenario_cvss": max_scenario_cvss,
                                "exploitable_components": len(component_relationships),
                            }
                        )

        # Remove duplicates from CWE-CAPEC mappings CVE lists
        for cwe_data in cwe_capec_mappings.values():
            cwe_data["affected_cves"] = sorted(set(cwe_data["affected_cves"]))

        return {
            "security_patterns": security_patterns,
            "total_patterns_analyzed": len(security_patterns),
            "include_attack_scenarios": include_attack_scenarios,
            "threat_actor_focus": threat_actor_focus,
            "patterns_by_severity": attack_scenarios_by_severity,
            "cwe_capec_mapping_summary": cwe_capec_mappings,
            "citations": {
                "all_cve_ids": sorted(all_cves),
                "all_cwe_ids": sorted(all_cwes),
                "all_capec_ids": sorted(all_capecs),
                "critical_patterns": len(attack_scenarios_by_severity["critical"]),
                "high_severity_patterns": len(attack_scenarios_by_severity["high"]),
                "evidence_source": "cwe_capec_correlation_analysis",
                "threat_intelligence_scope": f"threat_actor_{threat_actor_focus}",
            },
            "analysis_summary": {
                "total_cwes_with_attack_patterns": len(
                    [cwe for cwe, data in cwe_capec_mappings.items() if data["capec_ids"]]
                ),
                "total_exploitable_components": sum(
                    pattern["exploitable_components"] for pattern in security_patterns
                ),
                "highest_risk_cwe_capec": (
                    max(security_patterns, key=lambda x: x["max_scenario_cvss"])["cwe_id"]
                    if security_patterns
                    else None
                ),
                "attack_pattern_coverage": len(all_capecs)
                / max(len(self.kg_nodes_by_type.get("CAPEC", {})), 1),
            },
        }

    def _get_component_intelligence(
        self, component_name: str, include_alternatives: bool = True
    ) -> dict[str, Any]:
        """Get enriched intelligence about components including ecosystem health, maintainer activity, and security posture."""
        intelligence = {
            "component_name": component_name,
            "ecosystem_health": 0,
            "maintainer_activity": 0,
            "security_posture": 0,
            "alternatives": [],
            "cve_ids": [],
            "cwe_ids": [],
        }
        ecosystem_health = self.kg_nodes_by_type.get("Ecosystem", {}).get(component_name, {})
        intelligence["ecosystem_health"] = ecosystem_health.get("health_score", 0)
        maintainer_activity = self.kg_nodes_by_type.get("Maintainer", {}).get(component_name, {})
        intelligence["maintainer_activity"] = maintainer_activity.get("activity_score", 0)
        security_posture = self.kg_nodes_by_type.get("SecurityPosture", {}).get(component_name, {})
        intelligence["security_posture"] = security_posture.get("posture_score", 0)
        # Find all CVEs and CWEs for this component
        cve_ids = set()
        cwe_ids = set()
        for node_id, node in self.kg_nodes_by_type.get("Version", {}).items():
            if node.get("component_id", "").lower() == component_name.lower():
                cve_ids.update(
                    [
                        edge.get("source_id")
                        for edge in self.kg_edges_by_target.get(node_id, [])
                        if edge.get("type") == "HAS_VULNERABILITY"
                        and edge.get("source_id", "").startswith("CVE-")
                    ]
                )
                cwe_ids.update(
                    [
                        edge.get("target_id")
                        for edge in self.kg_edges_by_source.get(node_id, [])
                        if edge.get("type") == "HAS_CWE"
                        and edge.get("target_id", "").startswith("CWE-")
                    ]
                )
        intelligence["cve_ids"] = list(cve_ids)
        intelligence["cwe_ids"] = list(cwe_ids)
        if include_alternatives:
            alternatives = []
            for node_id, node in self.kg_nodes_by_type.get("Version", {}).items():
                if (
                    node.get("is_vulnerable", False)
                    and node.get("component_id", "").lower() == component_name.lower()
                ):
                    alternative_name = node.get("name", node_id)
                    alternatives.append(alternative_name)
            intelligence["alternatives"] = alternatives[:5]
        return intelligence

    def _calculate_blast_radius(
        self, component_name: str, scenario: str = "supply-chain-compromise"
    ) -> dict[str, Any]:
        """Calculate the blast radius if a specific component is compromised, considering both technical and business impact."""
        if component_name not in self.kg_nodes_by_type.get("Version", {}):
            return {"error": f"Component '{component_name}' not found"}
        dependent_components = []
        dependent_cve_ids = set()
        for edge in self.kg_edges_by_source.get(component_name, []):
            if edge.get("type") == "DEPENDS_ON":
                target_id = edge.get("target_id", "")
                target_node = self.kg_nodes.get(target_id)
                if target_node:
                    dependent_components.append(target_node.get("name", target_id))
                    # Add CVEs for this dependent
                    dependent_cve_ids.update(
                        [
                            e.get("source_id")
                            for e in self.kg_edges_by_target.get(target_id, [])
                            if e.get("type") == "HAS_VULNERABILITY"
                            and e.get("source_id", "").startswith("CVE-")
                        ]
                    )
        dependency_components = []
        dependency_cve_ids = set()
        for edge in self.kg_edges_by_target.get(component_name, []):
            if edge.get("type") == "DEPENDS_ON":
                source_id = edge.get("source_id", "")
                source_node = self.kg_nodes.get(source_id)
                if source_node:
                    dependency_components.append(source_node.get("name", source_id))
                    dependency_cve_ids.update(
                        [
                            e.get("source_id")
                            for e in self.kg_edges_by_target.get(source_id, [])
                            if e.get("type") == "HAS_VULNERABILITY"
                            and e.get("source_id", "").startswith("CVE-")
                        ]
                    )
        return {
            "component_name": component_name,
            "scenario": scenario,
            "dependent_components": dependent_components,
            "dependency_components": dependency_components,
            "dependent_cve_ids": list(dependent_cve_ids),
            "dependency_cve_ids": list(dependency_cve_ids),
            "blast_radius": len(dependent_components) + len(dependency_components),
        }

    def _search_components_by_criteria(
        self,
        ecosystem: str | None = None,
        has_vulnerabilities: bool | None = None,
        min_dependents: int | None = None,
        risk_level: str | None = None,
    ) -> dict[str, Any]:
        """Search components by various criteria."""
        matching_components = []
        for node_id, node in self.kg_nodes_by_type.get("Version", {}).items():
            if ecosystem:
                component_purl = node.get("purl", "")
                if ecosystem.lower() not in component_purl.lower():
                    continue
            if has_vulnerabilities is not None:
                vuln_count = node.get("vulnerability_count", 0)
                if has_vulnerabilities and vuln_count == 0:
                    continue
                if not has_vulnerabilities and vuln_count > 0:
                    continue
            if min_dependents is not None:
                dependents_count = len(
                    [
                        edge
                        for edge in self.kg_edges_by_target.get(node_id, [])
                        if edge.get("type") == "DEPENDS_ON"
                    ]
                )
                if dependents_count < min_dependents:
                    continue
            if risk_level:
                max_cvss = node.get("max_cvss_score", 0)
                if risk_level == "low" and max_cvss >= 4.0:
                    continue
                elif risk_level == "medium" and (max_cvss < 4.0 or max_cvss >= 7.0):
                    continue
                elif risk_level == "high" and (max_cvss < 7.0 or max_cvss >= 9.0):
                    continue
                elif risk_level == "critical" and max_cvss < 9.0:
                    continue
            component_name = node.get(
                "component_id", node_id.split("@")[0] if "@" in node_id else node_id
            )
            cve_ids = [
                edge.get("source_id")
                for edge in self.kg_edges_by_target.get(node_id, [])
                if edge.get("type") == "HAS_VULNERABILITY"
                and edge.get("source_id", "").startswith("CVE-")
            ]
            cwe_ids = [
                edge.get("target_id")
                for edge in self.kg_edges_by_source.get(node_id, [])
                if edge.get("type") == "HAS_CWE" and edge.get("target_id", "").startswith("CWE-")
            ]
            matching_components.append(
                {
                    "component": component_name,
                    "version": node.get("version", ""),
                    "vulnerabilities": node.get("vulnerability_count", 0),
                    "max_cvss_score": node.get("max_cvss_score", 0),
                    "purl": node.get("purl", ""),
                    "version_id": node_id,
                    "cve_ids": cve_ids,
                    "cwe_ids": cwe_ids,
                }
            )
        return {
            "matching_components": matching_components[:20],
            "total_found": len(matching_components),
            "search_criteria": {
                "ecosystem": ecosystem,
                "has_vulnerabilities": has_vulnerabilities,
                "min_dependents": min_dependents,
                "risk_level": risk_level,
            },
        }

    def _get_chat_history(self, limit: int = 5, include_tool_calls: bool = True) -> dict[str, Any]:
        """Retrieve previous conversation history."""
        if not self.chat_history:
            return {
                "chat_history": [],
                "total_exchanges": 0,
                "message": "No previous conversation history available",
            }

        # Get the most recent exchanges up to the limit
        recent_history = (
            self.chat_history[-limit:] if len(self.chat_history) > limit else self.chat_history
        )

        formatted_history = []
        for past_exchange in recent_history:
            formatted_exchange: dict[str, Any] = {
                "user_question": past_exchange.get("user_question", ""),
                "assistant_response": past_exchange.get("assistant_response", ""),
                "timestamp": past_exchange.get("timestamp", ""),
            }

            if include_tool_calls and past_exchange.get("tool_calls"):
                formatted_exchange["tool_calls"] = past_exchange.get("tool_calls", [])

            formatted_history.append(formatted_exchange)

        return {
            "chat_history": formatted_history,
            "total_exchanges": len(self.chat_history),
            "retrieved_exchanges": len(formatted_history),
            "include_tool_calls": include_tool_calls,
        }

    def _handle_streaming_response(self, stream, stream_enabled: bool = True):
        """
        Handle streaming response from OpenAI with enhanced compatibility for different models.
        """

        # Create mock classes that are compatible with OpenAI message format
        class MockMessage:
            def __init__(self, content: str, tool_calls=None):
                self.content = content
                self.tool_calls = tool_calls if tool_calls else None
                self.role = "assistant"

        class MockChoice:
            def __init__(self, content: str, tool_calls=None):
                self.message = MockMessage(content, tool_calls)

        class MockResponse:
            def __init__(self, content: str, tool_calls=None):
                self.choices = [MockChoice(content, tool_calls)]

        collected_content = ""
        accumulated_tool_calls = {}

        try:
            for chunk in stream:
                if not chunk.choices or len(chunk.choices) == 0:
                    continue

                choice = chunk.choices[0]

                # Handle tool calls
                if hasattr(choice, "delta") and choice.delta and choice.delta.tool_calls:
                    for tool_call_delta in choice.delta.tool_calls:
                        tool_call_id = tool_call_delta.id
                        if tool_call_id not in accumulated_tool_calls:
                            accumulated_tool_calls[tool_call_id] = {
                                "id": tool_call_id,
                                "type": "function",
                                "function": {"name": "", "arguments": ""},
                            }

                        # Accumulate function name and arguments
                        if hasattr(tool_call_delta, "function"):
                            if (
                                hasattr(tool_call_delta.function, "name")
                                and tool_call_delta.function.name
                            ):
                                accumulated_tool_calls[tool_call_id]["function"]["name"] += (
                                    tool_call_delta.function.name
                                )
                            if (
                                hasattr(tool_call_delta.function, "arguments")
                                and tool_call_delta.function.arguments
                            ):
                                accumulated_tool_calls[tool_call_id]["function"]["arguments"] += (
                                    tool_call_delta.function.arguments
                                )

                # Handle content streaming with enhanced compatibility
                if hasattr(choice, "delta") and choice.delta:
                    content = None
                    # Try different attribute paths for content
                    if hasattr(choice.delta, "content") and choice.delta.content:
                        content = choice.delta.content
                    elif hasattr(choice.delta, "text") and choice.delta.text:
                        content = choice.delta.text

                    if content:
                        collected_content += content
                        if stream_enabled:
                            # Filter out excessive newlines that some models produce
                            if content != "\n" or collected_content.strip():
                                print(content, end="", flush=True)

        except Exception as e:
            # Enhanced error handling
            if stream_enabled:
                print(f"\n⚠️  Streaming error with {self.chat_model}: {str(e)[:100]}...")
            # Continue with whatever content we collected

        if stream_enabled and collected_content:
            print()  # Add newline after streaming content

        # Convert accumulated tool calls to proper format
        final_tool_calls = None
        if accumulated_tool_calls:
            # Create mock tool call objects
            class MockFunction:
                def __init__(self, name, arguments):
                    self.name = name
                    self.arguments = arguments

            class MockToolCall:
                def __init__(self, tool_id, function):
                    self.id = tool_id
                    self.function = function
                    self.type = "function"

            final_tool_calls = []
            for tool_id, tool_data in accumulated_tool_calls.items():
                # Only include tool calls with valid function names and arguments
                func_name = tool_data["function"]["name"]
                func_args = tool_data["function"]["arguments"]

                # Skip if function name is empty
                if not func_name:
                    continue

                # Ensure arguments are valid JSON, default to empty object if not
                if not func_args or not func_args.strip():
                    func_args = "{}"
                else:
                    # Validate that arguments are valid JSON
                    try:
                        json.loads(func_args)
                    except (json.JSONDecodeError, TypeError):
                        # If invalid JSON, try to fix common issues or default to empty
                        func_args = "{}"

                mock_function = MockFunction(func_name, func_args)
                mock_tool_call = MockToolCall(tool_id, mock_function)
                final_tool_calls.append(mock_tool_call)

        # Return a properly formatted response object
        return MockResponse(collected_content, final_tool_calls)

    def chat_with_kg_access(
        self,
        user_question: str | None,
        context: str | None = None,
        stream: bool = True,
    ) -> str:
        """Chat with the user, giving the LLM direct access to query the knowledge graph.
        Args:
            user_question: The user's question
            context: Optional SBOM summary/context to provide as additional user context
            stream: Whether to stream the response tokens in real-time
        Returns:
            The LLM's response after potentially querying the knowledge graph
        """
        if self.client is None:
            return "OpenAI client not available. Cannot process question."

        # Track tool calls for this exchange
        tool_calls_made = []

        # Get system prompt from centralized management
        system_prompt = get_mcp_system_prompt()
        messages = [{"role": "system", "content": system_prompt}]

        # Include recent chat history so the LLM has context about the ongoing conversation
        if self.chat_history:
            history_limit = 10  # keep the prompt size reasonable
            recent_exchanges = self.chat_history[-history_limit:]
            for past_exchange in recent_exchanges:
                # Reconstruct the dialogue turns
                user_q = past_exchange.get("user_question", "")
                assistant_resp = past_exchange.get("assistant_response", "")
                if user_q:
                    messages.append({"role": "user", "content": user_q})

                # Include tool call outputs from this exchange so the model can reuse them without re-querying
                if past_exchange.get("tool_calls"):
                    for call in past_exchange["tool_calls"]:
                        # Replay the tool result as plain assistant content (avoids needing original tool_call_id)
                        result = call.get("result", {}) if isinstance(call, dict) else {}
                        messages.append({"role": "assistant", "content": json.dumps(result)})

                if assistant_resp:
                    messages.append({"role": "assistant", "content": assistant_resp})

        # Provide static SBOM or other context as a system message so the LLM treats it as reference material
        if context is not None:
            messages.append(
                {
                    "role": "system",
                    "content": f"SBOM context for reference:\n{str(context)}",
                }
            )
        if user_question is None:
            user_question = ""
        messages.append({"role": "user", "content": str(user_question)})
        tools = self.get_kg_tools()
        try:
            # Initial LLM call with tool access
            if stream:
                print("🤖 ", end="", flush=True)

            completion_params = {
                "model": self.chat_model,
                "messages": messages,
                "tools": tools,
                "tool_choice": "auto",
                "stream": True,
            }

            # Some models like o3-mini don't support max_tokens parameter
            # Note: We don't add max_tokens for tool calling as it can interfere with function execution

            response_stream = self.client.chat.completions.create(**completion_params)
            response = self._handle_streaming_response(response_stream, stream)

            # Process tool calls
            while (
                response
                and response.choices
                and len(response.choices) > 0
                and response.choices[0].message
                and response.choices[0].message.tool_calls
            ):
                # Add assistant message to conversation in proper format
                # Convert tool calls to proper dictionary format for OpenAI API
                tool_calls_dict = []
                if response.choices[0].message.tool_calls:
                    for tool_call in response.choices[0].message.tool_calls:
                        tool_calls_dict.append(
                            {
                                "id": tool_call.id,
                                "type": "function",
                                "function": {
                                    "name": tool_call.function.name,
                                    "arguments": tool_call.function.arguments,
                                },
                            }
                        )

                message_dict = {
                    "role": "assistant",
                    "content": response.choices[0].message.content,
                    "tool_calls": tool_calls_dict,
                }
                messages.append(message_dict)

                # Execute each tool call
                for tool_call in response.choices[0].message.tool_calls:
                    try:
                        function_name = tool_call.function.name
                        arguments_str = tool_call.function.arguments

                        # Handle empty or incomplete arguments
                        if not arguments_str or not arguments_str.strip():
                            arguments = {}
                        else:
                            arguments = json.loads(arguments_str)

                        print(f"\n🔍 LLM is calling: {function_name}({arguments})")
                    except Exception as e:
                        print(f"\n❌ Error processing tool call: {e}")
                        print(f"Function name: {getattr(tool_call.function, 'name', 'N/A')}")
                        print(f"Arguments: '{getattr(tool_call.function, 'arguments', 'N/A')}'")

                        # Add error result to continue the conversation
                        result = {"error": f"Failed to parse tool call: {e}"}
                        tool_calls_made.append(
                            {
                                "tool_call_id": tool_call.id,
                                "function_name": getattr(tool_call.function, "name", "unknown"),
                                "arguments": {},
                                "result": result,
                            }
                        )

                        # Add tool result to conversation
                        tool_result_msg = {
                            "role": "tool",
                            "tool_call_id": tool_call.id,
                            "content": json.dumps(result),
                        }
                        messages.append(tool_result_msg)
                        continue

                    # Execute the function
                    result = self.execute_kg_function(function_name, arguments)

                    # Print result summary
                    if "error" in result:
                        print(f"   ❌ {result['error']}")
                    else:
                        print("   ✓ Tool executed successfully")
                        # Show summary of results
                        if "vulnerable_components" in result:
                            print(
                                f"     Found {len(result['vulnerable_components'])} vulnerable components"
                            )
                        if "cves" in result:
                            print(f"     Found {len(result['cves'])} CVEs")
                        if "cwes" in result:
                            print(f"     Found {len(result['cwes'])} CWEs")

                    # Track this tool call
                    tool_calls_made.append(
                        {
                            "tool_call_id": tool_call.id,
                            "function_name": function_name,
                            "arguments": arguments,
                            "result": result,
                        }
                    )

                    # Add tool result to conversation
                    tool_result_msg = {
                        "role": "tool",
                        "tool_call_id": tool_call.id,
                        "content": json.dumps(result),
                    }
                    messages.append(tool_result_msg)

                # Get next LLM response with streaming
                if stream:
                    print("🤖 ", end="", flush=True)

                completion_params = {
                    "model": self.chat_model,
                    "messages": messages,
                    "tools": tools,
                    "tool_choice": "auto",
                    "stream": True,
                }

                # Some models like o3-mini don't support max_tokens parameter
                # Note: We don't add max_tokens for tool calling as it can interfere with function execution

                response_stream = self.client.chat.completions.create(**completion_params)
                response = self._handle_streaming_response(response_stream, stream)

            final_response = (
                response.choices[0].message.content
                if response
                and response.choices
                and len(response.choices) > 0
                and response.choices[0].message
                else ""
            )

            # Store this exchange in chat history
            exchange = {
                "user_question": user_question,
                "assistant_response": final_response,
                "timestamp": datetime.now().isoformat(),
                "tool_calls": tool_calls_made,
                "context_provided": context is not None,
            }
            self.chat_history.append(exchange)

            # Keep only the last 50 exchanges to prevent memory bloat
            if len(self.chat_history) > 50:
                self.chat_history = self.chat_history[-50:]

            return final_response
        except Exception as e:
            # Still track failed exchanges for debugging
            exchange = {
                "user_question": user_question,
                "assistant_response": f"Error: {str(e)}",
                "timestamp": datetime.now().isoformat(),
                "tool_calls": tool_calls_made,
                "context_provided": context is not None,
                "error": True,
            }
            self.chat_history.append(exchange)
            return f"Error processing question: {str(e)}"

    def _debug_kg_structure(self, show_sample_data: bool = True) -> dict[str, Any]:
        """Debug function to inspect the knowledge graph structure and available data."""
        debug_info = {
            "total_nodes": len(self.kg_nodes),
            "total_edges": len(self.kg_edges),
            "node_types": {},
            "edge_types": {},
            "sample_data": {},
        }

        # Count node types
        for _node_id, node in self.kg_nodes.items():
            node_type = node.get("type", "unknown")
            if node_type not in debug_info["node_types"]:
                debug_info["node_types"][node_type] = 0
            debug_info["node_types"][node_type] += 1

        # Count edge types
        for edge in self.kg_edges:
            edge_type = edge.get("type", "unknown")
            if edge_type not in debug_info["edge_types"]:
                debug_info["edge_types"][edge_type] = 0
            debug_info["edge_types"][edge_type] += 1

        # Sample data from each node type
        if show_sample_data:
            for node_type, nodes in self.kg_nodes_by_type.items():
                if nodes:
                    sample_node_id = list(nodes.keys())[0]
                    sample_node = nodes[sample_node_id]
                    debug_info["sample_data"][node_type] = {
                        "sample_id": sample_node_id,
                        "sample_keys": list(sample_node.keys()),
                        "sample_values": {
                            k: str(v)[:100] + "..." if len(str(v)) > 100 else v
                            for k, v in sample_node.items()
                        },
                    }

        return debug_info

    def _list_available_parameters(
        self, limit: int = 20, include_versions: bool = True
    ) -> dict[str, Any]:
        """List all available component names and CVE IDs that can be used as parameters in other functions."""
        available_params = []
        for node_id, node in self.kg_nodes_by_type.get("Version", {}).items():
            component_name = node.get(
                "component_id", node_id.split("@")[0] if "@" in node_id else ""
            )
            cve_ids = [
                edge.get("target_id")
                for edge in self.kg_edges_by_source.get(node_id, [])
                if edge.get("type") == "HAS_VULNERABILITY"
                and edge.get("target_id", "").startswith("CVE-")
            ]
            available_params.append(
                {
                    "component_name": component_name,
                    "cve_ids": cve_ids,
                    "version": node.get("version", "unknown"),
                }
            )
        return {
            "available_parameters": available_params[:limit],
            "total_found": len(available_params),
            "search_criteria": {
                "limit": limit,
                "include_versions": include_versions,
            },
        }

    def _auto_extract_parameters(
        self, function_name: str, missing_params: list[str]
    ) -> dict[str, Any]:
        """Automatically extract parameters from previous tool results stored in chat history."""
        extracted = {}

        # Get the most recent tool call results from chat history
        if not hasattr(self, "chat_history") or not self.chat_history:
            return extracted

        # Look at the most recent exchange
        for exchange in reversed(self.chat_history):
            if "tool_calls" in exchange and exchange["tool_calls"]:
                for tool_call in exchange["tool_calls"]:
                    if isinstance(tool_call, dict):
                        result = tool_call.get("result", {})
                    else:
                        continue

                    # Extract component names for get_component_details
                    if (
                        function_name == "get_component_details"
                        and "component_name" in missing_params
                    ):
                        component_name = self._extract_component_name_from_result(result)
                        if component_name:
                            extracted["component_name"] = component_name
                            break

                    # Extract CVE IDs for get_cve_details
                    if function_name == "get_cve_details" and "cve_id" in missing_params:
                        cve_id = self._extract_cve_id_from_result(result)
                        if cve_id:
                            extracted["cve_id"] = cve_id
                            break

                if extracted:  # If we found what we need, stop looking
                    break

        return extracted

    def _extract_component_name_from_result(self, result: dict[str, Any]) -> str | None:
        """Extract component name from tool result."""
        # Check for exposed_components (from analyze_attack_surface)
        if "exposed_components" in result and result["exposed_components"]:
            for component in result["exposed_components"]:
                if "component" in component:
                    return component["component"]
                if "version_id" in component and "@" in component["version_id"]:
                    return component["version_id"].split("@")[0]

        # Check for vulnerable_components (from get_vulnerable_components)
        if "vulnerable_components" in result and result["vulnerable_components"]:
            for component in result["vulnerable_components"]:
                if "component_name" in component:
                    return component["component_name"]
                if "component_id" in component:
                    return component["component_id"]
                if "version_id" in component and "@" in component["version_id"]:
                    return component["version_id"].split("@")[0]

        # Check for high_risk_components (from analyze_supply_chain_risk)
        if "high_risk_components" in result and result["high_risk_components"]:
            for component in result["high_risk_components"]:
                if "component_name" in component:
                    return component["component_name"]
                if "component_id" in component:
                    return component["component_id"]

        return None

    def _extract_cve_id_from_result(self, result: dict[str, Any]) -> str | None:
        """Extract CVE ID from tool result."""
        # Check for direct CVE list
        if "cves" in result and result["cves"]:
            for cve in result["cves"]:
                if isinstance(cve, dict) and "cve_id" in cve:
                    return cve["cve_id"]
                elif isinstance(cve, str) and cve.startswith("CVE-"):
                    return cve

        # Check for cve_details
        if "cve_details" in result and result["cve_details"]:
            for cve in result["cve_details"]:
                if isinstance(cve, dict) and "cve_id" in cve:
                    return cve["cve_id"]

        # Check for vulnerable_components with CVEs
        if "vulnerable_components" in result and result["vulnerable_components"]:
            for component in result["vulnerable_components"]:
                if "cves" in component and component["cves"]:
                    for cve in component["cves"]:
                        if isinstance(cve, dict) and "cve_id" in cve:
                            return cve["cve_id"]
                        elif isinstance(cve, str) and cve.startswith("CVE-"):
                            return cve

        return None

    def _generate_auto_followup_calls(
        self, function_name: str, result: dict[str, Any]
    ) -> list[dict[str, Any]]:
        """Generate automatic follow-up calls based on tool results."""
        followup_calls = []

        # After analyze_attack_surface, automatically get component details
        if function_name == "analyze_attack_surface":
            if "exposed_components" in result and result["exposed_components"]:
                for component in result["exposed_components"]:
                    if "component" in component:
                        followup_calls.append(
                            {
                                "function_name": "get_component_details",
                                "arguments": {"component_name": component["component"]},
                            }
                        )

        # After get_vulnerable_components, automatically get component details
        if function_name == "get_vulnerable_components":
            if "vulnerable_components" in result and result["vulnerable_components"]:
                for component in result["vulnerable_components"]:
                    if "component_name" in component:
                        followup_calls.append(
                            {
                                "function_name": "get_component_details",
                                "arguments": {"component_name": component["component_name"]},
                            }
                        )
                    elif "component_id" in component:
                        followup_calls.append(
                            {
                                "function_name": "get_component_details",
                                "arguments": {"component_name": component["component_id"]},
                            }
                        )

        # After get_component_details, automatically get CVE details for any CVEs found
        if function_name == "get_component_details":
            cve_ids = []
            # Extract CVE IDs from the result
            if "vulnerabilities" in result and result["vulnerabilities"]:
                for vuln in result["vulnerabilities"]:
                    if isinstance(vuln, dict) and "cve_id" in vuln:
                        cve_ids.append(vuln["cve_id"])

            if "cve_details" in result and result["cve_details"]:
                for cve in result["cve_details"]:
                    if isinstance(cve, dict) and "cve_id" in cve:
                        cve_ids.append(cve["cve_id"])

            # Generate CVE detail calls
            for cve_id in cve_ids[:3]:  # Limit to first 3 CVEs to avoid too many calls
                followup_calls.append(
                    {
                        "function_name": "get_cve_details",
                        "arguments": {"cve_id": cve_id},
                    }
                )

        # After find_vulnerability_clusters, get details for clustered components
        if function_name == "find_vulnerability_clusters":
            if "vulnerable_components" in result and result["vulnerable_components"]:
                for component in result["vulnerable_components"]:
                    if "component_name" in component:
                        followup_calls.append(
                            {
                                "function_name": "get_component_details",
                                "arguments": {"component_name": component["component_name"]},
                            }
                        )

        # Limit total follow-up calls to avoid overwhelming the system
        return followup_calls[:5]


if __name__ == "__main__":
    # Example usage
    mcp_system = MCPSystem()

    # Load a knowledge graph
    # kg_data = {...}  # Your knowledge graph data
    # mcp_system.load_knowledge_graph(kg_data)

    # Chat with KG access
    # response = mcp_system.chat_with_kg_access("What are the most critical vulnerabilities in this SBOM?")
    # print(response)
