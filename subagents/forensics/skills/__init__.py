"""
subagents/forensics/skills/__init__.py
Skills del subagente forensics.
"""
from subagents.forensics.skills.traffic_analysis.traffic_analysis import TrafficAnalysisSkill
from subagents.forensics.skills.log_parser.log_parser             import LogParserSkill
from subagents.forensics.skills.artifact_extractor.artifact_extractor import ArtifactExtractorSkill

__all__ = ["TrafficAnalysisSkill", "LogParserSkill", "ArtifactExtractorSkill"]
