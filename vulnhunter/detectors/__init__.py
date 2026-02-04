"""Vulnerability detectors for VulnHunter."""

from vulnhunter.detectors.base import BaseDetector, Vulnerability
from vulnhunter.detectors.injection import InjectionDetector
from vulnhunter.detectors.secrets import SecretsDetector
from vulnhunter.detectors.insecure_config import InsecureConfigDetector
from vulnhunter.detectors.code_quality import CodeQualityDetector

__all__ = [
    "BaseDetector",
    "Vulnerability",
    "InjectionDetector",
    "SecretsDetector",
    "InsecureConfigDetector",
    "CodeQualityDetector",
]
