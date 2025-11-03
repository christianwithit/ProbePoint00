"""
ProbePoint - Lightweight Vulnerability Scanner

A modular security scanner for ethical testing of systems and web applications.
"""

__version__ = '0.1.0'

from probepoint.cli import cli, main

__all__ = ['cli', 'main', '__version__']
