"""Normalize package.

Importing this package registers all built-in mappers as a side-effect.
The normalizer core (normalizer.py) never needs to change when a new
mapper is added — only this file and the new mapper module do.
"""
from ai_soc_agent.normalize.normalizer import normalize, registered_types

# Import mapper modules to trigger @register() calls.
from ai_soc_agent.normalize.mappers import azure_signin, generic_syslog, wazuh_ecs

__all__ = ["normalize", "registered_types"]
