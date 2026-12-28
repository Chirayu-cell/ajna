"""Normalize package.

Importing this package registers all built-in mappers as a side-effect.
The normalizer core (normalizer.py) never needs to change when a new
mapper is added — only this file and the new mapper module do.
"""
from ajna.normalize.normalizer import normalize, registered_types

# Import mapper modules to trigger @register() calls.
from ajna.normalize.mappers import azure_signin, generic_syslog, wazuh_ecs

__all__ = ["normalize", "registered_types"]
