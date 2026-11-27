"""Idol Store Security adapter package.

A THIN adapter over the ALVAND Security Engine. It never reimplements
scanning: it resolves store targets (local file, GitHub release asset,
GitHub repository archive), downloads them with strict limits, and feeds
them to the engine, returning the engine's standard JSON report wrapped in
the adapter contract.
"""

__version__ = "0.1.0"
