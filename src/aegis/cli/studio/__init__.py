"""AEGIS Studio: a local, browser-based workbench over the same pipeline the CLI runs (role C).

It is part of the CLI package on purpose: it is one more way to drive the commands, never a second
implementation of detection, proof or judging. Security posture (see server.py): loopback only, a random
per-launch token on every API call, a Host-header check against DNS rebinding, a strict CSP, no external
resources, and no telemetry (R4, R11). Fixes are only approved through the same recorded `approve` path (R7).
"""
