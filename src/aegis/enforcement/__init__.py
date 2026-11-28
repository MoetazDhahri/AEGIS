"""Enforcement gateway (role A). Public facade: ``make_gateway``, ``gateway_factory``."""

from aegis.enforcement.gateway import Gateway, gateway_factory, make_gateway

__all__ = ["Gateway", "gateway_factory", "make_gateway"]
