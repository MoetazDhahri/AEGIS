"""Fix generation (role A). Public facade: ``Fixer``, ``is_tightening``."""

from aegis.fixgen.draft import Fixer
from aegis.fixgen.validate import is_tightening

__all__ = ["Fixer", "is_tightening"]
