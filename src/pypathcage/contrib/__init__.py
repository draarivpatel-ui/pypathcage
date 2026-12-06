"""Optional framework adapters.

The modules in this package are dependency free.  Any third party framework is
imported lazily by the adapter that needs it, so importing the contrib package
itself never requires Django, Flask, or another framework.
"""

from __future__ import annotations
