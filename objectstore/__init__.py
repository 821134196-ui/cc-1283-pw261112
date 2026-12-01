"""Local object store with encryption domains, versioned keys and snapshots.

Modules:
  crypto  -- test-grade deterministic authenticated block encryption
  clock   -- injectable clock (real / fake) for retention and key retirement
  storage -- on-disk layout, atomic files, WAL, keyring and derived index
  store   -- ObjectStore facade: put/get, snapshots, migration, GC, recovery
"""

from .store import ObjectStore
from .clock import RealClock, FakeClock

__all__ = ["ObjectStore", "RealClock", "FakeClock"]
