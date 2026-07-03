from __future__ import annotations

try:
    import coverage
except Exception:
    pass
else:
    coverage.process_startup()
