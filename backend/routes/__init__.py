"""Route modules for the recon suite backend.

Core routers (owned by the backend-core agent): chat, jobs, scope.
Other agents land recon.py and reports.py here; app.py imports those
defensively so startup succeeds before they exist.
"""
