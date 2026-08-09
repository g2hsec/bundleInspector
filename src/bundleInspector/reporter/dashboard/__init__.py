"""Dashboard front-end assets (hand-authored CSS/JS, inlined at report time).

This package ships static, dependency-free CSS/JS under ``assets/`` that
:mod:`bundleInspector.reporter.dashboard_assets` concatenates and inlines into the single
self-contained dashboard HTML. There is no JavaScript build toolchain: the "build" is Python
string assembly at report-generation time.
"""
