#!/usr/bin/env python3
"""Discover isolated tests; never modify the production DB, models or firewall."""
import os
import unittest

if __name__ == "__main__":
    os.environ["NEURASHIELD_MODEL_PERSISTENCE"] = "false"
    os.environ["NEURASHIELD_IPS_ENABLED"] = "false"
    os.environ["NEURASHIELD_CAPTURE_ENABLED"] = "false"
    suite = unittest.defaultTestLoader.discover(".", pattern="test_*.py")
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() else 1)
