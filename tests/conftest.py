"""Pytest configuration isolating Hypothesis state outside the repository."""

from __future__ import annotations

import tempfile

from hypothesis import settings
from hypothesis.configuration import set_hypothesis_home_dir

set_hypothesis_home_dir(tempfile.mkdtemp(prefix="fault_trairupya_hyp_"))
settings.register_profile("ci", database=None, deadline=None)
settings.load_profile("ci")
