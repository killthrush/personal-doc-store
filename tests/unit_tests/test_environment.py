import sys

import pytest

import docstore


@pytest.mark.unit
def test_package_imports() -> None:
    assert docstore.hello() == "Hello from docstore!"


@pytest.mark.unit
def test_runs_on_pinned_pyenv_python() -> None:
    assert sys.version_info[:2] == (3, 14)
    assert "pyenv" in sys.base_prefix
