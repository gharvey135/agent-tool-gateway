import pytest

from gateway.testing import Harness


@pytest.fixture
def h() -> Harness:
    return Harness()
