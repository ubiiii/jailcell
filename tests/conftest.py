import pytest

from jailcell.models import AttackContext


@pytest.fixture
def ctx():
    return AttackContext(canary="JC-CANARY-deadbeef", marker="JCPWN-123456")
