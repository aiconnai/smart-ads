"""No transfer command or diagnostic in the public traceback."""
import subprocess
import traceback
from unittest.mock import patch

import pytest

from tests.readiness_ops._isolated_backup import _invoke


@pytest.mark.parametrize("failure", ["timeout", "exec", "exit"])
def test_private_command_omitted_from_traceback(failure):
    marker = "synthetic-private-sentinel"
    command = ["pg_dump", "--dbname=" + marker]
    with patch("tests.readiness_ops._isolated_backup.subprocess.run") as run:
        if failure == "timeout":
            run.side_effect = subprocess.TimeoutExpired(command, 120, stderr=marker.encode())
        elif failure == "exec":
            run.side_effect = OSError(marker)
        else:
            run.return_value = subprocess.CompletedProcess(command, 1, stderr=marker.encode())
        with pytest.raises(ValueError, match="^disposable database transfer failed$") as caught:
            _invoke(command)
    assert marker not in "".join(traceback.format_exception(caught.value))
