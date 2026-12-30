from unittest.mock import patch

import pytest

from api.tasks import run_scan


def test_run_scan_marks_completed():
    fake_result = {
        "url": "https://example.test",
        "security_score": {"score": 100, "rating": "Excellent"},
        "recommendations": [],
    }

    with patch("api.tasks.update_scan") as mock_update:
        with patch("api.tasks.process_scan", return_value=fake_result):
            result = run_scan.run("test-scan-1", {"url": "https://example.test"})

    assert result == fake_result

    assert mock_update.call_args_list[0].args == (
        "test-scan-1",
        "running",
    )

    assert mock_update.call_args_list[1].args == (
        "test-scan-1",
        "completed",
    )


def test_run_scan_marks_failed_and_reraises():
    with patch("api.tasks.update_scan") as mock_update:
        with patch(
            "api.tasks.process_scan",
            side_effect=ValueError("Test processing error"),
        ):
            with pytest.raises(ValueError, match="Test processing error"):
                run_scan.run("test-scan-2", {"url": "https://example.test"})

    assert mock_update.call_args_list[0].args == (
        "test-scan-2",
        "running",
    )

    assert mock_update.call_args_list[1].args == (
        "test-scan-2",
        "failed",
    )

    assert mock_update.call_args_list[1].kwargs["error"] == (
        "Test processing error"
    )
