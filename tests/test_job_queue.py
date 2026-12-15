from threading import Event
from api.job_queue import JobQueue

def test_job_lifecycle():

    queue = JobQueue(worker_count=1)

    started = Event()
    release = Event()

    def sample_processor(record):
        started.set()
        release.wait(timeout=5)
        return {"message": "Job processed successfully"}

    queue.add_job(
        "job-001",
        {
            "processor": sample_processor,
            "record": {"url": "https://example.test"}
        }
    )

    # Wait until the worker starts processing
    assert started.wait(timeout=3)

    running_job = queue.get_job("job-001")
    assert running_job["status"] == "running"

    # Allow the worker to finish
    release.set()
    queue.jobs.join()

    completed_job = queue.get_job("job-001")

    assert completed_job["status"] == "completed"
    assert completed_job["result"] == {
        "message": "Job processed successfully"
    }
    assert completed_job["error"] is None


def test_job_failure():

    queue = JobQueue(worker_count=1)

    def failing_processor(record):
        raise ValueError("Test processing error")

    queue.add_job(
        "job-002",
        {
            "processor": failing_processor,
            "record": {}
        }
    )

    queue.jobs.join()

    failed_job = queue.get_job("job-002")

    assert failed_job["status"] == "failed"
    assert failed_job["error"] == "Test processing error"
    assert failed_job["result"] is None
