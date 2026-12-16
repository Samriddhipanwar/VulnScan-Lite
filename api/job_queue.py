
from api.database import update_scan
from queue import Queue
from threading import Thread, Lock


class JobQueue:

    def __init__(self, worker_count=1):
        self.jobs = Queue()
        self.results = {}
        self.lock = Lock()

        # Start background workers
        for _ in range(worker_count):
            worker = Thread(
                target=self._worker,
                daemon=True
            )
            worker.start()

    def add_job(self, job_id, data):
        with self.lock:
            self.results[job_id] = {
                "status": "pending",
                "result": None,
                "error": None
            }

        self.jobs.put((job_id, data))

    def get_job(self, job_id):
        with self.lock:
            return self.results.get(job_id)

    def _worker(self):
        while True:
            job_id, data = self.jobs.get()

            try:
                with self.lock:
                    self.results[job_id]["status"] = "running"

                update_scan(job_id,"running")    

                # Process the job
                result = data["processor"](data["record"])

                with self.lock:
                    self.results[job_id]["result"] = result
                    self.results[job_id]["status"] = "completed"
                update_scan(job_id, "completed", result=result)

            except Exception as error:
                with self.lock:
                    self.results[job_id]["status"] = "failed"
                    self.results[job_id]["error"] = str(error)
                update_scan(job_id, "failed", error=str(error))
                
            finally:
                self.jobs.task_done()
