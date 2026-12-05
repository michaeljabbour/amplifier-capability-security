// Takes jobs from an in-memory list and marks them done.
const jobs = [];

function enqueue(job) {
  jobs.push({ ...job, done: false });
}

function drain() {
  for (const job of jobs) {
    job.done = true;
  }
  return jobs.length;
}

module.exports = { enqueue, drain };
