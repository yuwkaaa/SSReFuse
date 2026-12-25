'use strict';

/** Job storage helper module for the D4 Node router app. */

const jobs = new Map();
let sequence = 0;

function putJob(url) {
  sequence += 1;
  const id = String(sequence);
  jobs.set(id, String(url || ''));
  return id;
}

function getJob(id) {
  return jobs.get(String(id)) || '';
}

module.exports = { putJob, getJob };
