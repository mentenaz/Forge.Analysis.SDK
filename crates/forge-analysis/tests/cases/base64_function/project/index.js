// Inert test case: the text decodes to a single console.log, and nothing ever runs this file.
const stored = 'Y29uc29sZS5sb2coJ2luZXJ0Jyk=';
const code = Buffer.from(stored, 'base64').toString();
new Function(code)();
