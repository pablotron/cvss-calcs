// run-tests.js: run tests

// get/check cli args
const args = process.argv.slice(2);
if (args.length < 1 || !['v2', 'v3', 'v4'].includes(args[0])) {
  throw new Error(`Usage: ${process.argv[0]} ${process.argv[1]} [v2|v3|v4] <count>`);
}

// load cvss library and tests
const cvss = require(`./cvss/${args[0]}.js`);
const tests = require(`./tests/${args[0]}.js`);

// run tests
tests.run();
