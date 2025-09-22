// run-tests.js: run tests

// get/check cli args
const args = process.argv.slice(2);
if (args.length < 1 || !['v2', 'v3', 'v4'].includes(args[0])) {
  throw new Error(`Usage: ${process.argv[0]} ${process.argv[1]} [v2|v3|v4] <count>`);
}

// load cvss library
const cvss = require(`./cvss/${args[0]}.js`);

// debug (disabled)
// console.log(TESTS.map((t) => ({v: t.vec, s: cvss.score(t.vec)})));

// run tests, collect failures
const fails = cvss.TESTS.map((t) => ({ t, got: cvss.score(t.vec) })).filter(
  ({got, t}) => Object.keys(t.exp).some((k) => got[k] != t.exp[k]),
);

if (fails.length > 0) {
  // print failures
  console.log(fails);
}
