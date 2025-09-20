// random.js: generate random CVSS vectors

// get/check cli args
const args = process.argv.slice(2);
if (args.length < 1 || !['v2', 'v3', 'v4'].includes(args[0])) {
  throw new Error(`Usage: ${process.argv[0]} ${process.argv[1]} [v2|v3|v4] <count>`);
}

// load cvss library
const cvss = require(`./cvss/${args[0]}.js`);

// get vector count
const NUM_ROWS = (args.length > 1) ? parseInt(args[1], 10) : 100;

// generate random vectors, print as json to stdout
const rows = cvss.random_vectors(NUM_ROWS).sort().map((v) => ({v: v, s: cvss.score(v)}));
process.stdout.write(JSON.stringify(rows));
