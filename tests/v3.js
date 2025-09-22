const cvss = require('../cvss/v3.js');

// test cases
const TESTS = [{
  name: "no temp, 6.8", // name
  vec: "CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:C/C:H/I:H/A:H", // vec
  exp: {
    base: 6.8, // exp base
    temp: null, // exp temporal
    env: null, // exp env
    score: 6.8, // exp score
  },
}, {
  name: "no env, 9.6", // name
  vec: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H/E:X/RL:X/RC:R", // vec
  exp: {
    base: 10.0, // exp base
    temp: 9.6, // exp temporal
    env: null, // exp env
    score: 9.6, // exp score
  },
}, {
  name: "all, 2.8", // name
  vec: "CVSS:3.1/AV:P/AC:L/PR:L/UI:R/S:U/C:N/I:H/A:L/E:U/RL:T/RC:C/CR:M/IR:H/AR:L/MAV:X/MAC:H/MPR:L/MUI:R/MS:X/MC:L/MI:N/MA:H", // vec
  exp: {
    base: 4.8, // exp base
    temp: 4.2, // exp temporal
    env: 2.8, // exp env
    score: 2.8, // exp score
  },
}];

exports.run = () => {
  // debug (disabled)
  // console.log(TESTS.map((t) => ({v: t.vec, s: cvss.score(t.vec)})));

  // run tests, collect failures
  const fails = TESTS.map((t) => ({ t, got: cvss.score(t.vec) })).filter(
    ({got, t}) => Object.keys(got).some((k) => got[k] != t.exp[k]),
  );

  if (fails.length > 0) {
    // print failures
    console.log(fails);
  }
};
