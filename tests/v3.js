// app.js: run tests
const cvss = require('../cvss/v3.js');

const TESTS = [{
  name: "no env, 9.6", // name
  vec: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H/E:X/RL:X/RC:R", // vec
  base: 10.0, // exp base
  temp: 9.6, // exp temporal
  score: 9.6, // exp score
}, {
  name: "all, 9.6", // name
  vec: "CVSS:3.1/AV:P/AC:L/PR:L/UI:R/S:U/C:N/I:H/A:L/E:U/RL:T/RC:C/CR:M/IR:H/AR:L/MAV:X/MAC:H/MPR:L/MUI:R/MS:X/MC:L/MI:N/MA:H", // vec
  base: 4.8, // exp base
  temp: 4.2, // exp temporal
  env: 2.8, // exp env
  score: 2.8, // exp score
}];

exports.run = () => {
  // print failing tests
  console.log(TESTS.map((t) => ({ t, got: cvss.score(t.vec) })).filter(({got,t}) => (
    got.base != t.base || got.temp !== t.temp || got.env != t.env || got.score !== t.score
  )));
  // console.log(TESTS.map((t) => ({v: t.vec, s: cvss.score(t.vec)})));
};
