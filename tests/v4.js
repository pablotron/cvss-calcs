// app.js: run tests
const cvss = require('../cvss/v4.js');

const TESTS = [{
/* 
 *   name: "test 6.9",
 *   vec: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:L/SC:N/SI:N/SA:N", // val
 *   mv: '002201', // exp mv
 *   score: 6.9, // exp score
 * }, {
 *   name: "test 9.3",
 *   vec: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", // val
 *   mv: '000200', // exp mv
 *   score: 9.3, // exp score
 * }, {
 *   name: "test 8.5", // name
 *   vec: "CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N", // val
 *   mv: '100200', // exp mv
 *   score: 8.5, // exp score
 * }, {
 *   name: "test 8.8", // name
 *   vec: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N", // val
 *   mv: '001200', // exp mv
 *   score: 8.8, // exp score
 * }, {
 *   name: "test 7.0", // name
 *   vec: "CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:L/VI:H/VA:L/SC:N/SI:N/SA:N", // val
 *   mv: '101200', // exp mv
 *   score: 7.0, // exp score
 * }, {
 *   name: "test 5.9", // name
 *   vec: "CVSS:4.0/AV:P/AC:L/AT:P/PR:N/UI:N/VC:H/VI:L/VA:N/SC:L/SI:H/SA:H", // val
 *   mv: '211100', // exp mv
 *   score: 5.9, // exp score
 * }, {
 *   name: "test 7.2", // name
 *   vec: "CVSS:4.0/AV:P/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:L/SI:H/SA:H", // val
 *   mv: '210100', // exp mv
 *   score: 7.2, // exp score
 * }, {
 *   name: "test 6.4", // name
 *   vec: "CVSS:4.0/AV:P/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:L/SC:L/SI:H/SA:H/MSC:H/MSI:S/MSA:S", // val
 *   mv: '202001', // exp mv
 *   score: 6.4, // exp score
 * }, {
 *   vec: "CVSS:4.0/AV:P/AC:L/AT:P/PR:N/UI:N/VC:H/VI:L/VA:N/SC:H/SI:H/SA:H", // val
 *   mv: '211100', // exp mv
 *   score: 6.0, // exp score
 * }, {
 *   vec: "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:L/VA:N/SC:H/SI:H/SA:H", // val
 *   mv: '011100', // exp mv
 *   score: 9.1, // exp score
 * }, {
 *   vec: "CVSS:4.0/AV:P/AC:L/AT:N/PR:H/UI:P/VC:H/VI:L/VA:L/SC:L/SI:L/SA:L/E:A/CR:L/IR:H/AR:L/MAV:N/MAC:X/MAT:P/MPR:N/MUI:P/MVC:H/MVI:N/MVA:X/MSC:L/MSI:N/MSA:X",
 *   mv: "111201",
 *   score:4.7,
 * }, {
 *   // this appears to be a rounding error in the official cvss score
 *   // calculator; will investigate more later
 *   vec: "CVSS:4.0/AV:A/AC:L/AT:P/PR:L/UI:N/VC:L/VI:L/VA:L/SC:N/SI:L/SA:N/E:U/CR:H/IR:M/AR:M/MAV:P/MAC:X/MAT:P/MPR:N/MUI:X/MVC:X/MVI:X/MVA:L/MSC:N/MSI:N/MSA:S", // val
 *   mv: '212021', // exp mv
 *   score: 0.7, // exp score
 * }, {
 */ 
  vec: "CVSS:4.0/AV:L/AC:L/AT:P/PR:L/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N/E:X/CR:H/IR:M/AR:M/MAV:A/MAC:H/MAT:X/MPR:L/MUI:X/MVC:X/MVI:N/MVA:N/MSC:N/MSI:N/MSA:N", // val
  mv: '112201', // exp mv
  score: 0, // exp score
}, {
  vec: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N", // val
}];

exports.run = () => {
  console.log(TESTS.map((t) => ({v: t.vec, s: cvss.score(t.vec)})));
};
