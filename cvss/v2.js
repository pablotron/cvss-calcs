// v2.js: cvss v2 functions

const score = (() => {
  /**
   * Handles percision and rounding of numbers.  Found this online as a better rounding
   * mechanism as compared to the standard toFixed() function associated with numbers.
   * @param number
   * @param fractionSize The number of digits after the decimal point
   * @returns {number}
   */
  function toFixed1(number, fractionSize) {
    var result = +(Math.round(+(number.toString() + 'e' + fractionSize)).toString() + 'e' + -fractionSize);
    // if no fractional part then add a .0 to the number
    if (result.toString().indexOf(".") == -1)
        result = result + ".0";
    return result;
  }

  // src: cvssV2.service.js
  var baseMap = [
    { title: "AV:L", value: 0.395 },
    { title: "AV:A", value: 0.646 },
    { title: "AV:N", value: 1.0 },

    { title: "AC:H", value: 0.35 },
    { title: "AC:M", value: 0.61 },
    { title: "AC:L", value: 0.71 },

    { title: "Au:M", value: 0.45 },
    { title: "Au:S", value: 0.56 },
    { title: "Au:N", value: 0.704 },

    { title: "C:N", value: 0 },
    { title: "C:P", value: 0.275 },
    { title: "C:C", value: 0.660 },

    { title: "I:N", value: 0 },
    { title: "I:P", value: 0.275 },
    { title: "I:C", value: 0.660 },

    { title: "A:N", value: 0 },
    { title: "A:P", value: 0.275 },
    { title: "A:C", value: 0.660 },
  ];

  // src: cvssV2.service.js
  var temporalMap = [
    { title: "E:ND", value: 1 },
    { title: "E:U", value: 0.85 },
    { title: "E:POC", value: 0.9 },
    { title: "E:F", value: 0.95 },
    { title: "E:H", value: 1.0 },

    { title: "RL:ND", value: 1 },
    { title: "RL:OF", value: 0.87 },
    { title: "RL:TF", value: 0.9 },
    { title: "RL:W", value: 0.95 },
    { title: "RL:U", value: 1.0 },

    { title: "RC:ND", value: 1 },
    { title: "RC:UC", value: 0.90 },
    { title: "RC:UR", value: 0.95 },
    { title: "RC:C", value: 1.0 },
  ];

  // src: cvssV2.service.js
  var environMap = [
    { title: "CDP:ND", value: 0 },
    { title: "CDP:N", value: 0 },
    { title: "CDP:L", value: 0.1 },
    { title: "CDP:LM", value: 0.3 },
    { title: "CDP:MH", value: 0.4 },
    { title: "CDP:H", value: 0.5 },

    { title: "TD:ND", value: 1 },
    { title: "TD:N", value: 0 },
    { title: "TD:L", value: 0.25 },
    { title: "TD:M", value: 0.75 },
    { title: "TD:H", value: 1.0 },

    { title: "CR:ND", value: 1 },
    { title: "CR:L", value: 0.5 },
    { title: "CR:M", value: 1 },
    { title: "CR:H", value: 1.51 },

    { title: "IR:ND", value: 1 },
    { title: "IR:L", value: 0.5 },
    { title: "IR:M", value: 1 },
    { title: "IR:H", value: 1.51 },

    { title: "AR:ND", value: 1 },
    { title: "AR:L", value: 0.5 },
    { title: "AR:M", value: 1 },
    { title: "AR:H", value: 1.51 },
  ];

  // src: cvssV2.service.js
  function calculateScoresInternal(coefs) {
    let result = {};
    let debugScores = '';

    // compute impact score:  Spec: Impact = 10.41*(1-(1-ConfImpact)*(1-IntegImpact)*(1-AvailImpact))
    var rawImpact = 10.41 * (1.0 - (1.0 - coefs.ci) * (1.0 - coefs.ii) * (1.0 - coefs.ai));
    result.impactScore = toFixed1(rawImpact, 1);
    debugScores += "impactScore: " + result.impactScore + "\n";

    // compute exploit score
    // Spec: Exploitability = 20* AccessVector*AccessComplexity*Authentication
    var rawExploit = 20 * coefs.av * coefs.ac * coefs.au;
    result.exploitScore = toFixed1(rawExploit, 1);
    debugScores += "exploitScore: " + result.exploitScore + "\n";

    // compute a factor used in subsequent calculations based on the impact score
    // spec: f(impact)= 0 if Impact=0, 1.176 otherwise
    var fImpact = 1.176;
    if (rawImpact == 0)
        fImpact = 0;

    // compute base score
    // Spec: BaseScore = round_to_1_decimal(((0.6*Impact)+(0.4*Exploitability)-1.5)*f(Impact))
    var rawBase = ((0.6 * rawImpact) + (0.4 * rawExploit) - 1.5) * fImpact;
    result.baseScore = toFixed1(rawBase, 1);
    debugScores += "baseScore: " + result.baseScore + "\n";
    result.overallScore = result.baseScore;
    //sScores += result.vectorStr + "base: " + baseScore + " impact: " + impactScore + " exploit: " + exploitScore + "\n";

    // ===== Compute Temporal score =====
    // Spec: TemporalScore = round_to_1_decimal(BaseScore*Exploitability*RemediationLevel*ReportConfidence)
    if (coefs.temp) {
      // used rounded Base for this computation instead of rawBase ???
      var rawTemp = result.baseScore * coefs.ex * coefs.rl * coefs.rc;
      result.temporalScore = toFixed1(rawTemp, 1);
      debugScores += "temporalScore: " + result.temporalScore + "\n";

      // Overall Score will be Temporal i.e. overrides base score
      result.overallScore = result.temporalScore;
    }

    // ===== Compute Environmental score =====
    if (coefs.env) {
      result.environScore = environComputations(coefs, result.exploitScore, fImpact);
      // Overall Score will be Environmental i.e. overrides base and temporal score
      result.overallScore = result.environScore;
    }

    return {
      score: +result.overallScore,
      base: +result.baseScore,
      temp: coefs.temp ? +result.temporalScore : null,
      env: coefs.env ? +result.environScore : null,
    };
  }

  /**
   * Seperate function for the complexities of computing the environmental score
   * @param fImpact
   */
  function environComputations(coefs, exploitScore, fImpact) {
    let result = {};
    let debugScores = '';

    // compute Modified Impact Score
    // Spec: AdjustedImpact = min(10,10.41*(1-(1-ConfImpact*ConfReq)*(1-IntegImpact*IntegReq)
    //                        *(1-AvailImpact*AvailReq)))
    var modImpact = 10.41 * (1 - (1 - coefs.ci * coefs.cr) * (1 - coefs.ii * coefs.ir) * (1 - coefs.ai * coefs.ar));
    if (modImpact > 10)
        modImpact = 10;

    result.modImpactScore = toFixed1(modImpact, 1);
    debugScores += "AdjustedImpact = " + result.modImpactScore + "\n";

    // adjust the base and temporal computations
    // AdjustedBase = (0.6 * modImpact + 0.4 * $scope.exploitScore - 1.5) * fImpact;
    // baseScore recomputed with modified Impact score
    var adjustBase = (0.6 * modImpact + 0.4 * exploitScore - 1.5) * fImpact;
    debugScores += "AdjustedBase = " + adjustBase + "\n";

    // console.log({
    //   modImpact: modImpact,
    //   exploitScore: exploitScore,
    //   fImpact: fImpact,
    // });

    // Adjust Temporal (using same formula as previous Temporal) recomputed with adjusted Base
    var adjustTemporal = adjustBase;    // here assume no Temporal selections as default
    if (coefs.temp)
        adjustTemporal = adjustBase * (coefs.ex * coefs.rl * coefs.rc);
    debugScores += "AdjustedTemp = " + adjustTemporal + "\n";
    // console.log({ adjustBase: adjustBase, ex: coefs.ex, rl: coefs.rl, rc: coefs.rc });

    // compute environmental
    // Spec: EnvironmentalScore = round_to_1_decimal((AdjustedTemporal+
    //       (10-AdjustedTemporal)*CollateralDamagePotential)*TargetDistribution)
    var environ = (adjustTemporal + (10 - adjustTemporal) * coefs.cdp) * coefs.td;
    result.environScore = toFixed1(environ, 1);
    debugScores += "EnvironScore = " + result.environScore + "\n";

    // console.log({
    //   adjustTemporal: adjustTemporal,
    //   cdp: coefs.cdp,
    //   tdp: coefs.td
    // });

    return result.environScore;
  }

  const TEMP_IDS = ['E', 'RL', 'RC'];
  const ENV_IDS = ['CDP', 'TD', 'CR', 'IR', 'AR'];

  // convert metrics into coefficients
  const to_coefs = (m) => ({
    // base metrics
    av: baseMap.find(({title}) => title === `AV:${m.AV}`).value,
    ac: baseMap.find(({title}) => title === `AC:${m.AC}`).value,
    au: baseMap.find(({title}) => title === `Au:${m.Au}`).value,
    ci: baseMap.find(({title}) => title === `C:${m.C}`).value,
    ii: baseMap.find(({title}) => title === `I:${m.I}`).value,
    ai: baseMap.find(({title}) => title === `A:${m.A}`).value,

    // temporal metrics
    temp: TEMP_IDS.some((k) => m[k] && m[k] !== 'ND'),
    ex: temporalMap.find(({title}) => title === `E:${m.E || 'ND'}`).value,
    rl: temporalMap.find(({title}) => title === `RL:${m.RL || 'ND'}`).value,
    rc: temporalMap.find(({title}) => title === `RC:${m.RC || 'ND'}`).value,

    // env metrics
    env: ENV_IDS.some((k) => m[k] && m[k] !== 'ND'),
    cdp: environMap.find(({title}) => title === `CDP:${m.CDP || 'ND'}`).value,
    td: environMap.find(({title}) => title === `TD:${m.TD || 'ND'}`).value,
    cr: environMap.find(({title}) => title === `CR:${m.CR || 'ND'}`).value,
    ir: environMap.find(({title}) => title === `IR:${m.IR || 'ND'}`).value,
    ar: environMap.find(({title}) => title === `AR:${m.AR || 'ND'}`).value,
  });

  // parse cvss v2 vector string into metrics
  const parse = (v) => v.split('/').map(s => s.split(':')).reduce((r, [k, v]) => {
    r[k] = v;
    return r;
  }, {});

  return (s) => {
    const parsed = parse(s); // parse into metrics
    const coefs = to_coefs(parsed); // get coefficients
    return calculateScoresInternal(coefs); // score
  };
})();

// generate random CVSSv2 vectors
const random_vectors = (() => {
  const METRICS = {
    // base metrics
    'AV': ['L', 'A', 'N'],
    'AC': ['H', 'M', 'L'],
    'Au': ['M', 'S', 'N'],
    'C': ['N', 'P', 'C'],
    'I': ['N', 'P', 'C'],
    'A': ['N', 'P', 'C'],

    // temporal metrics
    'E': ['ND', 'U', 'POC', 'F', 'H'],
    'RL': ['ND', 'OF', 'TF', 'W', 'U'],
    'RC': ['ND', 'UC', 'UR', 'C'],

    // environmental metrics
    'CDP': ['ND', 'N', 'L', 'LM', 'MH', 'H'],
    'TD': ['ND', 'N', 'L', 'M', 'H'],
    'CR': ['ND', 'L', 'M', 'H'],
    'IR': ['ND', 'L', 'M', 'H'],
    'AR': ['ND', 'L', 'M', 'H'],
  };

  // cvss v3 vector string template
  const T = ({AV,AC,Au,C,I,A,E,RL,RC,CDP,TD,CR,IR,AR}) => `AV:${AV}/AC:${AC}/Au:${Au}/C:${C}/I:${I}/A:${A}/E:${E}/RL:${RL}/RC:${RC}/CDP:${CDP}/TD:${TD}/CR:${CR}/IR:${IR}/AR:${AR}`;

  return (num) => Array(num).fill(null).map(() => (
    T(Object.entries(METRICS).reduce((r, [k, vs]) => {
      r[k] = vs[Math.floor(vs.length * Math.random())];
      return r;
    }, {}))
  ));
})();

// cvss v2 unit tests
const TESTS = [{
  vec: "AV:A/AC:M/Au:N/C:C/I:N/A:C",
  exp: { score: 7.3, base: 7.3, temp: null, env: null },
}, {
  vec: "AV:N/AC:M/Au:S/C:C/I:N/A:P/E:H/RL:ND/RC:C/CDP:L/TD:H/CR:H/IR:M/AR:ND",
  exp: { score: 8.6, base: 7.0, temp: 7.0, env: 8.6 },
}];

module.exports = { score, random_vectors, TESTS };
