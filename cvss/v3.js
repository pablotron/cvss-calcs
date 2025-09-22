// v3.js: cvss v3 functions

// score(): score cvss vector
const score = (() => {
  // copied from orig/v3/cvssV3.baseCalc.service.js
  function roundUp(score, minor) {
    var roundedScore = 0;
    // multiple by 10, round using ceil function, divide by 10

    if (minor == 0) {
      // cvss 3.0
      roundedScore = Math.ceil(score * 10) / 10;
    } else if (minor == 1) {
      // cvss 3.1
      var nearestInt = Math.round(score * 100000);
      if ((nearestInt % 10000) == 0) {
        roundedScore = nearestInt / 100000.0;
      } else {
        roundedScore = (Math.floor(nearestInt / 10000) + 1) / 10.0;
      }
    }
    return roundedScore;
  }

  // copied from orig/v3/cvssV3.baseData.factory.js
  var baseData = [
    { title: "AV:N", value: 0.85 },
    { title: "AV:A", value: 0.62 },
    { title: "AV:L", value: 0.55 },
    { title: "AV:P", value: 0.2 },

    { title: "AC:L", value: 0.77 },
    { title: "AC:H", value: 0.44 },

    { title: "PR:N", value: 0.85 },
    { title: "PR:L", value: 0.62 },
    { title: "PR:H", value: 0.27 },

    { title: "UI:N", value: 0.85 },
    { title: "UI:R", value: 0.62 },

     { title: "S:U", value: 0 },
     { title: "S:C", value: 1 }, // value is boolean

    { title: "C:N", value: 0 },
    { title: "C:L", value: 0.22 },
    { title: "C:H", value: 0.56 },

    { title: "I:N", value: 0 },
    { title: "I:L", value: 0.22 },
    { title: "I:H", value: 0.56 },

    { title: "A:N", value: 0 },
    { title: "A:L", value: 0.22 },
    { title: "A:H", value: 0.56 },
  ];

  // copied from orig/v3/cvssV3.baseCalc.service.js
  function calculateBaseScoresInternal(baseValues, minor) {
    let result = { debugStr: '' };
    // console.log(baseValues);

    // compute impact subscore:  Spec: Impact = 1-(1-ConfImpact)*(1-IntegImpact)*(1-AvailImpact)
    var impactSub = 1.0 - (1.0 - baseValues.ci) * (1.0 - baseValues.ii) * (1.0 - baseValues.ai);
    result.debugStr += "impactSubScore: " + impactSub + "\n";

    // compute exploit score
    // Spec: Exploitability = 8.22 * AttackVector*AttackComplexity*PrivRequired*UserInteract
    result.exploitScore = 8.22 * baseValues.av * baseValues.ac * baseValues.pr * baseValues.ui;
    result.debugStr += "exploitScore: " + result.exploitScore + "\n";

    // calculations are different based on the Scope selection
    // FIXME: bug in official cvss calculator here; the original says
    // "debugstr", but it should say "debugStr"
    result.debugStr += "scope: " + baseValues.scp + "\n";
    if (!baseValues.scp)  // scope is Unchanged
    {
      result.impactScore = 6.42 * impactSub;
      result.baseScore = result.impactScore + result.exploitScore;
    }
    else    // scope is Changed
    {
      result.impactScore = 7.52 * (impactSub - 0.029) - 3.25 * Math.pow(impactSub - 0.02, 15);
      result.baseScore = 1.08 * (result.impactScore + result.exploitScore);
    }
    result.debugStr += "impactScore: " + result.impactScore + "\n";

    // console.log({
    //   iss: impactSub,
    //   impact: result.impactScore,
    //   exploit: result.exploitScore,
    //   base_raw: result.baseScore,
    // });

    if (result.impactScore <= 0) {
      result.baseScore = 0;
      result.impactScore = 0;
    } else {
      // console.log("Result Base score before round up:" + result.baseScore);
      result.baseScore = roundUp(result.baseScore, minor);
      // console.log("Result Base score after round up:" + result.baseScore);
      if (result.baseScore > 10)
        result.baseScore = 10;
    }

    result.debugStr += "baseScore: " + result.baseScore + "\n";
    return result;
  }

  // copied from orig/v3/cvssV3.temporalData.factory.js
  var temporalData = [
    { title: "E:X", value: 1.0 },
    { title: "E:U", value: 0.91 },
    { title: "E:P", value: 0.94 },
    { title: "E:F", value: 0.97 },
    { title: "E:H", value: 1.0 },

    { title: "RL:X", value: 1.0 },
    { title: "RL:O", value: 0.95 },
    { title: "RL:T", value: 0.96 },
    { title: "RL:W", value: 0.97 },
    { title: "RL:U", value: 1.0 },

    { title: "RC:X", value: 1.0 },
    { title: "RC:U", value: 0.92 },
    { title: "RC:R", value: 0.96 },
    { title: "RC:C", value: 1.0 },
  ];

  /**
   * calculateScoresInternal() handles the calculations after data selections are made.  see
   * the CVSS v3 spec for details.
   */
  function calculateTemporalScoresInternal(baseScore, temporalValues, minor) {
    let result = { debugStr: '' };

    result.temporalProduct = temporalValues.ex * temporalValues.rl * temporalValues.rc;
    result.temporalScore = roundUp(baseScore * result.temporalProduct, minor);
    result.debugStr += "temporalScore: " + result.temporalScore + "\n";

    return result;
  }

  // copied from orig/v3/cvssV3.environData.factory.js
  const environData = [
    { title: "CR:X", value: 1 },
    { title: "CR:L", value: 0.5 },
    { title: "CR:M", value: 1 },
    { title: "CR:H", value: 1.5 },

    { title: "IR:X", value: 1 },
    { title: "IR:L", value: 0.5 },
    { title: "IR:M", value: 1 },
    { title: "IR:H", value: 1.5 },

    { title: "AR:X", value: 1 },
    { title: "AR:L", value: 0.5 },
    { title: "AR:M", value: 1 },
    { title: "AR:H", value: 1.5 },

    // { title: "MAV:X", value: -1 },
    { title: "MAV:N", value: 0.85 },
    { title: "MAV:A", value: 0.62 },
    { title: "MAV:L", value: 0.55 },
    { title: "MAV:P", value: 0.2 },

    // { title: "MAC:X", value: -1 },
    { title: "MAC:L", value: 0.77 },
    { title: "MAC:H", value: 0.44 },

    // { title: "MPR:X", value: -1 },
    { title: "MPR:N", value: 0.85 },
    { title: "MPR:L", value: 0.62 },
    { title: "MPR:H", value: 0.27 },

    // { title: "MUI:X", value: -1 },
    { title: "MUI:N", value: 0.85 },
    { title: "MUI:R", value: 0.62 },

    // { title: "MS:X", value: -1 },
    { title: "MS:U", value: 0 },
    { title: "MS:C", value: 1 }, // value is boolean

    // { title: "MC:X", value: -1 },
    { title: "MC:N", value: 0 },
    { title: "MC:L", value: 0.22 },
    { title: "MC:H", value: 0.56 },

    // { title: "MI:X", value: -1 },
    { title: "MI:N", value: 0 },
    { title: "MI:L", value: 0.22 },
    { title: "MI:H", value: 0.56 },

    // { title: "MA:X", value: -1 },
    { title: "MA:N", value: 0 },
    { title: "MA:L", value: 0.22 },
    { title: "MA:H", value: 0.56 },
  ];

  // copied from orig/v3/cvssV3.environCalc.service.js
  function calculateEnvironScoresInternal(temporalProduct, evalues, minor) {
    let result = { debugStr: '' };

    // compute modified impact subscore
    var mimpactSub = 1.0 - (1.0 - evalues.mci * evalues.cr) * (1.0 - evalues.mii * evalues.ir) * (1.0 - evalues.mai * evalues.ar);
    if (mimpactSub > 0.915)
      mimpactSub = 0.915;
    result.debugStr += "mimpactSubScore: " + mimpactSub + "\n";

    // compute modified exploit score
    // Spec: Exploitability = 8.22 * AttackVector * AttackComplexity * PrivRequired * UserInteract
    result.mexploitScore = 8.22 * evalues.mav * evalues.mac * evalues.mpr * evalues.mui;
    result.debugStr += "mexploitScore: " + result.mexploitScore + "\n";

    // console.log({
    //   pr: evalues.pr,
    //   mav: evalues.mav,
    //   mac: evalues.mac,
    //   mpr: evalues.mpr,
    //   mui: evalues.mui,
    //   mexploitScore: result.mexploitScore,
    // });

    // FIXME: another bug in the official calc.  is "debugstr", should be "debugStr"
    result.debugStr += "mscope: " + evalues.mscp + "\n";
    var environSub;
    if (!evalues.mscp)  // modified scope is Unchanged
    {
      result.mimpactScore = 6.42 * mimpactSub;
      environSub = result.mimpactScore + result.mexploitScore;
    }
    else    // modified scope is Changed
    {
      if (minor == 0) {
        result.mimpactScore = 7.52 * (mimpactSub - 0.029) - 3.25 * Math.pow(mimpactSub - 0.02, 15);
      } else if (minor == 1) {
        result.mimpactScore = 7.52 * (mimpactSub - 0.029) - 3.25 * Math.pow(((mimpactSub * 0.9731) - 0.02), 13);
      }
      environSub = 1.08 * (result.mimpactScore + result.mexploitScore);
    }
    result.debugStr += "environSubScore: " + environSub + "\n";

    // console.log({
    //   modified_impact: result.mimpactScore,
    //   modified_exploit: result.mexploitScore,
    // });

    if (result.mimpactScore <= 0) {
      result.environScore = 0;
      result.mimpactScore = 0;
    } else {
      if (environSub > 10)
        environSub = 10;
      environSub = roundUp(environSub, minor);
      result.environScore = roundUp(environSub * temporalProduct, minor);
    }

    result.debugStr += "environScore: " + result.environScore + "\n";

    return result;
  }

  // get coefficient for modified metric, or fall back to coefficient of
  // base value if the modified metric is not set.
  const modified_coef = (metrics, base_id) => {
    const is_set = metrics['M' + base_id] && metrics['M' + base_id] !== 'X';
    const [id, data] = is_set ? ['M' + base_id, environData] : [base_id, baseData];
    return data.find(({title}) => title == `${id}:${metrics[id]}`).value;
  };

  // temporal metric IDs
  const TEMP_IDS = ['E', 'RL', 'RC'];

  // environmental metric IDs
  const ENV_IDS = ['CR', 'IR', 'AR', 'MAV', 'MAC', 'MPR', 'MUI', 'MS', 'MC', 'MI', 'MA'];

  // convert metrics into coefficients
  const to_coefs = (metrics) => {
    // logic from getValues() in orig/v3/cvssV3.baseData.factory.js
    const scp = baseData.find(({title}) => title == `S:${metrics.S || 'U'}`).value;
    let pr = baseData.find(({title}) => title == `PR:${metrics.PR}`).value;
    if (scp) {
      if (metrics.PR === 'L') {
        pr = 0.68;
      } else if (metrics.PR === 'H') {
        pr = 0.50;
      }
    }

    const mscp = (metrics.MS && metrics.MS !== 'X') ? environData.find(({title}) => title == `MS:${metrics.MS}`).value : scp;
    let mpr = null;
    {
      // original logic from mergeSelections() in orig/v3/cvssV3.environCalc.service.js
      const m_pr = (metrics.MPR && metrics.MPR !== 'X') ? metrics.MPR : metrics.PR;
      const m_s = (metrics.MS && metrics.MS !== 'X') ? metrics.MS : metrics.S;

      if (m_pr === 'N') {
        mpr = 0.85;
      } else if (m_pr === 'L' && m_s === 'U') {
        mpr = 0.62;
      } else if (m_pr === 'L' && m_s === 'C') {
        mpr = 0.68;
      } else if (m_pr === 'H' && m_s === 'U') {
        mpr = 0.27;
      } else if (m_pr === 'H' && m_s === 'C') {
        mpr = 0.5;
      }
    }

    return {
      // base coefs
      // logic from getValues() in orig/v3/cvssV3.baseData.factory.js
      av: baseData.find(({title}) => title == `AV:${metrics.AV}`).value,
      ac: baseData.find(({title}) => title == `AC:${metrics.AC}`).value,
      pr: pr || baseData.find(({title}) => title == `PR:${metrics.PR}`).value,
      scp: scp,
      ui: baseData.find(({title}) => title == `UI:${metrics.UI}`).value,
      ci: baseData.find(({title}) => title == `C:${metrics.C}`).value,
      ii: baseData.find(({title}) => title == `I:${metrics.I}`).value,
      ai: baseData.find(({title}) => title == `A:${metrics.A}`).value,

      // are there any defined temporal metrics?
      temp: TEMP_IDS.some((k) => metrics[k] && metrics[k] !== 'X'),

      // temporal coefs
      ex: temporalData.find(({title}) => title == `E:${metrics.E || 'X'}`).value,
      rl: temporalData.find(({title}) => title == `RL:${metrics.RL || 'X'}`).value,
      rc: temporalData.find(({title}) => title == `RC:${metrics.RC || 'X'}`).value,

      // are there any defined environmental metrics?
      env: ENV_IDS.some((k) => metrics[k] && metrics[k] !== 'X'),

      // env coefs
      //
      // logic from:
      // - orig/v3/cvssV3.environData.factory.js: getValues() and getValue()
      // - orig/v3/cvssV3.environCalc.factory.js: mergeSelections()
      cr: environData.find(({title}) => title == `CR:${metrics.CR || 'X'}`).value,
      ir: environData.find(({title}) => title == `IR:${metrics.IR || 'X'}`).value,
      ar: environData.find(({title}) => title == `AR:${metrics.AR || 'X'}`).value,
      mav: modified_coef(metrics, 'AV'),
      mac: modified_coef(metrics, 'AC'),
      mpr: mpr,
      mui: modified_coef(metrics, 'UI'),
      mscp: mscp,
      mci: modified_coef(metrics, 'C'),
      mii: modified_coef(metrics, 'I'),
      mai: modified_coef(metrics, 'A'),
    };
  };

  // parse cvss v3 vector string into minor version and metrics
  const parse = (v) => ({
    // minor version (0 for v3.0, 1 for v3.1)
    minor: +v[7],

    // parsed metrics
    metrics: v.slice(9).split('/').map(s => s.split(':')).reduce((r, [k, v]) => {
      r[k] = v;
      return r;
    }, {}),
  });

  return (v) => {
    const parsed = parse(v); // parse into version and metrics
    const coefs = to_coefs(parsed.metrics); // get coefficients
    const base = calculateBaseScoresInternal(coefs, parsed.minor); // get base score
    const temp = calculateTemporalScoresInternal(base.baseScore, coefs, parsed.minor); // get temporal score
    const env = calculateEnvironScoresInternal(temp.temporalProduct, coefs, parsed.minor); // get env score

    // remove debug strings
    delete base.debugStr;
    delete temp.debugStr;
    delete env.debugStr;

    return {
      score: coefs.env ? env.environScore : (coefs.temp ? temp.temporalScore : base.baseScore),
      base: base.baseScore,
      temp: coefs.temp ? temp.temporalScore : null,
      env: coefs.env ? env.environScore : null,
    };
  };
})();

// generate num random CVSSv3 vectors
const random_vectors = (() => {
  const METRICS = {
    'V': ['0', '1'], // minor version

    // base
    'AV': ['N', 'A', 'L', 'P'],
    'AC': ['L', 'H'],
    'PR': ['N', 'L', 'H'],
    'UI': ['N', 'R'],
    'S': ['U', 'C'],
    'C': ['H', 'L', 'N'],
    'I': ['H', 'L', 'N'],
    'A': ['H', 'L', 'N'],

    // temporal metrics
    'E': ['X', 'H', 'F', 'P', 'U'],
    'RL': ['X', 'U', 'W', 'T', 'O'],
    'RC': ['X', 'C', 'R', 'U'],

    // environmental metrics
    'CR': ['X', 'H', 'M', 'L'],
    'IR': ['X', 'H', 'M', 'L'],
    'AR': ['X', 'H', 'M', 'L'],
    'MAV': ['X', 'N', 'A', 'L', 'P'],
    'MAC': ['X', 'L', 'H'],
    'MPR': ['X', 'N', 'L', 'H'],
    'MUI': ['X', 'N', 'R'],
    'MS': ['X', 'U', 'C'],
    'MC': ['X', 'H', 'L', 'N'],
    'MI': ['X', 'H', 'L', 'N'],
    'MA': ['X', 'H', 'L', 'N'],
  };

  // cvss v3 vector string template
  const T = ({V,AV,AC,PR,UI,S,C,I,A,E,RL,RC,CR,IR,AR,MAV,MAC,MPR,MUI,MS,MC,MI,MA}) => `CVSS:3.${V}/AV:${AV}/AC:${AC}/PR:${PR}/UI:${UI}/S:${S}/C:${C}/I:${I}/A:${A}/E:${E}/RL:${RL}/RC:${RC}/CR:${CR}/IR:${IR}/AR:${AR}/MAV:${MAV}/MAC:${MAC}/MPR:${MPR}/MUI:${MUI}/MS:${MS}/MC:${MC}/MI:${MI}/MA:${MA}`;

  return (num) => Array(num).fill(null).map(() => (
    T(Object.entries(METRICS).reduce((r, [k, vs]) => {
      r[k] = vs[Math.floor(vs.length * Math.random())];
      return r;
    }, {}))
  ));
})();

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

module.exports = { score, random_vectors, TESTS };
