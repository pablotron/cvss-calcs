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

  // convert metrics into coefficients
  const to_coefs = (metrics) => {
    // values logic from getValues() in orig/v3/cvssV3.baseData.factory.js
    const scp = baseData.find(({title}) => title == `S:${metrics.S || 'U'}`).value;
    let pr = null;
    if (scp) {
      if (metrics.PR === 'L') {
        pr = 0.68;
      } else if (metrics.PR === 'H') {
        pr = 0.50;
      }
    }

    // logic from getValues() in orig/v3/cvssV3.baseData.factory.js
    return {
      av: baseData.find(({title}) => title == `AV:${metrics.AV}`).value,
      ac: baseData.find(({title}) => title == `AC:${metrics.AC}`).value,
      pr: pr || baseData.find(({title}) => title == `PR:${metrics.PR}`).value,
      scp: scp,
      ui: baseData.find(({title}) => title == `UI:${metrics.UI}`).value,
      ci: baseData.find(({title}) => title == `C:${metrics.C}`).value,
      ii: baseData.find(({title}) => title == `I:${metrics.I}`).value,
      ai: baseData.find(({title}) => title == `A:${metrics.A}`).value,

      // FIXME: do i need this?
      hasTemporal: (metrics.E !== 'X' || metrics.RL !== 'X' || metrics.RC !== 'X'),

      // temporal coefs
      ex: temporalData.find(({title}) => title == `E:${metrics.E || 'X'}`).value,
      rl: temporalData.find(({title}) => title == `RL:${metrics.RL || 'X'}`).value,
      rc: temporalData.find(({title}) => title == `RC:${metrics.RC || 'X'}`).value,
    };
  };

  // parse cvss v3 vector string into minor version and metrics
  const parse = (v) => ({
    // minor version (0 for v3.0, 1 for v3.1)
    version: +v[7],

    // parsed metrics
    metrics: v.slice(9).split('/').map(s => s.split(':')).reduce((r, [k, v]) => {
      r[k] = v;
      return r;
    }, {}),
  });

  return (v) => {
    const parsed = parse(v); // parse into version and metrics
    const coefs = to_coefs(parsed.metrics); // get coefficients
    const base = calculateBaseScoresInternal(coefs, parsed.version); // get base score
    const temp = calculateTemporalScoresInternal(base.baseScore, coefs, parsed.version); // get temporal score

    delete base.debugStr;
    delete temp.debugStr;

    return { base, temp };
  };
})();

// generate num random CVSSv4.0 vectors
const random_vectors = (num) => {
  // TODO: switch to v3 metrics
  const METRICS = {
    'V': ['0', '1'], // version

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
  };

  const T = ({V,AV,AC,PR,UI,S,C,I,A,E,RL,RC}) => `CVSS:3.${V}/AV:${AV}/AC:${AC}/PR:${PR}/UI:${UI}/S:${S}/C:${C}/I:${I}/A:${A}/E:${E}/RL:${RL}/RC:${RC}`;

  let r = [];
  for (let i = 0; i < num; i++) {
    const vals = Object.entries(METRICS).reduce((r, [k, vs]) => {
      r[k] = vs[Math.floor(vs.length * Math.random())];
      return r;
    }, {});
    r.push(T(vals));
  }

  return r;
};

module.exports = { score, random_vectors };
