
var CalcServiceV2 = {};
var result = {};    // object containing all computed scores that will
// be returned from the service

// these selection variables will be populated with numeric values based
// on vector titles parsed from the vector string, and thus used in the computations
var av, ac, au, ci, ii, ai;  // base selections as numeric values
var ex, rl, rc;             // temporal selections as numeric values
var cdp, td, cr, ir, ar;    // environ selections as numeric values

/**
 * The CalcService handles the data, equations, and computations involved
 * in CVSS scoring.  The Controller will use this service to compute scores.
 * Note: with a Servive ONLY the properties/functions added to "this" will be
 * available to the client.
 */

    // this is the only function available to the Client to compute scores based on
    // a vector string, a result object will be returned
CalcServiceV2.calculateScores = function (vectorStrParm) {
    clearAllCalcData();             // clear data
    pullVectorData(vectorStrParm);  // parse vector string and pull data values
    calculateScoresInternal();      // compute the scores
    //alert(debugScores);
    return result;                  // return all scores needed in result object
};


// Test Base Combinations
// this is a TEST function used to test precomputed vector strings from a data factory
CalcServiceV2.testCombs = function () {
    var baseCombData = BaseCombFactoryV2.getCombData();
    var testScores = "";
    var result = {};

    for (var i = 0, len = baseCombData.length; i < len; i++) {
        result = this.calculateScores(baseCombData[i]);
        testScores += "[" + result.vectorStr + "]   base: " + result.baseScore + " impact: " + result.impactScore +
            " exploit: " + result.exploitScore + "\n";
    }
    return testScores;
};


// ======================================================================
// Everything below (outside the syntacic bounds of the service) are vars and functions
// that support the functionality to compute cvss scores.


// clear all calculation data, some of the vars used are reset within
// functions
function clearAllCalcData() {
    result = {};            // clear result object
    result.impactScore = 0;
    result.exploitScore = 0;
    result.baseScore = 0;
    result.temporalScore = "NA";
    result.environScore = "NA";
    result.modImpactScore = "NA";
    result.overallScore = 0;

    debugScores = "";       // lines of text used to hold scores for debugging
    haveTemporals = false;
    haveEnvirons = false;
}



// the data structures used to hold the titles and values of each possible scoring selection,
// this data comes from the CVSS V2 specification
var baseMap = {
    av_l: { title: "AV:L", value: 0.395 }, av_a: { title: "AV:A", value: 0.646 }, av_n: { title: "AV:N", value: 1.0 },
    ac_h: { title: "AC:H", value: 0.35 }, ac_m: { title: "AC:M", value: 0.61 }, ac_l: { title: "AC:L", value: 0.71 },
    au_m: { title: "Au:M", value: 0.45 }, au_s: { title: "Au:S", value: 0.56 }, au_n: { title: "Au:N", value: 0.704 },
    ci_n: { title: "C:N", value: 0 }, ci_p: { title: "C:P", value: 0.275 }, ci_c: { title: "C:C", value: 0.660 },
    ii_n: { title: "I:N", value: 0 }, ii_p: { title: "I:P", value: 0.275 }, ii_c: { title: "I:C", value: 0.660 },
    ai_n: { title: "A:N", value: 0 }, ai_p: { title: "A:P", value: 0.275 }, ai_c: { title: "A:C", value: 0.660 }
};

var temporalMap = {
    ex_nd: { title: "E:ND", value: 1 }, ex_u: { title: "E:U", value: 0.85 }, ex_poc: { title: "E:POC", value: 0.9 },
    ex_f: { title: "E:F", value: 0.95 }, ex_h: { title: "E:H", value: 1.0 },
    rl_nd: { title: "RL:ND", value: 1 }, rl_of: { title: "RL:OF", value: 0.87 }, rl_tf: { title: "RL:TF", value: 0.9 },
    rl_w: { title: "RL:W", value: 0.95 }, rl_u: { title: "RL:U", value: 1.0 },
    rc_nd: { title: "RC:ND", value: 1 }, rc_uc: { title: "RC:UC", value: 0.90 }, rc_ur: { title: "RC:UR", value: 0.95 },
    rc_c: { title: "RC:C", value: 1.0 }
};

var environMap = {
    cdp_nd: { title: "CDP:ND", value: 0 }, cdp_n: { title: "CDP:N", value: 0 }, cdp_l: { title: "CDP:L", value: 0.1 },
    cdp_lm: { title: "CDP:LM", value: 0.3 }, cdp_mh: { title: "CDP:MH", value: 0.4 }, cdp_h: { title: "CDP:H", value: 0.5 },
    td_nd: { title: "TD:ND", value: 1 }, td_n: { title: "TD:N", value: 0 }, td_l: { title: "TD:L", value: 0.25 },
    td_m: { title: "TD:M", value: 0.75 }, td_h: { title: "TD:H", value: 1.0 },
    cr_nd: { title: "CR:ND", value: 1 }, cr_l: { title: "CR:L", value: 0.5 }, cr_m: { title: "CR:M", value: 1 },
    cr_h: { title: "CR:H", value: 1.51 },
    ir_nd: { title: "IR:ND", value: 1 }, ir_l: { title: "IR:L", value: 0.5 }, ir_m: { title: "IR:M", value: 1 },
    ir_h: { title: "IR:H", value: 1.51 },
    ar_nd: { title: "AR:ND", value: 1 }, ar_l: { title: "AR:L", value: 0.5 }, ar_m: { title: "AR:M", value: 1 },
    ar_h: { title: "AR:H", value: 1.51 }
};

/**
 * Get a numeric value from one of the data maps above based on a title string
 * @param title
 * @param theMap
 * @returns {*}
 */
function getValue(title, theMap) {
    var keys = Object.keys(theMap);
    for (var i = 0; i < keys.length; i++) {
        var entry = theMap[keys[i]];
        if (entry.title == title) {
            return entry.value;
        }
    }
}

var debugScores = "";
var haveTemporals = false;  // do we have temporal selections
var haveEnvirons = false;   // do we have environmental selections

/**
 * Parse the vector string, Pulling the data parts from the string to populate
 * our selection variables with numeric values from the data Maps
 * @param vectorStrParm
 */
function pullVectorData(vectorStrParm) {
    // pattern / regex used to parse the vector string
    var vectorPattern = /[A-Za-z]{1,3}:[A-Za-z]{1,3}/ig;

    result.vectorStr = vectorStrParm;
    var vectorMatches = vectorStrParm.match(vectorPattern);
    // get base values
    av = getValue(vectorMatches[0], baseMap);   // av selection
    ac = getValue(vectorMatches[1], baseMap);   // ac selection
    au = getValue(vectorMatches[2], baseMap);   // au selection
    ci = getValue(vectorMatches[3], baseMap);   // ci selection
    ii = getValue(vectorMatches[4], baseMap);   // ii selection
    ai = getValue(vectorMatches[5], baseMap);   // ai selection

    var envIndex = -1;
    // do we have Temporal selections, base this on length of vector
    if (vectorMatches.length == 9 || vectorMatches.length == 14) {
        // grab temporal metrics
        haveTemporals = true;
        ex = getValue(vectorMatches[6], temporalMap);   // ex selection
        rl = getValue(vectorMatches[7], temporalMap);   // rl selection
        rc = getValue(vectorMatches[8], temporalMap);   // rc selection

        // 14 implies we have BOTH Temporal and Environ selections
        if (vectorMatches.length == 14)    // adjust index for environ pull
            envIndex = 9;
    }
    if (vectorMatches.length == 11)  // implies no temporal, just Environ selections
        envIndex = 6;

    if (envIndex > 0)    // pull environmental selections
    {
        haveEnvirons = true;
        cdp = getValue(vectorMatches[envIndex++], environMap);
        td = getValue(vectorMatches[envIndex++], environMap);
        cr = getValue(vectorMatches[envIndex++], environMap);
        ir = getValue(vectorMatches[envIndex++], environMap);
        ar = getValue(vectorMatches[envIndex], environMap);
    }
}

/**
 * calculateScoresInternal() handles the calculations after data selections are made, rounding
 * and percision are handled by a variant of the toFixed() function.
 */
function calculateScoresInternal() {

    // compute impact score:  Spec: Impact = 10.41*(1-(1-ConfImpact)*(1-IntegImpact)*(1-AvailImpact))
    var rawImpact = 10.41 * (1.0 - (1.0 - ci) * (1.0 - ii) * (1.0 - ai));
    result.impactScore = toFixed1(rawImpact, 1);
    debugScores += "impactScore: " + result.impactScore + "\n";

    // compute exploit score
    // Spec: Exploitability = 20* AccessVector*AccessComplexity*Authentication
    var rawExploit = 20 * av * ac * au;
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
    if (haveTemporals) {
        // used rounded Base for this computation instead of rawBase ???
        var rawTemp = result.baseScore * ex * rl * rc;
        result.temporalScore = toFixed1(rawTemp, 1);
        debugScores += "temporalScore: " + result.temporalScore + "\n";

        // Overall Score will be Temporal i.e. overrides base score
        result.overallScore = result.temporalScore;
    }

    // ===== Compute Environmental score =====
    if (haveEnvirons) {
        environComputations(fImpact);
        // Overall Score will be Environmental i.e. overrides base and temporal score
        result.overallScore = result.environScore;
    }
}

/**
 * Seperate function for the complexities of computing the environmental score
 * @param fImpact
 */
function environComputations(fImpact) {
    // compute Modified Impact Score
    // Spec: AdjustedImpact = min(10,10.41*(1-(1-ConfImpact*ConfReq)*(1-IntegImpact*IntegReq)
    //                        *(1-AvailImpact*AvailReq)))
    var modImpact = 10.41 * (1 - (1 - ci * cr) * (1 - ii * ir) * (1 - ai * ar));
    if (modImpact > 10)
        modImpact = 10;

    result.modImpactScore = toFixed1(modImpact, 1);
    debugScores += "AdjustedImpact = " + result.modImpactScore + "\n";

    // adjust the base and temporal computations
    // AdjustedBase = (0.6 * modImpact + 0.4 * $scope.exploitScore - 1.5) * fImpact;
    // baseScore recomputed with modified Impact score
    var adjustBase = (0.6 * modImpact + 0.4 * result.exploitScore - 1.5) * fImpact;
    debugScores += "AdjustedBase = " + adjustBase + "\n";
    // Adjust Temporal (using same formula as previous Temporal) recomputed with adjusted Base
    var adjustTemporal = adjustBase;    // here assume no Temporal selections as default
    if (haveTemporals)
        adjustTemporal = adjustBase * (ex * rl * rc);
    debugScores += "AdjustedTemp = " + adjustTemporal + "\n";

    // compute environmental
    // Spec: EnvironmentalScore = round_to_1_decimal((AdjustedTemporal+
    //       (10-AdjustedTemporal)*CollateralDamagePotential)*TargetDistribution)
    var environ = (adjustTemporal + (10 - adjustTemporal) * cdp) * td;
    result.environScore = toFixed1(environ, 1);
    debugScores += "EnvironScore = " + result.environScore + "\n";
}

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

// adding these to "this" allows access to these variable by clients using this service
CalcServiceV2.baseMap = baseMap;
CalcServiceV2.temporalMap = temporalMap;
CalcServiceV2.environMap = environMap;
