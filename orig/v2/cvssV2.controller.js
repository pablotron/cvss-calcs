$(document).ready(function () {

    var vm = this;

    // these variables hold the Final computed scores that will be displayed
    // on the page, the Model if you will
    vm.showAlert = false;
    vm.impactScore = "NA";
    vm.exploitScore = "NA";
    vm.baseScore = "NA";
    vm.temporalScore = "NA";
    vm.environScore = "NA";
    vm.modImpactScore = "NA";   // only displayed if Environmental selections made
    vm.overallScore = "NA";
    vm.cvssString = "NA";
    vm.cveId = "";  // normally no Vuln Id is present
    
    // used to hide TEST widgets from public view, NORMALLY leave this as false !!!!
    // see Readme file
    vm.testing = false;
    vm.testData = "";   // will only be available in test mode

    // these data structures contain the Titles and Values associated with each possible score
    // we expose them here, so that the Titles are available for the page
    vm.baseData = CalcServiceV2.baseMap;
    vm.temporalData = CalcServiceV2.temporalMap;
    vm.environData = CalcServiceV2.environMap;

    initPage();

    console.log(vm.baseData);
    // functions
    vm.setScore = setScore;
    vm.getTip = getTip;

    $(document).on("click", ".cvssbutton", function(event) {

        console.log("SET SCORE");
        console.log($(this).attr("name"));
        console.log($(this).attr("value"));
        changeBase(event, $(this).attr("value"), $(this).attr("name"), $(this).attr("id").toLowerCase());

    });

   $(document).on("click", "#cvss-form-clear-button", function(event) {
        vm.clearAll();
        $(".cvssbutton").attr("class", "btn btn-default cvssbutton");
   });




        function initPage() {

            $('.cvssbutton').each(function() {
                var tooltip = getTip($(this).attr("tooltip"));
                console.log(tooltip);
                $(this).attr("title", tooltip);
            });

            $('.cvss-metrics-title').each(function() {
                var tooltip = getTip($(this).attr("title"));
                $(this).attr("title", tooltip);
            })
        }



        /***
         * Called each time a button is clicked, changes styles of other buttons and calls "setScore()"
         * @param evnt - $event - Always
         * @param selectName - name of model, either base, environ, or temporal
         * @param model - name of model being changed on selectName, like ac, an, etc.
         * @param choice - value of available item chosen by the user
         */
        function changeBase (evnt, selectName, model, choice) {

            if (!selectName || !evnt || !model || !choice) {
                $log.error('changeBase was called with null items');
                $log.debug('data: (evnt, selectName, model, choice)', evnt, selectName, model, choice);
                return;
            }

            // checking available data
            var itemSelect = selectName + 'Select',
                itemData = selectName + 'Data';


            console.log(itemSelect);
            console.log(itemData);
            if (selectName !== 'base' && selectName !== 'environ' && selectName !== 'temporal') {
                $log.error('changeBase was called with bad selectName');
                $log.debug('data: (selectName)', selectName);
                return;
            }

            // clearing the styles of the other buttons in that collection
            var parent = evnt.target.parentElement;
            var childButtons = Array.from($(parent).children('button'));
            childButtons.forEach(childButton => {
                childButton.className = 'btn btn-default cvssbutton';
            });

            // applying choice to model
            vm[itemSelect][model] = vm[itemData][choice].title;
            // updating button class
            evnt.target.className = 'btn btn-primary active cvssbutton';

            setScore();
        }

    /**
     * BaseSelect object contains BASE selections (as Title strings) made by the user
     * as the buttons are chosen along with methods to operate on the selections
     */
    vm.baseSelect = {
        // default of empty string means, No Selection made
        av: "", ac: "", au: "", ci: "", ii: "", ai: "",
        // clear the data selection values
        clearSelect: function()
        {
            vm.baseSelect.av = vm.baseSelect.ac = vm.baseSelect.au = vm.baseSelect.ci = vm.baseSelect.ii = vm.baseSelect.ai = "";
        },
        // check if the base selections have been made
        isReady: function()
        {
            console.log('ai, ii, ci, au, ac, av',
                vm.baseSelect.ai, vm.baseSelect.ii, vm.baseSelect.ci,
                vm.baseSelect.au, vm.baseSelect.ac, vm.baseSelect.av);
            if (vm.baseSelect.ai == "" || vm.baseSelect.ii == "" || vm.baseSelect.ci == "" ||
                vm.baseSelect.au == "" || vm.baseSelect.ac == "" || vm.baseSelect.av == "")
                return false;

            return true;
        },
        // get vector string for base selections
        getVector: function() {
            return vm.baseSelect.av + "/" + vm.baseSelect.ac + "/" + vm.baseSelect.au + "/" +
            vm.baseSelect.ci + "/" + vm.baseSelect.ii + "/" + vm.baseSelect.ai;
        }
    };

    /**
     * TemporalSelect object contains Temporal selections (as Title strings) made by the user
     * Note: the Temporal selections are initialized to the ND (Not Defined) title which IS
     * associated with an actual page button, though ND is not considered an actual selection
     */
    vm.temporalSelect = {
        ex: vm.temporalData.ex_nd.title, rl: vm.temporalData.rl_nd.title, rc: vm.temporalData.rc_nd.title,
        // clear the data selections
        clearSelect: function()
        {
            this.ex = vm.temporalData.ex_nd.title;
            this.rl = vm.temporalData.rl_nd.title;
            this.rc = vm.temporalData.rc_nd.title;
        },
        // check if any temporal selections have been made
        hasSelections: function()
        {
            if(this.ex != "E:ND" || this.rl != "RL:ND" || this.rc != "RC:ND")
                return true;

            return false;
        },
        // get vector string for temporal selections
        getVector: function() {
            return "/" + this.ex + "/" + this.rl + "/" + this.rc;
        }
    };

    /**
     * EnvironSelect object contains Environmental selections (as Title strings) made by the user
     * Note: the Environmental selections are initialized to the ND (Not Defined) title which IS
     * associated with an actual page button, though ND is not considered an actual selection
     */
    vm.environSelect = {
        cdp: vm.environData.cdp_nd.title, td: vm.environData.td_nd.title,
        cr: vm.environData.cr_nd.title, ir: vm.environData.ir_nd.title, ar: vm.environData.ar_nd.title,
        // clear the data selections
        clearSelect: function()
        {
            this.cdp = vm.environData.cdp_nd.title;
            this.td = vm.environData.td_nd.title;
            this.cr = vm.environData.cr_nd.title;
            this.ir = vm.environData.ir_nd.title;
            this.ar = vm.environData.ar_nd.title;

        },
        // check if any environmental selections have been made
        hasSelections: function()
        {
            if(this.cdp != "CDP:ND" || this.td != "TD:ND" || this.cr != "CR:ND" ||
                this.ir != "IR:ND" || this.ar != "AR:ND")
                return true;

            return false;
        },
        // get vector for environmental selections
        getVector: function() {
            return "/" + this.cdp + "/" + this.td + "/" + this.cr +
                "/" + this.ir + "/" + this.ar;
        }
    };


    // !!!!!!!!!!!!!!!!!!!!!!!!
    // !!!!!!!! CALL function to initialize plots and check for existence of
    // !!!!!!!! hidden fields which WILL affect the page display.
    PlotService.plotMethods.init("V2"); // initialize plots and tool tips
    hiddenCheck();

    // Define Controller functions

    /**
     * setScore() function is used to check for readiness to compute cvss scores,
     * it is referenced in the ng-change directive of each of the radio buttons and
     * is invoked when ANY button selection is made
     * NOTE: this can be considered the main function in this Controller, and
     * subsequent functions support this operation.
     */
    function setScore()
    {
        // do we have all the Base selections made?
        if (!(vm.baseSelect.isReady())) {
            console.log('setScore not ready');
            vm.showAlert = true;
        } else {    // clear all model values, hide the alert message, get the vector string from selections
            // made, compute the scores, unpack results into model, update bar charts
            console.log('setScore ready');
            clearScores();
            vm.showAlert = false;
            var vectorStr = buildVectorString();  // build the cvss string
            var result = CalcServiceV2.calculateScores(vectorStr);

            unpackResult(result);
             replaceScores();
            updateBarCharts();
        }
    };



    function replaceScores() {

       $("#cvss-impact-score-cell").text(vm.impactScore);
       $("#cvss-exploitability-score-cell").text(vm.exploitScore);
       $("#cvss-base-score-cell").text(vm.baseScore);
       $("#cvss-temporal-score-cell").text(vm.temporalScore);
       $("#cvss-environmental-score-cell").text(vm.environScore);
       $("#cvss-mod-impact-score-cell").text(vm.modImpactScore);  // only displayed if Environmental selections made
       $("#cvss-overall-score-cell").text(vm.overallScore);
       $("#cvss-v2-vector-cell").html(vm.cvssString);

   }


    /**
     * Get the tooltip from the ToolTipFactory based on a type string.
     * @param type
     * @returns {*}
     */
    function getTip(type) {
        var tipText = $('dl#cvss-definition-list dt:contains("' + type + '")')
                    .next("dd")
                    .clone()
                    .children("dl")
                    .remove()
                    .end()
                    .html();
        console.log('getTip(type)=tipText;', type, tipText);
        return tipText;
    }

    // Extract results and populate the Model vars for the page
    function unpackResult(result)
    {
        vm.impactScore = result.impactScore;
        vm.exploitScore = result.exploitScore;
        vm.baseScore = result.baseScore;
        vm.temporalScore = result.temporalScore;
        vm.environScore = result.environScore;
        vm.modImpactScore = result.modImpactScore;
        vm.overallScore = result.overallScore; // overall will equal base score for now

        // CVSS string will be displayed as a link with vector string included
        var href = location.pathname + "?vector=(" + result.vectorStr + ")";

        var link = "<a href='" + href + "' target='_blank'>(" + result.vectorStr + ")</a>";

        vm.cvssString = link;


    }

    /**
     * updateBarCharts() is intended to invoke legacy js code that mostly deals with the bar
     * chart plotting and some hidden html fields.  That functionality was packaged into
     * an angular service called PlotService
     */
    function updateBarCharts()
    {
        // if some sections do not have computed scores (no selections made), then instead of the default
        // string value, we need to pass empty string "" to the plotservice
        var temporalTmp = vm.temporalScore;
        if(temporalTmp == "NA")
            temporalTmp = "";
        var modImpactTmp = vm.modImpactScore;
        if(modImpactTmp == "NA")
            modImpactTmp = "";
        var environTmp = vm.environScore;
        if(environTmp == "NA")
            environTmp = "";
        vm.callService = PlotService.plotMethods.displayScoresAngular(vm.baseScore, vm.impactScore, vm.exploitScore, temporalTmp, environTmp, modImpactTmp, vm.overallScore);
    }

    /**
     * Build the CVSS string which is based on the "title" attribute of the button selections
     * @returns {string}
     */
    function buildVectorString()
    {
        // build base string
        var baseStr = vm.baseSelect.getVector();
        // get temporal string
        var temporalStr = "";
        if(vm.temporalSelect.hasSelections())
            temporalStr = vm.temporalSelect.getVector();
        var environStr = "";
        if(vm.environSelect.hasSelections())
            environStr = vm.environSelect.getVector();

        return baseStr + temporalStr + environStr;
    }

    /**
     * Clears the cvss selection data, model scores and charts on the page
     */
    vm.clearAll = function()
    {
        // clear user selections
        vm.baseSelect.clearSelect();
        vm.temporalSelect.clearSelect();
        vm.environSelect.clearSelect();
        vm.showAlert = false;

        clearScores();  // clear computed scores, the Model variables

        // reset the bar plots, using the default NA string value does not work
        // previously we passed 0's but this was causing a 0.0 to appear on the x-axis near the
        // title so I modified to empty strings
        vm.callService = PlotService.plotMethods.displayScoresAngular('', '', '', '', '', '', '');
    };

    // Clears the model variables used on the page
    function clearScores()
    {
        vm.impactScore = "NA";
        vm.exploitScore = "NA";
        vm.baseScore = "NA";
        vm.temporalScore = "NA";
        vm.environScore = "NA";
        vm.modImpactScore = "NA";
        vm.overallScore = "NA";
        vm.cvssString = "NA";
        replaceScores();
    }

    /**
     * Only used during Testing to test the calculations. This function can be activated via
     * some button click on a page using ng-click
     */
    vm.testScores = function() {
        vm.testData = CalcServiceV2.testCombs();
    };

    /**
     *  HIDDEN FIELD handling =========================================================
     * Check for the existence of the hidden fields containing data.
     * One hidden field is a vector string and the other is a Vuln Id (CveId). If these
     * are present the page needs to be setup to perform computations and display results
     * based on these hidden fields.
     */
    function hiddenCheck() {
        if (PlotService.hiddenVector.length > 0) {
            var vectorStr = PlotService.hiddenVector;
            // set calculator selections based on the vector string
            setSelectionsFromVector(vectorStr);
            console.log('vectorStr, vm.baseSelect', vectorStr, vm.baseSelect);
            vm.setScore();  // compute scores and display

            // check for Cve (Vuln) Id and set text/link in model for display
            vm.cveId = $sce.trustAsHtml("");    // default to nothing
            if (PlotService.hiddenCve.length > 0) {
                var cveId = PlotService.hiddenCve;
                // CVE ID will be displayed in a header as a link
                var href = "/vuln/detail/" + cveId;
                var link = "<a href='" + href + "'>" + cveId + "</a>";
                vm.cveId = $sce.trustAsHtml(link);
            }
        }
    }

    /**
     * Parse the vector string and set the selections based on these values.
     * This is used when a vector string is given in the hidden form field.
     * First 6 parts of vector are the Base selctions, and always exist.
     * Temporal and Environ selections are optional.  Temporal has 3 parts
     * and will be parts 7-9 if temporals exist.  If not the environmental
     * selections can begin, which is 5 parts. What we have is based on how
     * many parts are in the vector.
     * @param vectorStr
     */
    function setSelectionsFromVector(vectorStr)
    {
        var vectorPattern = /[A-Za-z]{1,3}:[A-Za-z]{1,3}/ig;

        var vectorMatches = vectorStr.match(vectorPattern);
        vm.baseSelect.av = vectorMatches[0];   // av selection
        vm.baseSelect.ac = vectorMatches[1];   // ac selection
        vm.baseSelect.au = vectorMatches[2];   // au selection
        vm.baseSelect.ci = vectorMatches[3];   // ci selection
        vm.baseSelect.ii = vectorMatches[4];   // ii selection
        vm.baseSelect.ai = vectorMatches[5];   // ai selection

        var envIndex = -1;
        // do we have Temporal selections, base this on length of vector
        if(vectorMatches.length == 9 || vectorMatches.length == 14) {
            // grab temporal metrics
            vm.temporalSelect.ex = vectorMatches[6];   // ex selection
            vm.temporalSelect.rl = vectorMatches[7];   // rl selection
            vm.temporalSelect.rc = vectorMatches[8];   // rc selection

            // 14 implies we have BOTH Temporal and Environ selections
            if(vectorMatches.length == 14)    // adjust index for environ pull
                envIndex = 9;
        }
        if(vectorMatches.length == 11)  // implies no temporal, just Environ selections
            envIndex = 6;

        if(envIndex > 0)    // pull environmental selections
        {
            vm.environSelect.cdp = vectorMatches[envIndex++];
            vm.environSelect.td = vectorMatches[envIndex++];
            vm.environSelect.cr = vectorMatches[envIndex++];
            vm.environSelect.ir = vectorMatches[envIndex++];
            vm.environSelect.ar = vectorMatches[envIndex];
        }
    }
});