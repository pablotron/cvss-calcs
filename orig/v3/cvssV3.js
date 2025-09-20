

$(document).ready(function () {

    var vm = this;
    // these variables hold the Final computed scores that will be displayed
    // on the page, the Model if you will
    $("#cvss-alert-container").hide();
    vm.impactScore = 'NA';
    vm.exploitScore = 'NA';
    vm.baseScore = 'NA';
    vm.temporalScore = 'NA';
    vm.environScore = 'NA';
    vm.modImpactScore = 'NA';   // only displayed if Environmental selections made
    vm.overallScore = 'NA';
    vm.cvssString = 'NA';
    vm.cveId = '';  // normally no Vuln Id is present, see Hidden fields
    vm.initComplete = false;
    vm.cvssVersion3Type = {
        version30: "3.0",
        version31: "3.1"
    };
    $("#v30equations").hide();
    vm.selectedVersion3Type = vm.cvssVersion3Type.version31;

    // these data structures contain the Titles and Values associated with each possible score
    // we expose them here so that the vector titles and selections can be bound to buttons on the page
    vm.baseData = BaseDataFactory.baseData;
    console.log('vm.baseData', vm.baseData);
    vm.baseSelect = BaseDataFactory.baseSelect;

    vm.temporalData = TemporalDataFactory.temporalData;
    vm.temporalSelect = TemporalDataFactory.temporalSelect;

    vm.environData = EnvironDataFactory.environData;
    vm.environSelect = EnvironDataFactory.environSelect;

    // Scope functions
    vm.setScore = setScore;
    vm.changeBase = changeBase;
    vm.hiddenCheck = hiddenCheck;
    vm.initPage = initPage;
    vm.setVersion3ScoreType = setVersion3ScoreType;

    // used to hide TEST widgets from public view, NORMALLY leave this as false !!!!
    // see Readme file
    vm.testing = false;
    vm.testData = '';   // will only be available in test mode
    initPage();

    $(document).on("click", ".cvssbutton", function(event) {

        console.log($(this).attr("name"));
        console.log($(this).attr("value"));
        changeBase(event, $(this).attr("value"), $(this).attr("name"), $(this).attr("id").toLowerCase());

    });

    $(document).on("click", ".cvssVersion3Button", function(event) {

       if ($(this).attr("id") === "version30") {
            vm.selectedVersion3Type = "3.0";
            $(this).attr("class", "btn btn-primary active btn-lg cvssVersion3Button");
            $("#version31").attr("class", "btn btn-default btn-lg cvssVersion3Button");
            $("#v31equations").hide();
            $("#v30equations").show();
       } else {
             $(this).attr("class", "btn btn-primary active btn-lg cvssVersion3Button");
             $("#version30").attr("class", "btn btn-default btn-lg cvssVersion3Button");
            vm.selectedVersion3Type = "3.1";
            $("#v30equations").hide();
            $("#v31equations").show();

       }
       setVersion3ScoreType();
    });

     $(document).on("click", "#cvss-form-clear-button", function(event) {
        vm.clearAll();
        $(".cvssbutton").attr("class", "btn btn-default cvssbutton");
     });

    function initPage () {
            // Applying styles to all buttons
            $('.cvssbutton').each(function() {
                var tooltip = getTip($(this).attr("tooltip"));
                $(this).attr("title", tooltip);
            });

            $('.cvss-metrics-title').each(function() {
                var tooltip = getTip($(this).attr("title"));
                $(this).attr("title", tooltip);
            })

            var version3value = $("#hiddenV3Version").val();

            var vectorValue = $("#hiddenVector").val();
            var cveIdValue = $("#hiddenCveId").val();

            replaceScores();
      
            if (version3value !== "") {
                if (version3value == vm.cvssVersion3Type.version30) {
                    vm.selectedVersion3Type = vm.cvssVersion3Type.version30;
                } else {
                    vm.selectedVersion3Type = vm.cvssVersion3Type.version31;
                }
            } else {
                vm.selectedVersion3Type = vm.cvssVersion3Type.version31;
            }

            // !!!!!!!!!!!!!!!!!!!!!!!!
            // !!!!!!!! CALL function to initialize plots and check for existence of
            // !!!!!!!! hidden fields which WILL affect the page display.
            // Note: we only want the PlotService initialized once because it is
            // used by both versions.
            PlotService.plotMethods.init('V3'); // initialize plots and tool tips
            hiddenCheck();
            // Complete
            vm.initComplete = true;
        }

        function setVersion3ScoreType() {
            //recalculate scores
            $("#vmSelectedVersion3Type").text(vm.selectedVersion3Type)
            console.log("Selected CVSS v3 version type is :" + vm.selectedVersion3Type);
            setScore();
        }


       function replaceScores() {

           $("#vmSelectedVersion3Type").text(vm.selectedVersion3Type)
           $("#cvss-impact-score-cell").text(vm.impactScore);
           $("#cvss-exploitability-score-cell").text(vm.exploitScore);
           $("#cvss-base-score-cell").text(vm.baseScore);
           $("#cvss-temporal-score-cell").text(vm.temporalScore);
           $("#cvss-environmental-score-cell").text(vm.environScore);
           $("#cvss-mod-impact-score-cell").text(vm.modImpactScore);  // only displayed if Environmental selections made
           $("#cvss-overall-score-cell").text(vm.overallScore);
           $("#cvss-v3-vector-cell").html(vm.cvssString);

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
         * This function is called on EVERY button click to determine if scores need to be
         * computed.  ALL base metric buttons must be selected before any computations will
         * occur.  This is like the 'main' function, kinda.
         */
        function setScore() {

            console.log('setScore()');
            console.log(vm.baseSelect.getVector())
            // do we have all the Base selections?
            if (!(vm.baseSelect.isReady())) {
                //$("#cvss-alert-container").show();         // show alert message stating Base selections must be made
                return;
            }

            // We are ready to compute scores
            // clear all model values, hide the alert message
            clearScores();

            $("#cvss-alert-container").hide();

            var vectorStr;
            // compute Base scores
            var result = BaseCalcService.calculateScores(vm.selectedVersion3Type);
            var debugStr = result.debugStr;
            // set model vars from calculation results
            vm.impactScore = toFixed1(result.impactScore);
            vm.exploitScore = toFixed1(result.exploitScore);
            vm.baseScore = toFixed1(result.baseScore);
            vectorStr = vm.baseSelect.getVector();

            vm.overallScore = vm.baseScore; // overall will be Base score for now

            // compute Temporal scores, IF selections have been made
            result.temporalProduct = 1;  // default if there are no Temporal selections, used by Environ calculation
            if(vm.temporalSelect.hasSelections())
            {
                result = TemporalCalcService.calculateScores(vm.baseScore, vm.selectedVersion3Type);
                vm.temporalScore = toFixed1(result.temporalScore);
                vectorStr += vm.temporalSelect.getVector();
                debugStr += result.debugStr;

                vm.overallScore = vm.temporalScore;  // temporal will be overall
            }

            console.log(vm.environSelect.hasSelections());
            // compute Environ scores, IF selections have been made
            if(vm.environSelect.hasSelections())
            {
                console.log("CALCULATIONS MADE FOR ENVIRON");
                result = EnvironCalcService.calculateScores(result.temporalProduct, vm.selectedVersion3Type);
                vm.environScore = toFixed1(result.environScore);
                vm.modImpactScore = toFixed1(result.mimpactScore);
                vectorStr += vm.environSelect.getVector();
                debugStr += result.debugStr;

                vm.overallScore = vm.environScore;   // environ will be overall
            }

            // set the CVSS vector string, will be displayed as a link
        //    var href = '/vuln-metrics/cvss/v3-calculator?vector=' + vectorStr + '&version=' + vm.selectedVersion3Type;
            var href = location.pathname + '?vector=' + vectorStr + '&version=' + vm.selectedVersion3Type;
            
           
            var link = '<a href="' + href + '" target="_blank">' + vectorStr + '</a>';
            vm.cvssString = link;

            console.log(vectorStr);
            replaceScores();
            updateBarCharts();   // update the page charts
        };

        /**
         * updateBarCharts() is intended to invoke legacy js code that mostly deals with the bar
         * chart plotting and some hidden html fields.  That functionality was packaged into
         * an angular service called PlotService
         */
        function updateBarCharts()
        {
            // if some sections do not have computed scores (no selections made), then instead of the default
            // string value, we need to pass empty string '' to the plotservice
            var temporalTmp = vm.temporalScore;
            if(temporalTmp == 'NA')
                temporalTmp = '';
            var modImpactTmp = vm.modImpactScore;
            if(modImpactTmp == 'NA')
                modImpactTmp = '';
            var environTmp = vm.environScore;
            if(environTmp == 'NA')
                environTmp = '';

             console.log(vm.environScore);
            vm.callService = PlotService.plotMethods.displayScoresAngular(vm.baseScore, vm.impactScore, vm.exploitScore, temporalTmp, environTmp, modImpactTmp, vm.overallScore);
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
        $("#cvss-alert-container").hide();

        clearScores();  // clear computed scores, the Model variables

        // reset the bar plots, using the default NA string value does not work
        // previously we passed 0's but this was causing a 0.0 to appear on the x-axis near the
        // title so I modified to empty strings
        vm.callService = PlotService.plotMethods.displayScoresAngular('', '', '', '', '', '', '');
    };

        /**
         * Get the tooltip from the ToolTipFactory based on a type string.
         * @param type
         * @returns {*}
         */
        function getTip(type)
        {
            var tooltip = TooltipFactory.tooltipData[type];
            return tooltip;
        }

        // Clears the model variables used on the page
        function clearScores()
        {
            vm.impactScore = 'NA';
            vm.exploitScore = 'NA';
            vm.baseScore = 'NA';
            vm.temporalScore = 'NA';
            vm.environScore = 'NA';
            vm.modImpactScore = 'NA';
            vm.overallScore = 'NA';
            vm.cvssString = 'NA';
            replaceScores();



        }

        /**
         * Only used during Testing to test the calculations. This function can be activated via
         * some button click on a page using ng-click
         */
        vm.testScores = function() {
            vm.testData = BaseCalcService.testCombs();
        };

        /**
         * Utilizes a filter to display a number with 1 digit after the decimal
         * point.  Thus whole numbers like 5, will be displayed as 5.0
         * @param number
         * @returns {number}
         */
        function toFixed1(number) {
            console.log(number);
            if (number) {
                return number.toFixed(1);
            }
            return "0.0"
        }

        /**
         *  HIDDEN FIELD handling =========================================================
         * Check for the existence of the hidden fields containing data.
         * One hidden field is a vector string and the other is a Vuln Id (CveId). If these
         * are present the page needs to be setup to perform computations and display results
         * based on these hidden field value.
         */
        function hiddenCheck() {
            if (PlotService.hiddenVector.length > 0) {
                var vectorStr = PlotService.hiddenVector;
                // set calculator selections based on the vector string
                BaseDataFactory.setValues(vectorStr);
                TemporalDataFactory.setValues(vectorStr);
                EnvironDataFactory.setValues(vectorStr);
                vm.setScore();  // call 'main' function to compute scores and display

                console.log('baseSelect', vm.baseSelect);
                console.log('temporalSelect', vm.temporalSelect);
                console.log('environSelect', vm.environSelect);

                // check for Cve (Vuln) Id and set text/link in model for display
                vm.cveId = '';    // default to nothing
                if (PlotService.hiddenCve.length > 0) {
                    var cveId = PlotService.hiddenCve;
                    // CVE ID will be displayed in a header as a link
                    var href = '/vuln/detail/' + cveId;
                    var link = '<a href="' + href + '">' + cveId + '</a>';
                    vm.cveId = link;
                }
            }
        }

});