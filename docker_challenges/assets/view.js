CTFd._internal.challenge.data = undefined

CTFd._internal.challenge.renderer = CTFd._internal.markdown;

// Shared state for intervals that belong to the challenge view. Declared at
// top of file so every call site can clear the prior timer before starting a
// new one — otherwise each start/stop/modal-close creates a fresh 1 Hz
// interval that races with the previous ones on the same DOM node.
var revertCountdownInterval = null;
var checkInterval = null;


CTFd._internal.challenge.preRender = function() {}

CTFd._internal.challenge.render = function(markdown) {

    return CTFd._internal.challenge.renderer.parse(markdown)
}


CTFd._internal.challenge.postRender = function() {
    const containername = CTFd._internal.challenge.data.docker_image;
    get_docker_status(containername);
    createWarningModalBody();
}

function createWarningModalBody(){
    // Creates the Warning Modal placeholder, that will be updated when stuff happens.
    if (CTFd.lib.$('#warningModalBody').length === 0) {
        CTFd.lib.$('body').append('<div id="warningModalBody"></div>');
    }
}

function get_docker_status(container) {
    var challengeName = CTFd._internal.challenge.data.name;
    CTFd.fetch("/api/v1/docker_status").then(response => response.json())
    .then(result => {
        // Find matching container/stack
        var found = null;
        for (var idx = 0; idx < result.data.length; idx++) {
            var item = result.data[idx];
            if (item.docker_image == container || item.challenge == challengeName) {
                found = item;
                break;
            }
        }

        if (!found) {
            // No running container — show start button
            var imgRef = CTFd._internal.challenge.data.docker_image || container;
            CTFd.lib.$('#docker_container').html(
                '<span><a onclick="start_container(\'' + imgRef + '\');" class="btn btn-dark">' +
                '<small style="color:white;"><i class="fas fa-play"></i>  Start Docker Instance for challenge</small>' +
                '</a></span>'
            );
            return;
        }

        var item = found;
        var ports = String(item.ports).split(',');
        var data = '';
        ports.forEach(function(port) {
            port = String(port);
            if (port) {
                data = data + 'Host: ' + item.host + ' Port: ' + port + '<br />';
            }
        });

        var revertId = String(item.instance_id).substring(0, 10) + "_revert_container";

        // Update the DOM with the docker container information
        CTFd.lib.$('#docker_container').html(
            '<pre>Docker Container Information:<br />' + data + '</pre>' +
            '<div class="mt-2" id="' + revertId + '"></div>'
        );

        // Update connection info placeholders
        var $link = CTFd.lib.$('.challenge-connection-info');
        if ($link.length) {
            $link.html($link.html().replace(/host/gi, item.host));
            var firstPort = ports[0] ? ports[0].split("/")[0] : '';
            $link.html($link.html().replace(/port|\b\d{5}\b/gi, firstPort));
            CTFd.lib.$(".challenge-connection-info").each(function () {
                var $span = CTFd.lib.$(this);
                var html = $span.html();
                if (html.includes("<a")) return;
                var urlMatch = html.match(/(http[s]?:\/\/[^\s<]+)/);
                if (urlMatch) {
                    var url = urlMatch[0];
                    $span.html(html.replace(url, '<a href="' + url + '" target="_blank" rel="noopener noreferrer">' + url + '</a>'));
                }
            });
        }

        // Container reference for start/stop calls
        var containerRef = CTFd._internal.challenge.data.docker_image || item.docker_image;

        var stopBtn = '<a onclick="stop_container(\'' + containerRef + '\');" class="btn btn-dark">' +
            '<small style="color:white;"><i class="fas fa-stop"></i> Stop</small></a>';

        var countDownDate = new Date(parseInt(item.revert_time) * 1000).getTime();
        var now = new Date().getTime();

        if (now >= countDownDate) {
            // Cooldown over — show both Revert and Stop
            CTFd.lib.$("#" + revertId).html(
                '<a onclick="start_container(\'' + containerRef + '\');" class="btn btn-dark">' +
                '<small style="color:white;"><i class="fas fa-redo"></i> Revert</small></a> ' + stopBtn
            );
        } else {
            // Show Stop immediately + countdown for Revert
            CTFd.lib.$("#" + revertId).html(stopBtn + ' <span class="revert-countdown"></span>');
            // Clear any previous countdown so start/stop/refresh cycles don't
            // stack multiple 1 Hz intervals that race on the same DOM node.
            if (revertCountdownInterval) {
                clearInterval(revertCountdownInterval);
            }
            revertCountdownInterval = setInterval(function() {
                var now = new Date().getTime();
                var distance = countDownDate - now;
                var minutes = Math.floor((distance % (1000 * 60 * 60)) / (1000 * 60));
                var seconds = Math.floor((distance % (1000 * 60)) / 1000);
                if (seconds < 10) { seconds = "0" + seconds; }
                CTFd.lib.$("#" + revertId + " .revert-countdown").html('Revert in ' + minutes + ':' + seconds);
                if (distance < 0) {
                    clearInterval(revertCountdownInterval);
                    revertCountdownInterval = null;
                    CTFd.lib.$("#" + revertId).html(
                        '<a onclick="start_container(\'' + containerRef + '\');" class="btn btn-dark">' +
                        '<small style="color:white;"><i class="fas fa-redo"></i> Revert</small></a> ' + stopBtn
                    );
                }
            }, 1000);
        }
    })
    .catch(error => {
        console.error('Error fetching docker status:', error);
    });
}

function stop_container(container) {
    if (confirm("Are you sure you want to stop the container for: \n" + CTFd._internal.challenge.data.name)) {
        CTFd.fetch("/api/v1/container?name=" + encodeURIComponent(container) +
                   "&challenge=" + encodeURIComponent(CTFd._internal.challenge.data.name) +
                   "&stopcontainer=True", {
            method: "POST"
        })
        .then(function (response) {
            return response.json().then(function (json) {
                if (response.ok) {
                    updateWarningModal({
                        title: "Attention!",
                        warningText: "The Docker container for <br><strong>" + CTFd._internal.challenge.data.name + "</strong><br> was stopped successfully.",
                        buttonText: "Close",
                        onClose: function () {
                            get_docker_status(container);  // ← Will be called when modal is closed
                        }
                    });
                } else {
                    throw new Error(json.message || 'Failed to stop container');
                }
            });
        })
        .catch(function (error) {
            updateWarningModal({
                title: "Error",
                warningText: error.message || "An unknown error occurred while stopping the container.",
                buttonText: "Close",
                onClose: function () {
                    get_docker_status(container);  // ← Will be called when modal is closed
                }
            });

        });
    }
}

function start_container(container) {
    CTFd.lib.$('#docker_container').html('<div class="text-center"><i class="fas fa-circle-notch fa-spin fa-1x"></i></div>');
    CTFd.fetch("/api/v1/container?name=" + encodeURIComponent(container) + "&challenge=" + encodeURIComponent(CTFd._internal.challenge.data.name), {
        method: "POST"
    }).then(function (response) {
        return response.json().then(function (json) {
            if (response.ok) {
                get_docker_status(container);
    
                updateWarningModal({
                    title: "Attention!",
                    warningText: "A Docker container is started for you.<br>Note that you can only revert or stop a container once per 5 minutes!",
                    buttonText: "Got it!"
                });

            } else {
                throw new Error(json.message || 'Failed to start container');
            }
        });
    }).catch(function (error) {
        // Handle error and notify the user
        updateWarningModal({
            title: "Error!",
            warningText: error.message || "An unknown error occurred when starting your Docker container.",
            buttonText: "Got it!",
            onClose: function () {
                get_docker_status(container);  // ← Will be called when modal is closed
            }
        });
    });
}

// WE NEED TO CREATE THE MODAL FIRST, and this should be only used to fill it.

function updateWarningModal({
    title , warningText, buttonText, onClose } = {}) {
    const modalHTML = `
        <div id="warningModal" style="display:none; position:fixed; top:0; left:0; width:100%; height:100%; z-index:9999; background-color:rgba(0,0,0,0.5);">
          <div style="position:relative; margin:10% auto; width:400px; background:white; border-radius:8px; box-shadow:0 2px 10px rgba(0,0,0,0.3); overflow:hidden;">
            <div class="modal-header bg-warning text-dark" style="padding:1rem; display:flex; justify-content:space-between; align-items:center;">
              <h5 class="modal-title" style="margin:0;">${title}</h5>
              <button type="button" id="warningCloseBtn" style="border:none; background:none; font-size:1.5rem; line-height:1; cursor:pointer;">&times;</button>
            </div>
            <div class="modal-body" style="padding:1rem;">
              ${warningText}
            </div>
            <div class="modal-footer" style="padding:1rem; text-align:right; border-top:1px solid #dee2e6;">
              <button type="button" class="btn btn-secondary" id="warningOkBtn">${buttonText}</button>
            </div>
          </div>
        </div>
    `;
    CTFd.lib.$("#warningModalBody").html(modalHTML);

    // Show the modal
    CTFd.lib.$("#warningModal").show();

    // Close logic with callback
    const closeModal = () => {
        CTFd.lib.$("#warningModal").hide();
        if (typeof onClose === 'function') {
            onClose();  
        }
    };

    CTFd.lib.$("#warningCloseBtn").on("click", closeModal);
    CTFd.lib.$("#warningOkBtn").on("click", closeModal);
}

// In order to capture the flag submission, and remove the "Revert" and "Stop" buttons after solving a challenge
// We need to hook that call, and do this manually.
function checkForCorrectFlag() {
    const challengeWindow = document.querySelector('#challenge-window');
    if (!challengeWindow || getComputedStyle(challengeWindow).display === 'none') {
        // console.log("❌ Challenge window hidden or closed, stopping check.");
        clearInterval(checkInterval);
        checkInterval = null;
        return;
    }

    const notification = document.querySelector('.notification-row .alert');
    if (!notification) return;

    const strong = notification.querySelector('strong');
    if (!strong) return;

    const message = strong.textContent.trim();

    if (message.includes("Correct")) {
        // console.log("✅ Correct flag detected:", message);
        get_docker_status(CTFd._internal.challenge.data.docker_image);
        clearInterval(checkInterval);
        checkInterval = null;
    }
}

// checkInterval is declared at top of file with var so the references above
// don't depend on hoisting semantics that break under strict/module mode.
if (!checkInterval) {
    checkInterval = setInterval(checkForCorrectFlag, 1500);
}
