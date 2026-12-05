/*
 * The idle timeout, said before it happens (WCAG 2.2.1, timing adjustable).
 *
 * The session ends after a set time with no request to the server (ENS_SESSION_IDLE_TIMEOUT;
 * administrators' may be shorter). Two minutes before that, an alert says so and offers to
 * stay signed in - which is one request, and the clock starts again. Every request the page
 * makes that the server answers restarts it too; one the server turns away as signed out (a
 * 401, or a redirect to the sign-in page) means the session has ended already, whatever the
 * clock says, and so does the clock running out.
 *
 * The session is the browser's, not the tab's: a request from another tab keeps it alive
 * too. Tabs tell each other when they last reached the server (localStorage), so one left
 * alone does not declare the session ended while another is in use.
 */
(function (window, $) {
    'use strict';

    var meta = document.querySelector('meta[name="cert-alert-idle-timeout"]');
    if (!meta) {
        return;
    }
    var timeout = parseInt(meta.getAttribute('content'), 10) * 1000;
    if (!(timeout > 0)) {
        return;
    }
    var baseMeta = document.querySelector('meta[name="cert-alert-base"]');
    // With a trailing slash: '/', or '/context/' under a context path.
    var base = (baseMeta && baseMeta.getAttribute('content')) || '/';
    if (base.charAt(base.length - 1) !== '/') {
        base += '/';
    }
    var signIn = base + 'login';
    var STORAGE_KEY = 'cert-alert-last-activity';
    var warnBefore = Math.min(120000, timeout / 2);
    var warnTimer;
    var endTimer;
    var box;
    var ended = false;

    function message(html, focus) {
        if (!box) {
            box = document.createElement('div');
            box.className = 'alert alert-warning shadow session-timeout';
            box.setAttribute('role', 'alertdialog');
            box.setAttribute('aria-live', 'assertive');
            box.setAttribute('aria-labelledby', 'session-timeout-text');
            document.body.appendChild(box);
        }
        box.innerHTML = html;
        box.hidden = false;
        if (focus) {
            var target = box.querySelector('button, a');
            if (target) {
                target.focus();
            }
        }
    }

    function hide() {
        if (box) {
            box.hidden = true;
        }
    }

    function sharedLastActivity() {
        try {
            var stored = parseInt(window.localStorage.getItem(STORAGE_KEY), 10);
            return stored > 0 ? stored : 0;
        } catch (e) {
            return 0;
        }
    }

    function share(at) {
        try {
            window.localStorage.setItem(STORAGE_KEY, String(at));
        } catch (e) {
            // a browser that keeps nothing: this tab keeps its own clock
        }
    }

    function showEnded() {
        ended = true;
        window.clearTimeout(warnTimer);
        window.clearTimeout(endTimer);
        message('<p id="session-timeout-text" class="mb-2">Your session has ended.</p>'
            + '<a class="btn btn-primary btn-sm" id="session-timeout-sign-in">Sign in again</a>', true);
        box.querySelector('#session-timeout-sign-in').setAttribute('href', signIn);
    }

    /** Sets the clock running from the last time any tab reached the server. */
    function schedule(lastActivity) {
        window.clearTimeout(warnTimer);
        window.clearTimeout(endTimer);
        hide();
        var elapsed = Date.now() - lastActivity;
        warnTimer = window.setTimeout(function () {
            var minutes = Math.round(warnBefore / 60000);
            message('<p id="session-timeout-text" class="mb-2">Your session ends in '
                + (minutes >= 1 ? minutes + ' minute' + (minutes === 1 ? '' : 's') : 'under a minute')
                + ' unless something is done here.</p>'
                + '<button type="button" class="btn btn-primary btn-sm" id="session-timeout-stay">Stay signed in</button>', true);
        }, Math.max(0, timeout - warnBefore - elapsed));
        endTimer = window.setTimeout(function () {
            // Another tab may have kept the session alive meanwhile.
            var shared = sharedLastActivity();
            if (shared > lastActivity) {
                schedule(shared);
                return;
            }
            showEnded();
        }, Math.max(0, timeout - elapsed));
    }

    /** The server answered this tab: the session is alive, and the clock starts again. */
    function activity() {
        if (ended) {
            return;
        }
        var now = Date.now();
        share(now);
        schedule(now);
    }

    /** Whether a response says the session has ended: a 401, or the sign-in page instead of an answer. */
    function signedOut(status, url) {
        if (status === 401) {
            return true;
        }
        if (!url) {
            return false;
        }
        var path = url.replace(/^[a-z]+:\/\/[^/]+/i, '').split('?')[0].split('#')[0];
        return path === signIn;
    }

    function answered(status, url) {
        if (signedOut(status, url)) {
            showEnded();
        } else if (status >= 200 && status < 400) {
            activity();
        }
        // Anything else - a refusal, a server error, no answer at all - says nothing either way.
    }

    $(document).on('click', '#session-timeout-stay', function () {
        // Any request will do; this one is cheap and changes nothing.
        $.get(base + 'api/v1/notifications/unread-count');
    });
    // Every request the page makes counts as activity on the server, so it does here - the
    // tables' own requests (DataTables makes them without jQuery) as much as anything else.
    var send = window.XMLHttpRequest.prototype.send;
    window.XMLHttpRequest.prototype.send = function () {
        var xhr = this;
        xhr.addEventListener('loadend', function () {
            answered(xhr.status, xhr.responseURL);
        });
        return send.apply(this, arguments);
    };
    if (window.fetch) {
        var fetch = window.fetch;
        window.fetch = function () {
            return fetch.apply(this, arguments).then(function (response) {
                answered(response.status, response.url);
                return response;
            });
        };
    }
    // Another tab reached the server.
    window.addEventListener('storage', function (event) {
        if (event.key === STORAGE_KEY && !ended) {
            var shared = parseInt(event.newValue, 10);
            if (shared > 0) {
                schedule(shared);
            }
        }
    });
    // This page was itself a request the server answered.
    activity();
})(window, jQuery);
